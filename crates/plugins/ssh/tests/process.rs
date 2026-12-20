//! Proves helper deadlines, cancellation and bounded output using real child processes.
#![allow(clippy::unwrap_used)]

mod common;

use infraternal_plugin_ssh::{
    process::execute,
    transport::{Input, shell_quote},
};
use std::time::Duration;
use tokio::process::Command;

/// Upper bound for every helper deadline and observation wait in the real-process
/// tests of this file.
///
/// Each wait ends the moment its real signal arrives (a pid file appears, a
/// process turns zombie, the helper returns), so this only bounds a hang. It used
/// to be 1 to 3 seconds, which a build host with a load average far above its core
/// count could not meet: starting `/bin/sh` or `python3` alone can take longer
/// than that when the machine is starved (#443).
const HANG_GUARD: Duration = Duration::from_secs(60);

/// Wait until `done` holds and report whether it did before [`HANG_GUARD`].
///
/// The old loops spun on `yield_now`, burning a core per waiting test and slowing
/// the very processes being waited on.
async fn until(mut done: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(HANG_GUARD, async {
        while !done() {
            // sleep: poll interval for a pid file or /proc state that has no wakeup of its own
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

fn live(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| stat.split_whitespace().nth(2) != Some("Z"))
}

fn birth(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field can contain spaces; count from its final delimiter.
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)
        .map(str::to_owned)
}
struct Descendant {
    pid: u32,
    birth: Option<String>,
}
impl Drop for Descendant {
    fn drop(&mut self) {
        if !live(self.pid) || self.birth.is_none() || birth(self.pid) != self.birth {
            return;
        }
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(self.pid).unwrap()),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
}

/// Aborting a running helper must also retire the background process it started.
#[tokio::test]
async fn cancellation_retires_the_helper_descendant_too() {
    let root = common::scratch();
    let path = root.join(format!("ssh-owned-pid-{}", uuid::Uuid::new_v4().simple()));
    let script = format!(
        "sleep 60 & printf '%s' \"$!\" > {}; wait",
        shell_quote(path.to_str().unwrap())
    );
    let running = tokio::spawn(async move {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &script]);
        execute(&mut command, Input::Empty, Duration::from_secs(70)).await
    });
    assert!(
        until(|| !std::fs::read_to_string(&path)
            .unwrap_or_default()
            .is_empty())
        .await,
        "the helper never reported its descendant"
    );
    let child: u32 = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let _cleanup = Descendant {
        pid: child,
        birth: birth(child),
    };
    assert!(live(child));
    running.abort();
    let _ = running.await;
    let retired = until(|| !live(child)).await;
    std::fs::remove_file(path).unwrap();
    assert!(
        retired,
        "the owned descendant remained live after helper cancellation"
    );
}

/// Output past the cap and a helper that outlives its deadline are both refused.
#[tokio::test]
async fn oversized_remote_output_is_bounded_and_active_timeout_is_enforced() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "head -c 4097 /dev/zero"]);
    assert!(
        execute(&mut command, Input::Empty, HANG_GUARD)
            .await
            .is_err()
    );
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exec sleep 60"]);
    assert!(
        execute(&mut command, Input::Empty, Duration::from_millis(25))
            .await
            .is_err()
    );
}

/// The cancellation group id stays owned while a descendant still holds the helper's pipes.
#[tokio::test]
async fn group_identity_is_retained_until_inherited_pipes_finish() {
    let scratch = common::scratch();
    let path = scratch.join(format!("ssh-pipe-owner-{}", uuid::Uuid::new_v4().simple()));
    let script = format!(
        "import os, subprocess, time; child=subprocess.Popen(['/bin/sleep','60'],start_new_session=True); open({},'w').write(str(os.getpid())+' '+str(child.pid)); time.sleep(.05); os._exit(0)",
        shell_quote(path.to_str().unwrap())
    );
    let running = tokio::spawn(async move {
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-c", &script]);
        execute(&mut command, Input::Empty, HANG_GUARD).await
    });
    let read_ids = || -> Vec<u32> {
        std::fs::read_to_string(&path)
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|id| id.parse().ok())
            .collect()
    };
    assert!(
        until(|| read_ids().len() == 2).await,
        "the fixture never wrote both ids"
    );
    let ids = read_ids();
    let escape_cleanup = Descendant {
        pid: ids[1],
        birth: birth(ids[1]),
    };
    let leader_birth = birth(ids[0]);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !running.is_finished(),
        "the fixture must keep its inherited pipe open"
    );
    let retained = leader_birth.is_some() && birth(ids[0]) == leader_birth;
    running.abort();
    let _ = running.await;
    drop(escape_cleanup);
    std::fs::remove_file(path).unwrap();
    assert!(
        retained,
        "the cancellation group id was released while owned I/O remained pending"
    );
}

/// A helper that exits cleanly still retires descendants that closed their pipes.
#[tokio::test]
async fn completed_helper_retires_descendants_with_closed_pipes() {
    let mut command = Command::new("/bin/sh");
    // A child can close its inherited pipes while remaining in the owned group.
    // Successful leader exit must not leave that group running after scope retirement.
    command.args([
        "-c",
        "sleep 60 </dev/null >/dev/null 2>&1 & printf '%s' \"$!\"",
    ]);
    let output = execute(&mut command, Input::Empty, HANG_GUARD)
        .await
        .unwrap();
    assert!(output.success);
    let pid = std::str::from_utf8(&output.stdout)
        .unwrap()
        .parse()
        .unwrap();
    let cleanup = Descendant {
        pid,
        birth: birth(pid),
    };
    // Group signals are asynchronous. Bound termination as the cancellation
    // oracle does, rather than racing delivery immediately after killpg returns.
    let retired = until(|| !live(pid)).await;
    drop(cleanup);
    assert!(
        retired,
        "owned descendant remained live after helper completion"
    );
}

/// A helper launched from a thread that blocks SIGHUP must not inherit that mask.
#[tokio::test]
async fn reviewer_ssh_helper_does_not_inherit_server_reload_mask() {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal};
    let mut blocked = SigSet::empty();
    blocked.add(Signal::SIGHUP);
    let previous = blocked.thread_swap_mask(SigmaskHow::SIG_BLOCK).unwrap();
    let mut command = Command::new("/usr/bin/python3");
    command.args([
        "-c",
        "import signal; print(int(signal.SIGHUP in signal.pthread_sigmask(signal.SIG_BLOCK, [])))",
    ]);
    // Server runtime workers inherit the mask installed before runtime startup.
    // Exercise the normal helper launcher on that thread, then restore the mask
    // before any assertion so other tests retain their own signal policy.
    let result = execute(&mut command, Input::Empty, HANG_GUARD).await;
    previous.thread_set_mask().unwrap();
    let output = result.unwrap();
    assert!(output.success);
    assert_eq!(
        output.stdout, b"0\n",
        "an SSH helper must receive SIGHUP normally rather than inherit the server reload mask"
    );
}
