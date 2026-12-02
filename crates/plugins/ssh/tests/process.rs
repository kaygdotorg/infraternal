//! Proves progress deadlines, helper cancellation and bounded output using real child processes.
#![allow(clippy::unwrap_used)]

mod common;

use infraternal_plugin_ssh::{
    process::execute,
    transport::{Input, shell_quote},
};
use std::time::Duration;
use tokio::process::Command;

/// Upper bound for every helper deadline and observation wait in the real-process
/// tests of this file (the virtual-time tests below keep their own exact bounds).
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

#[tokio::test]
async fn negotiated_sources_require_an_exact_receipt_before_private_input() {
    use infraternal_plugin_ssh::transport::{PayloadInput, TransferChoice};
    for receipt in [
        "TRANSFER raw\n",
        "TRANSFER reuse\n",
        "UNKNOWN\n",
        "TRANSFER raw\r\n",
    ] {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            &format!(
                "printf 'STEP upload\\n'; printf %s {}; cat",
                shell_quote(receipt)
            ),
        ]);
        let output = execute(
            &mut command,
            Input::Negotiated {
                raw: PayloadInput::Bytes(b"public-frame"),
                gzip: None,
                zstd: None,
                invitation: b"synthetic-invitation",
                payload_ack: false,
                declared: None,
            },
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        if TransferChoice::parse(receipt.as_bytes()).is_some() {
            assert!(text.contains("synthetic-invitation"));
            assert_eq!(text.contains("public-frame"), receipt == "TRANSFER raw\n");
            assert!(text.contains(receipt));
        } else {
            assert!(!text.contains("synthetic-invitation"));
            assert!(!text.contains("public-frame"));
        }
    }
}

#[tokio::test]
async fn unavailable_negotiated_codec_never_sends_invitation() {
    use infraternal_plugin_ssh::transport::PayloadInput;
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf 'STEP upload\nTRANSFER gzip\n'; cat"]);
    assert!(
        execute(
            &mut command,
            Input::Negotiated {
                raw: PayloadInput::Bytes(b"public-frame"),
                gzip: None,
                zstd: None,
                invitation: b"synthetic-invitation",
                payload_ack: false,
                declared: None,
            },
            Duration::from_secs(60)
        )
        .await
        .is_err()
    );
}

// A setup child can refuse enrollment without reading private stdin. The
// compound command reports that refusal in stdout while exiting successfully.
/// A refusal receipt printed before the helper closes stdin is still delivered.
#[tokio::test]
async fn review_compound_refusal_preserves_receipt_when_invitation_pipe_closes() {
    use infraternal_plugin_ssh::{
        install::parse_transfer_setup, model::InstallStep, transport::PayloadInput,
    };
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "exec 0<&-; printf 'STEP upload\nTRANSFER reuse\nSTEP join\nFAIL join 71\n'",
    ]);
    let result = execute(
        &mut command,
        Input::Negotiated {
            raw: PayloadInput::Bytes(b"unused public payload"),
            gzip: None,
            zstd: None,
            invitation: b"synthetic-capability\n",
            payload_ack: false,
            declared: None,
        },
        HANG_GUARD,
    )
    .await;
    assert!(
        result.is_ok(),
        "fixed refusal receipt must survive closed invitation input"
    );
    let output = result.unwrap();
    let failure = parse_transfer_setup(&output.stdout).unwrap_err();
    assert!(matches!(failure.failed_step, Some(InstallStep::Join)));
    assert_eq!(failure.exit_status, Some(71));
}

/// The public payload may precede transfer receipts, but its private tail must
/// wait for both the declared selection and the verified staging receipt.
#[tokio::test]
async fn declared_payload_flows_before_receipts_and_private_input_waits() {
    use infraternal_plugin_ssh::transport::{PayloadInput, TransferChoice};
    let mut command = Command::new("/usr/bin/python3");
    command.args([
        "-c",
        r"
import os, select, sys
out = sys.stdout.buffer
payload = os.read(0, 12)
assert payload == b'public-frame', payload
assert not select.select([0], [], [], 0.05)[0], 'private input preceded verification'
out.write(b'STEP upload\nTRANSFER raw\nPROGRESS 12\nPAYLOAD ready\n'); out.flush()
private = sys.stdin.buffer.read()
assert private == b'synthetic-invitation', private
out.write(b'STEP join\nSTEP install\nSTEP start\nSTEP linger\nyes\nDONE\n')
",
    ]);
    let result = execute(
        &mut command,
        Input::Negotiated {
            raw: PayloadInput::Bytes(b"public-frame"),
            gzip: None,
            zstd: None,
            invitation: b"synthetic-invitation",
            payload_ack: true,
            declared: Some(TransferChoice::Raw),
        },
        HANG_GUARD,
    )
    .await
    .unwrap();
    assert!(result.success);
    assert!(infraternal_plugin_ssh::install::parse_transfer_setup(&result.stdout).unwrap());
}

/// A lying or missing transfer receipt must never release private stdin, even
/// when the public source was optimistically sent from earlier capabilities.
#[tokio::test]
async fn declared_selection_mismatch_and_missing_verification_withhold_private_input() {
    use infraternal_plugin_ssh::transport::{PayloadInput, TransferChoice};
    for receipt in [
        "TRANSFER gzip\nPAYLOAD ready\n",
        "TRANSFER raw\nFAIL upload 1\n",
    ] {
        let scratch = common::scratch();
        let path = scratch.join(format!("private-barrier-{}", uuid::Uuid::new_v4().simple()));
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            &format!(
                // End the receipt stream but keep recording stdin through EOF.
                // Otherwise a missing receipt leaves both sides waiting for EOF.
                "printf 'STEP upload\\n%s' {}; exec 1>&-; cat > {}",
                shell_quote(receipt),
                shell_quote(path.to_str().unwrap())
            ),
        ]);
        let result = execute(
            &mut command,
            Input::Negotiated {
                raw: PayloadInput::Bytes(b"public-frame"),
                gzip: Some(b"other-public"),
                zstd: None,
                invitation: b"synthetic-invitation",
                payload_ack: true,
                declared: Some(TransferChoice::Raw),
            },
            HANG_GUARD,
        )
        .await;
        assert_eq!(std::fs::read(&path).unwrap(), b"public-frame");
        assert!(
            !matches!(&result, Err(failure) if failure.message == "The SSH operation timed out."),
            "the receipt must end negotiation without the hang guard"
        );
        assert!(
            result.is_err()
                || result.is_ok_and(|out| infraternal_plugin_ssh::install::parse_transfer_setup(
                    &out.stdout
                )
                .is_err())
        );
        std::fs::remove_file(&path).ok();
    }
}

/// Advance a virtual clock while a real child consumes gated payload chunks.
/// Restoring the total helper timeout makes this fail after the third advance.
#[tokio::test]
async fn progressing_upload_outlives_thirty_seconds() {
    let scratch = common::scratch();
    let root = scratch.join(format!("progress-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let script = r"
import os, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
for index in range(24):
    remaining = 65536
    while remaining:
        chunk = os.read(0, remaining)
        assert chunk
        remaining -= len(chunk)
    print('PROGRESS ' + str((index + 1) * 65536), flush=True)
    (root / str(index)).touch()
    while not (root / ('release' + str(index))).exists():
        # sleep: wait for the test to advance virtual time before accepting more bytes.
        time.sleep(.001)
assert not os.read(0, 1)
";
    let path = root.clone();
    let running = tokio::spawn(async move {
        let payload = vec![42; 24 * 65536];
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-c", script]).arg(path);
        execute(
            &mut command,
            Input::Transfer(infraternal_plugin_ssh::transport::PayloadInput::Bytes(
                &payload,
            )),
            Duration::from_secs(30),
        )
        .await
    });
    tokio::time::pause();
    // The product clock is virtual. This generous real-time guard only catches
    // a wedged fixture while waiting for an external child's acknowledgment.
    let hang_guard = std::time::Instant::now() + Duration::from_secs(600);
    for index in 0..24 {
        while !root.join(index.to_string()).exists() {
            assert!(!running.is_finished(), "upload ended before chunk {index}");
            assert!(
                std::time::Instant::now() < hang_guard,
                "the upload fixture stopped acknowledging chunks"
            );
            tokio::task::yield_now().await;
        }
        // The child's acknowledgment proves these bytes passed the input pipe.
        tokio::time::advance(Duration::from_secs(10)).await;
        std::fs::write(root.join(format!("release{index}")), []).unwrap();
    }
    tokio::time::resume();
    let result = running.await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(result.is_ok_and(|output| output.success));
}

/// A child that accepts no input must expire even when no wall time elapses.
#[tokio::test]
async fn stalled_upload_expires_under_virtual_time() {
    let mut command = Command::new("/bin/sleep");
    command.arg("600");
    tokio::time::pause();
    let bytes = vec![42; 1024 * 1024];
    let result = execute(
        &mut command,
        Input::Transfer(infraternal_plugin_ssh::transport::PayloadInput::Bytes(
            &bytes,
        )),
        Duration::from_secs(30),
    )
    .await;
    tokio::time::resume();
    assert_eq!(
        result.err().unwrap().message,
        "The SSH operation timed out."
    );
}

/// A small upload fits in SSH buffers while the remote consumer stays busy.
/// Local writes alone must not expire its acknowledged, steadily consumed tail.
#[tokio::test]
async fn buffered_tail_outlives_the_local_pipe_deadline() {
    let scratch = common::scratch();
    let root = scratch.join(format!("tail-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.clone();
    let running = tokio::spawn(async move {
        let mut command = Command::new("/usr/bin/python3");
        command
            .args([
                "-u",
                "-c",
                r"
import os, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
for index in range(40):
    remaining = 1024
    while remaining:
        chunk = os.read(0, remaining)
        assert chunk
        remaining -= len(chunk)
    print('PROGRESS ' + str((index + 1) * 1024), flush=True)
    (root / str(index)).touch()
    while not (root / ('release' + str(index))).exists():
        # sleep: wait for the virtual clock advancement before consuming another chunk.
        time.sleep(.001)
assert not os.read(0, 1)
print('UPLOAD complete', flush=True)
",
            ])
            .arg(path);
        let payload = vec![42; 40 * 1024];
        execute(
            &mut command,
            Input::Transfer(infraternal_plugin_ssh::transport::PayloadInput::Bytes(
                &payload,
            )),
            Duration::from_secs(30),
        )
        .await
    });
    tokio::time::pause();
    let guard = std::time::Instant::now() + Duration::from_secs(600);
    for index in 0..40 {
        while !root.join(index.to_string()).exists() {
            assert!(
                !running.is_finished(),
                "buffered upload ended before receipt {index}"
            );
            assert!(
                std::time::Instant::now() < guard,
                "buffered-tail fixture wedged"
            );
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        std::fs::write(root.join(format!("release{index}")), []).unwrap();
    }
    tokio::time::resume();
    let result = running.await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(result.is_ok_and(|output| output.success));
}

/// Observe the real pipe draining before advancing the completion or silence clock.
#[tokio::test]
async fn completion_and_chatter_never_hide_a_stalled_transfer() {
    for receipt in ["PROGRESS 1\n", "keepalive\n"] {
        let root = common::scratch();
        let marker = root.join(format!("completion-{}", uuid::Uuid::new_v4().simple()));
        let path = marker.clone();
        let running = tokio::spawn(async move {
            let mut command = Command::new("/usr/bin/python3");
            command
                .args([
                    "-c",
                    r"
import array, fcntl, os, pathlib, sys, termios, time
assert os.read(0, 1) == b'x'
os.write(1, sys.argv[2].encode())
while True:
    pending = array.array('i', [0])
    fcntl.ioctl(1, termios.FIONREAD, pending, True)
    if pending[0] == 0: break
    # sleep: wait for the actual receipt pipe to drain into the product parser.
    time.sleep(.001)
pathlib.Path(sys.argv[1]).touch()
os.write(1, b'unrelated output\n')
# sleep: keep completion pending until the test's virtual deadline retires this child.
time.sleep(600)
",
                ])
                .arg(path)
                .arg(receipt);
            execute(
                &mut command,
                Input::Transfer(infraternal_plugin_ssh::transport::PayloadInput::Bytes(b"x")),
                Duration::from_secs(30),
            )
            .await
        });
        let guard = std::time::Instant::now() + Duration::from_secs(600);
        while !marker.exists() {
            assert!(
                !running.is_finished(),
                "fixture ended before its receipt drained"
            );
            assert!(
                std::time::Instant::now() < guard,
                "completion fixture wedged"
            );
            tokio::task::yield_now().await;
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!running.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        let result = running.await.unwrap();
        tokio::time::resume();
        assert_eq!(
            result.err().unwrap().message,
            "The SSH operation timed out."
        );
        std::fs::remove_file(marker).unwrap();
    }
}

/// Duplicate readiness without a consumption receipt closes stdin without sending private input.
#[tokio::test]
async fn readiness_without_consumption_never_releases_private_input() {
    use infraternal_plugin_ssh::transport::{PayloadInput, TransferChoice};
    let root = common::scratch();
    let path = root.join(format!("private-barrier-{}", uuid::Uuid::new_v4().simple()));
    let mut command = Command::new("/usr/bin/python3");
    command
        .args([
            "-c",
            r"
import os, pathlib, sys
assert sys.stdin.buffer.read(12) == b'public-frame'
os.write(1, b'STEP upload\nTRANSFER raw\nPAYLOAD ready\nPAYLOAD ready\n')
# EOF tells the parser that no consumption receipt can arrive. The writer
# then closes stdin, so reading to EOF captures every byte it released.
os.close(1)
pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())
",
        ])
        .arg(&path);
    let result = execute(
        &mut command,
        Input::Negotiated {
            raw: PayloadInput::Bytes(b"public-frame"),
            gzip: None,
            zstd: None,
            invitation: b"synthetic-invitation",
            payload_ack: true,
            declared: Some(TransferChoice::Raw),
        },
        Duration::from_secs(60),
    )
    .await;
    assert_eq!(
        result.err().map(|failure| failure.message),
        Some("The SSH upload ended before its byte acknowledgement.")
    );
    assert_eq!(std::fs::read(&path).unwrap(), [] as [u8; 0]);
    std::fs::remove_file(path).unwrap();
}
