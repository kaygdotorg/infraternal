//! Reads the system's sleep, wake and network path events from the power events helper,
//! `infraternal-power-events`, which ships inside the capture app bundle beside the agent
//! (#580). The routing socket sees most of these changes too, but a wake that sends no
//! routing message is only seen here.
//!
//! The agent starts the helper and owns it: closing its standard input ends it, and it
//! is killed when dropped. A node without the helper (a system install, or an install
//! without the capture app) relies on the routing socket alone. A helper that ends is
//! started again after [`RESTART_AFTER`], with a line in the log.
//!
//! The helper runs only if it is a regular file of this account or root that no other
//! account can write. Its code signature is not checked again here: `up` checks it when
//! it installs the capture app, into the folder the agent itself runs from, so whoever
//! can replace the helper can replace the agent; and the helper gets no input, secret or
//! privilege, while the most a false line can cause is one recovery round.

use std::{
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt as _, BufReader},
    process::{Child, ChildStdout, Command},
    time::Instant,
};

/// Where the helper lies, relative to the folder of the running agent.
const HELPER: &str = "InfraternalCaptureHelper.app/Contents/MacOS/infraternal-power-events";
/// How long after the helper ends it is started again.
const RESTART_AFTER: Duration = Duration::from_secs(30);
/// The longest line the helper may send; a longer one ends it.
const LONGEST_LINE: usize = 64;

/// One event the helper reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PowerEvent {
    /// The Mac is about to sleep.
    Sleep,
    /// The Mac woke.
    Wake,
    /// The network path changed.
    Path,
}

impl PowerEvent {
    /// The event a line stands for, `"<name> <milliseconds>"`; anything else is none.
    fn parse(line: &str) -> Option<(Self, u64)> {
        let (name, time) = line.split_once(' ')?;
        let event = match name {
            "sleep" => Self::Sleep,
            "wake" => Self::Wake,
            "path" => Self::Path,
            _ => return None,
        };
        Some((event, time.parse().ok()?))
    }
}

/// A running helper and its lines.
struct Running {
    /// Kept so the process is killed with this value; its standard input stays open.
    #[allow(dead_code, reason = "held for its drop; only a test reads it")]
    child: Child,
    /// What the helper prints.
    output: BufReader<ChildStdout>,
    /// The line read so far.
    line: Vec<u8>,
}

impl Running {
    /// The helper's next line, without its end; `None` once it ends or sends a line
    /// longer than [`LONGEST_LINE`], which is refused as soon as it grows past that.
    /// Cancel-safe: what a dropped call has read stays here.
    async fn next_line(&mut self) -> Option<String> {
        loop {
            let chunk = self.output.fill_buf().await.ok()?;
            if chunk.is_empty() {
                return None;
            }
            let end = chunk.iter().position(|byte| *byte == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            if self.line.len() + part.len() > LONGEST_LINE {
                return None;
            }
            self.line.extend_from_slice(part);
            let used = part.len() + usize::from(end.is_some());
            self.output.consume(used);
            if end.is_some() {
                let line = std::mem::take(&mut self.line);
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
        }
    }
}

/// The helper beside the agent, started when first asked for an event.
pub(super) struct PowerEvents {
    helper: PathBuf,
    running: Option<Running>,
    /// When a helper that ended may start again.
    start_at: Instant,
}

impl PowerEvents {
    /// The helper beside the running program, if there is one.
    pub(super) fn beside_agent() -> Option<Self> {
        let agent = std::env::current_exe().ok()?;
        Self::at(agent.parent()?.join(HELPER))
    }

    /// The helper at `helper`, if that is a file this account may trust to run.
    pub(super) fn at(helper: PathBuf) -> Option<Self> {
        private_program(&helper).then(|| Self {
            helper,
            running: None,
            start_at: Instant::now(),
        })
    }

    /// Wait for the next event, starting the helper if it is not running. Cancel-safe:
    /// a dropped call keeps the helper and loses no line.
    pub(super) async fn next(&mut self) -> PowerEvent {
        loop {
            let running = if let Some(running) = self.running.as_mut() {
                running
            } else {
                tokio::time::sleep_until(self.start_at).await;
                match start(&self.helper) {
                    Ok(running) => {
                        infraternal_plugin_api::startup::mark(
                            infraternal_plugin_api::startup::Step::PowerHelper,
                        );
                        self.running.insert(running)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "mesh power events helper could not start");
                        self.start_at = Instant::now() + RESTART_AFTER;
                        continue;
                    }
                }
            };
            if let Some(line) = running.next_line().await {
                if let Some((event, millis)) = PowerEvent::parse(&line) {
                    // The helper's own time for the event, which can be earlier than this
                    // line's: the agent reads a wake only once it runs again (#843).
                    infraternal_plugin_api::log_line!(
                        "Infraternal Mesh power event {event:?} at {}",
                        infraternal_plugin_api::log_line::Rfc3339Millis::from_unix_millis(millis)
                    );
                    return event;
                }
            } else {
                infraternal_plugin_api::log_line!(
                    "Infraternal Mesh power events helper ended; starting it again in {} s",
                    RESTART_AFTER.as_secs()
                );
                self.running = None;
                self.start_at = Instant::now() + RESTART_AFTER;
            }
        }
    }
}

/// Whether `path` is a regular file, not a link, that belongs to this account or root
/// and that no other account can write.
fn private_program(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|file| {
        file.is_file()
            && [0, nix::unistd::Uid::effective().as_raw()].contains(&file.uid())
            && file.mode() & 0o022 == 0
    })
}

/// Start the helper with its input held open and its output read here.
/// # Errors
/// Reports a helper that cannot be started, or is no longer private to this account.
fn start(helper: &Path) -> std::io::Result<Running> {
    if !private_program(helper) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let mut child = Command::new(helper)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .kill_on_drop(true)
        .spawn()?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
    Ok(Running {
        output: BufReader::new(output),
        line: Vec::new(),
        child,
    })
}

#[cfg(test)]
mod tests {
    //! The helper's lines, from a script standing in for it.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// Only the three event names with a time count.
    #[test]
    fn only_known_events_with_a_time_are_read() {
        assert_eq!(PowerEvent::parse("wake 12"), Some((PowerEvent::Wake, 12)));
        assert_eq!(PowerEvent::parse("sleep 1"), Some((PowerEvent::Sleep, 1)));
        assert_eq!(PowerEvent::parse("path 3"), Some((PowerEvent::Path, 3)));
        for line in ["wake", "wake now", "reboot 4", "", "path 3 4"] {
            assert_eq!(PowerEvent::parse(line), None, "{line}");
        }
    }

    /// J1481: a line is refused while it grows too long, without waiting for its end,
    /// and a helper others can write is not run.
    #[tokio::test]
    async fn an_endless_line_ends_the_helper_and_a_writable_one_never_runs() {
        let folder = std::env::temp_dir().join(format!("power-events-long-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let helper = folder.join("helper");
        // A line that never ends: the reader must stop at the bound.
        std::fs::write(
            &helper,
            "#!/bin/sh\nwhile :; do printf aaaaaaaaaaaaaaaa; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut running = start(&helper).unwrap();
        let line = tokio::time::timeout(Duration::from_secs(5), running.next_line()).await;
        assert_eq!(line.unwrap(), None);
        assert!(running.line.len() <= LONGEST_LINE);

        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o722)).unwrap();
        assert!(PowerEvents::at(helper.clone()).is_none());
        assert!(start(&helper).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Events arrive in order, unknown lines are skipped, and the helper ends when its
    /// input closes, as when the agent goes away.
    #[tokio::test]
    async fn events_are_read_from_the_helper_beside_the_agent() {
        let folder = std::env::temp_dir().join(format!("power-events-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let helper = folder.join("helper");
        let ended = folder.join("ended");
        let script = format!(
            "#!/bin/sh\necho 'path 1'\necho 'noise'\necho 'wake 2'\ncat >/dev/null\n: > '{}'\n",
            ended.display()
        );
        std::fs::write(&helper, script).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut events = PowerEvents::at(helper).unwrap();

        assert_eq!(events.next().await, PowerEvent::Path);
        assert_eq!(events.next().await, PowerEvent::Wake);
        assert!(PowerEvents::at(folder.join("missing")).is_none());
        // Closing the helper's input ends it.
        let mut running = events.running.take().unwrap();
        drop(running.child.stdin.take());
        let started = std::time::Instant::now();
        while !ended.exists() {
            assert!(started.elapsed() < Duration::from_secs(5));
            // sleep: the script writes its mark after its input ends.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::fs::remove_dir_all(folder).unwrap();
    }
}
