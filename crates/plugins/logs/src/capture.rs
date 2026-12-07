//! Counts recent Linux journal events, with only fixed categories leaving the host.

use crate::{Event, Group};
use serde::Deserialize;
use std::io;
use std::time::Duration;
use tokio::{io::AsyncReadExt, process::Command};

/// Bound the child output even if it returns more fields than requested.
const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Read no more than the newest records in the fifteen-minute window.
const MAX_RECORDS: usize = 4096;
/// systemd's fixed message ID for a unit failure.
const UNIT_FAILED: &str = "be02cf6855d2428ba40df7e9d022f03d";

/// Only metadata used to select a fixed category. Free text is never copied.
#[derive(Clone, Copy, Deserialize)]
struct Record<'a> {
    /// The system journal severity used to select errors and warnings.
    #[serde(rename = "PRIORITY")]
    priority: &'a str,
    /// Distinguishes kernel records from other sources.
    #[serde(rename = "_TRANSPORT", default)]
    transport: &'a str,
    /// Matches the fixed unit-failure identifier without reading message text.
    #[serde(rename = "MESSAGE_ID", default)]
    message_id: &'a str,
}

/// Map a known severity and origin to a closed set of searchable groups.
fn category(record: Record<'_>) -> Option<Event> {
    match (record.priority, record.transport, record.message_id) {
        ("0" | "1" | "2" | "3", _, UNIT_FAILED) => Some(Event::ServiceFailed),
        ("0" | "1" | "2" | "3", "kernel", _) => Some(Event::KernelError),
        ("0" | "1" | "2" | "3", _, _) => Some(Event::SystemError),
        ("4", "kernel", _) => Some(Event::KernelWarning),
        ("4", _, _) => Some(Event::SystemWarning),
        _ => None,
    }
}

/// Fold valid records into bounded counters while discarding all input text.
fn groups(data: &[u8]) -> Vec<Group> {
    let mut counts = [0; Event::ALL.len()];
    for line in data.split(|byte| *byte == b'\n').take(MAX_RECORDS) {
        let event = serde_json::from_slice(line).ok().and_then(category);
        if let Some(event) = event {
            counts[event.index()] += 1;
        }
    }
    Event::ALL
        .into_iter()
        .zip(counts)
        .filter(|(_, repeat)| *repeat != 0)
        .map(|(event, repeat)| Group { event, repeat })
        .collect()
}

/// Read a bounded, source-redacted snapshot from the local Linux journal.
/// The caller reports a failed capture as unavailable instead of sending an
/// empty snapshot, which would replace previously served events.
///
/// # Errors
/// The journal reader is missing, failed, timed out, or exceeded the limit.
pub async fn journal() -> io::Result<Vec<Group>> {
    tokio::time::timeout(Duration::from_secs(5), read_journal()).await?
}

/// Consume selected journal fields only. The child dies if the read is cancelled.
async fn read_journal() -> io::Result<Vec<Group>> {
    let mut child = Command::new("/usr/bin/journalctl")
        .args([
            "--since=-15min",
            "--priority=warning",
            "--lines=4096",
            "--output=json",
            "--output-fields=PRIORITY,MESSAGE_ID,_TRANSPORT",
            "--no-pager",
            "--quiet",
        ])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let mut data = Vec::new();
    stdout.take(MAX_BYTES + 1).read_to_end(&mut data).await?;
    if data.len() as u64 > MAX_BYTES || !child.wait().await?.success() {
        return Err(io::Error::other("local journal read failed"));
    }
    Ok(groups(&data))
}

#[cfg(test)]
mod tests {
    //! Journal entries can contain arbitrary user data. Only fixed labels and counts leave.

    use super::*;

    /// Text and high severities do not appear in a serialized summary.
    #[test]
    fn capture_groups_only_known_metadata() {
        let raw = br#"{"PRIORITY":"3","_TRANSPORT":"kernel","MESSAGE":"synthetic private content"}
{"PRIORITY":"3","_TRANSPORT":"kernel","MESSAGE":"other content"}
{"PRIORITY":"4","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"arbitrary-instance.service"}
{"PRIORITY":"6","_TRANSPORT":"stdout"}"#;
        assert_eq!(
            serde_json::to_value(groups(raw)).unwrap(),
            serde_json::json!([
                {"event": "kernel_error", "repeat": 2},
                {"event": "system_warning", "repeat": 1}
            ])
        );
    }
}
