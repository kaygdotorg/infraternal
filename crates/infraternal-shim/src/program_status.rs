//! Bounded OSC 7501 revision-0.4 records; terminal reports are untrusted data [#209].
//!
//! Parsing checks every pair before replacing a record. Screen
//! restoration never feeds this store, and queries return capabilities only.
#![forbid(unsafe_code)]

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::STANDARD_NO_PAD,
};
use serde::{Deserialize, Serialize};

/// The record count limit per PTY, also subject to the retained byte budget.
pub const MAX_RECORDS: usize = 64;
/// Retained records and the scanner's capture buffer together use at most 64 KiB.
const RECORD_BYTES: usize = 64 * 1024 - MAX_SEQUENCE;
/// Includes OSC introducer, command, separator and terminator.
pub const MAX_SEQUENCE: usize = 4096;
/// A fixed reply cannot disclose terminal records or program-controlled text.
pub const QUERY_REPLY: &[u8] =
    b"\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\";

/// Latest report for an id. Missing optional keys remain absent on replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Slash-separated record id. An empty id identifies the root record.
    pub id: String,
    /// Most recent state reported for this id.
    pub state: State,
    /// Reason a blocked program is waiting.
    pub kind: Option<Kind>,
    /// Percentage reported by a working or blocked program.
    pub progress: Option<u8>,
    /// Stable identifier, resolved against ancestors when absent.
    pub app: Option<String>,
    /// Optional short, single-line title.
    pub title: Option<String>,
    /// Optional single-line message supplied by the program.
    pub msg: Option<String>,
}
impl Record {
    /// Include allocated string capacity (base64 decoding may reserve spare bytes).
    fn text_bytes(&self) -> usize {
        self.id.capacity()
            + self.app.as_ref().map_or(0, String::capacity)
            + self.title.as_ref().map_or(0, String::capacity)
            + self.msg.as_ref().map_or(0, String::capacity)
    }

    /// Validate decoded metadata using the same limits as terminal reports.
    #[must_use]
    pub fn valid(&self) -> bool {
        (self.id.is_empty() || valid_id(&self.id))
            && self.app.as_deref().is_none_or(segment)
            && self
                .title
                .as_deref()
                .is_none_or(|text| text.len() <= 192 && !text.chars().any(char::is_control))
            && self
                .msg
                .as_deref()
                .is_none_or(|text| text.len() <= 2048 && !text.chars().any(char::is_control))
            && (self.kind.is_none() || self.state == State::Blocked)
            && self.progress.is_none_or(|progress| {
                progress <= 100 && matches!(self.state, State::Working | State::Blocked)
            })
    }
}
/// Clear is an operation rather than a stored state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The program is at rest.
    Idle,
    /// The program is running.
    Working,
    /// The program is waiting for user input.
    Blocked,
    /// A result is ready.
    Done,
    /// The program stopped after a failure.
    Error,
}
/// A blocking reason is advisory; it conveys no permission to execute an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The program asks for approval.
    Permission,
    /// The program asks for input.
    Question,
    /// The program needs authentication.
    Auth,
}
/// Validated report operations, separate from their terminal framing.
#[derive(Debug, PartialEq, Eq)]
pub enum Report {
    /// The program asks which states and reasons are supported.
    Query,
    /// Replace a record completely.
    Replace(Record),
    /// Clear this id and all ids beneath it.
    Clear(String),
}

/// Check one id segment or app identifier.
fn segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.+-".contains(&c))
}
/// Reject an empty id or a path outside the segment and depth limits.
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.split('/').count() <= 8
        && value.split('/').all(segment)
}
/// Decode bounded single-line UTF-8 from standard base64.
fn text(value: &str, encoded: usize, decoded: usize) -> Option<String> {
    if value.len() > encoded {
        return None;
    }
    let bytes = STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .ok()?;
    if bytes.len() > decoded {
        return None;
    }
    let value = String::from_utf8(bytes).ok()?;
    (!value.chars().any(char::is_control)).then_some(value)
}

/// Parse a complete OSC body. The caller checks its framing byte count first.
/// Unknown or malformed pairs are skipped; a violated limit discards the report.
#[must_use]
pub fn parse(body: &[u8], sequence_len: usize) -> Option<Report> {
    if sequence_len > MAX_SEQUENCE || sequence_len < body.len().saturating_add(8) {
        return None;
    }
    if body == b"?" {
        return Some(Report::Query);
    }
    let (mut state, mut id, mut kind, mut progress, mut app, mut title, mut msg) =
        (None, None, None, None, None, None, None);
    for raw_pair in body.split(|byte| *byte == b':') {
        let Some(separator) = raw_pair.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&raw_pair[..separator]) else {
            continue;
        };
        let key = key.trim();
        if key.len() > 16 {
            return None;
        }
        // Limits apply to every occurrence, including superseded duplicates.
        let cap = match key {
            "msg" => 2732,
            "title" => 256,
            "app" => 32,
            "id" => 128,
            _ => MAX_SEQUENCE,
        };
        let raw_value = &raw_pair[separator + 1..];
        let value = std::str::from_utf8(raw_value).ok().map(str::trim);
        if value.map_or_else(|| raw_value.trim_ascii().len(), str::len) > cap {
            return None;
        }
        // An explicit malformed id must never be skipped into a root update.
        // This rule also covers invalid UTF-8, before generic malformed pairs.
        if key == "id" && !value.is_some_and(valid_id) {
            return None;
        }
        let Some(value) = value else {
            continue;
        };
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_lowercase())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.,+/=-".contains(&b))
        {
            continue;
        }
        match key {
            "state"
                if matches!(
                    value,
                    "idle" | "working" | "blocked" | "done" | "error" | "clear"
                ) =>
            {
                state = Some(value);
            }
            "id" => id = Some(value),
            "kind" if matches!(value, "permission" | "question" | "auth") => kind = Some(value),
            "progress" => {
                if let Some(percent) = value.parse::<u8>().ok().filter(|p| *p <= 100)
                    && value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    progress = Some(percent);
                }
            }
            "app" if segment(value) => app = Some(value),
            "title" => title = Some(text(value, 256, 192)?),
            "msg" => msg = Some(text(value, 2732, 2048)?),
            _ => {}
        }
    }
    let id = id.unwrap_or_default().to_owned();
    let state = match state? {
        "idle" => State::Idle,
        "working" => State::Working,
        "blocked" => State::Blocked,
        "done" => State::Done,
        "error" => State::Error,
        "clear" => return Some(Report::Clear(id)),
        _ => return None,
    };
    let kind = if state == State::Blocked {
        match kind {
            Some("permission") => Some(Kind::Permission),
            Some("question") => Some(Kind::Question),
            Some("auth") => Some(Kind::Auth),
            _ => None,
        }
    } else {
        None
    };
    let progress = if matches!(state, State::Working | State::Blocked) {
        progress
    } else {
        None
    };
    Some(Report::Replace(Record {
        id,
        state,
        kind,
        progress,
        app: app.map(str::to_owned),
        title,
        msg,
    }))
}

/// Records ordered least-recently-updated first; idle work schedules no timer.
#[derive(Default)]
pub struct Records {
    records: Vec<Record>,
    text_bytes: usize,
}
impl Records {
    /// Borrow the current bounded records without allocating a snapshot.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    /// Copies current records for the private shim response, resolving app inheritance.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn snapshot(&self) -> Vec<Record> {
        self.records()
            .iter()
            .map(|record| Record {
                app: self.app(record).map(str::to_owned),
                ..record.clone()
            })
            .collect()
    }

    /// Count the retained heap, including empty slots in the record vector.
    #[cfg(all(feature = "process-per-user", target_os = "linux"))]
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.records.capacity() * std::mem::size_of::<Record>() + self.text_bytes
    }

    /// Apply only validated input. Replace a matching id and evict oldest first
    /// under byte or slot pressure, so a new valid report always gets a slot.
    pub fn apply(&mut self, report: Report) {
        match report {
            Report::Query => (),
            Report::Clear(id) => self.retain(|r| !descendant(&r.id, &id)),
            Report::Replace(record) => {
                // Ids are unique, so one shift replaces the old record. A
                // filtering pass would move every later record on its own.
                if let Some(at) = self.records.iter().position(|r| r.id == record.id) {
                    self.text_bytes -= self.records.remove(at).text_bytes();
                }
                let bytes = record.text_bytes();
                // Charge all possible row slots even while the vector is small.
                // This also leaves room for growth without a second eviction pass.
                let text_cap = RECORD_BYTES - MAX_RECORDS * std::mem::size_of::<Record>();
                if bytes > text_cap {
                    return;
                }
                let overflow =
                    self.text_bytes + bytes > text_cap || self.records.len() == MAX_RECORDS;
                if overflow {
                    let mut evicted = 0;
                    while self.text_bytes + bytes > text_cap
                        || self.records.len() - evicted == MAX_RECORDS
                    {
                        self.text_bytes -= self.records[evicted].text_bytes();
                        evicted += 1;
                    }
                    self.records.drain(..evicted);
                }
                if self.records.len() == self.records.capacity() {
                    let capacity = (self.records.capacity() * 2).clamp(4, MAX_RECORDS);
                    self.records.reserve_exact(capacity - self.records.len());
                }
                self.records.push(record);
                self.text_bytes += bytes;
            }
        }
    }

    /// Keep the heap ledger in step with deletions, including repeated updates.
    fn retain(&mut self, mut keep: impl FnMut(&Record) -> bool) {
        self.records.retain(|record| {
            let retained = keep(record);
            if !retained {
                self.text_bytes -= record.text_bytes();
            }
            retained
        });
    }

    /// RIS removes all records. DECSTR and screen switches do not call this.
    pub fn reset(&mut self) {
        self.records.clear();
        self.text_bytes = 0;
    }

    /// Prompt and owned-process exit retire transient states, retaining results.
    pub fn prompt_or_exit(&mut self) {
        self.retain(|r| !matches!(r.state, State::Working | State::Blocked));
    }
    /// App inheritance is resolved at read time so later ancestor updates apply.
    #[must_use]
    pub fn app<'a>(&'a self, record: &'a Record) -> Option<&'a str> {
        if let Some(app) = record.app.as_deref() {
            return Some(app);
        }
        let mut id = record.id.as_str();
        while !id.is_empty() {
            id = id.rsplit_once('/').map_or("", |(parent, _)| parent);
            if let Some(app) = self
                .records
                .iter()
                .find(|r| r.id == id)
                .and_then(|r| r.app.as_deref())
            {
                return Some(app);
            }
        }
        None
    }
}
/// Match an exact id or a child separated by a slash.
fn descendant(child: &str, parent: &str) -> bool {
    parent.is_empty()
        || child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|tail| tail.starts_with('/'))
}

#[cfg(test)]
#[path = "../tests/unit/program_status.rs"]
/// Checks report, record-store and wire invariants.
mod tests;
