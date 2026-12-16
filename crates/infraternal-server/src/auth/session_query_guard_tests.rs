//! Keeps old-address sessions out of every query (D478, #784).
//!
//! While a move is open, the sessions of the old address are stamped with it and must
//! authenticate nothing. [`super::primary_address`] (defined once in `infraternal-plugin-api`)
//! is the one definition of "a session of the primary address". This test reads the source of
//! every workspace crate (`crates/**/src`, so the server and every plugin) and fails when a
//! statement that reads, joins or updates `sessions` leaves that condition out, so a new query
//! cannot quietly accept a stamped session.
//!
//! How it reads the source: a small lexer splits each file into code and string literals and
//! drops comments, then cuts the code into statements at `;`, `{` and `}`. Each time a
//! statement's string literals name the table (`sessions` or `main.sessions`) after `FROM`,
//! `JOIN`, `UPDATE`, `UPDATE OR <action>` or a `,` in a table list, its code must invoke
//! `primary_address!` once more: a `UNION` or a subquery that names the table twice needs it
//! twice. A plain `DELETE FROM sessions` is exempt: it authenticates nothing, and ending a
//! person's sign-ins must also end their old ones. A delete that returns rows reads them, so
//! `DELETE ... RETURNING` counts, and a subquery inside any delete is still checked.
//!
//! Test code is skipped: inline `#[cfg(test)]` modules, files named `tests.rs`, `*_tests.rs`
//! or `*_test.rs`, and anything under a `tests` or `*_tests` directory. A production file whose name only
//! contains the letters "test" (`release_latest.rs`) is scanned.
//!
//! [`ALLOWED`] lists the only statements that may read stamped sessions by their address: the
//! move's own stamping, unstamping, handoff (mint and redeem) and roster, and the setup stamp's
//! own four (D26 as amended 2026-12-12: registration stamps a pending setup account's session,
//! the setup caller and its cookie refresh read it, the setup finish unstamps it). [`ENDING`] lists the
//! deletes that return the sessions they end (sign-out, Console revoke, host removal): they
//! must end stamped sessions too, and use the rows only to close links. Every entry must still
//! match exactly one statement, so neither list can outlive its code.
use std::path::{Path, PathBuf};

/// The statements allowed to read or change stamped sessions, as (file under `crates`, a
/// piece of the SQL that only that statement has).
const ALLOWED: &[(&str, &str)] = &[
    // The start stamps every current session with the old address.
    (MOVE, "UPDATE sessions SET address=? WHERE address IS NULL"),
    // Moving back makes the old address's sessions current again.
    (MOVE, "UPDATE sessions SET address=NULL WHERE address=?"),
    // The handoff starts from a live session of the old address.
    (
        MOVE,
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND address=? AND unlocked=1",
    ),
    // Redeeming a handoff code takes the old session out to carry it over to the new address.
    (
        MOVE,
        "DELETE FROM sessions WHERE token_hash=? AND address=? AND unlocked=1",
    ),
    // The owner's roster lists the browsers still on the old address.
    (MOVE, "SELECT u.username,s.device FROM sessions s"),
    // The setup stamp (D26 as amended 2026-12-12, #801): a pending setup account's session is
    // stamped `setup:pending` so that `primary_address!` refuses it everywhere. Only the setup
    // module reads it by that stamp, for the setup ceremony's own routes, while its token lives.
    // Registration stamps the pending account's new session.
    (WEBAUTHN, "UPDATE sessions SET address=? WHERE token_hash=?"),
    // The setup caller: the stamped session of the pending account whose token is live.
    (
        SETUP,
        "JOIN setup_pending ON setup_pending.user_id=sessions.user_id",
    ),
    // The cookie refresh for that stamped session.
    (
        SETUP,
        "SELECT login_sequence,expires FROM sessions WHERE token_hash=? AND address=?",
    ),
    // The setup finish unstamps the new owner's sessions, in its own transaction.
    (
        SETUP,
        "UPDATE sessions SET address=NULL WHERE user_id=? AND address=?",
    ),
];

/// Deletes that end sessions on every address and return the deleted rows only to close their
/// live links and write audit rows, never to authenticate anyone. A stamped session must end
/// here too, so these must not carry `primary_address!`; each entry excuses the deleted
/// table's own reference only, so a subquery that authenticates the caller is still checked.
const ENDING: &[(&str, &str)] = &[
    // Sign-out removes the presented session, wherever it was issued, and closes its links.
    (
        "infraternal-server/src/auth/sessions.rs",
        "DELETE FROM sessions WHERE token_hash=? AND (?2 IS NULL OR user_id=?2) RETURNING user_id",
    ),
    // Revoking a Console sign-in ends it on either address; the caller is checked in the
    // subquery, which keeps its own `primary_address!`.
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "DELETE FROM sessions WHERE native_console=1 AND login_sequence=?",
    ),
    // Removing a host ends every Console sign-in linked to it.
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "DELETE FROM sessions WHERE host_id=? AND native_console=1",
    ),
];

/// What a statement that deletes or rewrites `sessions` does to live authority (#1042).
///
/// A live socket keeps its sign-in's authority between store reads and learns that it ended
/// only from the revocation channel. So every statement that can end or narrow a live session
/// must be committed by code that publishes on that channel after the commit.
#[derive(Debug)]
enum SessionWrite {
    /// Ends or narrows live sessions. The file (under `crates`) must contain the publisher:
    /// the code that commits this statement and then publishes the revocation.
    Ends(&'static str, &'static str),
    /// Grants, extends or marks a session; nothing live loses authority.
    Keeps,
    /// Touches only rows that never back a live socket: pending (`unlocked=0`), already
    /// expired, or brand new in the same transaction.
    NotLive,
}

/// The shared helper that commits session ends and publishes them (`auth/session_ends.rs`).
const COMMIT_ENDS: &str = "commit_session_ends(";

/// Every production statement that deletes or updates `sessions`, as (file, a piece of its
/// SQL, what it does to live authority). When several pieces of one file match a statement,
/// the longest one names it. Every such statement must be listed, and every entry must match
/// one statement, so a new delete path cannot land without saying who publishes for it.
const SESSION_WRITES: &[(&str, &str, SessionWrite)] = &[
    // Sign-out of one session publishes inside its own completion task.
    (
        "infraternal-server/src/auth/sessions.rs",
        "DELETE FROM sessions WHERE token_hash=? AND (?2 IS NULL OR user_id=?2) RETURNING user_id",
        SessionWrite::Ends(
            "infraternal-server/src/auth/sessions.rs",
            "revocations.publish(&user, Some(session_hash))",
        ),
    ),
    // A pending sign-in that expired, or one refused at unlock: never live.
    (
        "infraternal-server/src/auth/sessions.rs",
        "DELETE FROM sessions WHERE token_hash=? AND unlocked=0 AND expires<=?",
        SessionWrite::NotLive,
    ),
    (
        "infraternal-server/src/auth/sessions.rs",
        "DELETE FROM sessions WHERE token_hash=? AND unlocked=0",
        SessionWrite::NotLive,
    ),
    // Sliding and explicit renewal only move a deadline later; unlock grants.
    (
        "infraternal-server/src/auth/sessions.rs",
        "UPDATE sessions SET expires=CASE WHEN unlocked=1 THEN ? ELSE expires END",
        SessionWrite::Keeps,
    ),
    (
        "infraternal-server/src/auth/sessions.rs",
        "UPDATE sessions SET expires=unixepoch()+?1",
        SessionWrite::Keeps,
    ),
    (
        "infraternal-server/src/auth/sessions.rs",
        "UPDATE sessions SET expires=CASE WHEN unlocked=0 THEN ? ELSE expires END,unlocked=1",
        SessionWrite::Keeps,
    ),
    // Spending a tap narrows what the next request may do, not whether the session is live.
    (
        "infraternal-server/src/auth/action_tap.rs",
        "UPDATE sessions SET tap_spent=1",
        SessionWrite::Keeps,
    ),
    (
        "infraternal-server/src/remote_removal.rs",
        "UPDATE sessions SET fresh=MAX(?,unixepoch()),tap_action=NULL,tap_spent=1",
        SessionWrite::Keeps,
    ),
    // Console sign-in: expired pending grants, the pending grant's rename, its unlock.
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "DELETE FROM sessions WHERE token_hash>='native:'",
        SessionWrite::NotLive,
    ),
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "UPDATE sessions SET token_hash=?,expires=MAX(?,unixepoch())+60",
        SessionWrite::NotLive,
    ),
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "UPDATE sessions SET token_hash=?,unlocked=1",
        SessionWrite::Keeps,
    ),
    // Console revoke and host removal publish each ended Console sign-in.
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "DELETE FROM sessions WHERE native_console=1 AND login_sequence=?",
        SessionWrite::Ends(
            "infraternal-server/src/auth/native_sign_in.rs",
            "revocations.publish(&owner, Some(target))",
        ),
    ),
    (
        "infraternal-server/src/auth/native_sign_in.rs",
        "DELETE FROM sessions WHERE host_id=? AND native_console=1",
        SessionWrite::Ends(
            "infraternal-server/src/auth/native_sign_in.rs",
            "self.revocations.publish(&owner, hint)",
        ),
    ),
    // Removing a person publishes after its commit.
    (
        "infraternal-server/src/auth/people_removal.rs",
        "DELETE FROM sessions WHERE user_id=?",
        SessionWrite::Ends(
            "infraternal-server/src/auth/people_removal.rs",
            "wake.publish(",
        ),
    ),
    // Recovery's completion is committed by registration with the revocation channel.
    (
        "infraternal-server/src/auth/recovery.rs",
        "DELETE FROM sessions WHERE user_id=?",
        SessionWrite::Ends(
            WEBAUTHN,
            ".commit(tx, user, Some(self.revocations.clone()))",
        ),
    ),
    // Registration: the new session's setup stamp, its tap, its pending unlock.
    (
        WEBAUTHN,
        "UPDATE sessions SET address=? WHERE token_hash=?",
        SessionWrite::NotLive,
    ),
    (
        WEBAUTHN,
        "UPDATE sessions SET tap_action=?",
        SessionWrite::Keeps,
    ),
    (
        WEBAUTHN,
        "UPDATE sessions SET unlocked=0,expires=?",
        SessionWrite::NotLive,
    ),
    // The move: its start stamps every session out of authority, its end deletes one
    // address's sessions, its handoff deletes the old session. All commit through the helper.
    (
        MOVE,
        "UPDATE sessions SET address=? WHERE address IS NULL",
        SessionWrite::Ends(MOVE, COMMIT_ENDS),
    ),
    (
        MOVE,
        "DELETE FROM sessions WHERE address=?",
        SessionWrite::Ends(MOVE, COMMIT_ENDS),
    ),
    (
        MOVE,
        "DELETE FROM sessions WHERE address IS NULL",
        SessionWrite::Ends(MOVE, COMMIT_ENDS),
    ),
    (
        MOVE,
        "DELETE FROM sessions WHERE token_hash=? AND address=? AND unlocked=1",
        SessionWrite::Ends(MOVE, COMMIT_ENDS),
    ),
    // Moving back makes old sessions current again; the handoff unlocks its new session.
    (
        MOVE,
        "UPDATE sessions SET address=NULL WHERE address=?",
        SessionWrite::Keeps,
    ),
    (
        MOVE,
        "UPDATE sessions SET unlocked=1,fresh=?,expires=?",
        SessionWrite::Keeps,
    ),
    // Setup: purging a pending account commits through the helper; the finish unstamps.
    (
        SETUP,
        "DELETE FROM sessions WHERE user_id=?",
        SessionWrite::Ends(SETUP, COMMIT_ENDS),
    ),
    (
        SETUP,
        "UPDATE sessions SET address=NULL WHERE user_id=? AND address=?",
        SessionWrite::Keeps,
    ),
];

/// How many times `sql` writes the `sessions` table in a way that can end or change a row
/// that is already there (any schema, any conflict action):
/// - `DELETE FROM sessions` and `UPDATE [OR <action>] sessions`;
/// - `REPLACE INTO sessions` and `INSERT OR REPLACE INTO sessions`, which delete the row they
///   collide with;
/// - an insert with `ON CONFLICT ... DO UPDATE` before the statement's next `;`, which rewrites
///   the row it collides with.
///
/// A plain insert or `INSERT OR IGNORE` only adds rows, so it ends nothing. Every target counts,
/// not just the first: one string list or one multi-statement string can hold two writes, and
/// each needs its own [`SESSION_WRITES`] entry.
fn session_writes(sql: &str) -> usize {
    let words = sql_words(sql);
    let word_at = |at: usize| words.get(at).map_or("", String::as_str);
    // Whether the statement that names the table at `at` has `DO UPDATE` before its next `;`.
    let upserts = |at: usize| {
        words[at..]
            .iter()
            .take_while(|word| *word != ";")
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair[0] == "DO" && pair[1] == "UPDATE")
    };
    (0..words.len())
        .filter(|&at| {
            if words[at] != "SESSIONS" {
                return false;
            }
            // `main.sessions` is the same table; `x.sessions` is a column of another one.
            let at = match (word_at(at.wrapping_sub(1)), word_at(at.wrapping_sub(2))) {
                (".", "MAIN" | "TEMP") => at - 2,
                (".", _) => return false,
                _ => at,
            };
            let before = |back: usize| at.checked_sub(back).map_or("", word_at);
            match before(1) {
                "FROM" => before(2) == "DELETE",
                "UPDATE" => true,
                "ABORT" | "FAIL" | "IGNORE" | "REPLACE" | "ROLLBACK" => {
                    before(2) == "OR" && before(3) == "UPDATE"
                }
                "INTO" => {
                    let insert =
                        before(2) == "INSERT" || (before(3) == "OR" && before(4) == "INSERT");
                    before(2) == "REPLACE" || (insert && upserts(at))
                }
                _ => false,
            }
        })
        .count()
}

/// The words of `sql` in upper case, with `,`, `.` and `;` kept as words of their own so a
/// schema prefix, a table list and a statement end stay visible.
fn sql_words(sql: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    for c in sql.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c.to_ascii_uppercase());
        } else {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if matches!(c, ',' | '.' | ';') {
                words.push(c.to_string());
            }
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// The production statements whose `sessions` writes are not all covered by
/// [`SESSION_WRITES`] entries, the match count of each entry, and the `Ends` entries whose
/// publisher is missing from its file.
///
/// Within one statement the entries of its file claim their pieces longest first, and each
/// claim takes that text out of the statement, so a short piece cannot match inside a longer
/// one that was already claimed, and a piece written twice counts twice. The statement is
/// covered only when the claims equal its number of writes ([`session_writes`]).
fn scan_writes(files: &[(String, String)]) -> (Vec<String>, Vec<usize>, Vec<String>) {
    let mut unlisted = Vec::new();
    let mut matched = vec![0; SESSION_WRITES.len()];
    for (file, src) in files {
        let mut entries: Vec<(usize, &str)> = SESSION_WRITES
            .iter()
            .enumerate()
            .filter(|(_, (path, _, _))| path == file)
            .map(|(index, (_, piece, _))| (index, *piece))
            .collect();
        entries.sort_by_key(|(_, piece)| std::cmp::Reverse(piece.len()));
        for (_, sql) in statements(&without_test_modules(lex(src))) {
            let writes = session_writes(&sql);
            if writes == 0 {
                continue;
            }
            let mut rest = sql.clone();
            let mut claimed = 0;
            for &(index, piece) in &entries {
                while let Some(at) = rest.find(piece) {
                    rest.replace_range(at..at + piece.len(), ";");
                    matched[index] += 1;
                    claimed += 1;
                }
            }
            if claimed != writes {
                unlisted.push(format!(
                    "{file}: {writes} session write(s), {claimed} listed: {}",
                    sql.trim()
                ));
            }
        }
    }
    let code_of = |wanted: &&str| {
        files
            .iter()
            .find(|(path, _)| path == *wanted)
            .map_or_default(|(_, src)| {
                without_test_modules(lex(src))
                    .into_iter()
                    .filter_map(|piece| match piece {
                        Piece::Code(code) => Some(code),
                        Piece::Str(_) => None,
                    })
                    .collect::<String>()
            })
    };
    let unpublished = SESSION_WRITES
        .iter()
        .filter_map(|(path, piece, write)| match write {
            SessionWrite::Ends(publisher, marker) if !code_of(publisher).contains(*marker) => Some(
                format!("{path}: {piece:?} names {publisher}: {marker:?}, not found"),
            ),
            _ => None,
        })
        .collect();
    (unlisted, matched, unpublished)
}

/// Every production statement that deletes or updates `sessions` is classified, and each one
/// that ends live sessions names a publisher that is really there (#1042). Together with the
/// per-path tests in `session_ends_tests.rs`, a new delete path cannot skip the revocation.
#[test]
fn every_session_end_is_listed_with_its_publisher() {
    let files = workspace_sources();
    let (unlisted, matched, unpublished) = scan_writes(&files);
    assert!(
        unlisted.is_empty(),
        "these statements delete or update `sessions` but are not in SESSION_WRITES (#1042); \
         classify each, and commit any that ends a live session through \
         Auth::commit_session_ends:\n{}",
        unlisted.join("\n")
    );
    for ((path, piece, _), count) in SESSION_WRITES.iter().zip(matched) {
        assert_eq!(
            count, 1,
            "SESSION_WRITES entry {path}: {piece:?} must match one statement"
        );
    }
    assert!(unpublished.is_empty(), "{}", unpublished.join("\n"));
}

/// The write scanner: it sees deletes, updates, replaces and upserts in any spelling, not reads
/// or plain inserts, counts every target, and flags an unlisted write.
#[test]
fn the_write_scanner_flags_what_it_should() {
    assert_eq!(session_writes("DELETE FROM sessions WHERE user_id=?"), 1);
    assert_eq!(session_writes("delete from main.sessions"), 1);
    assert_eq!(session_writes("UPDATE OR IGNORE sessions SET x=1"), 1);
    assert_eq!(session_writes("UPDATE sessions SET address=?"), 1);
    assert_eq!(session_writes("REPLACE INTO sessions VALUES(?)"), 1);
    assert_eq!(
        session_writes("INSERT OR REPLACE INTO main.sessions VALUES(?)"),
        1
    );
    assert_eq!(
        session_writes("INSERT INTO sessions(a) VALUES(?) ON CONFLICT(a) DO UPDATE SET b=1"),
        1
    );
    assert_eq!(
        session_writes("DELETE FROM sessions WHERE a=?; UPDATE sessions SET b=1"),
        2
    );
    assert_eq!(session_writes("SELECT 1 FROM sessions"), 0);
    assert_eq!(session_writes("INSERT INTO sessions VALUES(?)"), 0);
    assert_eq!(
        session_writes("INSERT OR IGNORE INTO sessions VALUES(?)"),
        0
    );
    // The upsert belongs to the next statement, not to the plain insert.
    assert_eq!(
        session_writes(
            "INSERT INTO sessions VALUES(?); INSERT INTO t VALUES(?) ON CONFLICT DO UPDATE SET a=1"
        ),
        0
    );
    assert_eq!(session_writes("DELETE FROM terminal_sessions"), 0);
    assert_eq!(
        session_writes("UPDATE terminal_sessions SET closed_at=1"),
        0
    );
    assert_eq!(session_writes("SELECT s.sessions FROM t s"), 0);
    let files = vec![(
        "x.rs".to_owned(),
        r#"fn f() { q("DELETE FROM sessions WHERE device=?"); }"#.to_owned(),
    )];
    assert_eq!(scan_writes(&files).0.len(), 1);
}

/// A second write added to a listed statement is caught: the one entry covers one write only,
/// and a listed piece written twice counts twice (#1042 review).
#[test]
fn a_second_write_in_a_listed_statement_is_flagged() {
    let (file, piece, _) = &SESSION_WRITES[0];
    let one = |sql: &str| vec![((*file).to_owned(), format!("fn f() {{ q({sql:?}); }}"))];
    let (unlisted, matched, _) = scan_writes(&one(piece));
    assert!(unlisted.is_empty(), "{unlisted:?}");
    assert_eq!(matched[0], 1);
    let (unlisted, _, _) = scan_writes(&one(&format!("{piece}; DELETE FROM sessions")));
    assert_eq!(
        unlisted.len(),
        1,
        "an unlisted second write must be flagged"
    );
    let (unlisted, matched, _) = scan_writes(&one(&format!("{piece}; {piece}")));
    assert!(unlisted.is_empty(), "{unlisted:?}");
    assert_eq!(matched[0], 2, "a piece written twice must count twice");
}

/// The move's own code, which stamps and reads the old address's sessions.
const MOVE: &str = "infraternal-server/src/auth/server_move.rs";

/// The setup module, which reads the pending setup account's stamped session.
const SETUP: &str = "infraternal-server/src/auth/setup.rs";

/// Passkey registration, which stamps a pending setup account's first session.
const WEBAUTHN: &str = "infraternal-server/src/auth/webauthn.rs";

/// One piece of a source file: code (comments removed) or the contents of a string literal.
#[derive(Debug, PartialEq)]
enum Piece {
    Code(String),
    Str(String),
}

/// Split Rust source into code and string literals, dropping comments. It understands plain,
/// byte and raw strings (with any number of `#`), escapes, line continuations and char
/// literals, which is all the crate's SQL uses.
fn lex(src: &str) -> Vec<Piece> {
    let bytes = src.as_bytes();
    let mut pieces = Vec::new();
    let mut code = String::new();
    let mut i = 0;
    let ident =
        |at: usize| at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
    while i < bytes.len() {
        let rest = &src[i..];
        if rest.starts_with("//") {
            i += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("/*") {
            let mut depth = 0;
            while i < bytes.len() {
                if src[i..].starts_with("/*") {
                    depth += 1;
                    i += 2;
                } else if src[i..].starts_with("*/") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw strings: r"..", r#".."#, br"..".
        let raw_at = if rest.starts_with("br") {
            2
        } else {
            usize::from(rest.starts_with('r'))
        };
        if raw_at > 0 && !ident(i) {
            let hashes = rest[raw_at..].bytes().take_while(|b| *b == b'#').count();
            if rest[raw_at + hashes..].starts_with('"') {
                let open = raw_at + hashes + 1;
                let close = format!("\"{}", "#".repeat(hashes));
                let end = rest[open..].find(&close).expect("closed raw string") + open;
                pieces.push(Piece::Code(std::mem::take(&mut code)));
                pieces.push(Piece::Str(rest[open..end].to_owned()));
                i += end + close.len();
                continue;
            }
        }
        if bytes[i] == b'"' || (rest.starts_with("b\"") && !ident(i)) {
            let mut j = i + 1 + usize::from(bytes[i] == b'b');
            let mut text = String::new();
            while bytes[j] != b'"' {
                if bytes[j] == b'\\' {
                    if bytes[j + 1] == b'\n' {
                        // A line continuation drops the newline and the next line's indent.
                        j += 2;
                        while matches!(bytes[j], b' ' | b'\t' | b'\n') {
                            j += 1;
                        }
                        continue;
                    }
                    text.push_str(&src[j..j + 2]);
                    j += 2;
                    continue;
                }
                let width = src[j..].chars().next().map_or(1, char::len_utf8);
                text.push_str(&src[j..j + width]);
                j += width;
            }
            pieces.push(Piece::Code(std::mem::take(&mut code)));
            pieces.push(Piece::Str(text));
            i = j + 1;
            continue;
        }
        if bytes[i] == b'\'' {
            // A char literal ('x', '\n', '"'); a lifetime ('a) is left as code.
            if rest[1..].starts_with('\\') {
                let end = rest[2..].find('\'').expect("closed char literal") + 3;
                code.push_str(&rest[..end]);
                i += end;
                continue;
            }
            let mut chars = rest[1..].chars();
            if let (Some(c), Some('\'')) = (chars.next(), chars.next()) {
                let end = 2 + c.len_utf8();
                code.push_str(&rest[..end]);
                i += end;
                continue;
            }
        }
        let width = rest.chars().next().map_or(1, char::len_utf8);
        code.push_str(&rest[..width]);
        i += width;
    }
    pieces.push(Piece::Code(code));
    pieces
}

/// Drop inline test modules: `#[cfg(test)]` or `#[cfg(all(test, ..))]`, then any further
/// attributes, then `mod name { .. }`. Braces are counted in code only. A `cfg(test)` on
/// anything other than a module (a function, a `use`) is kept, as it is ordinary code.
fn without_test_modules(pieces: Vec<Piece>) -> Vec<Piece> {
    let mut out = Vec::new();
    // Inside a test module: its brace depth. After a `cfg(test)` marker: the code since it.
    let mut depth = 0usize;
    let mut since_marker: Option<String> = None;
    for piece in pieces {
        let text = match piece {
            Piece::Str(text) => {
                if depth == 0 {
                    out.push(Piece::Str(text));
                }
                continue;
            }
            Piece::Code(text) => text,
        };
        let mut kept = String::new();
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            let c = rest.chars().next().unwrap_or_default();
            at += c.len_utf8();
            if depth > 0 {
                match c {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
                continue;
            }
            if rest.starts_with("#[cfg(test)]") || rest.starts_with("#[cfg(all(test") {
                since_marker = Some(String::new());
            }
            if let Some(seen) = since_marker.as_mut() {
                if c == '{' || c == ';' {
                    let head = seen.trim_end();
                    let name_start = head
                        .rfind(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                        .map_or(0, |index| index + 1);
                    let is_module = c == '{' && head[..name_start].trim_end().ends_with("mod");
                    since_marker = None;
                    if is_module {
                        // Drop the attributes and `mod name` already kept, then the body.
                        let cut = kept.rfind("#[cfg(").unwrap_or(kept.len());
                        kept.truncate(cut);
                        depth = 1;
                        continue;
                    }
                } else {
                    seen.push(c);
                }
            }
            kept.push(c);
        }
        out.push(Piece::Code(kept));
    }
    out
}

/// The statements of a file, each as (its code, its string literals joined). A statement ends
/// at `;`, `{` or `}` in code, so one query call or one `const` is one statement.
///
/// Two literals are joined by a space only when nothing but commas and whitespace separates
/// them, as in `concat!("SELECT 1 FROM ", "sessions")`, where they really are one piece of SQL.
/// Anything else between them (a field name, a bracket, a macro call) is marked with `;`, so
/// words from unrelated literals never meet: `&["from"], invocation: "sessions watch"` in a
/// command table is not `FROM sessions`.
fn statements(pieces: &[Piece]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut code, mut sql) = (String::new(), String::new());
    // Whether the code since the last literal is only commas and whitespace.
    let mut glue = true;
    for piece in pieces {
        match piece {
            Piece::Str(text) => {
                if !sql.is_empty() && !glue {
                    sql.push_str("; ");
                }
                sql.push_str(text);
                sql.push(' ');
                glue = true;
            }
            Piece::Code(text) => {
                for c in text.chars() {
                    if matches!(c, ';' | '{' | '}') {
                        out.push((std::mem::take(&mut code), std::mem::take(&mut sql)));
                        glue = true;
                    } else {
                        glue &= c == ',' || c.is_whitespace();
                        code.push(c);
                    }
                }
            }
        }
    }
    out.push((code, sql));
    out
}

/// How many times `sql` reads, joins or updates the `sessions` table. A bare delete does not
/// count; one with `RETURNING` does, as it hands the deleted rows back.
fn session_references(sql: &str) -> usize {
    let upper = sql_words(sql);
    let returning = upper.iter().any(|w| w == "RETURNING");
    let word_at = |at: usize| upper.get(at).map_or("", String::as_str);
    (0..upper.len())
        .filter(|&at| {
            if upper[at] != "SESSIONS" || at == 0 {
                return false;
            }
            if word_at(at - 1) == "." && !matches!(word_at(at.wrapping_sub(2)), "MAIN" | "TEMP") {
                // A column of another table or alias (`x.sessions`), not the table.
                return false;
            }
            // Step over a schema name: `main.sessions` is the same table.
            let at = if word_at(at - 1) == "." { at - 2 } else { at };
            let before = at.checked_sub(1).map_or("", word_at);
            match before {
                "JOIN" | "UPDATE" | "," => true,
                "FROM" => returning || at < 2 || word_at(at - 2) != "DELETE",
                // `UPDATE OR REPLACE sessions` and the other conflict actions.
                "ABORT" | "FAIL" | "IGNORE" | "REPLACE" | "ROLLBACK" => {
                    at >= 3 && word_at(at - 2) == "OR" && word_at(at - 3) == "UPDATE"
                }
                _ => false,
            }
        })
        .count()
}

/// Whether a path under `crates` is test code by its name: a `tests` or `*_tests` directory,
/// or a file named `tests.rs`, `*_tests.rs` or `*_test.rs`. Matching whole names, not any "test" in the
/// path, keeps production files such as `release_latest.rs` in the scan.
fn is_test_path(relative: &Path) -> bool {
    relative.components().any(|part| {
        let name = part.as_os_str().to_string_lossy();
        name == "tests"
            || name.ends_with("_tests")
            || name == "tests.rs"
            || name.ends_with("_tests.rs")
            || name.ends_with("_test.rs")
    })
}

/// Every non-test `.rs` file under `dir`, relative to `root`.
fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("source entry").path();
        let relative = path.strip_prefix(root).expect("under crates").to_path_buf();
        if is_test_path(&relative) {
            continue;
        }
        if path.is_dir() {
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(relative);
        }
    }
}

/// The `src` directory of every crate under `dir`: each directory with a `Cargo.toml`, at any
/// depth (the plugins live one level down, in `crates/plugins`).
fn crate_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    if dir.join("Cargo.toml").is_file() && dir.join("src").is_dir() {
        out.push(dir.join("src"));
    }
    for entry in std::fs::read_dir(dir).expect("read crates directory") {
        let path = entry.expect("crates entry").path();
        if path.is_dir()
            && !matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("src" | "target" | "tests")
            )
        {
            crate_sources(&path, out);
        }
    }
}

/// The statements on `sessions` that invoke `primary_address!` fewer times than they name the
/// table, plus how many statements each [`ALLOWED`] then [`ENDING`] entry matched. A matched
/// entry excuses one reference: the one its statement is listed for.
fn scan(files: &[(String, String)]) -> (Vec<String>, Vec<usize>) {
    let mut missing = Vec::new();
    let mut allowed = vec![0; ALLOWED.len() + ENDING.len()];
    for (file, src) in files {
        for (code, sql) in statements(&without_test_modules(lex(src))) {
            let references = session_references(&sql);
            if references == 0 {
                continue;
            }
            let excused = ALLOWED
                .iter()
                .chain(ENDING)
                .position(|(path, piece)| path == file && sql.contains(piece));
            if let Some(index) = excused {
                allowed[index] += 1;
            }
            let needed = references - usize::from(excused.is_some());
            if code.matches("primary_address!").count() < needed {
                missing.push(format!("{file}: {}", sql.trim()));
            }
        }
    }
    (missing, allowed)
}

/// Every non-test source file of every workspace crate, as (path under `crates`, contents).
fn workspace_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the server crate sits in crates/")
        .to_path_buf();
    let mut crates = Vec::new();
    crate_sources(&root, &mut crates);
    let mut paths = Vec::new();
    for src in &crates {
        sources(&root, src, &mut paths);
    }
    paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().replace('\\', "/"),
                std::fs::read_to_string(root.join(path)).expect("read source"),
            )
        })
        .collect()
}

/// Every statement on `sessions` in the workspace goes through `primary_address!`, except the
/// move's own, and the allowlist names only statements that still exist.
#[test]
fn every_session_query_excludes_old_address_sessions() {
    let files = workspace_sources();
    assert!(
        [
            "infraternal-server/src/auth/sessions.rs",
            "infraternal-plugin-api/src/lib.rs",
            "plugins/mesh/src/review_receipt.rs",
            "plugins/release/src/storage.rs",
            "infraternal-server/src/release_latest.rs"
        ]
        .iter()
        .all(|wanted| files.iter().any(|(path, _)| path == wanted)),
        "the scan reads the server's, the plugin API's and the plugins' source"
    );
    let (missing, allowed) = scan(&files);
    assert!(
        missing.is_empty(),
        "these statements read or change `sessions` without one `primary_address!` per \
         reference (D478, #784); add it, or, only for the move's or the setup stamp's own code, extend ALLOWED:\n{}",
        missing.join("\n")
    );
    for ((path, piece), count) in ALLOWED.iter().chain(ENDING).zip(allowed) {
        assert_eq!(
            count, 1,
            "ALLOWED entry {path}: {piece:?} must match one statement"
        );
    }
}

/// The scanner itself: it flags a session read without the condition, accepts one with it,
/// skips bare deletes, comments and test modules, and reads raw strings and line continuations.
#[test]
fn the_scanner_flags_what_it_should() {
    let file = |src: &str| vec![("x.rs".to_owned(), src.to_owned())];
    let flagged = |src: &str| scan(&file(src)).0.len();
    assert_eq!(
        flagged(r#"fn f() { sqlx::query("SELECT 1 FROM sessions WHERE token_hash=?"); }"#),
        1
    );
    assert_eq!(
        flagged(
            r#"fn f() { q(concat!("SELECT 1 FROM sessions WHERE ", crate::auth::primary_address!())); }"#
        ),
        0
    );
    assert_eq!(
        flagged(r#"const A: &str = "SELECT k FROM api_keys k,sessions s WHERE s.x=1";"#),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "UPDATE sessions SET fresh=1";"#),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "SELECT 1 FROM a JOIN sessions s ON 1";"#),
        1
    );
    assert_eq!(flagged("const A: &str = r#\"SELECT 1 FROM sessions\"#;"), 1);
    assert_eq!(
        flagged("const A: &str = \"SELECT 1 \\\n    FROM sessions\";"),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "DELETE FROM sessions WHERE user_id=?";"#),
        0
    );
    assert_eq!(
        flagged(
            r#"const A: &str = "DELETE FROM sessions WHERE user_id=(SELECT user_id FROM sessions)";"#
        ),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "SELECT 1 FROM terminal_sessions";"#),
        0
    );
    assert_eq!(flagged("// SELECT 1 FROM sessions\nfn f() {}"), 0);
    assert_eq!(
        flagged(
            "#[cfg(all(test, feature = \"x\"))]\nmod tests { fn f() { q(\"UPDATE sessions SET x=1\"); } }\nfn g() {}"
        ),
        0
    );
    assert_eq!(
        flagged("#[cfg(test)]\nmod tests { fn f() { q('\"'); q(\"UPDATE sessions SET x=1\"); } }"),
        0
    );
}

/// The blind spots closed in the third review of #784: a delete that returns rows, a second
/// reference in one statement, a schema-qualified table and `UPDATE OR <action>` all need the
/// condition, while a column that only shares the name does not.
#[test]
fn the_scanner_counts_every_reference() {
    let flagged = |src: &str| scan(&[("x.rs".to_owned(), src.to_owned())]).0.len();
    assert_eq!(
        flagged(r#"const A: &str = "DELETE FROM sessions WHERE token_hash=? RETURNING user_id";"#),
        1
    );
    assert_eq!(
        flagged(
            r#"fn f() { q(concat!("DELETE FROM sessions WHERE ", primary_address!(), " RETURNING user_id")); }"#
        ),
        0
    );
    let union = r#"fn f() { q(concat!("SELECT 1 FROM sessions WHERE ", primary_address!(), " UNION SELECT 1 FROM sessions WHERE x=1")); }"#;
    assert_eq!(flagged(union), 1);
    assert_eq!(
        flagged(
            r#"fn f() { q(concat!("SELECT 1 FROM sessions WHERE ", primary_address!(), " UNION SELECT 1 FROM sessions WHERE ", primary_address!())); }"#
        ),
        0
    );
    assert_eq!(
        flagged(r#"const A: &str = "SELECT 1 FROM main.sessions WHERE token_hash=?";"#),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "UPDATE OR REPLACE sessions SET fresh=1";"#),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "UPDATE OR IGNORE main.sessions SET fresh=1";"#),
        1
    );
    assert_eq!(
        flagged(r#"const A: &str = "SELECT u.sessions FROM users u";"#),
        0
    );
    assert_eq!(
        flagged(r#"const A: &str = "INSERT OR REPLACE INTO sessions VALUES(?)";"#),
        0
    );
    // Literals split only by commas are one piece of SQL; across anything else they are not.
    assert_eq!(
        flagged(r#"const A: &str = concat!("SELECT 1 FROM ", "sessions");"#),
        1
    );
    assert_eq!(
        flagged(
            r#"const V: Verb = Verb { optional: &["timeout", "from"], hidden: &[], invocation: "sessions wait local:build" };"#
        ),
        0
    );
}

/// Test files are recognised by whole names, so a production file that merely contains the
/// letters "test" is still scanned.
#[test]
fn only_test_files_are_skipped() {
    for path in [
        "server/src/release_latest.rs",
        "plugins/release/src/latest.rs",
        "server/src/test_executable.rs",
    ] {
        assert!(!is_test_path(Path::new(path)), "{path} is production code");
    }
    for path in [
        "server/src/auth/server_move_tests.rs",
        "server/src/a_test.rs",
        "server/src/tests.rs",
        "server/src/tests/a.rs",
        "server/src/mesh_api_tests/a.rs",
        "plugins/mesh/tests/settings.rs",
    ] {
        assert!(is_test_path(Path::new(path)), "{path} is test code");
    }
}
