//! Keeps old-address sessions out of every query (D478, #784).
//!
//! While a move is open, the sessions of the old address are stamped with it and must
//! authenticate nothing. [`super::primary_address`] is the one definition of "a session of the
//! primary address". This test reads the crate's own source and fails when a statement that
//! reads, joins or updates `sessions` leaves that condition out, so a new query cannot quietly
//! accept a stamped session.
//!
//! How it reads the source: a small lexer splits each file into code and string literals and
//! drops comments, then cuts the code into statements at `;`, `{` and `}`. A statement whose
//! string literals name the table after `FROM`, `JOIN`, `UPDATE` or a `,` in a table list must
//! also invoke `primary_address!` in its code. `DELETE FROM sessions` is exempt: a delete
//! authenticates nothing, and ending a person's sign-ins must also end their old ones. A
//! subquery inside a delete is still checked. Test code is skipped: files whose path names
//! tests, and inline `#[cfg(test)]` modules.
//!
//! [`ALLOWED`] lists the only statements that may read stamped sessions by their address: the
//! move's own stamping, unstamping, handoff and roster. Every entry must still match exactly
//! one statement, so the list cannot outlive its code.
use std::path::{Path, PathBuf};

/// The statements allowed to read or change stamped sessions, as (file under `src`, a piece
/// of the SQL that only that statement has).
const ALLOWED: &[(&str, &str)] = &[
    // The start stamps every current session with the old address.
    (
        "auth/server_move.rs",
        "UPDATE sessions SET address=? WHERE address IS NULL",
    ),
    // Moving back makes the old address's sessions current again.
    (
        "auth/server_move.rs",
        "UPDATE sessions SET address=NULL WHERE address=?",
    ),
    // The handoff starts from a live session of the old address.
    (
        "auth/server_move.rs",
        "FROM sessions WHERE token_hash=? AND address=? AND unlocked=1",
    ),
    // The owner's roster lists the browsers still on the old address.
    (
        "auth/server_move.rs",
        "SELECT u.username,s.device FROM sessions s",
    ),
];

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

/// The statements of a file, each as (its code, its string literals joined by spaces). A
/// statement ends at `;`, `{` or `}` in code, so one query call or one `const` is one statement.
fn statements(pieces: &[Piece]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut code, mut sql) = (String::new(), String::new());
    for piece in pieces {
        match piece {
            Piece::Str(text) => {
                sql.push_str(text);
                sql.push(' ');
            }
            Piece::Code(text) => {
                for c in text.chars() {
                    if matches!(c, ';' | '{' | '}') {
                        out.push((std::mem::take(&mut code), std::mem::take(&mut sql)));
                    } else {
                        code.push(c);
                    }
                }
            }
        }
    }
    out.push((code, sql));
    out
}

/// Whether `sql` reads, joins or updates the `sessions` table, outside a bare delete.
fn reads_sessions(sql: &str) -> bool {
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for c in sql.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if c == ',' {
                words.push(",".to_owned());
            }
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words.iter().enumerate().any(|(at, word)| {
        if word != "sessions" || at == 0 {
            return false;
        }
        let before = words[at - 1].to_ascii_uppercase();
        let deleting = at >= 2 && words[at - 2].eq_ignore_ascii_case("DELETE");
        match before.as_str() {
            "JOIN" | "UPDATE" | "," => true,
            "FROM" => !deleting,
            _ => false,
        }
    })
}

/// Every non-test `.rs` file under `dir`, relative to `root`.
fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("source entry").path();
        let relative = path.strip_prefix(root).expect("under src").to_path_buf();
        if relative.to_string_lossy().contains("test") {
            continue;
        }
        if path.is_dir() {
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(relative);
        }
    }
}

/// The statements on `sessions` that leave out `primary_address!` and are not allowed, plus
/// how many statements each [`ALLOWED`] entry matched.
fn scan(files: &[(String, String)]) -> (Vec<String>, Vec<usize>) {
    let mut missing = Vec::new();
    let mut allowed = vec![0; ALLOWED.len()];
    for (file, src) in files {
        for (code, sql) in statements(&without_test_modules(lex(src))) {
            if !reads_sessions(&sql) || code.contains("primary_address!") {
                continue;
            }
            let exempt = ALLOWED
                .iter()
                .position(|(path, piece)| path == file && sql.contains(piece));
            match exempt {
                Some(index) => allowed[index] += 1,
                None => missing.push(format!("{file}: {}", sql.trim())),
            }
        }
    }
    (missing, allowed)
}

/// Every statement on `sessions` in the crate goes through `primary_address!`, except the
/// move's own, and the allowlist names only statements that still exist.
#[test]
fn every_session_query_excludes_old_address_sessions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    sources(&root, &root, &mut paths);
    let files: Vec<(String, String)> = paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().replace('\\', "/"),
                std::fs::read_to_string(root.join(path)).expect("read source"),
            )
        })
        .collect();
    assert!(
        files.iter().any(|(path, _)| path == "auth/sessions.rs"),
        "the scan found the crate's source"
    );
    let (missing, allowed) = scan(&files);
    assert!(
        missing.is_empty(),
        "these statements read or change `sessions` without `primary_address!` \
         (D478, #784); add it, or, only for the move's own code, extend ALLOWED:\n{}",
        missing.join("\n")
    );
    for ((path, piece), count) in ALLOWED.iter().zip(allowed) {
        assert_eq!(
            count, 1,
            "ALLOWED entry {path}: {piece:?} must match one statement"
        );
    }
}

/// The scanner itself: it flags a session read without the condition, accepts one with it,
/// skips deletes, comments and test modules, and reads raw strings and line continuations.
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
