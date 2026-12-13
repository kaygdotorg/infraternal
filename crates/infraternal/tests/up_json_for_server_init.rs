//! The real `infraternal up <origin> --json`, read the way `server init` reads its child
//! (#901 G2, Astra r12 coverage note).
//!
//! `server init` runs `up` as a child, gives it the terminal on stdin and stderr, and parses
//! its whole standard output as one JSON result: `ok`, `message`, and `data.link` when a
//! join link ended. Unit tests feed that reader JSON they build themselves; this test runs
//! the shipped binary instead, so a change to what `up` prints (an extra line on stdout, a
//! renamed field) fails here. Without a terminal `up` stops before it prepares a key or
//! contacts the server, so this needs no root, no network and no service manager. The
//! link-end codes from a live join are covered by the real-root VM run (G5), not here.
#![cfg(all(target_os = "linux", feature = "remote"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::process::{Command, Stdio};

use serde_json::Value;

/// `up` without a terminal prints exactly one JSON result on stdout, with the fields
/// `server init` reads, and no link: nothing was started, so there is nothing to show.
#[test]
fn up_without_a_terminal_prints_one_json_result_server_init_can_read() {
    let origin = "https://device-join.example";
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["up", origin, "--json"])
        .env_remove("NO_COLOR")
        // A home that doesn't exist: `up` must stop before it reads or writes anything.
        .env("HOME", "/nonexistent/infraternal-up-json")
        .env("XDG_DATA_HOME", "/nonexistent/infraternal-up-json/data")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run the real CLI");
    assert!(!output.status.success(), "no terminal must not succeed");
    // The whole of stdout is one JSON document: `server init` parses it in one piece.
    let result: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not one JSON document ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(result["ok"], Value::Bool(false), "{result}");
    assert!(
        result["message"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{result}"
    );
    assert_eq!(result["data"]["server"], Value::from(origin), "{result}");
    assert!(result["data"].get("link").is_none(), "{result}");
    // No link, user code or secret anywhere in what a parent process can read.
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains("#join="), "{text}");
    }
}
