//! Exercise descriptor and signal policy at the single-threaded detachment boundary [13][217], #154.
//!
//! Each test starts the `infraternal-shim-detach-probe` binary (`tests/fixtures/detach_probe.rs`),
//! which detaches and writes what its detached child observed to a result file. Cargo builds that
//! binary together with this test, so the tests run it directly instead of calling cargo (#798).
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

/// The detachment probe that cargo built for this test run.
const PROBE: &str = env!("CARGO_BIN_EXE_infraternal-shim-detach-probe");

/// A fresh result path for one probe run, in cargo's scratch directory for integration tests.
fn result_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("detach-{name}-{}.log", std::process::id()))
}

/// Wait up to 5 s for the detached child to finish its one result line, then remove the file.
fn read_result(result: &std::path::Path, what: &str) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let output = loop {
        let text = std::fs::read_to_string(result).unwrap_or_default();
        if text.ends_with('\n') {
            break text;
        }
        assert!(std::time::Instant::now() < deadline, "{what} timed out");
        // sleep: the detached child reports only through this file, so poll it.
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    std::fs::remove_file(result).unwrap();
    output
}

/// The detached child starts with no blocked signals and default dispositions (an inherited
/// `SIG_IGN` for SIGHUP is reset), and the caller's own signal mask is left alone.
#[test]
fn detached_child_restores_default_signals_without_changing_parent() {
    let result = result_path("signals");
    let _ = std::fs::remove_file(&result);
    let before = nix::sys::signal::SigSet::thread_get_mask().unwrap();
    // The shell supplies SIG_IGN without modifying this test process. The
    // standalone probe blocks SIGHUP before its single-threaded double fork.
    assert!(
        std::process::Command::new("/bin/sh")
            .args(["-c", "trap '' HUP; exec \"$@\"", "detach-signal-fixture"])
            .arg(PROBE)
            .arg(&result)
            .args(["0", "signals"])
            .status()
            .unwrap()
            .success()
    );
    let output = read_result(&result, "detached signal probe");
    assert_eq!(output.trim(), "signal_mask_empty=true child_sighup=Some(1)");
    assert_eq!(nix::sys::signal::SigSet::thread_get_mask().unwrap(), before);
}

/// Every combination of closed standard descriptors comes out of detachment as `/dev/null`.
#[test]
fn closed_standard_descriptors_become_dev_null() {
    for mask in 1..8 {
        let result = result_path(&mask.to_string());
        let _ = std::fs::remove_file(&result);
        // A standalone main is essential: the Rust test harness has threads and
        // is therefore outside detach's documented single-threaded boundary.
        assert!(
            std::process::Command::new(PROBE)
                .arg(&result)
                .arg(mask.to_string())
                .status()
                .unwrap()
                .success()
        );
        let output = read_result(&result, "detached probe");
        assert_eq!(
            output.trim(),
            "Ok([\"/dev/null\", \"/dev/null\", \"/dev/null\"])",
            "closed mask {mask}"
        );
    }
}
