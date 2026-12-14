//! Real-host proof driver for the root upgrade's host half (D376, #399); never shipped.
//!
//! The driver itself lives in `proof.rs`; see its module docs for how to run it. The root
//! upgrade (`privilege_agent`, `privilege_relay_host`) exists only on Linux, and Cargo cannot
//! limit an example to one target, so on other systems this example builds to a stub that
//! says so. Without the stub, every macOS `--all-targets` build of this crate with `remote`
//! failed on the missing modules and hid the crate's other lints and tests (#998).

/// The driver: Linux only, like the root upgrade it proves.
#[cfg(target_os = "linux")]
mod proof;

/// Runs the proof (see `proof.rs`).
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    proof::main()
}

/// The root upgrade is Linux-only, so there is nothing to prove here. Exits 0: this is not a
/// failure of the proof, and a build that runs every example should not turn red on it.
#[cfg(not(target_os = "linux"))]
fn main() {
    println!("privilege-elevate-proof: the root upgrade proof is Linux-only");
}
