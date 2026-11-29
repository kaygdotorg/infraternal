//! Build the small AppKit-session companion only for the explicit macOS desktop feature [D198,D203].
//!
//! Only when the `desktop` feature is on and the target is macOS, this script
//! compiles the Swift sources in `native/` into one executable,
//! `infraternal-desktop-native` in `OUT_DIR`, and adds the linker settings the
//! Swift runtime needs. In every other build it does nothing. It needs the
//! macOS Swift toolchain (`xcrun`, `swiftc`) and panics with a short message
//! if that is missing.
//!
//! With `DOCS_RS` set it does nothing either, the same switch the Swift
//! framework crates we depend on honour. scripts/verify's "macOS compile"
//! row sets it to type-check the macOS code from Linux, where no Swift
//! toolchain exists (#260). Nothing compiles against the companion, so a
//! check-only build loses nothing; a real build never sets it.
use std::{env, path::PathBuf, process::Command};
/// Build-script entry point; see the module docs for what it does and when.
fn main() {
    println!("cargo:rerun-if-changed=native");
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    println!("cargo:rerun-if-env-changed=INFRATERNAL_DESKTOP_STDIO_COMPANION");
    if env::var_os("CARGO_FEATURE_DESKTOP").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
        || env::var_os("DOCS_RS").is_some()
    {
        return;
    }
    // The wrapper's Swift bridge needs the system concurrency runtime when this
    // executable is launched outside Xcode or a Swift-generated app bundle.
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
    // Debug/test links retain the wrapper's Swift compatibility archive; resolve
    // it from the selected toolchain instead of assuming a particular installation.
    let Ok(swift) = Command::new("xcrun").args(["--find", "swiftc"]).output() else {
        panic!("macOS toolchain lookup failed")
    };
    assert!(swift.status.success(), "macOS Swift toolchain unavailable");
    let Ok(swift_name) = String::from_utf8(swift.stdout) else {
        panic!("Invalid Swift toolchain path")
    };
    let swift_path = PathBuf::from(swift_name.trim());
    let Some(toolchain) = swift_path.parent().and_then(std::path::Path::parent) else {
        panic!("Invalid Swift toolchain layout")
    };
    println!(
        "cargo:rustc-link-search=native={}",
        toolchain.join("lib/swift/macosx").display()
    );
    println!("cargo:rustc-link-arg=-mmacosx-version-min=14.2");
    let Some(out) = env::var_os("OUT_DIR") else {
        return;
    };
    let path = PathBuf::from(out).join("infraternal-desktop-native");
    // Pin the companion to the deployment target the crate links with, instead
    // of the SDK default (the host OS), so Info.plist's minimum is honest.
    let arch = if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        "x86_64"
    } else {
        "arm64"
    };
    // The shipping companion talks only over its checked socket. Unit tests on a Mac drive it over
    // standard input and output, which checks no caller, so that mode (and the unchecked
    // `--capture-still` diagnostic) is compiled in only when this variable asks for the test build
    // (#615, J1413). A release build refuses it (below), and the release scripts unset it.
    let stdio_test_build = env::var_os("INFRATERNAL_DESKTOP_STDIO_COMPANION").is_some();
    // A release build never carries the test modes, whatever the environment says (#615, J1421).
    assert!(
        !(stdio_test_build && env::var("PROFILE").as_deref() == Ok("release")),
        "INFRATERNAL_DESKTOP_STDIO_COMPANION is for test builds only; unset it for a release build."
    );
    let mut swiftc = Command::new("swiftc");
    if stdio_test_build {
        swiftc.args(["-D", "INFRATERNAL_STDIO_COMPANION"]);
    }
    let status = swiftc
        .args([
            "-target",
            &format!("{arch}-apple-macos14.2"),
            "-O",
            "-whole-module-optimization",
            "native/ResponsibleLaunch.swift",
            "native/Permissions.swift",
            "native/PeerIdentity.swift",
            "native/CaptureState.swift",
            "native/FrameDamage.swift",
            "native/FramePixels.swift",
            "native/Inventory.swift",
            "native/Geometry.swift",
            "native/Input.swift",
            "native/Cursor.swift",
            "native/LowDelaySPS.swift",
            "native/Encoder.swift",
            "native/EncoderPriority.swift",
            "native/SurfaceCapture.swift",
            "native/main.swift",
            "-o",
        ])
        .arg(&path)
        .status();
    assert!(
        status.is_ok_and(|s| s.success()),
        "The macOS desktop companion requires the macOS Swift toolchain."
    );
}
