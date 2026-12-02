//! Measurement driver for the direct terminal path against the server path (#580);
//! never shipped and never a product command.
//!
//! The node listener it drives exists only on Linux (the node service and its
//! terminals are Linux-only), so the driver is too: on any other system this
//! example still compiles, so an all-targets build of the workspace works
//! everywhere, and it says so and stops. See `direct-echo/linux.rs` for what it
//! measures and how to run it.

/// The driver proper.
#[cfg(target_os = "linux")]
#[path = "direct-echo/linux.rs"]
mod linux;

/// Run the driver.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::main()
}

/// Nothing to measure where there is no node listener.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("direct-echo measures the Linux node listener and runs only on Linux");
    std::process::exit(2);
}
