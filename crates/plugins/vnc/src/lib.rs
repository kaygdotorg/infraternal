//! Shared RFB wire code for the first-party VNC client and server [D282, D292].
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

/// Connection and current framebuffer for a node-held console.
pub mod client;

/// Portable RFB message framing and pixel formats.
pub mod wire;
