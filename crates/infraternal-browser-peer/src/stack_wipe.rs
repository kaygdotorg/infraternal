//! Wiping the WebAssembly stack after work that handled a join link's secret (#801, g4r5 review).
//!
//! Rust wipes a secret where it is dropped, but each move or copy of it through a function's frame
//! (a parsed `JoinSecret`, the HMAC key state, an argument passed by value) leaves the old bytes on
//! the module's stack. That stack lives in the same linear memory any later reader of the module
//! sees, and nothing clears it. [`scrubbed`] runs the work in a frame below the caller's and then
//! lays one zeroed array over the whole region that work could have used.
//!
//! The roster signer carries the same three functions for the person's seed
//! (`crates/infraternal-browser-signer/src/signer.rs`, module `wasm`), which is compiled as its own
//! module and cannot share this one.
//!
//! What this does not reach: the frames of the binding that calls [`scrubbed`] (only `work`'s
//! result passes through them, so it must hold nothing secret), the engine's own registers and
//! native stack (no page script can read them), and the copies JavaScript makes, which the page
//! zeroes itself.

use zeroize::Zeroize as _;

/// How much of the stack under the caller [`scrubbed`] wipes, in bytes.
///
/// It must reach past the deepest frame the secret work can open. Opening a request (tag, offer
/// parse, identity key) is far shallower than the signer's signing, which measured 133,704 bytes
/// (#801 g4r5); the same half MiB keeps the two modules' rule one rule. The stack is 1 MiB, so
/// the array always fits. It costs about 50 µs per request opened, in bun on hd01;
/// `apps/tracer/src/join-request-stack-wipe.test.ts` fails if the check ever outruns it.
const SCRUB_BYTES: usize = 512 * 1024;

/// Run `work`, which may handle a link's secret, then wipe the stack it used.
///
/// `work` runs inside [`below`], a frame under this one, so every stale copy it leaves sits
/// under this frame's stack pointer; [`wipe_dead_stack`] then covers that region. Only `work`'s
/// result passes up through this frame, so it must hold nothing secret.
#[inline(never)]
pub(crate) fn scrubbed<T>(work: impl FnOnce() -> T) -> T {
    let out = below(work);
    wipe_dead_stack();
    out
}

/// Call `work` in a frame of its own, never inlined into [`scrubbed`], whose frame survives.
#[inline(never)]
fn below<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Claim the [`SCRUB_BYTES`] of dead stack under the caller as one array and wipe it with
/// writes the compiler may not drop, so nothing a finished call left there stays readable.
#[inline(never)]
#[allow(
    clippy::large_stack_arrays,
    reason = "the array exists to cover that much stack; it is the wipe itself"
)]
fn wipe_dead_stack() {
    let mut dead = [0_u64; SCRUB_BYTES / 8];
    dead.zeroize();
    core::hint::black_box(&dead);
}
