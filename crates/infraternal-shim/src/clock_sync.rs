//! Sample Linux wall time and synchronization state together.

use std::mem::MaybeUninit;

use nix::libc;

/// Return the same Unix second that the kernel reports as synchronized.
///
/// An unavailable query or an unsynchronized clock gives no sample. The
/// call uses no adjustment modes and cannot set the clock.
#[must_use]
pub fn synchronized_unix_seconds() -> Option<u64> {
    let mut sample = MaybeUninit::<libc::timex>::zeroed();
    // SAFETY: The struct is allocated and zeroed, including modes = 0 for a
    // read-only query. Linux initializes the result on success.
    #[allow(unsafe_code)]
    let state = unsafe { libc::adjtimex(sample.as_mut_ptr()) };
    if !(0..libc::TIME_ERROR).contains(&state) {
        return None;
    }
    // SAFETY: A successful adjtimex filled the caller's struct.
    #[allow(unsafe_code)]
    let sample = unsafe { sample.assume_init() };
    if sample.status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 {
        return None;
    }
    u64::try_from(sample.time.tv_sec).ok()
}
