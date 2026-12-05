//! Inspect synthetic markers at the heap release boundary in integration tests.
#![allow(unsafe_code)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

/// System allocator that observes final bytes only while a test arms the current thread.
pub struct PlaintextProbe;

/// State for one scoped observation.
#[derive(Clone, Copy)]
struct Scan {
    /// Fixed synthetic needle owned by the test binary.
    marker: &'static [u8],
    /// Number of released allocations that still held the marker.
    hits: usize,
}

thread_local! {
    /// Peer fixtures use another thread and may retain their own reference copies.
    static SCAN: Cell<Option<Scan>> = const { Cell::new(None) };
}

impl PlaintextProbe {
    /// Run and count allocations released on this thread with the synthetic marker.
    ///
    /// # Panics
    /// A marker must be nonempty and a scan must not nest on the same thread.
    pub fn scan<T>(marker: &'static [u8], run: impl FnOnce() -> T) -> (T, usize) {
        assert_ne!(marker.len(), 0_usize, "heap scan needs a marker");
        SCAN.with(|scan| {
            assert!(scan.get().is_none());
            scan.set(Some(Scan { marker, hits: 0 }));
        });
        let _guard = ScanGuard;
        let result = run();
        let hits = SCAN.with(|scan| scan.get().map_or(0, |scan| scan.hits));
        (result, hits)
    }
}

/// Turns off scanning even when a fixture panics.
struct ScanGuard;

impl Drop for ScanGuard {
    /// Clear the probe state without allocating.
    fn drop(&mut self) {
        SCAN.with(|scan| scan.set(None));
    }
}

// SAFETY: Blocks retain System's layout, alignment and lifetime. The default realloc
// makes a fresh zeroed block, copies the old prefix, and goes through this dealloc.
unsafe impl GlobalAlloc for PlaintextProbe {
    /// Initialize spare bytes too so the scanner can examine the allocation extent.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout for the System allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    /// Keep the ordinary zeroed allocation guarantee.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout for the System allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    /// Observe retiring storage before releasing it to the underlying allocator.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = SCAN.try_with(|state| {
            if let Some(mut scan) = state.get() {
                // SAFETY: System still owns the allocation with this layout, the caller
                // relinquished it, and memmem examines exactly the supplied byte extents.
                // Use C's unsigned-char inspection for allocator storage and object padding.
                let hit = unsafe {
                    nix::libc::memmem(
                        ptr.cast(),
                        layout.size(),
                        scan.marker.as_ptr().cast(),
                        scan.marker.len(),
                    )
                };
                if !hit.is_null() {
                    scan.hits = scan.hits.saturating_add(1);
                    state.set(Some(scan));
                }
            }
        });
        // SAFETY: The inspection kept the original pointer and matching layout live.
        unsafe { System.dealloc(ptr, layout) };
    }
}
