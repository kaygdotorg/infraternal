//! The coordinator's use of the shared reply arbiter [307]: the table itself is
//! [`infraternal_plugin_api::terminal_queries`], which a node also uses for its
//! direct viewers (#580). Only the drop diagnostics stay here.

pub(crate) use infraternal_plugin_api::terminal_queries::{POSITIONS, Registry};

/// Sample cumulative, content-free diagnostics across admission and forwarding drops.
pub(crate) fn record_drop() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static DROPPED: AtomicU64 = AtomicU64::new(0);
    let dropped = DROPPED.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if dropped.is_power_of_two() {
        tracing::debug!(dropped, "terminal query replies dropped");
    }
}
