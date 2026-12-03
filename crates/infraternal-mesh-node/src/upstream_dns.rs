//! Names that must use upstream DNS, shared by the socket and tunnel paths.

pub use infraternal_plugin_api::upstream_dns::{
    Exchange, Generation, Snapshot, invalidate, limit_udp,
};
use std::sync::{LazyLock, Mutex, PoisonError};

/// Process-wide list of protected exact server and relay host names that tunnel
/// DNS must forward to upstream resolvers rather than answering locally (#580).
static PROTECTED_HOSTS: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Coordinator names are separate because only they reserve strict parent suffixes.
static SERVER_HOSTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Updates the shared list of protected exact server and relay host names (#580).
pub fn set_protected_hosts(hosts: Vec<String>, server_hosts: Vec<String>) {
    *SERVER_HOSTS.lock().unwrap_or_else(PoisonError::into_inner) = server_hosts;
    let mut guard = PROTECTED_HOSTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *guard = hosts;
    invalidate();
}

/// Returns the current list of protected exact server and relay host names (#580).
#[must_use]
pub fn protected_hosts() -> Vec<String> {
    PROTECTED_HOSTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Reports whether `suffix` is a reserved private-use mesh zone (`internal`,
/// `home.arpa`, or a subdomain of either) that should never be forwarded to
/// public upstream DNS when a name is absent.
#[must_use]
pub fn is_private_suffix(suffix: &str) -> bool {
    let clean = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    ["internal", "home.arpa"].iter().any(|reserved| {
        clean == *reserved
            || (clean.len() > reserved.len()
                && clean.ends_with(reserved)
                && clean.as_bytes()[clean.len() - reserved.len() - 1] == b'.')
    })
}

/// Reports whether a public suffix would capture a coordinator's parent domain.
pub(crate) fn is_server_parent(suffix: &str) -> bool {
    SERVER_HOSTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|host| {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
        })
}
