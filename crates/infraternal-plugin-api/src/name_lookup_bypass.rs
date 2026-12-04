//! Sends protected server-link questions through the shared scoped DNS exchange.

use super::{Family, Which};
use crate::upstream_dns::Exchange;
use hickory_proto::rr::RecordType;
use std::{
    fs, io,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex, PoisonError},
};

/// Lowercase host names that use the scoped split-DNS bypass.
static BYPASS_HOSTS: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Normalises an endpoint (URL, `host:port`, or bare domain) into a lowercase host name.
fn extract_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or("");
    let host = if without_scheme.starts_with('[') {
        return None;
    } else {
        match without_scheme.split_once(':') {
            Some((h, rest)) if !rest.contains(':') => h,
            _ => without_scheme,
        }
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(clean)
    }
}

/// Registers host names (server origin/name, relay names) that should resolve
/// directly against the host's real upstream DNS servers, bypassing split DNS (#580).
pub fn set_bypass_hosts<I, S>(endpoints: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hosts: Vec<String> = endpoints
        .into_iter()
        .filter_map(|value| extract_host(value.as_ref()))
        .collect();
    hosts.sort();
    hosts.dedup();
    let mut guard = BYPASS_HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = hosts;
}

/// Reports whether `host` is registered for direct upstream DNS resolution.
pub(super) fn is_bypassed(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    BYPASS_HOSTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|entry| entry == &clean)
}

/// Looks for an explicit administrator address before bypassing the system resolver.
fn hosts_file(host: &str, port: u16, which: Which) -> Option<Vec<SocketAddr>> {
    let contents = fs::read_to_string("/etc/hosts").ok()?;
    hosts_override(&contents, host, port, which)
}

/// A matching hosts-file name owns the lookup for both families. An absent
/// family in that override must not ask DNS for a competing address.
fn hosts_override(contents: &str, host: &str, port: u16, which: Which) -> Option<Vec<SocketAddr>> {
    let mut matched = false;
    let mut found = Vec::new();
    let host = host.trim_end_matches('.');
    for line in contents.lines() {
        let mut fields = line.split('#').next()?.split_whitespace();
        let Some(ip) = fields
            .next()
            .and_then(|address| address.parse::<IpAddr>().ok())
        else {
            continue;
        };
        if fields.any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(host)) {
            matched = true;
            let address = SocketAddr::new(ip, port);
            if which.is_none_or(|family| family.holds(&address)) && !found.contains(&address) {
                found.push(address);
            }
        }
    }
    matched.then_some(found)
}

/// Asks one family only. A whole-answer lookup uses the two independent family questions.
pub(super) fn resolve_direct(
    host: &str,
    port: u16,
    which: Which,
    mut exchange: Exchange,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(found) = hosts_file(host, port, which) {
        return Ok(found);
    }
    let kind = match which {
        Some(Family::V4) => RecordType::A,
        Some(Family::V6) => RecordType::AAAA,
        None => return Ok(Vec::new()),
    };
    exchange
        .addresses(host, port, kind)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Tests hosts-file precedence without reading any host configuration.
#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4-only override must not race an IPv6 address learned from upstream DNS.
    #[test]
    fn hosts_override_applies_to_both_families() {
        let hosts = "192.0.2.7 host.example # fixture\n";
        assert_eq!(
            hosts_override(hosts, "HOST.EXAMPLE.", 80, Some(Family::V6)),
            Some(Vec::new())
        );
        assert_eq!(
            hosts_override(hosts, "host.example", 80, Some(Family::V4)),
            Some(vec![SocketAddr::from(([192, 0, 2, 7], 80))])
        );
        assert_eq!(hosts_override(hosts, "other.example", 80, None), None);
    }
}
