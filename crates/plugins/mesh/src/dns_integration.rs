//! Installs mesh-only DNS routes in the host resolver without replacing unrelated DNS.

use crate::dns::Records;
#[cfg(target_os = "macos")]
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Write as _,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
#[cfg(target_os = "linux")]
use std::{
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::{Read as _, Write as _},
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{OnceLock, RwLock},
};

/// Identifies resolver files owned by the infraternal agent on macOS.
#[cfg(any(target_os = "macos", test))]
const MACOS_MARKER: &str = "# Managed by infraternal agent.";

/// Test-only counter of `Node::refresh_dns` invocations on Linux (#580).
#[cfg(all(test, feature = "relay", target_os = "linux"))]
static LINUX_DNS_REFRESH_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Records one `Node::refresh_dns` call in Linux unit tests (#580).
#[cfg(all(test, feature = "relay", target_os = "linux"))]
pub(crate) fn note_dns_refresh() {
    LINUX_DNS_REFRESH_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Returns the number of `Node::refresh_dns` calls recorded in Linux unit tests (#580).
#[cfg(all(test, feature = "relay", target_os = "linux"))]
pub(crate) fn linux_dns_refresh_count() -> usize {
    LINUX_DNS_REFRESH_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}
/// The only directory used for per-suffix resolver files on macOS.
#[cfg(target_os = "macos")]
const MACOS_RESOLVER_DIRECTORY: &str = "/etc/resolver";
/// Fixed systemd-resolved binaries; protected Nix profiles are checked before distro paths.
#[cfg(target_os = "linux")]
const RESOLVECTL_PATHS: &[&str] = &[
    "/nix/var/nix/profiles/default/bin/resolvectl",
    "/nix/var/nix/profiles/system/sw/bin/resolvectl",
    "/nix/var/nix/profiles/per-user/root/profile/bin/resolvectl",
    "/root/.local/state/nix/profiles/profile/bin/resolvectl",
    "/root/.nix-profile/bin/resolvectl",
    "/run/current-system/sw/bin/resolvectl",
    "/usr/bin/resolvectl",
    "/usr/sbin/resolvectl",
    "/bin/resolvectl",
];
/// Fixed `NetworkManager` client binaries; root never looks them up through `PATH`.
#[cfg(target_os = "linux")]
const NMCLI_PATHS: &[&str] = &[
    "/nix/var/nix/profiles/default/bin/nmcli",
    "/nix/var/nix/profiles/system/sw/bin/nmcli",
    "/nix/var/nix/profiles/per-user/root/profile/bin/nmcli",
    "/root/.local/state/nix/profiles/profile/bin/nmcli",
    "/root/.nix-profile/bin/nmcli",
    "/run/current-system/sw/bin/nmcli",
    "/usr/bin/nmcli",
    "/usr/sbin/nmcli",
    "/bin/nmcli",
];
/// Fixed `NetworkManager` daemon binaries used only to inspect its active DNS mode.
#[cfg(target_os = "linux")]
const NETWORKMANAGER_PATHS: &[&str] = &[
    "/nix/var/nix/profiles/default/bin/NetworkManager",
    "/nix/var/nix/profiles/system/sw/bin/NetworkManager",
    "/nix/var/nix/profiles/per-user/root/profile/bin/NetworkManager",
    "/root/.local/state/nix/profiles/profile/bin/NetworkManager",
    "/root/.nix-profile/bin/NetworkManager",
    "/run/current-system/sw/bin/NetworkManager",
    "/usr/sbin/NetworkManager",
    "/usr/bin/NetworkManager",
];
/// The directory where `NetworkManager` reads dnsmasq plugin drop-ins.
#[cfg(target_os = "linux")]
const NETWORKMANAGER_DNSMASQ_DIRECTORY: &str = "/etc/NetworkManager/dnsmasq.d";
/// A non-recursive query for this local TXT record proves dnsmasq loaded the split routes.
#[cfg(target_os = "linux")]
const NETWORKMANAGER_ROUTE_PROOF: &str = "infraternal-route.localhost";

/// Test hook after publishing the actual drop-in, before reloading dnsmasq.
#[cfg(all(target_os = "linux", feature = "test-support"))]
pub static BEFORE_NM_DNS_RELOAD: crate::node::TransactionSeam = std::sync::Mutex::new(None);

/// The one `NetworkManager` dnsmasq drop-in owned by mesh DNS.
#[cfg(target_os = "linux")]
const NETWORKMANAGER_MESH_DNS_FILE: &str = "infraternal-mesh.conf";
/// Identifies the only dnsmasq configuration file this module may replace or remove.
#[cfg(target_os = "linux")]
const NETWORKMANAGER_MESH_DNS_MARKER: &str = "# Managed by infraternal agent.";
/// Gives atomic resolver-file writes distinct temporary names within one process.
#[cfg(any(target_os = "linux", target_os = "macos"))]
static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

/// Host names the agent needs to reach its server or relays (#580).
///
/// Split DNS on both macOS (`/etc/resolver/<suffix>`) and Linux (`systemd-resolved` `~<suffix>`,
/// `NetworkManager` `server=/<suffix>/...`) captures the apex `<suffix>` as well as `*.<suffix>`.
/// Exact protected names forward using the host DNS policy. Installing a strict parent
/// of the coordinator is refused because it would capture unrelated names.
#[derive(Default)]
struct ProtectedHosts {
    /// Host names extracted from the server's public origin, TLS server name, and endpoint.
    server: Vec<String>,
    /// Host names listed in the node's saved or coordinator-pushed relay list.
    relays: Vec<String>,
}

/// Process-wide registry of exact forwarding names and coordinator suffix guards (#580).
static PROTECTED_HOSTS: OnceLock<RwLock<ProtectedHosts>> = OnceLock::new();

/// Accesses the process-wide protected-hosts lock.
fn protected_hosts_lock() -> &'static RwLock<ProtectedHosts> {
    PROTECTED_HOSTS.get_or_init(|| RwLock::new(ProtectedHosts::default()))
}

/// Normalises a DNS host name for suffix matching: lowercase ASCII/punycode, trimmed, no
/// trailing dot.
///
/// Uses [`url::Host::parse`] so Unicode IDNs (such as `münchen.example`) match their ASCII
/// punycode suffixes (`xn--mnchen-3ya.example`). Returns `None` for empty strings, IP literals,
/// or strings that cannot be parsed as a DNS domain.
pub(crate) fn normalise_host_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.parse::<std::net::IpAddr>().is_ok()
        || trimmed
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'/' | b':'))
    {
        return None;
    }
    match url::Host::parse(trimmed).ok()? {
        url::Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            (!domain.is_empty()).then_some(domain)
        }
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
    }
}

/// Extracts a normalised DNS host name from a URL origin, `host:port`, or bare host name.
///
/// IP addresses (IPv4 or bracketed IPv6) return `None` because host split DNS only routes DNS
/// names and never intercepts raw IP literals.
pub(crate) fn host_name_from_endpoint(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed).ok()?;
        return match parsed.host()? {
            url::Host::Domain(domain) => normalise_host_name(domain),
            url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
        };
    }
    if trimmed.starts_with('[') {
        return None;
    }
    let host = match trimmed.split_once(':') {
        Some((host, rest)) if !rest.contains(':') => host,
        _ => trimmed,
    };
    normalise_host_name(host)
}

/// Normalises, deduplicates, and sorts a list of endpoint strings into DNS host names.
fn collect_protected_hosts<I, S>(endpoints: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hosts: Vec<String> = endpoints
        .into_iter()
        .filter_map(|endpoint| host_name_from_endpoint(endpoint.as_ref()))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Records the server host names (from public origin, TLS server name, and direct endpoint)
/// that host split DNS must keep resolving publicly (#580).
pub fn set_protected_server_hosts<I, S>(endpoints: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let hosts = collect_protected_hosts(endpoints);
    {
        let mut guard = protected_hosts_lock()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.server = hosts;
    }
    sync_protected_hosts();
}

/// Records the relay host names from the node's relay list that host split DNS must keep
/// resolving publicly (#580).
#[cfg(feature = "relay")]
pub(crate) fn set_protected_relay_hosts<I, S>(hosts: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let hosts = collect_protected_hosts(hosts);
    {
        let mut guard = protected_hosts_lock()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.relays = hosts;
    }
    sync_protected_hosts();
}

/// Updates the socket and tunnel forwarding names and their coordinator suffix guard.
fn sync_protected_hosts() {
    let hosts = protected_dns_hosts();
    infraternal_mesh_node::upstream_dns::set_protected_hosts(hosts, protected_server_hosts());
}

/// Returns only the server host names whose strict parent domains must be refused as split-DNS
/// suffixes (D165, #580).
pub(crate) fn protected_server_hosts() -> Vec<String> {
    protected_hosts_lock()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .server
        .clone()
}

/// Returns all server and relay host names that must keep resolving through upstream DNS (#580).
pub(crate) fn protected_dns_hosts() -> Vec<String> {
    let guard = protected_hosts_lock()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut hosts = Vec::with_capacity(guard.server.len() + guard.relays.len());
    hosts.extend(guard.server.iter().cloned());
    hosts.extend(guard.relays.iter().cloned());
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Reports whether `suffix` is a strict parent domain of `host` (e.g. `kayg.org` or
/// `ssh.kayg.org` for `test.ssh.kayg.org`), respecting label boundaries (#580).
///
/// Under D165 (owner decision 2026-12-02), a suffix equal to the server's own name
/// (`test.ssh.kayg.org`) is allowed because our resolver forwards exact protected names and
/// unknown public names to the host's saved upstream resolvers. A strict parent domain captures
/// too much of the public namespace and remains refused.
pub(crate) fn suffix_is_strict_parent_of_host(suffix: &str, host: &str) -> bool {
    let (Some(suffix), Some(host)) = (normalise_host_name(suffix), normalise_host_name(host))
    else {
        return false;
    };
    host.strip_suffix(suffix.as_str())
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Splits `suffixes` into `(allowed, refused)` against `protected_server_hosts`.
///
/// Only a suffix that is a strict parent domain of a protected server host is placed in `refused`.
pub(crate) fn partition_safe_suffixes(
    suffixes: &[String],
    protected_server_hosts: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut allowed = Vec::with_capacity(suffixes.len());
    let mut refused = Vec::new();
    for suffix in suffixes {
        if protected_server_hosts
            .iter()
            .any(|host| suffix_is_strict_parent_of_host(suffix, host))
        {
            refused.push(suffix.clone());
        } else {
            allowed.push(suffix.clone());
        }
    }
    (allowed, refused)
}

/// Refuses `suffixes` if any suffix is a strict parent domain of a server host in
/// `protected_server_hosts`.
///
/// # Errors
/// Returns `InvalidInput` naming the refused suffixes when any suffix is a strict parent.
pub(crate) fn refuse_capturing_suffixes(
    suffixes: &[String],
    protected_server_hosts: &[String],
) -> io::Result<()> {
    let (_, refused) = partition_safe_suffixes(suffixes, protected_server_hosts);
    if refused.is_empty() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "refused mesh DNS suffix(es) that are parent domains of the server host name: {}",
            refused.join(", ")
        ),
    ))
}

/// Selects the suffixes from `suffixes` that are safe to install in the host resolver.
///
/// Suffixes that are strict parent domains of a server host in `protected_server_hosts` are
/// refused and logged. If no safe suffix remains, returns `InvalidInput` so the caller removes
/// stale resolver state instead of installing an overly broad route.
/// # Errors
/// Returns `InvalidInput` when every suffix in `suffixes` is refused.
pub(crate) fn resolve_safe_suffixes(
    suffixes: &[String],
    protected_server_hosts: &[String],
) -> io::Result<Vec<String>> {
    let (allowed, refused) = partition_safe_suffixes(suffixes, protected_server_hosts);
    if !refused.is_empty() {
        tracing::warn!(
            refused = ?refused,
            "refusing mesh DNS suffixes that are parent domains of the server host name"
        );
    }
    if allowed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refused mesh DNS suffix(es) that are parent domains of the server host name: {}",
                refused.join(", ")
            ),
        ));
    }
    Ok(allowed)
}

/// Owns just the mesh suffix routes installed in the host resolver.
///
/// Linux prefers a per-link systemd-resolved route, then `NetworkManager`'s
/// dnsmasq split-DNS support. Unsupported hosts return a setup error and keep
/// their existing resolver unchanged.
/// macOS writes one managed `/etc/resolver` file per suffix only when root.
#[derive(Default)]
pub struct DnsIntegration {
    /// The last setup failure, shown by `mesh status` until a later attempt succeeds.
    last_error: Option<String>,
    /// Set when the process lacked the authority to touch system resolver files.
    unprivileged: bool,
    /// Active Linux resolver mechanism and its last accepted route.
    #[cfg(target_os = "linux")]
    linux: Option<LinuxInstall>,
    /// The dnsmasq route stays aimed at this local listener across mesh address changes.
    #[cfg(target_os = "linux")]
    forwarder: std::sync::Arc<LinuxForwarder>,
    /// The saved route must stay pending if its resolver is unavailable after a restart.
    #[cfg(target_os = "linux")]
    recovering_mode: Option<LinuxMode>,
    /// Suffixes and address currently represented by the Mac resolver files.
    #[cfg(target_os = "macos")]
    macos: MacosDns,
}

/// A local endpoint shared by the policy publisher and the blocking resolver worker.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct LinuxForwarder(std::sync::Mutex<ForwarderState>);

/// Keeps the latest names until a backend first needs the local socket.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct ForwarderState {
    records: Option<Records>,
    listener: Option<crate::dns::Resolver>,
    /// The suffixes this process currently publishes to the native hosts fallback.
    hosts: Option<Vec<String>>,
}

#[cfg(target_os = "linux")]
impl LinuxForwarder {
    /// Updates both the live listener and the view a later backend bind will use.
    pub(crate) fn publish(&self, records: &Records) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let local = records.clone().for_local_listener(Ipv4Addr::LOCALHOST);
        if let Some(listener) = &state.listener {
            listener.publish(local.clone());
        }
        state.records = Some(local);
    }

    /// Starts the stable host-only socket before a resolver can send queries to it.
    pub(crate) fn ensure(&self) -> io::Result<()> {
        in_host_network_namespace()?;
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.listener.is_none() {
            let records = state.records.as_ref().ok_or(io::ErrorKind::NotConnected)?;
            state.listener = Some(crate::dns::Resolver::bind_host_forwarder(records.clone())?);
        }
        Ok(())
    }

    /// Withdraws queued replies synchronously before the packet path can give names new owners.
    pub(crate) fn withdraw(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.records = None;
        if let Some(listener) = &state.listener {
            listener.withdraw();
        }
    }

    /// Writes the latest policy to an exact hosts scope and remembers who owns the block.
    fn set_hosts(&self, suffixes: Option<&[String]>) -> io::Result<String> {
        let records = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .clone();
        let block = suffixes
            .and_then(|suffixes| {
                records
                    .as_ref()
                    .map(|records| render_hosts_block(records, suffixes))
            })
            .unwrap_or_default();
        write_hosts_block(Path::new(HOSTS_PATH), &block, 0)?;
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hosts = suffixes.map(<[String]>::to_vec);
        Ok(block)
    }

    /// Verifies the hosts file without holding the packet-policy publisher's lock during I/O.
    fn refresh_hosts(&self) -> io::Result<()> {
        let (hosts, records) = {
            let state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.hosts.clone(), state.records.clone())
        };
        let block = match (hosts.as_deref(), records.as_ref()) {
            (Some(suffixes), Some(records)) => render_hosts_block(records, suffixes),
            _ => String::new(),
        };
        write_hosts_block(Path::new(HOSTS_PATH), &block, 0)
    }

    /// Drops the owned listener when removing the host integration.
    fn remove(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ForwarderState::default();
    }
}

/// Resolver state kept across failed macOS route and file operations.
#[cfg(any(target_os = "macos", test))]
#[derive(Default)]
struct MacosDns {
    /// The last committed install.
    installed: Option<MacosInstall>,
    /// Routes still owned by this process that need to be withdrawn.
    pending_routes: Vec<(String, std::net::Ipv6Addr)>,
    /// Files or a route may need repair before a cached install can be reused.
    dirty: bool,
}

/// The Linux DNS mechanism currently owning the mesh suffix route.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum LinuxMode {
    /// systemd-resolved has a per-link DNS server and a routing-only domain.
    Resolved,
    /// Last resort: a marked block in `/etc/hosts` lists the mesh names. It needs no resolver
    /// support, leaves every other tool's `resolv.conf` alone and answers exact names only.
    Hosts,
    /// `NetworkManager`'s dnsmasq plugin forwards mesh suffixes from an owned drop-in.
    NetworkManager,
}

/// Describes the `NetworkManager` capabilities needed for mesh-only DNS forwarding.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct NetworkManagerSupport {
    /// Whether the daemon forwards DNS through its dnsmasq plugin.
    dnsmasq_enabled: bool,
    /// Whether the trusted client can ask `NetworkManager` to reload only DNS state.
    nmcli_available: bool,
}

#[cfg(target_os = "linux")]
impl NetworkManagerSupport {
    /// Reports whether `NetworkManager` can forward DNS through its dnsmasq plugin.
    const fn usable(self) -> bool {
        self.dnsmasq_enabled && self.nmcli_available
    }
}

/// The input needed to reverse one Linux host-resolver installation.
#[cfg(target_os = "linux")]
struct LinuxInstall {
    /// Cleanup ownership survives failures, but only an intact successful install may be reused.
    valid: bool,
    /// The mesh interface used by the per-link systemd-resolved route.
    interface: String,
    /// The index of the owned mesh link that systemd-resolved was told about; `None` outside
    /// `LinuxMode::Resolved`. Cleanup reverts exactly this index, and only while it still holds
    /// the owned mesh link (#584).
    ifindex: Option<u32>,
    /// The split-DNS mechanism installed successfully for this node.
    mode: LinuxMode,
    /// The local mesh DNS server used by the route.
    address: Ipv4Addr,
    /// The default and optional custom suffixes installed for the node.
    suffixes: Vec<String>,
    /// Whether the suffixes were also installed as search domains (off by default).
    search: bool,
    /// The `/etc/hosts` block last written; empty outside `LinuxMode::Hosts`.
    hosts_block: String,
}

/// The input needed to update or remove this node's Mac resolver files and tunnel DNS route.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct MacosInstall {
    /// The utun interface that carries packets to [`Self::address`].
    interface: String,
    /// The in-tunnel mesh DNS resolver address (`fd<id>:ffff::53`) written to `/etc/resolver`.
    address: std::net::Ipv6Addr,
    /// The safe suffixes represented by managed files in `/etc/resolver`.
    suffixes: Vec<String>,
}

/// Host route, resolver-file, and cache-refresh hooks used by [`configure_macos_with`].
#[cfg(any(target_os = "macos", test))]
struct MacosResolverOps<IR, RR, WF, RF, R> {
    /// Installs the host route, replacing an exact old route only on its previous interface.
    install_route: IR,
    /// Removes a previously installed `/128` IPv6 host route.
    remove_route: RR,
    /// Writes the managed `/etc/resolver/<suffix>` files and removes stale managed files.
    write_files: WF,
    /// Removes all managed `/etc/resolver` files; `true` forces a resolver refresh even when none existed.
    remove_files: RF,
    /// Signals `mDNSResponder` to reload `/etc/resolver`.
    refresh_resolver: R,
}

/// Removes obsolete routes by ownership and keeps a failed removal for the next event.
#[cfg(any(target_os = "macos", test))]
fn retry_macos_routes(
    pending: &mut Vec<(String, std::net::Ipv6Addr)>,
    mut remove: impl FnMut(&str, std::net::Ipv6Addr) -> io::Result<()>,
) -> io::Result<()> {
    let mut result = Ok(());
    pending.retain(|(interface, address)| match remove(interface, *address) {
        Ok(()) => false,
        Err(error) => {
            result = Err(error);
            true
        }
    });
    result
}

/// Installs the route and files as one update. The old route is restored before
/// the old files when a replacement used the same IPv6 address.
#[cfg(any(target_os = "macos", test))]
fn configure_macos_with<IR, RR, WF, RF, R>(
    state: &mut MacosDns,
    interface: &str,
    resolver: std::net::Ipv6Addr,
    suffixes: &[String],
    mut ops: MacosResolverOps<IR, RR, WF, RF, R>,
) -> io::Result<()>
where
    IR: FnMut(&str, std::net::Ipv6Addr, Option<&str>) -> io::Result<()>,
    RR: FnMut(&str, std::net::Ipv6Addr) -> io::Result<()>,
    WF: FnMut(std::net::Ipv6Addr, &[String]) -> io::Result<()>,
    RF: FnMut(bool) -> io::Result<()>,
    R: FnMut() -> io::Result<()>,
{
    let cleanup = retry_macos_routes(&mut state.pending_routes, &mut ops.remove_route);
    let previous = state.installed.as_ref();
    let same_address = previous.is_some_and(|old| old.address == resolver);
    let same_route = same_address && previous.is_some_and(|old| old.interface == interface);
    if !state.dirty && same_route && previous.is_some_and(|old| old.suffixes == suffixes) {
        if let Err(error) = cleanup {
            tracing::warn!("macOS mesh DNS old route cleanup will be retried: {error}");
        }
        return Ok(());
    }
    // A failed removal on this address must not later delete its replacement.
    if state
        .pending_routes
        .iter()
        .any(|(_, address)| *address == resolver)
    {
        return cleanup;
    }
    let previous_interface = previous
        .filter(|_| same_address)
        .map(|old| old.interface.as_str());
    let applied = (ops.install_route)(interface, resolver, previous_interface)
        .and_then(|()| (ops.write_files)(resolver, suffixes))
        .and_then(|()| (ops.refresh_resolver)());
    if let Err(error) = applied {
        let restore_route = if let Some(old) = previous.filter(|_| same_address) {
            let restored = (ops.install_route)(&old.interface, old.address, Some(interface));
            if restored.is_err() {
                state.pending_routes.push((interface.to_owned(), resolver));
            }
            restored
        } else {
            let result = (ops.remove_route)(interface, resolver);
            if result.is_err() {
                state.pending_routes.push((interface.to_owned(), resolver));
            }
            let previous_route = previous.map_or(Ok(()), |old| {
                (ops.install_route)(&old.interface, old.address, Some(&old.interface))
            });
            result.and(previous_route)
        };
        let restore_files = if let Some(old) = previous {
            (ops.write_files)(old.address, &old.suffixes).and_then(|()| (ops.refresh_resolver)())
        } else {
            (ops.remove_files)(false)
        };
        state.dirty = restore_route.is_err() || restore_files.is_err();
        return Err(error);
    }
    if let Some(old) = state
        .installed
        .replace(MacosInstall {
            interface: interface.to_owned(),
            address: resolver,
            suffixes: suffixes.to_vec(),
        })
        .filter(|_| !same_address)
        && let Err(error) = (ops.remove_route)(&old.interface, old.address)
    {
        state.pending_routes.push((old.interface, old.address));
        // The new install is already active. Retain the old route for
        // cleanup without making the tunnel keep serving the retired snapshot.
        tracing::warn!("macOS mesh DNS old route cleanup will be retried: {error}");
    }
    state.dirty = false;
    Ok(())
}

/// Removes files and all owned routes, keeping failed cleanup work for retry.
#[cfg(any(target_os = "macos", test))]
fn remove_macos_with(
    state: &mut MacosDns,
    mut remove_files: impl FnMut(bool) -> io::Result<()>,
    remove_route: impl FnMut(&str, std::net::Ipv6Addr) -> io::Result<()>,
) -> io::Result<()> {
    let previous = state.installed.take();
    let files_result = remove_files(previous.is_some() || state.dirty);
    state.dirty = files_result.is_err();
    if let Some(old) = previous {
        state.pending_routes.push((old.interface, old.address));
    }
    let route_result = retry_macos_routes(&mut state.pending_routes, remove_route);
    files_result.and(route_result)
}

/// Mesh DNS status shared with the node engine.
pub(crate) use infraternal_mesh_node::dns_state::DnsState;

/// Name of the environment switch that also makes the mesh suffix a search domain.
///
/// Off by default: a search domain changes how every bare name on the host resolves, which a
/// routing-only suffix never does. Set it to `1` (or `true`, `yes`, `on`) to opt in.
const SEARCH_ENVIRONMENT: &str = "INFRATERNAL_MESH_DNS_SEARCH";

/// Reads the opt-in for a search domain from the environment.
fn search_domain_requested() -> bool {
    std::env::var(SEARCH_ENVIRONMENT).is_ok_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

impl DnsIntegration {
    /// Reports the host resolver state for `mesh status`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn state(&self) -> DnsState {
        let search = search_domain_requested();
        let unavailable = |error: &String| DnsState {
            mode: "unavailable",
            detail: error.clone(),
            suffixes: Vec::new(),
            search,
        };
        #[cfg(target_os = "linux")]
        if let Some(install) = &self.linux {
            let (mode, detail) = match install.mode {
                LinuxMode::Resolved => (
                    "resolved",
                    format!(
                        "systemd-resolved routes {} to {}:{} on {} (link {})",
                        install.suffixes.join(", "),
                        install.address,
                        crate::dns::DNS_PORT,
                        install.interface,
                        install.ifindex.unwrap_or_default()
                    ),
                ),
                LinuxMode::NetworkManager => (
                    "networkmanager",
                    format!(
                        "NetworkManager's dnsmasq forwards {} to {}:{}",
                        install.suffixes.join(", "),
                        Ipv4Addr::LOCALHOST,
                        crate::dns::DNS_PORT
                    ),
                ),
                LinuxMode::Hosts => (
                    "hosts",
                    format!(
                        "exact names for {} are listed in {HOSTS_PATH}. The host resolver keeps its DNS routing",
                        install.suffixes.join(", ")
                    ),
                ),
            };
            return DnsState {
                mode,
                detail,
                suffixes: install.suffixes.clone(),
                search: install.search,
            };
        }
        #[cfg(target_os = "macos")]
        if let Some(install) = &self.macos.installed {
            return DnsState {
                mode: "resolver-files",
                detail: format!(
                    "/etc/resolver files send {} to [{}]:{}",
                    install.suffixes.join(", "),
                    install.address,
                    crate::tunnel_dns::PORT
                ),
                suffixes: install.suffixes.clone(),
                search,
            };
        }
        if let Some(error) = &self.last_error {
            return unavailable(error);
        }
        if self.unprivileged {
            return DnsState {
                mode: "unprivileged",
                detail: "this process is not root, so it serves mesh names to peers but leaves \
                         the host resolver alone"
                    .to_owned(),
                suffixes: Vec::new(),
                search,
            };
        }
        DnsState {
            mode: "off",
            detail: "mesh DNS is not installed in the host resolver".to_owned(),
            suffixes: Vec::new(),
            search,
        }
    }

    /// Applies the current accepted DNS snapshot to this host's resolver.
    ///
    /// A userspace process without root authority keeps the DNS listener for
    /// mesh peers and leaves system resolver files untouched.
    /// # Errors
    /// Returns resolver discovery or setup failures, malformed DNS data, or failed owned-file updates.
    #[cfg(target_os = "linux")]
    pub(crate) fn configure(
        &mut self,
        interface: &str,
        records: &Records,
        effective_uid: u32,
        strict: bool,
    ) -> io::Result<()> {
        let protected = protected_server_hosts();
        let result = self
            .configure_inner(interface, records, effective_uid, &protected)
            .and_then(|()| {
                if strict {
                    self.verify_hosts_for_lookup(effective_uid)
                } else {
                    Ok(())
                }
            });
        self.last_error = result.as_ref().err().map(ToString::to_string);
        result
    }

    /// Verifies the real hosts file before native relay lookup, repairing a restored old block.
    #[cfg(target_os = "linux")]
    fn verify_hosts_for_lookup(&self, effective_uid: u32) -> io::Result<()> {
        let path = Path::new(HOSTS_PATH);
        if effective_uid == 0 {
            return self.forwarder.refresh_hosts();
        }
        let mut file = match open_owned_hosts_file(path, 0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut actual = String::new();
        file.read_to_string(&mut actual)?;
        if splice_hosts_block(&actual, "")? == actual {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "an owned mesh hosts block requires root to check or remove",
            ))
        }
    }

    /// Supplies the active resolver choice for the durable handoff record.
    #[cfg(target_os = "linux")]
    pub(crate) fn installed_linux_mode(&self) -> Option<LinuxMode> {
        self.linux
            .as_ref()
            .map(|install| install.mode)
            .or(self.recovering_mode)
    }

    /// Retries the last resolver's route after a process restart.
    #[cfg(target_os = "linux")]
    pub(crate) fn recover_linux_mode(&mut self, mode: Option<LinuxMode>) {
        self.recovering_mode = mode;
    }

    /// Shares the cheap listener publisher without sharing the resolver command lock.
    #[cfg(target_os = "linux")]
    pub(crate) fn forwarder(&self) -> std::sync::Arc<LinuxForwarder> {
        self.forwarder.clone()
    }

    /// Configures the host stub to use the stable loopback forwarder.
    ///
    /// A node outside the host network namespace has no host route to switch.
    #[cfg(target_os = "linux")]
    pub(crate) fn handoff(
        &mut self,
        records: &Records,
        withdrawals: &[crate::node_dns_reuse::Withdrawal],
        refresh_cache: bool,
    ) -> io::Result<()> {
        if self.linux.is_none() && in_host_network_namespace().is_err() {
            return Ok(());
        }
        let uid = nix::unistd::Uid::effective().as_raw();
        if uid == 0
            && self.recovering_mode == Some(LinuxMode::NetworkManager)
            && (!withdrawals.is_empty() || refresh_cache)
        {
            // The loaded route already targets loopback. Replace its stale cache once
            // the restored listener can answer, even if a suffix reload later fails.
            self.forwarder.ensure()?;
            if let Err(error) = Self::clear_resolver_cache(LinuxMode::NetworkManager) {
                tracing::debug!(%error, "mesh DNS: the old NetworkManager stub could not clear its cache");
            }
        }
        self.configure(crate::wireguard::INTERFACE, records, uid, true)?;
        self.confirm_withdrawal(withdrawals, refresh_cache)
    }

    /// Clears the native stub cache synchronously through its trusted control tool.
    #[cfg(target_os = "linux")]
    fn clear_resolver_cache(mode: LinuxMode) -> io::Result<()> {
        match mode {
            LinuxMode::NetworkManager => {
                let busctl = trusted_program(
                    "busctl",
                    &[
                        "/nix/var/nix/profiles/default/bin/busctl",
                        "/run/current-system/sw/bin/busctl",
                        "/usr/bin/busctl",
                        "/bin/busctl",
                    ],
                )?;
                run_commands(
                    &busctl,
                    &[[
                        "--system",
                        "--timeout=2s",
                        "call",
                        "org.freedesktop.NetworkManager.dnsmasq",
                        "/uk/org/thekelleys/dnsmasq",
                        "org.freedesktop.NetworkManager.dnsmasq",
                        "ClearCache",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()],
                )
            }
            LinuxMode::Resolved => {
                let resolvectl = trusted_program("resolvectl", RESOLVECTL_PATHS)?;
                run_commands(&resolvectl, &[vec!["flush-caches".to_owned()]])
            }
            LinuxMode::Hosts => Ok(()),
        }
    }

    /// Clears and checks the live host cache before it can permit another owner of an address.
    #[cfg(target_os = "linux")]
    fn confirm_withdrawal(
        &self,
        withdrawals: &[crate::node_dns_reuse::Withdrawal],
        refresh_cache: bool,
    ) -> io::Result<()> {
        if (withdrawals.is_empty() && !refresh_cache) || self.unprivileged {
            return Ok(());
        }
        let running = self.linux.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        Self::clear_resolver_cache(running.mode)?;
        let stub = match running.mode {
            LinuxMode::NetworkManager => Ipv4Addr::LOCALHOST,
            LinuxMode::Resolved => Ipv4Addr::new(127, 0, 0, 53),
            LinuxMode::Hosts => return hosts_withdrawn(withdrawals),
        };
        for old in withdrawals {
            let fqdn = old.name.trim_end_matches('.');
            let recursion = running
                .suffixes
                .iter()
                .any(|suffix| suffix_is_strict_parent_of_host(suffix, fqdn));
            if !stub_withdrawn((stub, 53).into(), old, recursion)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "host resolver still has an old mesh address",
                ));
            }
        }
        Ok(())
    }

    /// Does the work of [`Self::configure`]; the wrapper keeps the status error current.
    #[cfg(target_os = "linux")]
    fn configure_inner(
        &mut self,
        interface: &str,
        records: &Records,
        effective_uid: u32,
        protected: &[String],
    ) -> io::Result<()> {
        if effective_uid != 0 {
            self.unprivileged = true;
            return Ok(());
        }
        self.unprivileged = false;
        let suffixes = match resolve_safe_suffixes(records.suffixes(), protected) {
            Ok(suffixes) => suffixes,
            Err(error) => {
                let _ = self.remove();
                return Err(error);
            }
        };
        self.configure_linux(interface, records, &suffixes)
    }

    /// Applies the accepted DNS snapshot for macOS root mode using the in-tunnel resolver (#580).
    ///
    /// macOS routes packets to a utun's own mesh address back into the utun rather than delivering
    /// them to a local socket. Root mode therefore uses the same in-tunnel IPv6 resolver address
    /// (`fd<id>:ffff::53`, port 53) as user mode, installs a `/128` host route for it on `interface`,
    /// and writes `/etc/resolver` files only for safe suffixes. Exact protected names
    /// forward through the tunnel. Strict parents of the coordinator are refused.
    /// # Errors
    /// Reports unsafe resolver paths, refused suffix sets, route setup failures, or failed writes.
    #[cfg(target_os = "macos")]
    pub(crate) fn configure_macos_tunnel(
        &mut self,
        interface: &str,
        resolver: std::net::Ipv6Addr,
        records: &Records,
        effective_uid: u32,
    ) -> io::Result<()> {
        let protected = protected_server_hosts();
        let result = self.configure_macos_tunnel_inner(
            interface,
            resolver,
            records,
            effective_uid,
            &protected,
        );
        self.last_error = result.as_ref().err().map(ToString::to_string);
        result
    }

    /// Does the work of [`Self::configure_macos_tunnel`]; the wrapper keeps the status error current.
    #[cfg(target_os = "macos")]
    fn configure_macos_tunnel_inner(
        &mut self,
        interface: &str,
        resolver: std::net::Ipv6Addr,
        records: &Records,
        effective_uid: u32,
        protected: &[String],
    ) -> io::Result<()> {
        if !macos_resolver_write_allowed(effective_uid) {
            self.unprivileged = true;
            return Ok(());
        }
        self.unprivileged = false;
        let suffixes = match resolve_safe_suffixes(records.suffixes(), protected) {
            Ok(suffixes) => suffixes,
            Err(error) => {
                let _ = self.remove();
                return Err(error);
            }
        };
        self.configure_macos(interface, resolver, &suffixes)
    }

    /// Removes the routes and files owned by this integration.
    /// # Errors
    /// Reports failed removal of a per-link route or managed resolver file.
    pub(crate) fn remove(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.recovering_mode = None;
            if let Some(install) = self.linux.as_mut() {
                install.valid = false;
                if install.mode == LinuxMode::Hosts {
                    self.forwarder.set_hosts(None)?;
                } else {
                    remove_linux_install(install)?;
                }
                self.linux = None;
            }
            self.forwarder.remove();
            // The stale cleanups edit host-wide files that a node in another network namespace
            // (a test fixture, a container sharing /etc) never wrote, so they run only from the
            // host's own namespace (#584).
            if in_host_network_namespace().is_ok() {
                clear_stale_networkmanager_dns()?;
                clear_stale_hosts_block()?;
            }
        }
        #[cfg(target_os = "macos")]
        if current_process_is_root() {
            remove_macos_with(
                &mut self.macos,
                remove_macos_files,
                remove_macos_resolver_route,
            )?;
        }
        Ok(())
    }

    /// Updates the Linux host resolver for the accepted mesh suffixes.
    /// `NetworkManager` uses its DNS plugin and never reapplies the mesh interface.
    /// Only a successful install is retained, so the next snapshot retries after a failed attempt.
    #[cfg(target_os = "linux")]
    fn configure_linux(
        &mut self,
        interface: &str,
        records: &Records,
        suffixes: &[String],
    ) -> io::Result<()> {
        // Every Linux mechanism below changes host-wide state (resolved's links, NetworkManager's
        // drop-ins, /etc/hosts). A node whose thread runs in another network namespace shares
        // none of that host's links, so it must leave the host resolver alone (#584).
        in_host_network_namespace()?;
        refuse_capturing_suffixes(suffixes, &protected_server_hosts())?;
        let address = records.local_address();
        let search = search_domain_requested();
        let protected = protected_dns_hosts();
        let exact_names = needs_exact_hosts(suffixes, &protected);
        if let Some(current) = self.linux.as_mut()
            && !exact_names
            && current.mode == LinuxMode::NetworkManager
            && current.valid
        {
            self.forwarder.ensure()?;
            if current.address != address
                || current.suffixes != suffixes
                || !linux_install_is_intact(current)?
            {
                let nmcli = trusted_program("nmcli", NMCLI_PATHS)?;
                // Keep the loaded rules in place until a replacement is confirmed.
                install_networkmanager_dns(&nmcli, suffixes)?;
            }
            current.address = address;
            current.suffixes = suffixes.to_vec();
            current.search = search;
            return Ok(());
        }
        // Names change with every snapshot, so the hosts block is rewritten whenever it differs.
        if let Some(current) = self.linux.as_mut()
            && current.mode == LinuxMode::Hosts
            && current.valid
            && needs_exact_hosts(&current.suffixes, &protected) == exact_names
        {
            current.hosts_block = self.forwarder.set_hosts(Some(suffixes))?;
            current.suffixes = suffixes.to_vec();
            current.address = address;
            return Ok(());
        }
        if let Some(current) = self.linux.as_mut()
            && !exact_names
            && current.interface == interface
            && current.mode == LinuxMode::Resolved
            && current.valid
            && linux_install_is_intact(current)?
        {
            if current.suffixes != suffixes || current.search != search {
                let ifindex = current.ifindex.ok_or(io::ErrorKind::NotConnected)?;
                let program = trusted_program("resolvectl", RESOLVECTL_PATHS)?;
                run_commands(
                    &program,
                    &resolved_route_commands(ifindex, suffixes, search),
                )?;
                current.suffixes = suffixes.to_vec();
                current.search = search;
            }
            current.address = address;
            return Ok(());
        }

        if let Some(current) = self.linux.as_mut() {
            // Retain the cleanup recipe on error, never its previous success shortcut.
            current.valid = false;
            if current.mode == LinuxMode::Hosts {
                self.forwarder.set_hosts(None)?;
            } else {
                remove_linux_install(current)?;
            }
            self.linux = None;
        }

        let mut failures = Vec::new();
        let resolvectl = trusted_program("resolvectl", RESOLVECTL_PATHS);
        let resolved_available = match &resolvectl {
            Ok(program) => match program_succeeds(program, &["status"]) {
                Ok(true) => true,
                Ok(false) => {
                    failures.push(format!(
                        "resolvectl at {} did not report an active resolver; looked in: {}",
                        program.display(),
                        RESOLVECTL_PATHS.join(", ")
                    ));
                    false
                }
                Err(error) => {
                    failures.push(format!(
                        "could not run resolvectl at {}: {error}; looked in: {}",
                        program.display(),
                        RESOLVECTL_PATHS.join(", ")
                    ));
                    false
                }
            },
            Err(error) => {
                failures.push(error.to_string());
                false
            }
        };
        if exact_names {
            clear_stale_networkmanager_dns()?;
            // The native resolver can combine default links and VPN routing policy. A
            // public suffix on the mesh listener would intercept that choice.
            if resolved_available && let Ok(program) = &resolvectl {
                let ifindex = resolved_link(interface)?;
                run_commands(program, &[vec!["revert".to_owned(), ifindex.to_string()]])?;
            }
            self.install_exact_hosts(interface, records, suffixes, search)?;
            self.recovering_mode = None;
            return Ok(());
        }
        let nmcli = trusted_program("nmcli", NMCLI_PATHS);
        if let Err(error) = &nmcli {
            failures.push(error.to_string());
        }
        let networkmanager = trusted_program("NetworkManager", NETWORKMANAGER_PATHS);
        let nm_dnsmasq = match &networkmanager {
            Ok(program) => match networkmanager_dnsmasq_enabled(program) {
                Ok(true) => true,
                Ok(false) => {
                    failures.push(format!(
                        "NetworkManager at {} does not use its dnsmasq plugin; looked in: {}",
                        program.display(),
                        NETWORKMANAGER_PATHS.join(", ")
                    ));
                    false
                }
                Err(error) => {
                    failures.push(error.to_string());
                    false
                }
            },
            Err(error) => {
                failures.push(error.to_string());
                false
            }
        };
        let nm_support = NetworkManagerSupport {
            dnsmasq_enabled: nm_dnsmasq,
            nmcli_available: nmcli.is_ok(),
        };
        let discovered = select_linux_mode(resolved_available, nm_support);
        let mode = match self.recovering_mode {
            Some(LinuxMode::Resolved) if !resolved_available => {
                return Err(resolver_setup_error(&failures));
            }
            Some(LinuxMode::NetworkManager) if !nm_support.usable() => {
                return Err(resolver_setup_error(&failures));
            }
            Some(mode) => Some(mode),
            None => discovered,
        };

        if matches!(mode, None | Some(LinuxMode::Hosts)) {
            if self.recovering_mode.is_none() {
                clear_stale_networkmanager_dns()?;
            }
            return self
                .install_exact_hosts(interface, records, suffixes, search)
                .inspect(|()| self.recovering_mode = None)
                .map_err(|error| {
                    failures.push(format!(
                        "could not list mesh names in {HOSTS_PATH}: {error}"
                    ));
                    resolver_setup_error(&failures)
                });
        }
        // A previous process may have left a hosts block; the chosen resolver supersedes it.
        clear_stale_hosts_block()?;

        if mode == Some(LinuxMode::Resolved)
            && let Ok(resolvectl) = &resolvectl
        {
            // systemd-resolved is running, so it owns this host's DNS. When the mesh link cannot
            // be proven to be ours and visible to it, refuse outright: falling back to
            // NetworkManager or /etc/hosts would change the host's DNS from the wrong place.
            let ifindex = resolved_link(interface)?;
            self.forwarder.ensure()?;
            let commands = resolved_route_commands(ifindex, suffixes, search);
            match run_commands(resolvectl, &commands) {
                Ok(()) => {
                    self.linux = Some(LinuxInstall {
                        valid: true,
                        interface: interface.to_owned(),
                        ifindex: Some(ifindex),
                        mode: LinuxMode::Resolved,
                        address,
                        suffixes: suffixes.to_vec(),
                        search,
                        hosts_block: String::new(),
                    });
                    self.recovering_mode = None;
                    clear_stale_networkmanager_dns()?;
                    return Ok(());
                }
                Err(error) => {
                    failures.push(format!(
                        "resolvectl at {} could not install mesh DNS: {error}; looked in: {}",
                        resolvectl.display(),
                        RESOLVECTL_PATHS.join(", ")
                    ));
                    if self.recovering_mode.is_some() {
                        return Err(resolver_setup_error(&failures));
                    }
                    if let Err(revert_error) = run_commands(
                        resolvectl,
                        &[vec!["revert".to_owned(), ifindex.to_string()]],
                    ) {
                        failures.push(format!(
                            "resolvectl at {} could not revert the partial mesh DNS update: {revert_error}",
                            resolvectl.display()
                        ));
                    }
                }
            }
        }

        let fallback_mode = select_linux_mode(false, nm_support);
        if matches!(mode, Some(LinuxMode::NetworkManager | LinuxMode::Resolved))
            && fallback_mode == Some(LinuxMode::NetworkManager)
            && let Ok(nmcli) = &nmcli
        {
            self.forwarder.ensure()?;
            match install_networkmanager_dns(nmcli, suffixes) {
                Ok(()) => {
                    self.linux = Some(LinuxInstall {
                        valid: true,
                        interface: interface.to_owned(),
                        ifindex: None,
                        mode: LinuxMode::NetworkManager,
                        address,
                        suffixes: suffixes.to_vec(),
                        search,
                        hosts_block: String::new(),
                    });
                    self.recovering_mode = None;
                    return Ok(());
                }
                Err(error) => {
                    failures.push(format!(
                        "nmcli at {} could not install mesh DNS: {error}; looked in: {}",
                        nmcli.display(),
                        NMCLI_PATHS.join(", ")
                    ));
                    if self.recovering_mode.is_none()
                        && let Err(cleanup_error) = clear_networkmanager_dns(nmcli)
                    {
                        failures.push(format!(
                            "nmcli at {} could not clean up the failed mesh DNS update: {cleanup_error}",
                            nmcli.display()
                        ));
                    }
                }
            }
        }

        Err(resolver_setup_error(&failures))
    }

    /// Adds exact mesh names while leaving the native resolver's routing policy in place.
    #[cfg(target_os = "linux")]
    fn install_exact_hosts(
        &mut self,
        interface: &str,
        records: &Records,
        suffixes: &[String],
        search: bool,
    ) -> io::Result<()> {
        let block = self.forwarder.set_hosts(Some(suffixes))?;
        self.linux = Some(LinuxInstall {
            valid: true,
            interface: interface.to_owned(),
            ifindex: None,
            mode: LinuxMode::Hosts,
            address: records.local_address(),
            suffixes: suffixes.to_vec(),
            search,
            hosts_block: block,
        });
        Ok(())
    }

    /// Routes the in-tunnel resolver address to `interface`, writes each suffix resolver file,
    /// and removes stale files with our marker (#580).
    #[cfg(target_os = "macos")]
    fn configure_macos(
        &mut self,
        interface: &str,
        resolver: std::net::Ipv6Addr,
        suffixes: &[String],
    ) -> io::Result<()> {
        configure_macos_with(
            &mut self.macos,
            interface,
            resolver,
            suffixes,
            MacosResolverOps {
                install_route: install_macos_resolver_route,
                remove_route: remove_macos_resolver_route,
                write_files: |address: std::net::Ipv6Addr, desired: &[String]| {
                    write_macos_resolver_files(address.into(), crate::tunnel_dns::PORT, desired)
                },
                remove_files: remove_macos_files,
                refresh_resolver: refresh_macos_resolver,
            },
        )
    }
}

impl Drop for DnsIntegration {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Builds `resolvectl` arguments that route only mesh names over the mesh link.
///
/// Suffixes become routing-only domains (`~internal`): queries under them go to the mesh
/// resolver and no bare name is ever completed with them. With `search` they are also plain
/// search domains, so `ssh compute01` finds `compute01.internal`.
///
/// The link is named by the index [`resolved_link`] proved, never by name: `resolvectl` would
/// look a name up in its own network namespace and then hand systemd-resolved a bare index,
/// which resolved applies to whichever of its links has that number (#584).
#[cfg(target_os = "linux")]
fn resolved_route_commands(ifindex: u32, suffixes: &[String], search: bool) -> Vec<Vec<String>> {
    let link = ifindex.to_string();
    let mut domains = vec!["domain".to_owned(), link.clone()];
    for suffix in suffixes {
        domains.push(format!("~{suffix}"));
        if search {
            domains.push(suffix.clone());
        }
    }
    vec![
        vec!["default-route".to_owned(), link.clone(), "no".to_owned()],
        resolved_dns_command(ifindex),
        domains,
    ]
}

/// Sets the DNS server for a proved mesh link while preserving its domain routing settings.
#[cfg(target_os = "linux")]
fn resolved_dns_command(ifindex: u32) -> Vec<String> {
    vec![
        "dns".to_owned(),
        ifindex.to_string(),
        format!("{}:{}", Ipv4Addr::LOCALHOST, crate::dns::DNS_PORT),
    ]
}

/// Builds the `NetworkManager` command that reloads only the DNS plugin.
#[cfg(target_os = "linux")]
fn networkmanager_route_commands() -> Vec<Vec<String>> {
    networkmanager_dns_reload_commands()
}

/// Builds the `NetworkManager` command that applies a removed dnsmasq drop-in.
#[cfg(target_os = "linux")]
fn networkmanager_clear_commands() -> Vec<Vec<String>> {
    networkmanager_dns_reload_commands()
}

/// Reloads `NetworkManager`'s DNS plugin without reapplying any network device.
#[cfg(target_os = "linux")]
fn networkmanager_dns_reload_commands() -> Vec<Vec<String>> {
    vec![vec![
        "general".to_owned(),
        "reload".to_owned(),
        "dns-full".to_owned(),
    ]]
}

/// Renders `NetworkManager` dnsmasq routes without changing the host's search list.
#[cfg(target_os = "linux")]
fn render_networkmanager_dnsmasq_config(suffixes: &[String]) -> io::Result<String> {
    // Only suffix servers belong here; NetworkManager keeps its existing search list and upstreams.
    let mut contents = format!("{NETWORKMANAGER_MESH_DNS_MARKER}\n");
    for suffix in suffixes {
        crate::policy::model::validate_dns(suffix, false)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid mesh DNS suffix"))?;
        writeln!(
            &mut contents,
            "server=/{suffix}/127.0.0.1#{}",
            crate::dns::DNS_PORT
        )
        .map_err(|_| io::Error::other("could not render mesh DNS forwarding rule"))?;
    }
    writeln!(
        &mut contents,
        "txt-record={NETWORKMANAGER_ROUTE_PROOF},{}",
        suffixes.join(",")
    )
    .map_err(io::Error::other)?;
    Ok(contents)
}

/// Writes and applies the one `NetworkManager` dnsmasq file owned by mesh DNS.
#[cfg(target_os = "linux")]
fn install_networkmanager_dns(nmcli: &Path, suffixes: &[String]) -> io::Result<()> {
    let contents = render_networkmanager_dnsmasq_config(suffixes)?;
    let directory = Path::new(NETWORKMANAGER_DNSMASQ_DIRECTORY);
    ensure_networkmanager_directory(directory, 0)?;
    let path = directory.join(NETWORKMANAGER_MESH_DNS_FILE);
    let matches =
        networkmanager_dns_file_is_managed(&path, 0)? && fs::read(&path)? == contents.as_bytes();
    if matches && networkmanager_dns_is_loaded(suffixes) {
        return Ok(());
    }
    if !matches {
        write_networkmanager_dns_file(&path, contents.as_bytes(), 0)?;
    }
    #[cfg(feature = "test-support")]
    crate::node::run_transaction_seam(&BEFORE_NM_DNS_RELOAD)?;
    run_commands(nmcli, &networkmanager_route_commands())?;
    // The reload reply can precede the new plugin accepting connections. Retry
    // only during activation, with a bound independent of coordinator replay.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    while std::time::Instant::now() < deadline {
        if networkmanager_dns_is_loaded(suffixes) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "dnsmasq did not load the mesh DNS routes",
    ))
}

/// Reads the loaded suffix list from dnsmasq itself. The question has recursion disabled.
#[cfg(target_os = "linux")]
fn networkmanager_dns_is_loaded(suffixes: &[String]) -> bool {
    use hickory_proto::rr::{Name, RData, RecordType};

    let Ok(name) = Name::from_ascii(format!("{NETWORKMANAGER_ROUTE_PROOF}.")) else {
        return false;
    };
    let Ok(reply) = query_dns_stub(
        (Ipv4Addr::LOCALHOST, 53).into(),
        StubTransport::Tcp,
        &name,
        RecordType::TXT,
        false,
    ) else {
        return false;
    };
    reply.answers.iter().any(|answer| {
        answer.name == name
            && matches!(&answer.data, RData::TXT(txt)
            if txt.txt_data.iter().map(AsRef::as_ref).eq(suffixes.iter().map(String::as_bytes)))
    })
}

/// How a probe reaches a local DNS stub. The stub may keep separate state per transport.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StubTransport {
    /// One datagram each way, as most applications ask.
    Udp,
    /// A length-prefixed stream, used after truncation and by some resolvers.
    Tcp,
}

/// Asks a local DNS stub to show its current view. Never follows referrals or redirects.
///
/// The reply must echo the question's ID and question section, so a late or stray reply to
/// another probe cannot stand in for this one. Each call uses a fresh socket and an 80 ms bound.
#[cfg(target_os = "linux")]
fn query_dns_stub(
    stub: std::net::SocketAddr,
    transport: StubTransport,
    name: &hickory_proto::rr::Name,
    kind: hickory_proto::rr::RecordType,
    recursion: bool,
) -> io::Result<hickory_proto::op::Message> {
    use hickory_proto::op::{Message, MessageType, Query};
    use std::{
        io::{Read, Write},
        net::{TcpStream, UdpSocket},
        time::Duration,
    };
    let mut query = Message::query();
    query.metadata.recursion_desired = recursion;
    query.add_query(Query::query(name.clone(), kind));
    let body = query.to_vec().map_err(io::Error::other)?;
    let timeout = Duration::from_millis(80);
    let bytes = match transport {
        StubTransport::Udp => {
            let local: std::net::SocketAddr = if stub.is_ipv4() {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let socket = UdpSocket::bind(local)?;
            // A connected socket only accepts datagrams from the stub's own address and port.
            socket.connect(stub)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.send(&body)?;
            let mut buffer = [0; 4096];
            let length = socket.recv(&mut buffer)?;
            buffer[..length].to_vec()
        }
        StubTransport::Tcp => {
            let size = u16::try_from(body.len())
                .map_err(io::Error::other)?
                .to_be_bytes();
            let mut socket = TcpStream::connect_timeout(&stub, timeout)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.set_write_timeout(Some(timeout))?;
            socket.write_all(&size)?;
            socket.write_all(&body)?;
            let mut size = [0; 2];
            socket.read_exact(&mut size)?;
            let mut bytes = vec![0; usize::from(u16::from_be_bytes(size))];
            socket.read_exact(&mut bytes)?;
            bytes
        }
    };
    let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
    if reply.id != query.id
        || reply.metadata.message_type != MessageType::Response
        || reply.queries != query.queries
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(reply)
}

/// Confirms both address families through the live stub, without forwarding retired suffixes.
///
/// Every family is asked over UDP and over TCP (#761, J1743b). A stub can answer the two
/// transports from different state, for example while one listener still serves an old cache,
/// and most applications ask over UDP only. Reuse waits until both transports stop returning an
/// old address. A truncated UDP reply is judged by the answers it carries: a client that gets it
/// asks again over TCP, which this check also covers. Any probe error ends the check with that
/// error, so the caller's existing retry path tries again later; nothing here waits or polls.
#[cfg(target_os = "linux")]
fn stub_withdrawn(
    stub: std::net::SocketAddr,
    old: &crate::node_dns_reuse::Withdrawal,
    recursion: bool,
) -> io::Result<bool> {
    use hickory_proto::{
        op::ResponseCode,
        rr::{Name, RData, RecordType},
    };
    let name = Name::from_ascii(&old.name).map_err(io::Error::other)?;
    for transport in [StubTransport::Udp, StubTransport::Tcp] {
        for kind in [RecordType::A, RecordType::AAAA] {
            let reply = query_dns_stub(stub, transport, &name, kind, recursion)?;
            if !(matches!(
                reply.metadata.response_code,
                ResponseCode::NXDomain | ResponseCode::NoError
            ) || !recursion && reply.metadata.response_code == ResponseCode::Refused)
                || reply.answers.iter().any(|answer| {
                    let ip = match &answer.data {
                        RData::A(a) => a.0.into(),
                        RData::AAAA(a) => a.0.into(),
                        _ => return false,
                    };
                    old.addresses.contains(&ip)
                })
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Checks the native hosts data after the backend worker publishes it.
#[cfg(target_os = "linux")]
fn hosts_withdrawn(withdrawals: &[crate::node_dns_reuse::Withdrawal]) -> io::Result<()> {
    let mut data = String::new();
    open_owned_hosts_file(Path::new(HOSTS_PATH), 0)?.read_to_string(&mut data)?;
    for line in data.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(address) = fields.next().and_then(|ip| ip.parse().ok()) else {
            continue;
        };
        for host in fields {
            if withdrawals.iter().any(|entry| {
                entry.addresses.contains(&address)
                    && entry
                        .name
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(host.trim_end_matches('.'))
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "hosts still lists an old mesh address",
                ));
            }
        }
    }
    Ok(())
}

/// Creates the dnsmasq drop-in directory only beneath an already safe parent.
#[cfg(target_os = "linux")]
fn ensure_networkmanager_directory(path: &Path, owner_uid: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_networkmanager_directory(path, owner_uid),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            validate_networkmanager_directory(parent, owner_uid)?;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o755).create(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            validate_networkmanager_directory(path, owner_uid)
        }
        Err(error) => Err(error),
    }
}

/// Verifies a real directory is owned by the service account and cannot be changed by others.
#[cfg(target_os = "linux")]
fn validate_networkmanager_directory(path: &Path, owner_uid: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() && metadata.uid() == owner_uid && metadata.mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "NetworkManager dnsmasq directory is not a safe owned directory",
        ))
    }
}

/// Replaces the owned dnsmasq file atomically, refusing an unmarked file at that path.
#[cfg(target_os = "linux")]
fn write_networkmanager_dns_file(path: &Path, contents: &[u8], owner_uid: u32) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    validate_networkmanager_directory(parent, owner_uid)?;
    let already_managed = networkmanager_dns_file_is_managed(path, owner_uid)?;
    let mode = if already_managed {
        fs::symlink_metadata(path)?.mode() & 0o777
    } else {
        0o644
    };
    atomic_write(path, contents, mode, parent)
}

/// Removes only a regular, owned dnsmasq file carrying this module's marker.
#[cfg(target_os = "linux")]
fn remove_networkmanager_dns_file(path: &Path, owner_uid: u32) -> io::Result<bool> {
    if !networkmanager_dns_file_is_managed(path, owner_uid)? {
        return Ok(false);
    }
    fs::remove_file(path)?;
    Ok(true)
}

/// Recognizes a mesh DNS file by its owner, safe permissions and first-line marker.
#[cfg(target_os = "linux")]
fn networkmanager_dns_file_is_managed(path: &Path, owner_uid: u32) -> io::Result<bool> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    match fs::symlink_metadata(parent) {
        Ok(_) => validate_networkmanager_directory(parent, owner_uid)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "NetworkManager dnsmasq file is not a safe owned regular file",
        ));
    }
    if fs::read_to_string(path)?.lines().next() == Some(NETWORKMANAGER_MESH_DNS_MARKER) {
        Ok(true)
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "NetworkManager dnsmasq file is not owned by the infraternal agent",
        ))
    }
}

/// Removes the owned `NetworkManager` file and reloads only its DNS plugin.
/// # Errors
/// Refuses an unsafe or unmarked file and reports a failed DNS-only reload.
#[cfg(target_os = "linux")]
fn clear_networkmanager_dns(nmcli: &Path) -> io::Result<()> {
    let path = Path::new(NETWORKMANAGER_DNSMASQ_DIRECTORY).join(NETWORKMANAGER_MESH_DNS_FILE);
    if networkmanager_dns_file_is_managed(&path, 0)? {
        // Leave an empty, marked file until NetworkManager confirms the DNS-only reload. If the
        // command fails or the process stops, the next cleanup can safely retry the reload.
        let empty = format!("{NETWORKMANAGER_MESH_DNS_MARKER}\n");
        write_networkmanager_dns_file(&path, empty.as_bytes(), 0)?;
        run_commands(nmcli, &networkmanager_clear_commands())?;
        let _ = remove_networkmanager_dns_file(&path, 0)?;
        Ok(())
    } else {
        run_commands(nmcli, &networkmanager_clear_commands())
    }
}

/// Remove a previous process's marked drop-in even when this process has no in-memory install.
/// # Errors
/// Refuses an unsafe or unmarked file, an unavailable trusted `nmcli`, or a failed DNS-only reload.
#[cfg(target_os = "linux")]
fn clear_stale_networkmanager_dns() -> io::Result<()> {
    let path = Path::new(NETWORKMANAGER_DNSMASQ_DIRECTORY).join(NETWORKMANAGER_MESH_DNS_FILE);
    if !networkmanager_dns_file_is_managed(&path, 0)? {
        return Ok(());
    }
    let nmcli = trusted_program("nmcli", NMCLI_PATHS)?;
    clear_networkmanager_dns(&nmcli)
}

/// Renders one macOS resolver file for a suffix.
///
/// `nameserver` is the mesh address in root mode. In user mode (J1157) the one-shot root helper writes
/// the deployment's resolver address (`fd<id>:ffff::53`, port 53), which the agent answers from
/// the packets it reads from its tunnel. The `search` line is only written when the owner opted in: it makes the suffix a
/// search domain for every bare name, while the file name alone already routes the suffix.
#[cfg(any(target_os = "macos", test))]
fn render_macos_resolver(
    nameserver: std::net::IpAddr,
    port: u16,
    suffix: &str,
    search: bool,
) -> String {
    use std::fmt::Write as _;
    // The OS sends every name in the suffix here, including private mesh names.
    // Only the infraternal agent can determine which specific questions may leave the tunnel.
    let mut rendered = format!("{MACOS_MARKER}\nnameserver {nameserver}\nport {port}\n");
    if search {
        let _ = writeln!(rendered, "search {suffix}");
    }
    rendered
}

/// Reports whether a process may write system resolver files on macOS.
#[cfg(target_os = "macos")]
fn macos_resolver_write_allowed(effective_uid: u32) -> bool {
    effective_uid == 0
}

/// The system hosts file that the last-resort mode edits.
#[cfg(target_os = "linux")]
const HOSTS_PATH: &str = "/etc/hosts";
/// First line of the block this module owns inside the hosts file.
#[cfg(target_os = "linux")]
const HOSTS_BEGIN: &str =
    "# BEGIN infraternal mesh names (managed by the infraternal agent; do not edit)";
/// Last line of the block this module owns inside the hosts file.
#[cfg(target_os = "linux")]
const HOSTS_END: &str = "# END infraternal mesh names";
/// Fixed `restorecon` locations; the label step is best effort and only runs from these.
#[cfg(target_os = "linux")]
const RESTORECON_PATHS: &[&str] = &[
    "/usr/sbin/restorecon",
    "/usr/bin/restorecon",
    "/sbin/restorecon",
];

/// Renders the managed hosts block: one line per address family and name, with every suffix.
///
/// Empty when there are no names, in which case the block is removed instead of written.
#[cfg(target_os = "linux")]
fn render_hosts_block(records: &Records, suffixes: &[String]) -> String {
    let protected = protected_dns_hosts();
    let mut lines = String::new();
    for (label, ipv4, ipv6) in records.host_entries() {
        let names: Vec<String> = suffixes
            .iter()
            .map(|suffix| format!("{label}.{suffix}"))
            .filter(|fqdn| !protected.iter().any(|host| host.eq_ignore_ascii_case(fqdn)))
            .collect();
        if names.is_empty() {
            continue;
        }
        let joined = names.join(" ");
        let _ = writeln!(lines, "{ipv4}\t{joined}");
        if let Some(ipv6) = ipv6 {
            let _ = writeln!(lines, "{ipv6}\t{joined}");
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{HOSTS_BEGIN}\n{lines}{HOSTS_END}\n")
    }
}

/// Returns `existing` with the managed block replaced by `block` (or removed when empty).
///
/// Everything outside the markers is preserved byte for byte. A begin marker without its end
/// (or a second block) means someone edited the file by hand, so the function refuses rather
/// than guess which lines are ours.
/// # Errors
/// `InvalidData` when the markers are unbalanced or repeated.
#[cfg(target_os = "linux")]
fn splice_hosts_block(existing: &str, block: &str) -> io::Result<String> {
    let mut kept = String::with_capacity(existing.len() + block.len());
    let mut inside = false;
    let mut blocks = 0;
    for line in existing.split_inclusive('\n') {
        let text = line.trim_end_matches('\n');
        if !inside && text == HOSTS_BEGIN {
            inside = true;
            blocks += 1;
        } else if inside && text == HOSTS_END {
            inside = false;
        } else if !inside {
            kept.push_str(line);
        }
    }
    if inside || blocks > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the infraternal block in the hosts file is damaged; remove its marker lines by hand",
        ));
    }
    if !block.is_empty() {
        if !kept.is_empty() && !kept.ends_with('\n') {
            kept.push('\n');
        }
        kept.push_str(block);
    }
    Ok(kept)
}

/// Installs (or, for an empty `block`, removes) the managed block in a hosts file.
///
/// Refuses a symlink, a non-regular file or one another user can write; replaces the file
/// atomically with the same mode, so a reader never sees half a file. Writes nothing when the
/// result equals the current contents.
/// # Errors
/// Unsafe file, damaged markers, or a failed write (for example a bind-mounted hosts file).
#[cfg(target_os = "linux")]
fn write_hosts_block(path: &Path, block: &str, owner_uid: u32) -> io::Result<()> {
    let mut file = match open_owned_hosts_file(path, owner_uid) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound && block.is_empty() => {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mode = file.metadata()?.mode() & 0o777;
    let mut existing = String::new();
    file.read_to_string(&mut existing)?;
    let updated = splice_hosts_block(&existing, block)?;
    if updated == existing {
        return Ok(());
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    atomic_write(path, updated.as_bytes(), mode, parent)?;
    // A new inode starts with the directory's default SELinux type; put the file's own back.
    if let Ok(restorecon) = trusted_program("restorecon", RESTORECON_PATHS) {
        let _ = run_commands(&restorecon, &[vec![path.display().to_string()]]);
    }
    Ok(())
}

/// Opens a regular hosts file without following links and checks the inode that will be read.
#[cfg(target_os = "linux")]
fn open_owned_hosts_file(path: &Path, owner_uid: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the hosts file is not a safe, owned regular file",
        ));
    }
    Ok(file)
}

/// Removes a managed hosts block left by an earlier process or a different resolver mode.
/// # Errors
/// Reports an unsafe hosts file or damaged markers; an absent block is success.
#[cfg(target_os = "linux")]
fn clear_stale_hosts_block() -> io::Result<()> {
    let path = Path::new(HOSTS_PATH);
    match fs::read_to_string(path) {
        Ok(contents) if contents.contains(HOSTS_BEGIN) => write_hosts_block(path, "", 0),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// The command name (`/proc/<pid>/comm`, cut to 15 bytes by the kernel) of systemd-resolved.
#[cfg(target_os = "linux")]
const RESOLVED_COMM: &str = "systemd-resolve";

/// Identifies one network namespace by the device and inode of its `nsfs` file.
#[cfg(target_os = "linux")]
fn network_namespace_of(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The network namespace of the calling thread.
///
/// `thread-self`, not `self`: a node may run on a thread that entered its own namespace while the
/// process's main thread stays elsewhere, and every resolver command is spawned from this thread.
#[cfg(target_os = "linux")]
fn own_network_namespace() -> io::Result<(u64, u64)> {
    network_namespace_of(Path::new("/proc/thread-self/ns/net"))
}

/// Explains a refused host-resolver change in words a person can act on.
#[cfg(target_os = "linux")]
fn foreign_namespace_error(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("mesh DNS left the host resolver alone: {detail}"),
    )
}

/// Succeeds only when the calling thread shares the network namespace of PID 1, the host's.
///
/// Host resolver state (systemd-resolved's links, `NetworkManager`'s drop-ins, `/etc/hosts`)
/// belongs to the init namespace. A node inside `unshare -n` or `ip netns exec` must not edit it:
/// its links are not the host's links (#584). An unreadable PID 1 namespace counts as foreign.
/// # Errors
/// Reports a foreign or unreadable namespace.
#[cfg(target_os = "linux")]
fn in_host_network_namespace() -> io::Result<()> {
    let own = own_network_namespace().map_err(|error| {
        foreign_namespace_error(&format!(
            "cannot read this thread's network namespace: {error}"
        ))
    })?;
    match network_namespace_of(Path::new("/proc/1/ns/net")) {
        Ok(host) if host == own => Ok(()),
        Ok(_) => Err(foreign_namespace_error(
            "this node runs in a network namespace other than the host's",
        )),
        Err(error) => Err(foreign_namespace_error(&format!(
            "cannot read the host's network namespace: {error}"
        ))),
    }
}

/// Succeeds when a visible systemd-resolved process shares the calling thread's network namespace.
///
/// `resolvectl` reaches resolved over the system D-Bus, which a mount namespace may still expose
/// from another network namespace. resolved then reads every link index we send as one of its
/// own links. Only a resolved that sees our namespace may be told about our link.
/// # Errors
/// Reports when no resolved process is visible, or none shares this namespace.
#[cfg(target_os = "linux")]
fn resolved_shares_network_namespace() -> io::Result<()> {
    let own = own_network_namespace().map_err(|error| {
        foreign_namespace_error(&format!(
            "cannot read this thread's network namespace: {error}"
        ))
    })?;
    let mut seen = false;
    for entry in fs::read_dir("/proc")? {
        let name = entry?.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|pid| pid.bytes().all(|byte| byte.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        if comm.trim_end() != RESOLVED_COMM {
            continue;
        }
        seen = true;
        if network_namespace_of(Path::new(&format!("/proc/{pid}/ns/net")))
            .is_ok_and(|namespace| namespace == own)
        {
            return Ok(());
        }
    }
    Err(foreign_namespace_error(if seen {
        "systemd-resolved runs in another network namespace, so it cannot see the mesh link"
    } else {
        "no systemd-resolved process is visible from here, so its network namespace is unknown"
    }))
}

/// Proves that `interface` is the mesh link this infraternal agent created, and returns its index.
///
/// The link must carry the mesh name, a kernel `WireGuard` or TUN kind and the infraternal agent's
/// marker, all read in one netlink reply in the calling thread's namespace.
/// # Errors
/// Refuses another name, a missing link, or a link with the mesh name that we did not create.
#[cfg(target_os = "linux")]
fn owned_mesh_link(interface: &str) -> io::Result<u32> {
    if interface != crate::wireguard::INTERFACE {
        return Err(foreign_namespace_error(&format!(
            "{interface} is not the mesh link {}",
            crate::wireguard::INTERFACE
        )));
    }
    match crate::wireguard::Device::active_link() {
        Ok(Some(link)) => Ok(link.ifindex),
        Ok(None) => Err(foreign_namespace_error(&format!(
            "the mesh link {interface} does not exist in this network namespace"
        ))),
        Err(error) => Err(foreign_namespace_error(&format!(
            "{interface} is not a mesh link this infraternal agent created ({error})"
        ))),
    }
}

/// Returns the index systemd-resolved may be told about for the mesh link, after every proof.
///
/// The host namespace, resolved's namespace and the link's ownership are all checked, so the
/// index means the same link to resolved as it does to us (#584).
/// # Errors
/// Reports the first proof that failed; the caller then leaves resolved untouched.
#[cfg(target_os = "linux")]
fn resolved_link(interface: &str) -> io::Result<u32> {
    in_host_network_namespace()?;
    resolved_shares_network_namespace()?;
    owned_mesh_link(interface)
}

/// Public zones need exact entries on Linux so the native resolver keeps its policy.
/// A private zone also needs exact entries if it would capture a protected link name.
#[cfg(target_os = "linux")]
fn needs_exact_hosts(suffixes: &[String], protected: &[String]) -> bool {
    suffixes.iter().any(|suffix| {
        !infraternal_mesh_node::upstream_dns::is_private_suffix(suffix)
            || protected.iter().any(|host| {
                host.eq_ignore_ascii_case(suffix) || suffix_is_strict_parent_of_host(suffix, host)
            })
    })
}

/// Chooses a split-DNS mechanism without ever replacing the host's default resolver.
#[cfg(target_os = "linux")]
fn select_linux_mode(
    resolved_available: bool,
    networkmanager: NetworkManagerSupport,
) -> Option<LinuxMode> {
    if resolved_available {
        Some(LinuxMode::Resolved)
    } else if networkmanager.usable() {
        Some(LinuxMode::NetworkManager)
    } else {
        None
    }
}

/// Explains why neither fixed, trusted Linux split-DNS mechanism could be installed.
#[cfg(target_os = "linux")]
fn resolver_setup_error(failures: &[String]) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "mesh DNS setup failed because no supported split-DNS resolver could be installed: {}. \
             Install systemd-resolved (resolvectl) or set NetworkManager's dns=dnsmasq, or make \
             /etc/hosts a regular root-owned file so mesh names can be listed there",
            failures.join("; ")
        ),
    )
}

/// Checks the durable forwarding file before reusing a successful Linux installation.
/// systemd-resolved has no forwarding file; its existing per-link cache behaviour is unchanged.
#[cfg(target_os = "linux")]
fn linux_install_is_intact(install: &LinuxInstall) -> io::Result<bool> {
    if install.mode == LinuxMode::Resolved {
        // A recreated mesh link has a new index that resolved knows nothing about yet. Only the
        // cheap link proof runs here; resolved's namespace was checked when it was installed.
        return Ok(owned_mesh_link(&install.interface).ok() == install.ifindex);
    }
    if install.mode == LinuxMode::Hosts {
        return Ok(
            fs::read_to_string(HOSTS_PATH)?.contains(HOSTS_BEGIN) != install.hosts_block.is_empty()
        );
    }
    let path = Path::new(NETWORKMANAGER_DNSMASQ_DIRECTORY).join(NETWORKMANAGER_MESH_DNS_FILE);
    if !networkmanager_dns_file_is_managed(&path, 0)? {
        return Ok(false);
    }
    Ok(fs::read_to_string(path)? == render_networkmanager_dnsmasq_config(&install.suffixes)?)
}

/// Removes the resolver mechanism recorded for one Linux node.
#[cfg(target_os = "linux")]
fn remove_linux_install(install: &LinuxInstall) -> io::Result<()> {
    match install.mode {
        LinuxMode::Resolved => {
            // Revert only the index we configured, and only while it still holds our link. A
            // vanished link needs nothing (resolved forgets a link's settings when it goes), and
            // any other link at that index is not ours to reset (#584).
            let Some(ifindex) = install.ifindex else {
                return Ok(());
            };
            if resolved_link(&install.interface).ok() != Some(ifindex) {
                return Ok(());
            }
            let resolvectl = trusted_program("resolvectl", RESOLVECTL_PATHS)?;
            run_commands(
                &resolvectl,
                &[vec!["revert".to_owned(), ifindex.to_string()]],
            )?;
        }
        LinuxMode::NetworkManager => {
            let nmcli = trusted_program("nmcli", NMCLI_PATHS)?;
            clear_networkmanager_dns(&nmcli)?;
        }
        LinuxMode::Hosts => write_hosts_block(Path::new(HOSTS_PATH), "", 0)?,
    }
    Ok(())
}

/// Detects whether `NetworkManager` already routes split DNS through dnsmasq.
/// # Errors
/// Reports failures to run the fixed daemon binary and includes its candidate paths.
#[cfg(target_os = "linux")]
fn networkmanager_dnsmasq_enabled(program: &Path) -> io::Result<bool> {
    let output = Command::new(program)
        .arg("--print-config")
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "could not inspect NetworkManager at {}; looked in: {}: {error}",
                    program.display(),
                    NETWORKMANAGER_PATHS.join(", ")
                ),
            )
        })?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "NetworkManager at {} failed --print-config; looked in: {}",
            program.display(),
            NETWORKMANAGER_PATHS.join(", ")
        )));
    }
    Ok(config_uses_dnsmasq(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Reads `NetworkManager`'s main DNS plugin setting without accepting other plugins.
#[cfg(target_os = "linux")]
fn config_uses_dnsmasq(configuration: &str) -> bool {
    let mut in_main = false;
    let mut dns_plugin = None;
    for line in configuration.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main = line.eq_ignore_ascii_case("[main]");
        } else if in_main
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("dns")
        {
            dns_plugin = Some(value.trim());
        }
    }
    dns_plugin == Some("dnsmasq")
}

/// Runs one fixed resolver probe and reports spawn errors to its caller.
/// # Errors
/// Returns an operating-system error if the trusted program cannot be run.
#[cfg(target_os = "linux")]
fn program_succeeds(program: &Path, arguments: &[&str]) -> io::Result<bool> {
    Command::new(program)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
}

/// Runs a fixed resolver command list with a clean environment and no shell.
#[cfg(target_os = "linux")]
fn run_commands(program: &Path, commands: &[Vec<String>]) -> io::Result<()> {
    for arguments in commands {
        let status = Command::new(program)
            .args(arguments)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::other("mesh resolver command failed"));
        }
    }
    Ok(())
}

/// Finds one fixed root-owned executable and refuses unsafe candidates instead of using `PATH`.
///
/// Both the candidate and canonical target directory chains must be protected. This accepts the
/// sticky, root-owned Nix store while refusing a writable profile or symlink parent.
/// # Errors
/// Names the missing or unsafe tool and every fixed candidate path that was checked.
#[cfg(target_os = "linux")]
fn trusted_program(tool: &str, candidates: &[&str]) -> io::Result<PathBuf> {
    let looked_in = if candidates.is_empty() {
        "(no fixed candidate paths)".to_owned()
    } else {
        candidates.join(", ")
    };
    let mut rejected = Vec::new();
    for candidate in candidates {
        let path = Path::new(candidate);
        let canonical = match fs::canonicalize(path) {
            Ok(canonical) => canonical,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                rejected.push(format!("{candidate}: {error}"));
                continue;
            }
        };
        let directories_are_protected = path
            .parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .chain(canonical.parent().into_iter().flat_map(Path::ancestors))
            .all(|directory| protected_program_directory(directory, 0));
        if regular_executable_of(&canonical, 0) && directories_are_protected {
            return Ok(canonical);
        }
        rejected.push(format!(
            "{candidate}: resolves to a replaceable or non-root-owned file"
        ));
    }
    let rejection_summary = if rejected.is_empty() {
        String::new()
    } else {
        format!("; rejected candidates: {}", rejected.join("; "))
    };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "{tool} was not found at any trusted candidate; looked in: {looked_in}{rejection_summary}"
        ),
    ))
}

/// Confirms the canonical tool is a root-owned executable that other users cannot replace.
#[cfg(target_os = "linux")]
fn regular_executable_of(path: &Path, owner_uid: u32) -> bool {
    fs::metadata(path).is_ok_and(|metadata| {
        let mode = metadata.mode();
        metadata.is_file() && metadata.uid() == owner_uid && mode & 0o022 == 0 && mode & 0o111 != 0
    })
}

/// Confirms another local user cannot replace a path component such as `/nix/store`.
/// The namespace root is accepted by path identity because it cannot be replaced as a child path.
#[cfg(target_os = "linux")]
fn protected_program_directory(path: &Path, owner_uid: u32) -> bool {
    fs::metadata(path).is_ok_and(|metadata| {
        let mode = metadata.mode();
        metadata.is_dir()
            // The mount namespace root cannot be replaced by changing a pathname. A user
            // namespace may show its host owner as an unmapped uid, so check its mode instead.
            && (metadata.uid() == owner_uid || path == Path::new("/"))
            && (mode & 0o022 == 0 || mode & 0o1000 != 0)
    })
}

/// Reports whether the current process can clean system resolver files.
#[cfg(target_os = "macos")]
fn current_process_is_root() -> bool {
    nix::unistd::Uid::effective().is_root()
}

/// Writes the resolver files a user-mode agent asked the root helper for, then refreshes
/// the system resolver (#146).
///
/// The files name the deployment's mesh resolver address and port 53, which the agent answers
/// from the packets it reads from its utun (J1027 F2): no socket is bound, so no other account
/// can answer in its place. The helper has already checked that the address is routed into the
/// caller's utun and that every suffix is a reserved private-use name; the same marker and
/// ownership rules as root mode apply, so a file infraternal did not write is never replaced.
/// # Errors
/// Reports an unsafe resolver directory, a foreign file, or a failed write or refresh.
#[cfg(target_os = "macos")]
pub(crate) fn write_user_mode_resolver(
    resolver: std::net::Ipv6Addr,
    suffixes: &[String],
) -> io::Result<()> {
    write_macos_resolver_files(resolver.into(), crate::tunnel_dns::PORT, suffixes)?;
    refresh_macos_resolver()
}

/// Reports the Mac resolver state by reading the marked files in `/etc/resolver`.
///
/// The Mac integration lives on the worker thread, so `mesh status` reads the durable result
/// instead: it stays right across restarts and never writes anything.
#[cfg(target_os = "macos")]
pub(crate) fn macos_installed_state() -> DnsState {
    let mut suffixes = Vec::new();
    let mut target = String::new();
    let mut search = false;
    if let Ok(entries) = fs::read_dir(MACOS_RESOLVER_DIRECTORY) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_managed_file(&path).unwrap_or(false) {
                continue;
            }
            let (Some(name), Ok(contents)) = (
                path.file_name().and_then(|name| name.to_str()),
                fs::read_to_string(&path),
            ) else {
                continue;
            };
            suffixes.push(name.to_owned());
            let field = |key: &str| {
                contents
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .map(|value| value.trim().to_owned())
            };
            search |= contents.lines().any(|line| line.starts_with("search "));
            if target.is_empty() {
                let server = field("nameserver ").unwrap_or_default();
                let server = if server.contains(':') {
                    format!("[{server}]")
                } else {
                    server
                };
                target = format!(
                    "{server}:{}",
                    field("port ").unwrap_or_else(|| "53".to_owned())
                );
            }
        }
    }
    suffixes.sort();
    if suffixes.is_empty() {
        return DnsState {
            mode: "off",
            detail: "no mesh resolver files in /etc/resolver (a node that is not root serves \
                     mesh names to peers only)"
                .to_owned(),
            suffixes,
            search,
        };
    }
    DnsState {
        mode: "resolver-files",
        detail: format!(
            "/etc/resolver files send {} to {target}",
            suffixes.join(", ")
        ),
        suffixes,
        search,
    }
}

/// Builds the `/sbin/route` arguments that route the in-tunnel IPv6 DNS resolver address
/// into the owned macOS utun interface (or delete that host route on cleanup) (#580).
#[cfg(any(target_os = "macos", test))]
fn macos_resolver_route_args(
    operation: &str,
    interface: &str,
    resolver: std::net::Ipv6Addr,
) -> Vec<String> {
    let mut args = vec![
        "-n".to_owned(),
        operation.to_owned(),
        "-inet6".to_owned(),
        "-host".to_owned(),
        resolver.to_string(),
        "-interface".to_owned(),
        interface.to_owned(),
    ];
    if operation != "delete" {
        args.push("-mtu".to_owned());
        args.push("1280".to_owned());
    }
    args
}

/// Reads the interface of an exact host route from macOS. A covering route is not ours.
#[cfg(any(target_os = "macos", test))]
fn macos_host_route_interface(output: &str, resolver: std::net::Ipv6Addr) -> Option<&str> {
    let field = |name| {
        output.lines().find_map(|line| {
            let (key, value) = line.trim().split_once(':')?;
            (key == name).then_some(value.trim())
        })
    };
    let destination = field("destination")?.parse::<std::net::Ipv6Addr>().ok()?;
    let flags = field("flags")?.trim_matches(['<', '>']);
    (destination == resolver && flags.split(',').any(|flag| flag == "HOST"))
        .then(|| field("interface"))
        .flatten()
}

/// Queries the exact resolver route before allowing a change or deletion.
#[cfg(target_os = "macos")]
fn macos_resolver_route_interface(resolver: std::net::Ipv6Addr) -> io::Result<Option<String>> {
    let output = Command::new("/sbin/route")
        .args(["-n", "get", "-inet6", "-host", &resolver.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        let route = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
        return Ok(macos_host_route_interface(route, resolver).map(str::to_owned));
    }
    if missing_macos_route(&output.stderr) {
        return Ok(None);
    }
    Err(io::Error::other(
        "could not read macOS mesh DNS resolver route",
    ))
}

/// The kernel can remove the route when the associated tunnel closes.
#[cfg(target_os = "macos")]
fn missing_macos_route(stderr: &[u8]) -> bool {
    let message = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    message.contains("not in table") || message.contains("not been found")
}

/// Installs the resolver route or replaces a route this integration owns.
#[cfg(target_os = "macos")]
fn install_macos_resolver_route(
    interface: &str,
    resolver: std::net::Ipv6Addr,
    previous: Option<&str>,
) -> io::Result<()> {
    let current = macos_resolver_route_interface(resolver)?;
    let operation = match current.as_deref() {
        None => "add",
        Some(current) if current == interface || Some(current) == previous => "change",
        Some(_) => return Err(io::ErrorKind::AlreadyExists.into()),
    };
    let output = Command::new("/sbin/route")
        .args(macos_resolver_route_args(operation, interface, resolver))
        .env_clear()
        .stdin(Stdio::null())
        .output()?;
    if output.status.success()
        && macos_resolver_route_interface(resolver)?.as_deref() == Some(interface)
    {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "macOS mesh DNS resolver route for {resolver} on {interface} could not be installed"
    )))
}

/// Removes the route only while it is still an exact host route on our interface.
#[cfg(target_os = "macos")]
fn remove_macos_resolver_route(interface: &str, resolver: std::net::Ipv6Addr) -> io::Result<()> {
    if macos_resolver_route_interface(resolver)?.as_deref() != Some(interface) {
        return Ok(());
    }
    let output = Command::new("/sbin/route")
        .args(macos_resolver_route_args("delete", interface, resolver))
        .env_clear()
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() || missing_macos_route(&output.stderr) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "macOS mesh DNS resolver route for {resolver} on {interface} could not be removed"
        )))
    }
}

/// Writes one resolver file per suffix for `address`:`port` and removes stale files carrying
/// our marker.
#[cfg(target_os = "macos")]
fn write_macos_resolver_files(
    address: std::net::IpAddr,
    port: u16,
    suffixes: &[String],
) -> io::Result<()> {
    ensure_macos_resolver_directory()?;
    refuse_capturing_suffixes(suffixes, &protected_server_hosts())?;
    let desired = suffixes.iter().cloned().collect::<BTreeSet<_>>();
    for suffix in &desired {
        validate_suffix(suffix)?;
        let path = Path::new(MACOS_RESOLVER_DIRECTORY).join(suffix);
        validate_managed_file_target(&path, 0)?;
    }
    for suffix in &desired {
        let path = Path::new(MACOS_RESOLVER_DIRECTORY).join(suffix);
        let contents = render_macos_resolver(address, port, suffix, search_domain_requested());
        write_managed_file(&path, contents.as_bytes())?;
    }
    remove_stale_macos_files(&desired)
}

/// Creates or verifies the root-owned directory used for Mac suffix resolvers.
#[cfg(target_os = "macos")]
fn ensure_macos_resolver_directory() -> io::Result<()> {
    let directory = Path::new(MACOS_RESOLVER_DIRECTORY);
    match fs::symlink_metadata(directory) {
        Ok(metadata)
            if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 =>
        {
            Ok(())
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "macOS resolver directory is not root-owned",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = directory.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let metadata = fs::metadata(parent)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            fs::create_dir(directory)?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Refuses to replace an unowned file at the suffix's resolver path.
#[cfg(any(target_os = "macos", test))]
fn validate_managed_file_target(path: &Path, owner: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_file()
                && metadata.uid() == owner
                && metadata.mode() & 0o022 == 0 =>
        {
            let contents = fs::read_to_string(path)?;
            if contents.lines().next() == Some(MACOS_MARKER) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "macOS resolver file is not owned by infraternal",
                ))
            }
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "macOS resolver target must be a regular file with a trusted owner and mode",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Atomically writes one file after proving it is absent or already ours.
#[cfg(target_os = "macos")]
fn write_managed_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    validate_managed_file_target(path, 0)?;
    let mode = fs::symlink_metadata(path).map_or(0o644, |metadata| metadata.mode() & 0o777);
    let staging_directory = macos_staging_directory(path)?;
    atomic_write(path, contents, mode, staging_directory)
}

/// Removes only stale resolver files that carry the infraternal marker.
#[cfg(target_os = "macos")]
fn remove_stale_macos_files(desired: &BTreeSet<String>) -> io::Result<()> {
    for entry in fs::read_dir(MACOS_RESOLVER_DIRECTORY)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if desired.contains(name) || !is_managed_file(&path)? {
            continue;
        }
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Removes every resolver file with our ownership marker during stop or uninstall.
#[cfg(target_os = "macos")]
fn remove_macos_files(force_refresh: bool) -> io::Result<()> {
    let directory = Path::new(MACOS_RESOLVER_DIRECTORY);
    match fs::symlink_metadata(directory) {
        Ok(metadata)
            if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if force_refresh {
                refresh_macos_resolver()?;
            }
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "macOS resolver directory is not root-owned",
            ));
        }
    }
    let removed = remove_managed_macos_files(directory, 0)?;
    if force_refresh || removed {
        refresh_macos_resolver()?;
    }
    Ok(())
}

/// List the resolver files this build would remove during macOS uninstall.
#[cfg(target_os = "macos")]
pub(crate) fn managed_macos_paths() -> io::Result<Vec<std::path::PathBuf>> {
    let directory = Path::new(MACOS_RESOLVER_DIRECTORY);
    match fs::symlink_metadata(directory) {
        Ok(metadata)
            if metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
    }
    let entries = fs::read_dir(directory)?;
    let mut managed = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if is_managed_file(&path)? {
            managed.push(path);
        }
    }
    managed.sort_unstable();
    Ok(managed)
}

/// Identifies a regular root-owned resolver file as ours by its first line.
#[cfg(target_os = "macos")]
fn is_managed_file(path: &Path) -> io::Result<bool> {
    is_managed_file_owned_by(path, 0)
}

/// Removes marked regular files owned by `owner_uid`, preserving other resolver entries.
#[cfg(target_os = "macos")]
fn remove_managed_macos_files(directory: &Path, owner_uid: u32) -> io::Result<bool> {
    let mut removed = false;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if is_managed_file_owned_by(&path, owner_uid)? {
            fs::remove_file(path)?;
            removed = true;
        }
    }
    Ok(removed)
}

/// Identifies a regular resolver file with our marker and the expected owner.
#[cfg(target_os = "macos")]
fn is_managed_file_owned_by(path: &Path, owner_uid: u32) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file() || metadata.uid() != owner_uid {
        return Ok(false);
    }
    Ok(fs::read_to_string(path)?.lines().next() == Some(MACOS_MARKER))
}

/// Rejects suffixes that cannot safely become resolver filenames.
#[cfg(target_os = "macos")]
fn validate_suffix(suffix: &str) -> io::Result<()> {
    crate::policy::model::validate_dns(suffix, false)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid mesh DNS suffix"))
}

/// Refreshes macOS's cached resolver configuration after installing or removing routes.
///
/// Atomic file renames are not enough for a newly created `/etc/resolver` entry;
/// a resolver refresh makes the final suffix filename visible to system lookups.
#[cfg(target_os = "macos")]
fn refresh_macos_resolver() -> io::Result<()> {
    let status = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("macOS DNS resolver refresh failed"))
    }
}

/// Chooses a staging directory that macOS does not scan as a resolver directory.
///
/// Every file inside `/etc/resolver` is interpreted as a live route, including
/// hidden temporary files, so resolver updates stage in `/etc` before rename.
#[cfg(target_os = "macos")]
fn macos_staging_directory(path: &Path) -> io::Result<&Path> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if parent == Path::new(MACOS_RESOLVER_DIRECTORY) {
        parent
            .parent()
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    } else {
        Ok(parent)
    }
}

/// Atomically replaces one owned resolver file while preserving its mode.
/// `staging_directory` stays outside active resolver directories when the OS scans every entry.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn atomic_write(
    path: &Path,
    contents: &[u8],
    mode: u32,
    staging_directory: &Path,
) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_string_lossy();
    let unique = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let temporary = staging_directory.join(format!(
        ".{name}.infraternal-{}-{unique}.tmp",
        std::process::id()
    ));
    // The `.tmp` suffix is ignored by dnsmasq; macOS also stages outside its active resolver directory.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        if staging_directory != parent {
            File::open(staging_directory)?.sync_all()?;
        }
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    //! Check Linux split-DNS forwarding and Mac per-suffix resolver-file contents.
    #![allow(clippy::expect_used)]

    use super::render_macos_resolver;
    #[cfg(target_os = "linux")]
    use super::{
        LinuxMode, NETWORKMANAGER_MESH_DNS_MARKER, NetworkManagerSupport,
        ensure_networkmanager_directory, networkmanager_clear_commands,
        networkmanager_route_commands, remove_networkmanager_dns_file,
        render_networkmanager_dnsmasq_config, resolved_route_commands, select_linux_mode,
        write_networkmanager_dns_file,
    };
    #[cfg(target_os = "macos")]
    use super::{MACOS_RESOLVER_DIRECTORY, macos_resolver_write_allowed, macos_staging_directory};
    use std::net::Ipv4Addr;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    /// Creates a private test directory for resolver-file operations.
    fn temporary_dns_config_directory() -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "infraternal-dns-config-{}-{}",
            std::process::id(),
            super::NEXT_TEMP_FILE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&directory).expect("create DNS config test directory");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("secure DNS config test directory");
        directory
    }

    /// The systemd-resolved route stays on the mesh interface and includes both DNS aliases.
    #[cfg(target_os = "linux")]
    #[test]
    fn resolved_route_is_per_link_and_covers_default_and_custom_suffixes() {
        let commands = resolved_route_commands(
            7,
            &["internal".to_owned(), "mesh.kayg.org".to_owned()],
            false,
        );

        // The link is the proven index, never the name `resolvectl` would look up (#584).
        assert_eq!(
            commands,
            vec![
                vec!["default-route", "7", "no"],
                vec!["dns", "7", "127.0.0.1:1053"],
                vec!["domain", "7", "~internal", "~mesh.kayg.org"],
            ]
            .into_iter()
            .map(|arguments| arguments.into_iter().map(str::to_owned).collect())
            .collect::<Vec<Vec<String>>>()
        );
    }

    /// `NetworkManager` reloads only its DNS plugin for mesh route changes.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_route_update_does_not_reapply_the_mesh_device() {
        let commands = networkmanager_route_commands();

        assert_eq!(
            commands,
            vec![vec!["general", "reload", "dns-full"]]
                .into_iter()
                .map(|arguments| arguments.into_iter().map(str::to_owned).collect())
                .collect::<Vec<Vec<String>>>()
        );
    }

    /// `NetworkManager` DNS cleanup also reloads only the DNS plugin.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_cleanup_does_not_reapply_the_mesh_device() {
        assert_eq!(
            networkmanager_clear_commands(),
            vec![vec!["general", "reload", "dns-full"]]
                .into_iter()
                .map(|arguments| arguments.into_iter().map(str::to_owned).collect())
                .collect::<Vec<Vec<String>>>()
        );
    }

    /// The dnsmasq fallback works without `NetworkManager` managing the mesh link or port 53.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_fallback_does_not_require_a_managed_link_or_system_port() {
        assert_eq!(
            select_linux_mode(
                false,
                NetworkManagerSupport {
                    dnsmasq_enabled: true,
                    nmcli_available: true,
                },
            ),
            Some(LinuxMode::NetworkManager)
        );
    }

    /// Resolved remains the preferred route even when the standard DNS port is unavailable.
    #[cfg(target_os = "linux")]
    #[test]
    fn resolved_route_does_not_need_the_system_dns_port() {
        assert_eq!(
            select_linux_mode(
                true,
                NetworkManagerSupport {
                    dnsmasq_enabled: true,
                    nmcli_available: true,
                },
            ),
            Some(LinuxMode::Resolved)
        );
    }

    /// `NetworkManager` needs dnsmasq and its trusted reload client for split forwarding.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_fallback_requires_dnsmasq_and_nmcli() {
        assert_eq!(
            select_linux_mode(
                false,
                NetworkManagerSupport {
                    dnsmasq_enabled: true,
                    nmcli_available: true,
                },
            ),
            Some(LinuxMode::NetworkManager)
        );
        assert_eq!(
            select_linux_mode(
                false,
                NetworkManagerSupport {
                    dnsmasq_enabled: true,
                    nmcli_available: false,
                },
            ),
            None
        );
        assert_eq!(
            select_linux_mode(
                false,
                NetworkManagerSupport {
                    dnsmasq_enabled: false,
                    nmcli_available: true,
                },
            ),
            None
        );
    }

    /// Unsupported Linux hosts keep their resolver and receive no per-link mutation.
    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_split_dns_does_not_select_a_host_wide_fallback() {
        let mode = select_linux_mode(
            false,
            NetworkManagerSupport {
                dnsmasq_enabled: false,
                nmcli_available: false,
            },
        );

        assert_eq!(mode, None);
    }

    /// Each mesh suffix forwards to the node's high-port listener without replacing host search.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_dnsmasq_config_routes_suffixes_to_mesh_listener() {
        assert_eq!(
            render_networkmanager_dnsmasq_config(&[
                "internal".to_owned(),
                "mesh.kayg.org".to_owned()
            ],)
            .expect("valid mesh DNS suffixes"),
            format!(
                "{NETWORKMANAGER_MESH_DNS_MARKER}\nserver=/internal/127.0.0.1#1053\nserver=/mesh.kayg.org/127.0.0.1#1053\ntxt-record=infraternal-route.localhost,internal,mesh.kayg.org\n"
            )
        );
    }

    /// Invalid suffix text cannot add extra dnsmasq directives to the root-owned file.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_dnsmasq_config_rejects_invalid_suffixes() {
        let error =
            render_networkmanager_dnsmasq_config(&["internal\nlisten-address=0.0.0.0".to_owned()])
                .expect_err("invalid DNS text must not reach the root-owned plugin config");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    /// The `NetworkManager` file lifecycle updates and removes only its marked config.
    #[cfg(target_os = "linux")]
    #[test]
    fn networkmanager_dns_file_lifecycle_preserves_unowned_files() {
        let owner_uid = nix::unistd::Uid::effective().as_raw();
        let base = temporary_dns_config_directory();
        let directory = base.join("dnsmasq.d");
        ensure_networkmanager_directory(&directory, owner_uid)
            .expect("create owned dnsmasq directory");
        let path = directory.join("infraternal-mesh.conf");
        let first = format!("{NETWORKMANAGER_MESH_DNS_MARKER}\nserver=/internal/127.0.0.1#1053\n");
        write_networkmanager_dns_file(&path, first.as_bytes(), owner_uid)
            .expect("write the owned dnsmasq file");
        let second =
            format!("{NETWORKMANAGER_MESH_DNS_MARKER}\nserver=/mesh.kayg.org/127.0.0.1#1053\n");
        write_networkmanager_dns_file(&path, second.as_bytes(), owner_uid)
            .expect("replace the owned dnsmasq file");
        assert_eq!(
            fs::read_to_string(&path).expect("read owned dnsmasq file"),
            second
        );
        assert!(remove_networkmanager_dns_file(&path, owner_uid).expect("remove owned file"));
        assert!(!path.exists());

        let unowned = b"# locally managed\nserver=/internal/192.0.2.1\n";
        fs::write(&path, unowned).expect("write an unowned test file");
        assert!(write_networkmanager_dns_file(&path, first.as_bytes(), owner_uid).is_err());
        assert!(remove_networkmanager_dns_file(&path, owner_uid).is_err());
        assert_eq!(
            fs::read(&path).expect("preserved unowned dnsmasq file"),
            unowned
        );
        fs::remove_dir_all(base).expect("remove DNS config test directory");
    }

    /// The macOS resolver file points only at the mesh listener on its unprivileged port, and
    /// is not a search domain unless the owner opted in.
    #[test]
    fn macos_resolver_file_uses_the_mesh_address_and_high_port() {
        assert_eq!(
            render_macos_resolver(
                std::net::IpAddr::from(Ipv4Addr::new(10, 254, 0, 2)),
                1053,
                "internal",
                false,
            ),
            "# Managed by infraternal agent.\nnameserver 10.254.0.2\nport 1053\n"
        );
        assert_eq!(
            render_macos_resolver(
                std::net::IpAddr::from(Ipv4Addr::new(10, 254, 0, 2)),
                1053,
                "internal",
                true,
            ),
            "# Managed by infraternal agent.\nnameserver 10.254.0.2\nport 1053\nsearch internal\n"
        );
        // User mode names the in-tunnel mesh resolver address on port 53 (#146, J1027 F2).
        assert_eq!(
            render_macos_resolver(
                "fd12:3456:789a:ffff::53".parse().expect("address"),
                53,
                "internal",
                false,
            ),
            "# Managed by infraternal agent.\nnameserver fd12:3456:789a:ffff::53\nport 53\n"
        );
        // Missing public names are handled per question by the tunnel resolver.
        assert_eq!(
            render_macos_resolver(
                "fd12:3456:789a:ffff::53".parse().expect("address"),
                53,
                "test.ssh.kayg.org",
                false,
            ),
            "# Managed by infraternal agent.\nnameserver fd12:3456:789a:ffff::53\nport 53\n"
        );
    }

    /// User mode (J1157): the helper writes the deployment's resolver address on port 53, which
    /// the agent answers from its tunnel, so no loopback listener exists.
    #[test]
    fn macos_user_mode_resolver_file_names_the_tunnel_resolver() {
        let resolver: std::net::Ipv6Addr = "fd12:3456:789a:ffff::53".parse().expect("address");
        assert_eq!(
            render_macos_resolver(resolver.into(), 53, "internal", false),
            "# Managed by infraternal agent.\nnameserver fd12:3456:789a:ffff::53\nport 53\n"
        );
    }

    /// Keeps staging files outside `/etc/resolver`, where macOS treats every file as a route.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_resolver_staging_stays_outside_the_active_resolver_directory() {
        let destination = std::path::Path::new(MACOS_RESOLVER_DIRECTORY).join("internal");

        let staging = macos_staging_directory(&destination).expect("resolver staging directory");

        assert_eq!(staging, std::path::Path::new("/etc"));
        assert!(!staging.starts_with(std::path::Path::new(MACOS_RESOLVER_DIRECTORY)));
    }

    /// A userspace Mac process leaves system resolver files alone unless it has root authority.
    #[cfg(target_os = "macos")]
    #[test]
    fn rootless_macos_node_does_not_write_system_resolver_files() {
        assert!(!macos_resolver_write_allowed(501));
        assert!(macos_resolver_write_allowed(0));
    }

    /// Resolver cleanup removes only marked files owned by this node.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cleanup_removes_only_managed_resolver_files() {
        use std::{fs, os::unix::fs::MetadataExt};

        let directory = std::env::temp_dir().join(format!(
            "infraternal-mesh-dns-{}-{}",
            std::process::id(),
            super::NEXT_TEMP_FILE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&directory).expect("temporary resolver directory");
        let managed = directory.join("internal");
        let unrelated = directory.join("example.test");
        fs::write(
            &managed,
            "# Managed by infraternal agent.\nnameserver 10.254.0.2\nport 1053\n",
        )
        .expect("managed resolver file");
        fs::write(&unrelated, "nameserver 192.0.2.1\n").expect("unrelated resolver file");
        let owner = fs::metadata(&managed).expect("managed file metadata").uid();

        assert!(
            super::remove_managed_macos_files(&directory, owner).expect("remove managed resolver")
        );

        assert!(!managed.exists(), "the owned suffix file is removed");
        assert!(unrelated.exists(), "a file without our marker is preserved");
        fs::remove_dir_all(directory).expect("temporary resolver directory cleanup");
    }

    /// Opting in makes each suffix a search domain as well as a routing domain.
    #[cfg(target_os = "linux")]
    #[test]
    fn resolved_search_domain_is_opt_in() {
        let commands = resolved_route_commands(7, &["internal".to_owned()], true);
        assert_eq!(commands[2], ["domain", "7", "~internal", "internal"]);
    }

    /// A protected relay inside a private mesh zone still needs native DNS.
    #[cfg(target_os = "linux")]
    #[test]
    fn private_suffix_with_a_protected_relay_uses_exact_names() {
        let suffixes = ["internal".to_owned()];
        assert!(super::needs_exact_hosts(
            &suffixes,
            &["relay.internal".to_owned()]
        ));
        assert!(!super::needs_exact_hosts(
            &suffixes,
            &["relay.example.org".to_owned()]
        ));
    }

    /// The hosts block lists every suffix per name, writes IPv6 only when the node has one, and
    /// is empty (so removed) when there are no names.
    #[cfg(target_os = "linux")]
    #[test]
    fn hosts_block_lists_each_name_under_every_suffix() {
        let config: crate::dataplane::Config = serde_json::from_value(serde_json::json!({
            "node": 1, "version": 1, "name": "laptop", "dns_suffix": "mesh.kayg.org",
            "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
            "default_policy": "Deny", "peers": {}
        }))
        .expect("public test configuration");
        let records = crate::dns::Records::from_config(&config).expect("records");
        let block = super::render_hosts_block(&records, records.suffixes());
        assert!(block.starts_with(super::HOSTS_BEGIN), "{block}");
        assert!(
            block.ends_with(&format!("{}\n", super::HOSTS_END)),
            "{block}"
        );
        assert!(
            block.contains("10.254.0.1\tlaptop.mesh.kayg.org laptop.internal\n"),
            "{block}"
        );
        assert!(
            block.contains("fd01::1\tlaptop.mesh.kayg.org laptop.internal\n"),
            "{block}"
        );
    }

    /// Splicing keeps every foreign line, replaces only the marked block, removes it on an
    /// empty block, and refuses damaged markers.
    #[cfg(target_os = "linux")]
    #[test]
    fn hosts_splice_preserves_foreign_lines_and_refuses_damage() {
        use super::{HOSTS_BEGIN, HOSTS_END, splice_hosts_block};
        let block = format!("{HOSTS_BEGIN}\n10.254.0.1\tweb.internal\n{HOSTS_END}\n");
        let base = "127.0.0.1 localhost\n::1 localhost";
        let added = splice_hosts_block(base, &block).expect("append");
        assert_eq!(added, format!("{base}\n{block}"));
        let newer = format!("{HOSTS_BEGIN}\n10.254.0.9\tdb.internal\n{HOSTS_END}\n");
        let replaced = splice_hosts_block(&added, &newer).expect("replace");
        assert_eq!(replaced, format!("{base}\n{newer}"));
        let cleared = splice_hosts_block(&replaced, "").expect("remove");
        assert_eq!(cleared, format!("{base}\n"));
        assert!(splice_hosts_block(&format!("{HOSTS_BEGIN}\nx\n"), "").is_err());
        assert!(splice_hosts_block(&format!("{added}{block}"), "").is_err());
    }

    /// The hosts file is rewritten in place only when it is a safe regular file, with its mode
    /// kept, and a second identical write changes nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn hosts_file_lifecycle_is_atomic_and_refuses_unsafe_files() {
        use super::write_hosts_block;
        let directory = temporary_dns_config_directory();
        let path = directory.join("hosts");
        let uid =
            std::os::unix::fs::MetadataExt::uid(&fs::metadata(&directory).expect("directory"));
        fs::write(&path, "127.0.0.1 localhost\n").expect("seed hosts");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        let block = format!(
            "{}\n10.254.0.1\tweb.internal\n{}\n",
            super::HOSTS_BEGIN,
            super::HOSTS_END
        );
        write_hosts_block(&path, &block, uid).expect("install");
        write_hosts_block(&path, &block, uid).expect("idempotent");
        assert!(
            fs::read_to_string(&path)
                .expect("read")
                .contains("web.internal")
        );
        assert_eq!(
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o644
        );
        write_hosts_block(&path, "", uid).expect("remove");
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "127.0.0.1 localhost\n"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("loosen");
        assert!(write_hosts_block(&path, &block, uid).is_err());
        let link = directory.join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(write_hosts_block(&link, &block, uid).is_err());
        fs::remove_dir_all(directory).expect("cleanup");
    }

    /// Status names the mechanism, its suffixes, and the last failure a person can act on.
    #[test]
    fn state_reports_unprivileged_failed_and_idle_integrations() {
        let mut integration = super::DnsIntegration::default();
        assert_eq!(integration.state().mode, "off");
        integration.unprivileged = true;
        assert_eq!(integration.state().mode, "unprivileged");
        integration.last_error = Some("no resolver".to_owned());
        let state = integration.state();
        assert_eq!(state.mode, "unavailable");
        assert_eq!(state.detail, "no resolver");
    }

    /// Strict parent domains of the server's own host name are refused, while the D165 default
    /// suffix equal to the server's host name and unrelated suffixes are allowed (#580).
    #[test]
    fn resolver_set_refuses_only_strict_parent_of_server_name() {
        let protected_server = vec!["test.ssh.kayg.org".to_owned()];

        // D165 default: exact server name is ALLOWED (forwarded to upstream by our resolver).
        super::refuse_capturing_suffixes(
            &["internal".to_owned(), "test.ssh.kayg.org".to_owned()],
            &protected_server,
        )
        .expect("D165 suffix equal to server host name must be allowed");

        // Strict parent domains of the server name capture too much and must be refused.
        let parent =
            super::refuse_capturing_suffixes(&["ssh.kayg.org".to_owned()], &protected_server)
                .expect_err("strict parent domain of server name must be refused");
        assert_eq!(parent.kind(), std::io::ErrorKind::InvalidInput);
        assert!(parent.to_string().contains("ssh.kayg.org"), "{parent}");
        assert!(
            super::refuse_capturing_suffixes(&["kayg.org".to_owned()], &protected_server).is_err()
        );
        assert!(
            super::refuse_capturing_suffixes(&["SSH.KAYG.ORG.".to_owned()], &protected_server)
                .is_err()
        );

        // Unrelated suffixes and label-boundary siblings are allowed.
        super::refuse_capturing_suffixes(
            &[
                "internal".to_owned(),
                "mesh.kayg.org".to_owned(),
                "notssh.kayg.org".to_owned(),
            ],
            &protected_server,
        )
        .expect("unrelated suffixes are allowed");
    }

    /// Safe suffix resolution keeps D165 `test.ssh.kayg.org` alongside `.internal`, drops strict
    /// parent domains (`kayg.org`), and refuses outright when no safe suffix remains (#580).
    #[test]
    fn safe_suffix_resolution_allows_server_suffix_and_drops_strict_parent() {
        let protected_server = vec!["test.ssh.kayg.org".to_owned()];

        let allowed = super::resolve_safe_suffixes(
            &["test.ssh.kayg.org".to_owned(), "internal".to_owned()],
            &protected_server,
        )
        .expect("D165 suffix and internal are both safe");
        assert_eq!(
            allowed,
            vec!["test.ssh.kayg.org".to_owned(), "internal".to_owned()]
        );

        let filtered = super::resolve_safe_suffixes(
            &["kayg.org".to_owned(), "internal".to_owned()],
            &protected_server,
        )
        .expect("internal remains safe when strict parent is dropped");
        assert_eq!(filtered, vec!["internal".to_owned()]);

        let error = super::resolve_safe_suffixes(&["kayg.org".to_owned()], &protected_server)
            .expect_err("a set with only a strict parent of the server name must be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// Endpoint extraction pulls DNS host names from URLs and host:port strings and ignores IPs.
    #[test]
    fn endpoint_host_extraction_normalises_names_and_ignores_ip_literals() {
        assert_eq!(
            super::host_name_from_endpoint("https://TEST.SSH.KAYG.ORG:443/path"),
            Some("test.ssh.kayg.org".to_owned())
        );
        assert_eq!(
            super::host_name_from_endpoint("relay.kayg.org.:4433"),
            Some("relay.kayg.org".to_owned())
        );
        assert_eq!(
            super::host_name_from_endpoint("test.ssh.kayg.org"),
            Some("test.ssh.kayg.org".to_owned())
        );
        assert_eq!(
            super::host_name_from_endpoint("https://10.69.69.89:443"),
            None
        );
        assert_eq!(super::host_name_from_endpoint("10.69.69.89:4433"), None);
        assert_eq!(super::host_name_from_endpoint("[fd01::1]:4433"), None);
        assert_eq!(super::host_name_from_endpoint(""), None);
    }

    /// Bare Unicode IDN host names convert to punycode so strict parent ASCII suffixes match (#580).
    #[test]
    fn idn_bare_host_names_match_punycode_suffixes() {
        assert_eq!(
            super::host_name_from_endpoint("münchen.example"),
            Some("xn--mnchen-3ya.example".to_owned())
        );
        assert_eq!(
            super::host_name_from_endpoint("münchen.example:4433"),
            Some("xn--mnchen-3ya.example".to_owned())
        );
        assert!(
            super::refuse_capturing_suffixes(
                &["xn--mnchen-3ya.example".to_owned()],
                &["app.münchen.example".to_owned()],
            )
            .is_err()
        );
    }

    /// Linux split-DNS commands and dnsmasq configs drop strict parent suffixes of the server
    /// while keeping the D165 default suffix (`test.ssh.kayg.org`) and `.internal` (#580).
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_split_dns_keeps_d165_suffix_and_drops_strict_parent() {
        let protected = vec!["test.ssh.kayg.org".to_owned()];
        let suffixes = super::resolve_safe_suffixes(
            &[
                "kayg.org".to_owned(),
                "test.ssh.kayg.org".to_owned(),
                "internal".to_owned(),
            ],
            &protected,
        )
        .expect("D165 suffix and internal survive filtering");
        let commands = resolved_route_commands(7, &suffixes, false);
        assert_eq!(
            commands[2],
            ["domain", "7", "~test.ssh.kayg.org", "~internal"]
        );

        let dnsmasq =
            render_networkmanager_dnsmasq_config(&suffixes).expect("valid dnsmasq config");
        assert!(dnsmasq.contains("server=/test.ssh.kayg.org/127.0.0.1#1053\n"));
        assert!(dnsmasq.contains("server=/internal/127.0.0.1#1053\n"));
        assert!(!dnsmasq.contains("server=/kayg.org/"));
    }

    /// `DnsIntegration` refuses a snapshot whose every suffix captures the server name, before
    /// touching any host resolver (#580).
    #[test]
    fn configure_refuses_snapshot_when_every_suffix_captures_server_name() {
        let config: crate::dataplane::Config = serde_json::from_value(serde_json::json!({
            "node": 1, "version": 1, "name": "laptop", "dns_suffix": "internal",
            "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
            "default_policy": "Deny", "peers": {}
        }))
        .expect("public test configuration");
        let records = crate::dns::Records::from_config(&config).expect("records");
        let mut integration = super::DnsIntegration::default();
        #[cfg(target_os = "linux")]
        let error = integration
            .configure_inner("infraternal0", &records, 0, &["server.internal".to_owned()])
            .expect_err("a snapshot whose only suffix captures the server must be refused");
        #[cfg(target_os = "macos")]
        let error = integration
            .configure_macos_tunnel_inner(
                "utun7",
                "fd01:0:0:ffff::53".parse().expect("resolver IPv6"),
                &records,
                0,
                &["server.internal".to_owned()],
            )
            .expect_err("a snapshot whose only suffix captures the server must be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("internal"), "{error}");
    }

    /// Root-mode macOS routes the in-tunnel IPv6 resolver address into the utun at IPv6's
    /// minimum 1280-byte MTU and removes the host route cleanly on teardown (#580).
    #[test]
    fn macos_resolver_route_targets_in_tunnel_ipv6_address() {
        let resolver: std::net::Ipv6Addr = "fd12:3456:789a:ffff::53".parse().expect("address");
        assert_eq!(
            super::macos_resolver_route_args("add", "utun7", resolver),
            vec![
                "-n",
                "add",
                "-inet6",
                "-host",
                "fd12:3456:789a:ffff::53",
                "-interface",
                "utun7",
                "-mtu",
                "1280",
            ]
        );
        assert_eq!(
            super::macos_resolver_route_args("delete", "utun7", resolver),
            vec![
                "-n",
                "delete",
                "-inet6",
                "-host",
                "fd12:3456:789a:ffff::53",
                "-interface",
                "utun7",
            ]
        );
    }

    /// A failed fresh macOS tunnel-DNS install must roll back both the newly added `/128` route
    /// and any `/etc/resolver` files it just wrote (#580).
    #[test]
    fn macos_configure_fresh_failure_rolls_back_route_and_written_files() {
        let mut state = super::MacosDns::default();
        let resolver: std::net::Ipv6Addr = "fd12:3456:789a:ffff::53".parse().expect("address");
        let mut removed_routes = Vec::new();
        let mut removed_files = Vec::new();
        let mut written = Vec::new();

        let error = super::configure_macos_with(
            &mut state,
            "utun4",
            resolver,
            &["internal".to_owned()],
            super::MacosResolverOps {
                install_route: |_: &str, _: std::net::Ipv6Addr, _: Option<&str>| Ok(()),
                remove_route: |iface: &str, addr: std::net::Ipv6Addr| {
                    removed_routes.push((iface.to_owned(), addr));
                    Ok(())
                },
                write_files: |addr: std::net::Ipv6Addr, suffixes: &[String]| {
                    written.push((addr, suffixes.to_vec()));
                    Ok(())
                },
                remove_files: |force_refresh: bool| {
                    removed_files.push(force_refresh);
                    Ok(())
                },
                refresh_resolver: || Err(std::io::Error::other("mDNSResponder HUP failed")),
            },
        )
        .expect_err("refresh failure must propagate");

        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(state.installed, None);
        assert_eq!(written, vec![(resolver, vec!["internal".to_owned()])]);
        assert_eq!(removed_routes, vec![("utun4".to_owned(), resolver)]);
        assert_eq!(removed_files, vec![false]);
    }

    /// A failed macOS reconfigure onto a new route (`!same_route`) must remove only the new route
    /// and restore the previous `/etc/resolver` files so the prior install stays intact (#580).
    #[test]
    fn macos_configure_reconfigure_failure_rolls_back_new_route_and_restores_previous_files() {
        let prev_addr: std::net::Ipv6Addr = "fd11:1111:1111:ffff::53".parse().expect("prev addr");
        let next_addr: std::net::Ipv6Addr = "fd22:2222:2222:ffff::53".parse().expect("next addr");
        let initial = super::MacosInstall {
            interface: "utun4".to_owned(),
            address: prev_addr,
            suffixes: vec!["internal".to_owned()],
        };
        let mut state = super::MacosDns {
            installed: Some(initial.clone()),
            ..super::MacosDns::default()
        };
        let mut removed_routes = Vec::new();
        let mut written = Vec::new();
        let mut removed_files = Vec::new();
        let mut refresh_calls = 0usize;

        let error = super::configure_macos_with(
            &mut state,
            "utun5",
            next_addr,
            &["corp.internal".to_owned()],
            super::MacosResolverOps {
                install_route: |_: &str, _: std::net::Ipv6Addr, _: Option<&str>| Ok(()),
                remove_route: |iface: &str, addr: std::net::Ipv6Addr| {
                    removed_routes.push((iface.to_owned(), addr));
                    Ok(())
                },
                write_files: |addr: std::net::Ipv6Addr, suffixes: &[String]| {
                    written.push((addr, suffixes.to_vec()));
                    Ok(())
                },
                remove_files: |force_refresh: bool| {
                    removed_files.push(force_refresh);
                    Ok(())
                },
                refresh_resolver: || {
                    refresh_calls += 1;
                    if refresh_calls == 1 {
                        Err(std::io::Error::other("mDNSResponder HUP failed"))
                    } else {
                        Ok(())
                    }
                },
            },
        )
        .expect_err("refresh failure must propagate");

        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(state.installed, Some(initial));
        assert_eq!(removed_routes, vec![("utun5".to_owned(), next_addr)]);
        assert_eq!(removed_files, Vec::<bool>::new());
        assert_eq!(
            written,
            vec![
                (next_addr, vec!["corp.internal".to_owned()]),
                (prev_addr, vec!["internal".to_owned()]),
            ]
        );
        assert_eq!(refresh_calls, 2);
    }

    /// Only an exact host route identifies an interface the installer can replace.
    #[test]
    fn macos_route_ownership_requires_an_exact_host_route() {
        let resolver = "fd12:3456:789a:ffff::53".parse().expect("address");
        let exact =
            " destination: fd12:3456:789a:ffff::53\n  interface: utun5\n flags: <UP,HOST,DONE>\n";
        assert_eq!(
            super::macos_host_route_interface(exact, resolver),
            Some("utun5")
        );
        let prefix = " destination: fd12:3456:789a::\n  interface: utun4\n flags: <UP,DONE>\n";
        assert_eq!(super::macos_host_route_interface(prefix, resolver), None);
    }

    /// A failed update on the current utun still has to verify the old route.
    #[test]
    fn macos_same_route_rollback_rechecks_the_route() {
        let address = "fd12:3456:789a:ffff::53".parse().expect("address");
        let mut state = super::MacosDns {
            installed: Some(super::MacosInstall {
                interface: "utun4".to_owned(),
                address,
                suffixes: vec!["internal".to_owned()],
            }),
            ..super::MacosDns::default()
        };
        let mut installs = 0;
        let result = super::configure_macos_with(
            &mut state,
            "utun4",
            address,
            &["test.example".to_owned()],
            super::MacosResolverOps {
                install_route: |_: &str, _, _: Option<&str>| {
                    installs += 1;
                    if installs == 1 {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::NotFound.into())
                    }
                },
                remove_route: |_: &str, _| Ok(()),
                write_files: |_, suffixes: &[String]| {
                    if suffixes == ["internal"] {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::PermissionDenied.into())
                    }
                },
                remove_files: |_| Ok(()),
                refresh_resolver: || Ok(()),
            },
        );
        assert!(result.is_err());
        assert_eq!(installs, 2);
        assert!(state.dirty);
    }

    /// If a replacement reused a resolver address, rollback must restore the old interface.
    #[test]
    fn macos_same_address_rollback_restores_old_route() {
        let address = "fd12:3456:789a:ffff::53".parse().expect("address");
        let mut state = super::MacosDns {
            installed: Some(super::MacosInstall {
                interface: "utun4".to_owned(),
                address,
                suffixes: vec!["internal".to_owned()],
            }),
            ..super::MacosDns::default()
        };
        let mut installs = Vec::new();
        let mut files = 0;
        let result = super::configure_macos_with(
            &mut state,
            "utun5",
            address,
            &["test.example".to_owned()],
            super::MacosResolverOps {
                install_route: |interface: &str, _, _: Option<&str>| {
                    installs.push(interface.to_owned());
                    Ok(())
                },
                remove_route: |_: &str, _| panic!("the previous route must be restored in place"),
                write_files: |_, _: &[String]| {
                    files += 1;
                    if files == 1 {
                        Err(std::io::ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(())
                    }
                },
                remove_files: |_| Ok(()),
                refresh_resolver: || Ok(()),
            },
        );
        assert!(result.is_err());
        assert_eq!(installs, ["utun5", "utun4"]);
        assert!(!state.dirty);
    }

    /// Failed route removal remains owned and is retried on the next stop.
    #[test]
    fn macos_failed_route_cleanup_is_retried() {
        let address = "fd12:3456:789a:ffff::53".parse().expect("address");
        let mut state = super::MacosDns {
            installed: Some(super::MacosInstall {
                interface: "utun4".to_owned(),
                address,
                suffixes: vec!["internal".to_owned()],
            }),
            ..super::MacosDns::default()
        };
        assert!(
            super::remove_macos_with(
                &mut state,
                |_| Ok(()),
                |_, _| { Err(std::io::ErrorKind::PermissionDenied.into()) }
            )
            .is_err()
        );
        assert_eq!(state.pending_routes.len(), 1);
        super::remove_macos_with(
            &mut state,
            |_| Ok(()),
            |interface, observed| {
                assert_eq!(interface, "utun4");
                assert_eq!(observed, address);
                Ok(())
            },
        )
        .expect("retry succeeds");
        assert_eq!(state.pending_routes, []);
    }

    /// A matching marker and owner cannot make a writable resolver target safe.
    #[test]
    fn macos_refuses_a_group_writable_resolver_file() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = temporary_dns_config_directory();
        let path = directory.join("test.example");
        std::fs::write(&path, super::MACOS_MARKER).expect("fixture file");
        let owner = std::fs::metadata(&path).expect("owner").uid();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))
            .expect("unsafe mode");
        assert_eq!(
            super::validate_managed_file_target(&path, owner)
                .expect_err("writable mode")
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("safe mode");
        assert!(super::validate_managed_file_target(&path, owner).is_ok());
        std::fs::remove_dir_all(directory).expect("remove the fixture directory");
    }

    /// `remove()` must still delete the installed macOS `/128` route even when removing
    /// `/etc/resolver` files returns an error (#580).
    #[test]
    fn macos_remove_always_removes_route_even_when_file_removal_fails() {
        let resolver: std::net::Ipv6Addr = "fd12:3456:789a:ffff::53".parse().expect("address");
        let mut state = super::MacosDns {
            installed: Some(super::MacosInstall {
                interface: "utun4".to_owned(),
                address: resolver,
                suffixes: vec!["internal".to_owned()],
            }),
            ..super::MacosDns::default()
        };
        let mut removed_routes = Vec::new();
        let mut saw_force_refresh = None;

        let error = super::remove_macos_with(
            &mut state,
            |force_refresh| {
                saw_force_refresh = Some(force_refresh);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "cannot remove resolver file",
                ))
            },
            |iface, addr| {
                removed_routes.push((iface.to_owned(), addr));
                Ok(())
            },
        )
        .expect_err("file removal error must propagate");

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(state.installed, None);
        assert_eq!(saw_force_refresh, Some(true));
        assert_eq!(removed_routes, vec![("utun4".to_owned(), resolver)]);
    }

    /// Answers that a fake stub returns for one transport: an IPv4 and an IPv6 address.
    #[cfg(target_os = "linux")]
    type FakeAnswers = std::sync::Arc<std::sync::Mutex<(Ipv4Addr, std::net::Ipv6Addr)>>;

    /// Builds the fake stub's reply to one question from the answers for its transport.
    #[cfg(target_os = "linux")]
    fn fake_stub_reply(query: &[u8], answers: &FakeAnswers) -> Option<Vec<u8>> {
        use hickory_proto::{
            op::{Message, OpCode},
            rr::{RData, Record, RecordType},
        };
        let query = Message::from_vec(query).ok()?;
        let question = query.queries.first()?.clone();
        let (ipv4, ipv6) = *answers.lock().expect("fake stub answers");
        let mut reply = Message::response(query.metadata.id, OpCode::Query);
        let data = match question.query_type() {
            RecordType::A => RData::A(ipv4.into()),
            RecordType::AAAA => RData::AAAA(ipv6.into()),
            _ => return None,
        };
        reply
            .answers
            .push(Record::from_rdata(question.name().clone(), 60, data));
        reply.queries = query.queries;
        reply.to_vec().ok()
    }

    /// Serves A and AAAA questions on one loopback port, with separate answers for UDP and TCP.
    ///
    /// Returns the port and the two threads. A non-DNS datagram stops the UDP thread, and a
    /// connection closed before its length prefix stops the TCP thread.
    #[cfg(target_os = "linux")]
    fn spawn_split_stub(
        udp: FakeAnswers,
        tcp: FakeAnswers,
    ) -> (u16, [std::thread::JoinHandle<()>; 2]) {
        use std::io::{Read, Write};
        use std::net::{TcpListener, UdpSocket};
        // The two listeners need one port. Another process can hold the TCP side of a
        // free UDP port, so try a few ports instead of failing on the first collision.
        let (datagrams, streams) = (0..16)
            .find_map(|_| {
                let datagrams = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                let port = datagrams.local_addr().ok()?.port();
                let streams = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                Some((datagrams, streams))
            })
            .expect("one loopback port for UDP and TCP");
        let port = datagrams.local_addr().expect("fake stub port").port();
        let udp_thread = std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok((length, source)) = datagrams.recv_from(&mut bytes) {
                let Some(reply) = fake_stub_reply(&bytes[..length], &udp) else {
                    break;
                };
                datagrams.send_to(&reply, source).expect("fake UDP reply");
            }
        });
        let tcp_thread = std::thread::spawn(move || {
            for stream in streams.incoming() {
                let mut stream = stream.expect("fake TCP accept");
                let mut size = [0; 2];
                if stream.read_exact(&mut size).is_err() {
                    break;
                }
                let mut query = vec![0; usize::from(u16::from_be_bytes(size))];
                stream.read_exact(&mut query).expect("fake TCP question");
                let reply = fake_stub_reply(&query, &tcp).expect("fake TCP reply");
                let size = u16::try_from(reply.len())
                    .expect("reply size")
                    .to_be_bytes();
                // A probe that gave up on its 80 ms bound has closed its end already, so a failed
                // write only means nobody is waiting; the next probe gets a fresh connection (#986).
                let _ = stream.write_all(&[size.as_slice(), &reply].concat());
            }
        });
        (port, [udp_thread, tcp_thread])
    }

    /// Hang guard for [`withdrawal_check_waits_for_fresh_udp_and_tcp_answers`]: how long it keeps
    /// asking a fake stub whose probes time out before it fails. It only stops a stub that never
    /// answers. It is not a speed bound: on an idle host the first probe answers.
    #[cfg(target_os = "linux")]
    const PROBE_HANG: std::time::Duration = std::time::Duration::from_secs(120);

    /// Reuse waits while UDP still returns an old address, even when TCP is already fresh (#761).
    ///
    /// Most applications ask over UDP, so a stale UDP answer after reuse would send their
    /// traffic to the address's new owner. The check must hold for both families on both
    /// transports, and it must pass once every transport is fresh.
    #[cfg(target_os = "linux")]
    #[test]
    fn withdrawal_check_waits_for_fresh_udp_and_tcp_answers() {
        use std::net::{Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
        use std::sync::{Arc, Mutex};
        let old = (
            Ipv4Addr::new(10, 254, 0, 4),
            "fd01::4".parse::<Ipv6Addr>().expect("v6"),
        );
        let fresh = (
            Ipv4Addr::new(10, 254, 0, 5),
            "fd01::5".parse::<Ipv6Addr>().expect("v6"),
        );
        let udp = Arc::new(Mutex::new(old));
        let tcp = Arc::new(Mutex::new(fresh));
        let (port, threads) = spawn_split_stub(udp.clone(), tcp.clone());
        let stub = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let withdrawal = crate::node_dns_reuse::Withdrawal {
            name: "reenrolled.internal.".to_owned(),
            addresses: vec![old.0.into(), old.1.into()],
        };
        // Each probe waits at most 80 ms for the stub (query_dns_stub). On a loaded host the fake
        // stub's thread can miss that, and the probe then ends with WouldBlock or TimedOut. The
        // product's caller treats that as "not confirmed yet" and checks again later
        // (confirm_withdrawal), so the test asks again too, until it gets a real answer (#986).
        // Every assertion below still needs that answer; any other error fails at once. The
        // deadline only stops a stub that never answers.
        let deadline = std::time::Instant::now() + PROBE_HANG;
        let withdrawn = || loop {
            match super::stub_withdrawn(stub, &withdrawal, true) {
                Ok(answer) => return answer,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && std::time::Instant::now() < deadline => {}
                Err(error) => panic!("stub probe: {error:?}"),
            }
        };

        assert!(
            !withdrawn(),
            "TCP is fresh, but UDP still returns both old addresses"
        );
        *udp.lock().expect("udp") = (fresh.0, old.1);
        assert!(!withdrawn(), "UDP still returns the old IPv6 address");
        *udp.lock().expect("udp") = (old.0, fresh.1);
        assert!(!withdrawn(), "UDP still returns the old IPv4 address");
        *udp.lock().expect("udp") = fresh;
        *tcp.lock().expect("tcp") = old;
        assert!(
            !withdrawn(),
            "UDP is fresh, but TCP still returns both old addresses"
        );
        *tcp.lock().expect("tcp") = fresh;
        assert!(withdrawn(), "both transports are fresh for both families");

        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("stop socket")
            .send_to(b"stop", stub)
            .expect("stop fake UDP stub");
        drop(TcpStream::connect(stub).expect("stop fake TCP stub"));
        for thread in threads {
            thread.join().expect("fake stub thread");
        }
    }
}

/// Checks that split-DNS route arguments follow the real CLI parser grammar.
#[cfg(all(test, target_os = "linux", feature = "mesh-dns"))]
#[path = "review_j354_integration.rs"]
mod review_j354_integration;

/// Regression probes for restart cleanup and resolver failures found by J519 (#483).
#[cfg(all(test, target_os = "linux", feature = "mesh-dns"))]
#[path = "review_j519_dns.rs"]
mod review_j519_dns;

/// Probes that mesh DNS reaches systemd-resolved only for its own link and namespace (#584, J1208).
#[cfg(all(test, target_os = "linux", feature = "mesh-dns"))]
#[path = "review_j1208_dns.rs"]
mod review_j1208_dns;
