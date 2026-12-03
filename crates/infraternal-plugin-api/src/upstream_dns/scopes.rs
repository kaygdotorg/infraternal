//! Selects one host DNS scope before creating any upstream socket. An unknown or
//! unusable scope fails closed. Only the mesh's own routing entry is skipped.

use super::{DEAD, Endpoint, remaining};
use hickory_proto::rr::Name;
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV6},
    num::NonZeroU32,
    sync::{
        Arc, Condvar, Mutex, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// A refresh can be triggered by a real lookup or a network event. Nothing polls.
const FRESH_FOR: Duration = Duration::from_secs(5);
/// Bound discovery separately so it does not consume the whole exchange deadline.
const DISCOVERY: Duration = Duration::from_millis(160);

/// Resolver configuration for one link or global matching domain.
#[derive(Default)]
struct Scope {
    domains: Vec<Name>,
    servers: Vec<Endpoint>,
    interface: Option<NonZeroU32>,
    interface_name: Option<String>,
    default: bool,
    unsupported: bool,
    mesh_link: bool,
    order: Option<u32>,
}

/// One on-demand snapshot of the system resolver policy.
struct Snapshot {
    epoch: u64,
    expires: Instant,
    scopes: Arc<[Scope]>,
}

/// Whether the current caller owns refresh. Other queries fail fast during discovery.
#[derive(Default)]
struct Cache {
    snapshot: Option<Snapshot>,
    loading: bool,
}

/// Active policy and single discovery owner.
static CACHE: Mutex<Cache> = Mutex::new(Cache {
    snapshot: None,
    loading: false,
});
/// Wakes questions waiting for the same short discovery.
static READY: Condvar = Condvar::new();
/// The DNS policy generation on the current network.
static EPOCH: AtomicU64 = AtomicU64::new(0);
/// Serializes only nonblocking reply delivery with a network-generation change.
static DELIVERY: RwLock<()> = RwLock::new(());

/// The host DNS policy generation captured when a question was accepted.
#[derive(Clone, Copy)]
pub struct Generation(u64);

impl Generation {
    /// Captures the policy generation before dispatching any work for a question.
    #[must_use]
    pub fn capture() -> Self {
        Self(EPOCH.load(Ordering::Acquire))
    }

    /// Delivers only while this generation is active. The callback must not block.
    pub fn deliver<T>(self, send: impl FnOnce() -> T) -> Option<T> {
        let _lease = DELIVERY.read().unwrap_or_else(PoisonError::into_inner);
        current(self.0).then(send)
    }

    /// Whether this question can still start or continue an upstream exchange.
    pub(super) fn is_current(self) -> bool {
        current(self.0)
    }
}

/// Forgets the cached DNS routes and endpoint backoff after an actual network event.
pub fn invalidate() {
    {
        let _lease = DELIVERY.write().unwrap_or_else(PoisonError::into_inner);
        EPOCH.fetch_add(1, Ordering::AcqRel);
    }
    CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .snapshot = None;
    DEAD.lock().unwrap_or_else(PoisonError::into_inner).clear();
}

/// Whether the network policy generation used for an answer is still current.
pub(super) fn current(epoch: u64) -> bool {
    EPOCH.load(Ordering::Acquire) == epoch
}

/// Uses one immutable policy snapshot. It never holds the cache lock during discovery or a query.
pub(super) fn system(
    name: &Name,
    excluded: &[IpAddr],
    deadline: Instant,
) -> Option<(u64, Vec<Endpoint>)> {
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let discover_until = deadline.min(Instant::now() + DISCOVERY);
    let epoch = loop {
        let epoch = EPOCH.load(Ordering::Acquire);
        if let Some(snapshot) = cache
            .snapshot
            .as_ref()
            .filter(|s| s.epoch == epoch && s.expires > Instant::now())
        {
            let scopes = Arc::clone(&snapshot.scopes);
            drop(cache);
            return Some((epoch, select(&scopes, name, excluded)?));
        }
        if !cache.loading {
            break epoch;
        }
        let left = remaining(discover_until).ok()?;
        let (guard, timed) = READY
            .wait_timeout(cache, left)
            .unwrap_or_else(PoisonError::into_inner);
        if timed.timed_out() {
            return None;
        }
        cache = guard;
    };
    if deadline <= Instant::now() {
        return None;
    }
    cache.loading = true;
    drop(cache);
    let scopes: Arc<[Scope]> = discover(discover_until).unwrap_or_default().into();
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    cache.loading = false;
    READY.notify_all();
    if !current(epoch) {
        return None;
    }
    cache.snapshot = Some(Snapshot {
        epoch,
        expires: Instant::now() + FRESH_FOR,
        scopes: Arc::clone(&scopes),
    });
    drop(cache);
    Some((epoch, select(&scopes, name, excluded)?))
}

/// Mesh DNS uses an IPv6 service address or a Linux socket identified by its local IP.
fn is_tunnel_resolver(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            octets[0] == 0xfd && octets[6..] == [0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0x53]
        }
        IpAddr::V4(_) => false,
    }
}

/// A name is eligible on the longest matching domain, or the network's selected default.
fn select(scopes: &[Scope], name: &Name, excluded: &[IpAddr]) -> Option<Vec<Endpoint>> {
    let scope = matching_scope(scopes, name)?;
    let servers: Vec<_> = scope
        .servers
        .iter()
        .copied()
        .filter(|server| {
            let ip = server.address.ip().to_canonical();
            !excluded.contains(&ip)
                && !is_tunnel_resolver(ip)
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        })
        .collect();
    (!servers.is_empty()).then_some(servers)
}

/// These names require their own routing domain. A catch-all cannot send
/// link-local or private questions to a general DNS resolver.
fn eligible_for_default(name: &Name) -> bool {
    if name.num_labels() < 2 {
        return false;
    }
    let ascii = name.to_ascii().to_ascii_lowercase();
    let ascii = ascii.trim_end_matches('.');
    ["local", "localhost", "internal", "home.arpa"]
        .iter()
        .all(|suffix| {
            ascii != *suffix
                && !ascii
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

/// Chooses a domain before checking whether its server is usable. An unavailable
/// private resolver cannot cause the query to go to a less specific server.
fn matching_scope<'a>(scopes: &'a [Scope], name: &Name) -> Option<&'a Scope> {
    use std::cmp::Reverse;
    let mut best: Option<((u16, Reverse<u32>), &Scope)> = None;
    let mut ambiguous = false;
    let can_use_default = eligible_for_default(name);
    for scope in scopes {
        if scope
            .servers
            .iter()
            .any(|server| is_tunnel_resolver(server.address.ip()))
            || (scope.mesh_link
                && !scope.servers.is_empty()
                && scope
                    .servers
                    .iter()
                    .all(|server| server.address.port() == 1053))
        {
            continue;
        }
        let specificity = scope
            .domains
            .iter()
            .filter(|domain| (can_use_default || !domain.is_root()) && domain.zone_of(name))
            .map(|domain| u16::from(domain.num_labels()) + 1)
            .max()
            .or_else(|| (can_use_default && scope.default).then_some(0));
        let Some(specificity) = specificity else {
            continue;
        };
        // macOS orders supplemental clients with the same matching suffix.
        // Linux ties across links have no safe single choice for this bypass.
        let rank = (specificity, Reverse(scope.order.unwrap_or(u32::MAX)));
        match best {
            Some((score, _)) if rank < score => {}
            Some((score, old)) if rank == score => {
                ambiguous |= old.servers != scope.servers || old.unsupported || scope.unsupported;
            }
            _ => {
                ambiguous = false;
                best = Some((rank, scope));
            }
        }
    }
    let (_, scope) = best?;
    (!ambiguous && !scope.unsupported).then_some(scope)
}

/// Parses one native configuration address without losing a link-local IPv6 zone.
fn server(
    token: &str,
    interface: Option<NonZeroU32>,
    interface_name: Option<&str>,
) -> Option<Endpoint> {
    let address = if let Ok(address) = token.parse::<SocketAddr>() {
        address
    } else {
        let (ip, zone) = token
            .split_once('%')
            .map_or((token, None), |(ip, zone)| (ip, Some(zone)));
        match ip.parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => SocketAddr::new(IpAddr::V4(ip), 53),
            IpAddr::V6(ip) => {
                let numeric_zone = zone.and_then(|z| z.parse::<NonZeroU32>().ok());
                if let Some(zone) = zone
                    && numeric_zone.is_none()
                    && interface_name != Some(zone)
                {
                    return None;
                }
                if numeric_zone.is_some() && interface.is_some() && numeric_zone != interface {
                    return None;
                }
                let index = numeric_zone.or(interface);
                if (ip.is_unicast_link_local() || zone.is_some()) && index.is_none() {
                    return None;
                }
                SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    53,
                    0,
                    index.map_or(0, NonZeroU32::get),
                ))
            }
        }
    };
    if let SocketAddr::V6(address) = address {
        if address.ip().is_unicast_link_local() && address.scope_id() == 0 {
            return None;
        }
        if let Some(zone) = NonZeroU32::new(address.scope_id())
            && interface.is_some_and(|index| zone != index)
        {
            return None;
        }
    }
    Some(if interface.is_none() {
        Endpoint::unbound(address)
    } else {
        Endpoint { address, interface }
    })
}

/// Parses a complete absolute routing domain or marks the policy as unknowable.
fn parse_domain(domain: &str) -> Option<Name> {
    let domain = domain.trim_start_matches('~').trim_end_matches('.');
    Name::from_ascii(format!("{domain}.")).ok()
}

/// Runs a trusted read-only resolver introspection command, with bounded output and wait.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command(program: &str, args: &[&str], deadline: Instant) -> Option<String> {
    use std::{
        io::Read as _,
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::{Command, Stdio},
    };
    let (mut reader, writer) = UnixStream::pair().ok()?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(OwnedFd::from(writer))
        .spawn()
        .ok()?;
    let mut captured = Vec::new();
    let mut buffer = [0; 4096];
    let finished = loop {
        let Ok(left) = remaining(deadline) else {
            break false;
        };
        if reader.set_read_timeout(Some(left)).is_err() {
            break false;
        }
        match reader.read(&mut buffer) {
            Ok(0) => break true,
            Ok(len) if captured.len() + len <= 64 * 1024 => {
                captured.extend_from_slice(&buffer[..len]);
            }
            _ => break false,
        }
    };
    if !finished {
        let _ = child.kill();
    }
    if finished && child.wait().ok()?.success() {
        return String::from_utf8(captured).ok();
    }
    let _ = child.wait();
    None
}

/// Obtain per-link routing domains and servers from resolved, without using its flattened file.
/// On hosts with only the traditional resolver contract, use its configured default servers.
#[cfg(target_os = "linux")]
fn discover(deadline: Instant) -> Option<Vec<Scope>> {
    use std::{fs, path::Path};
    if Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
        || Path::new("/run/systemd/resolve/io.systemd.Resolve").exists()
    {
        for path in [
            "/usr/bin/resolvectl",
            "/run/current-system/sw/bin/resolvectl",
        ] {
            if Path::new(path).exists() {
                let output = command(path, &["--no-pager", "status"], deadline)?;
                return parse_resolved(&output);
            }
        }
        return None;
    }
    let contents = fs::read_to_string("/etc/resolv.conf").ok()?;
    let mut scope = Scope {
        default: true,
        ..Scope::default()
    };
    for line in contents.lines() {
        let mut words = line.split(['#', ';']).next()?.split_whitespace();
        if words.next() == Some("nameserver") {
            scope.servers.push(server(words.next()?, None, None)?);
        }
    }
    Some(vec![scope])
}

/// Parse resolved's Global and Link sections together so route and server data are paired.
#[cfg(any(target_os = "linux", test))]
fn parse_resolved(output: &str) -> Option<Vec<Scope>> {
    let mut scopes = Vec::new();
    let mut scope: Option<Scope> = None;
    let mut field = "";
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let text = line.trim();
        if !line.starts_with(char::is_whitespace) {
            scopes.extend(
                scope
                    .take()
                    .filter(|s| !s.servers.is_empty() || !s.domains.is_empty()),
            );
            field = "";
            scope = if text == "Global" {
                Some(Scope {
                    default: true,
                    ..Scope::default()
                })
            } else {
                let (index, link) = text.strip_prefix("Link ")?.split_once(' ')?;
                let index = index.parse().ok()?;
                Some(Scope {
                    interface: Some(index),
                    interface_name: link
                        .strip_prefix('(')
                        .and_then(|link| link.strip_suffix(')'))
                        .map(str::to_owned),
                    mesh_link: link == "(infraternal0)",
                    ..Scope::default()
                })
            };
            continue;
        }
        let current = scope.as_mut()?;
        let values = if let Some((key, values)) =
            text.split_once(": ").filter(|(key, _)| !key.contains(':'))
        {
            field = key;
            values.trim()
        } else {
            text
        };
        match field {
            "DNS Servers" => {
                for token in values.split_whitespace() {
                    match server(token, current.interface, current.interface_name.as_deref()) {
                        Some(server) => current.servers.push(server),
                        None => current.unsupported = true,
                    }
                }
            }
            "DNS Domain" => {
                for domain in values.split_whitespace() {
                    current.domains.push(parse_domain(domain)?);
                }
            }
            "Protocols" => {
                current.default |= values.split_whitespace().any(|p| p == "+DefaultRoute");
                current.unsupported |= values.split_whitespace().any(|p| {
                    matches!(
                        p,
                        "+DNSOverTLS"
                            | "DNSOverTLS=yes"
                            | "DNSSEC=yes"
                            | "DNSSEC=yes/supported"
                            | "DNSSEC=yes/unsupported"
                    )
                });
            }
            _ => {}
        }
    }
    scopes
        .extend(scope.filter(|s| !s.servers.is_empty() || !s.domains.is_empty() || s.unsupported));
    Some(scopes)
}

/// Read the macOS resolver configuration, including supplemental and interface-scoped routes.
#[cfg(target_os = "macos")]
fn discover(deadline: Instant) -> Option<Vec<Scope>> {
    parse_macos(&command("/usr/sbin/scutil", &["--dns"], deadline)?)
}

/// Interpret resolver entries without flattening their domains or link indices.
#[cfg(any(target_os = "macos", test))]
fn parse_macos(output: &str) -> Option<Vec<Scope>> {
    let mut routes = Vec::new();
    let mut scoped = false;
    for section in output.split("resolver #").skip(1) {
        let mut scope = Scope::default();
        let mut servers = Vec::new();
        let mut local_only = false;
        let mut port = 53;
        for line in section.lines().skip(1) {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "domain" => scope.domains.push(parse_domain(value)?),
                "if_index" => {
                    let mut fields = value.splitn(2, ' ');
                    scope.interface = Some(fields.next()?.parse().ok()?);
                    scope.interface_name = fields
                        .next()
                        .map(str::trim)
                        .and_then(|link| link.strip_prefix('('))
                        .and_then(|link| link.strip_suffix(')'))
                        .map(str::to_owned);
                }
                "options" => local_only = value.split_whitespace().any(|item| item == "mdns"),
                "port" => port = value.parse().ok()?,
                "order" => scope.order = Some(value.parse().ok()?),
                key if key.starts_with("nameserver[") => servers.push(value),
                _ => {}
            }
        }
        scope.default = scope.domains.is_empty() && !scoped && !local_only;
        // These sections describe queries pinned to an interface or a service.
        // A mesh DNS request lacks that context, so a unique scoped-only match blocks forwarding.
        scope.unsupported |= scoped || local_only;
        for address in servers {
            match server(address, scope.interface, scope.interface_name.as_deref()) {
                Some(mut endpoint) => {
                    endpoint.address.set_port(port);
                    scope.servers.push(endpoint);
                }
                None => scope.unsupported = true,
            }
        }
        // A header after this block applies to the next resolver.
        scoped |= section.contains("DNS configuration (for scoped queries)")
            || section.contains("DNS configuration (for service-specific queries)");
        if (!scope.servers.is_empty() || !scope.domains.is_empty() || scope.unsupported)
            && !routes
                .iter()
                .any(|old: &Scope| old.domains == scope.domains && old.servers == scope.servers)
        {
            routes.push(scope);
        }
    }
    Some(routes)
}

/// Platforms without an introspection path let their native resolver handle lookups.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn discover(_: Instant) -> Option<Vec<Scope>> {
    None
}

/// Scope selection fixtures use only configuration text and loopback addresses.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Delivery never runs the write callback for a retired network generation.
    #[test]
    fn retired_generation_cannot_deliver() {
        assert_eq!(
            Generation(u64::MAX).deliver(|| panic!("stale write")),
            None::<()>
        );
        assert_eq!(Generation::capture().deliver(|| 7), Some(7));
    }

    /// VPN names go to their most specific scope. Unusable VPN scopes never go to the default.
    #[test]
    fn resolved_routes_only_to_the_matching_link() {
        let scopes = parse_resolved("Global\n\nLink 2 (eth0)\n  Protocols: +DefaultRoute\n  DNS Servers: 127.0.0.2\nLink 7 (vpn0)\n  Protocols: -DefaultRoute\n  DNS Servers: fe80::53%vpn0\n  DNS Domain: ~vpn.example\n").unwrap();
        let servers = select(&scopes, &parse_domain("host.vpn.example").unwrap(), &[]).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].address, "[fe80::53%7]:53".parse().unwrap());
        assert_eq!(servers[0].interface, NonZeroU32::new(7));
        assert!(select(&scopes, &parse_domain("host.example").unwrap(), &[]).is_none());
    }

    /// A resolver configured for all domains may not receive link-local or private names.
    #[test]
    fn private_names_need_an_explicit_scope() {
        let scopes =
            parse_resolved("Global\n  DNS Servers: 192.0.2.1\n  DNS Domain: ~.\n").unwrap();
        for name in [
            "host.local",
            "host.localhost",
            "host.internal",
            "host.home.arpa",
        ] {
            assert!(select(&scopes, &parse_domain(name).unwrap(), &[]).is_none());
        }
        assert!(select(&scopes, &parse_domain("host.example").unwrap(), &[]).is_some());
    }

    /// A link-local resolver's own zone must agree with the routing scope.
    #[test]
    fn macos_does_not_rewrite_a_conflicting_ipv6_zone() {
        let scopes = parse_macos("DNS configuration\nresolver #1\n  nameserver[0] : fe80::53%en0\n  if_index : 9 (utun8)\n  domain : vpn.example\n").unwrap();
        assert!(select(&scopes, &parse_domain("host.vpn.example").unwrap(), &[]).is_none());
    }

    /// A VPN domain with no usable upstream remains a routing boundary.
    #[test]
    fn unavailable_vpn_scope_never_uses_general_dns() {
        let resolved = parse_resolved("Global\n  DNS Servers: 192.0.2.53\nLink 7 (vpn0)\n  Protocols: -DefaultRoute\n  DNS Domain: ~vpn.example\n").unwrap();
        let macos = parse_macos("DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\nresolver #2\n  domain : vpn.example\n  nameserver[0] : fe80::53%en0\n  if_index : 9 (utun8)\n").unwrap();
        for scopes in [&resolved, &macos] {
            assert!(select(scopes, &parse_domain("public.example").unwrap(), &[]).is_some());
            assert!(select(scopes, &parse_domain("host.vpn.example").unwrap(), &[]).is_none());
        }
    }

    /// Native macOS order chooses among equal suffixes, with the configured port intact.
    #[test]
    fn macos_uses_search_order_and_the_configured_port() {
        let scopes = parse_macos("DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.1\n  port : 1053\n  order : 101800\nresolver #2\n  nameserver[0] : 192.0.2.2\n  order : 200000\n").unwrap();
        let servers = select(&scopes, &parse_domain("host.example").unwrap(), &[]).unwrap();
        assert_eq!(servers[0].address, "192.0.2.1:1053".parse().unwrap());
    }

    /// Two loopback listeners prove requests reach only their selected resolver scope.
    #[test]
    fn each_forwarded_question_reaches_only_its_resolver() {
        use crate::upstream_dns::{Exchange, Message, OpCode, Query, RecordType};
        use std::{io::ErrorKind, net::UdpSocket, thread};

        let local = UdpSocket::bind("127.0.0.1:0").unwrap();
        let vpn = UdpSocket::bind("127.0.0.1:0").unwrap();
        let scopes = [
            Scope {
                default: true,
                servers: vec![Endpoint::unbound(local.local_addr().unwrap())],
                ..Scope::default()
            },
            Scope {
                domains: vec![parse_domain("vpn.example").unwrap()],
                servers: vec![Endpoint::unbound(vpn.local_addr().unwrap())],
                ..Scope::default()
            },
        ];
        for (name, expected, quiet) in [
            ("ordinary.example", &local, &vpn),
            ("private.vpn.example", &vpn, &local),
        ] {
            let name = parse_domain(name).unwrap();
            let mut query = Message::query();
            query
                .queries
                .push(Query::query(name.clone(), RecordType::A));
            let scope = matching_scope(&scopes, &name).unwrap();
            // The parser and selector run as in production. The fixture sockets are
            // loopback only, so it hands those endpoints straight to the transport.
            thread::scope(|threads| {
                let name = &name;
                let fixture = threads.spawn(move || {
                    expected
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut buffer = [0; 512];
                    let (len, peer) = expected.recv_from(&mut buffer).unwrap();
                    let wire = Message::from_vec(&buffer[..len]).unwrap();
                    assert_eq!(wire.queries[0].name(), name);
                    let mut reply = Message::response(wire.metadata.id, OpCode::Query);
                    reply.queries = wire.queries;
                    expected.send_to(&reply.to_vec().unwrap(), peer).unwrap();
                });
                assert!(
                    Exchange::admit()
                        .unwrap()
                        .against(&query, &scope.servers, None, &|| true)
                        .is_some()
                );
                fixture.join().unwrap();
            });
            quiet.set_nonblocking(true).unwrap();
            assert_eq!(
                quiet.recv_from(&mut [0; 512]).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            quiet.set_nonblocking(false).unwrap();
        }
    }

    /// An unreadable native resolver scope cannot become a default resolver lookup.
    #[test]
    fn macos_does_not_flatten_the_default_and_vpn_servers() {
        let scopes = parse_macos("DNS configuration\nresolver #1\n  nameserver[0] : fe80::53%en0\n  if_index : 4 (en0)\nresolver #2\n  domain : vpn.example\n  nameserver[0] : fe80::53%utun8\n  if_index : 9 (utun8)\n").unwrap();
        let vpn = select(&scopes, &parse_domain("host.vpn.example").unwrap(), &[]).unwrap();
        assert_eq!(vpn[0].interface, NonZeroU32::new(9));
        let default = select(&scopes, &parse_domain("host.example").unwrap(), &[]).unwrap();
        assert_eq!(default[0].interface, NonZeroU32::new(4));
    }
}
