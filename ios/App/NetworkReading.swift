/// A reading of the iPhone's network interfaces, for diagnostics and for one inference:
/// whether another VPN is connected (#726, Q-V1).
///
/// Why it exists: the Connect row should say when another VPN is on, because starting
/// ours turns that one off (only one personal VPN can be enabled at a time). An app can't
/// list other apps' VPN profiles, so the only signal is what the network looks like: a
/// tunnel interface that is up with a routable address, and whether the default route
/// runs over it. Before any wording depends on that guess, this records the interface
/// list on a real phone with another VPN on and off, so the rule is built from evidence.
///
/// What it records: interface names, their up and point-to-point flags, and the *kinds*
/// of address each one has (IPv4, IPv6 global, unique local or link-local). Never an
/// address, a gateway or a network name, so the reading says nothing about where the
/// person is. It goes into the app's journal at each Connect and into "Share
/// diagnostics" as `network.txt`.
///
/// The Connect row reads one inference from it, `anotherTunnelUp()`, to say that
/// connecting turns another VPN off (kayg, 2026-12-10). The reading stays in the zip so
/// kayg's phone can confirm or correct that rule.

import Foundation
import Network

/// Reads the interface list and the system's current path, as plain text lines.
enum NetworkReading {
    /// Each interface's flags and the kinds of address it has, or nil when the list
    /// can't be read.
    private static func scan() -> (flags: [String: UInt32], kinds: [String: Set<String>])? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return nil }
        defer { freeifaddrs(head) }
        var flags: [String: UInt32] = [:]
        var kinds: [String: Set<String>] = [:]
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let name = String(cString: entry.pointee.ifa_name)
            flags[name, default: 0] |= entry.pointee.ifa_flags
            if let kind = addressKind(entry.pointee.ifa_addr) {
                kinds[name, default: []].insert(kind)
            }
        }
        return (flags, kinds)
    }

    /// Whether another VPN looks connected. Call it only while this app's own tunnel is
    /// off, since ours would match too.
    ///
    /// iOS has no API that names another app's VPN, so this reads the network: a VPN
    /// tunnel interface (`utun`, `ipsec`, `ppp`) that is up and running with an address
    /// that routes (IPv4, global or unique-local IPv6). The system keeps a few `utun`
    /// interfaces of its own, but with link-local IPv6 only, so they don't count. This is
    /// an inference: the diagnostics reading (`interfaces()`) on kayg's phone, with
    /// another VPN on and off, is what confirms it (#726, Q-V1).
    static func anotherTunnelUp() -> Bool {
        guard let (flags, kinds) = scan() else { return false }
        let live = UInt32(IFF_UP) | UInt32(IFF_RUNNING)
        return flags.contains { name, bits in
            ["utun", "ipsec", "ppp"].contains { name.hasPrefix($0) }
                && bits & live == live
                && !(kinds[name] ?? []).isDisjoint(with: ["ipv4", "ipv6-global", "ipv6-unique-local"])
        }
    }

    /// Yields once for every change of the system's network path, for as long as the
    /// caller listens. Another VPN connecting or stopping changes the path.
    static func pathChanges() -> AsyncStream<Void> {
        AsyncStream { continuation in
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { _ in continuation.yield() }
            continuation.onTermination = { _ in monitor.cancel() }
            monitor.start(queue: DispatchQueue(label: "org.kayg.infraternal.path-changes"))
        }
    }

    /// One line per interface, sorted by name, such as
    /// `utun4 up point-to-point: ipv4, ipv6-link-local`.
    static func interfaces() -> [String] {
        guard let (flags, kinds) = scan() else { return ["interfaces: unreadable"] }
        return flags.keys.sorted().map { name in
            let bits = flags[name] ?? 0
            var words = [bits & UInt32(IFF_UP) != 0 ? "up" : "down"]
            if bits & UInt32(IFF_RUNNING) != 0 { words.append("running") }
            if bits & UInt32(IFF_POINTOPOINT) != 0 { words.append("point-to-point") }
            let found = (kinds[name] ?? []).sorted()
            return "\(name) \(words.joined(separator: " ")): " + (found.isEmpty ? "no address" : found.joined(separator: ", "))
        }
    }

    /// The kind of one address, or nil for link-layer and other families. Only the kind
    /// leaves this function, never the address.
    private static func addressKind(_ address: UnsafeMutablePointer<sockaddr>?) -> String? {
        guard let address else { return nil }
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            return "ipv4"
        case AF_INET6:
            return address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                let first = pointer.pointee.sin6_addr.__u6_addr.__u6_addr8.0
                let second = pointer.pointee.sin6_addr.__u6_addr.__u6_addr8.1
                if first == 0xfe && second & 0xc0 == 0x80 { return "ipv6-link-local" }
                if first & 0xfe == 0xfc { return "ipv6-unique-local" }
                return "ipv6-global"
            }
        default:
            return nil
        }
    }

    /// The system's current path: whether it is usable, which interfaces it may use in
    /// order of preference (name and type), and its cost flags. Waits up to `timeout`
    /// for the first update; says so when none came.
    static func path(timeout: Duration = .seconds(1)) async -> [String] {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "org.kayg.infraternal.network-reading")
        let first: NWPath? = await withCheckedContinuation { continuation in
            let once = Once(continuation)
            monitor.pathUpdateHandler = { once.resume($0) }
            monitor.start(queue: queue)
            // The whole timeout, attoseconds too: `.seconds` alone dropped any fraction.
            let (seconds, attoseconds) = timeout.components
            let milliseconds = Int(seconds) * 1000 + Int(attoseconds / 1_000_000_000_000_000)
            queue.asyncAfter(deadline: .now() + .milliseconds(milliseconds)) {
                once.resume(nil)
            }
        }
        monitor.cancel()
        guard let path = first else { return ["path: no reading within \(timeout)"] }
        var lines = ["path: \(path.status)" + (path.isExpensive ? ", expensive" : "") + (path.isConstrained ? ", constrained" : "")]
        lines += path.availableInterfaces.enumerated().map { index, interface in
            "path interface \(index + 1): \(interface.name) \(interface.type)"
        }
        let routes = [NWInterface.InterfaceType.other, .wifi, .cellular, .wiredEthernet]
            .filter { path.usesInterfaceType($0) }
            .map { "\($0)" }
        lines.append("path uses: " + (routes.isEmpty ? "none" : routes.joined(separator: ", ")))
        return lines
    }

    /// The interface names the system's proxy settings list per interface. Another VPN
    /// often adds its tunnel here, but so do ordinary interfaces, so this is recorded to
    /// compare against the other two readings, never trusted alone.
    static func scopedProxyInterfaces() -> String {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
              let scoped = settings["__SCOPED__"] as? [String: Any] else { return "proxy scoped: none" }
        return "proxy scoped: " + (scoped.isEmpty ? "none" : scoped.keys.sorted().joined(separator: ", "))
    }

    /// The whole reading as text: `context` (such as our own VPN's state), the path, the
    /// proxy list and the interfaces.
    static func report(context: String) async -> String {
        var lines = ["network reading (\(context))"]
        lines += await path()
        lines.append(scopedProxyInterfaces())
        lines += interfaces()
        return lines.joined(separator: "\n") + "\n"
    }

    /// Resumes a continuation once, from whichever of the path update and the timeout
    /// comes first.
    private final class Once: @unchecked Sendable {
        /// Guards `continuation`: the path handler and the timeout run on different queues.
        private let lock = NSLock()
        /// The waiting reader, until the first of the two answers takes it.
        private var continuation: CheckedContinuation<NWPath?, Never>?

        /// Holds `continuation` until one answer arrives.
        init(_ continuation: CheckedContinuation<NWPath?, Never>) {
            self.continuation = continuation
        }

        /// Answers the reader with `value` the first time; later calls do nothing, since a
        /// continuation resumed twice would crash.
        func resume(_ value: NWPath?) {
            let waiting = lock.withLock {
                defer { continuation = nil }
                return continuation
            }
            waiting?.resume(returning: value)
        }
    }
}
