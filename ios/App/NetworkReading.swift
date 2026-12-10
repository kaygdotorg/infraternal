/// A diagnostics-only reading of the iPhone's network interfaces (#726, Q-V1 step 1).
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
/// diagnostics" as `network.txt`. Nothing on screen reads it.

import Foundation
import Network

/// Reads the interface list and the system's current path, as plain text lines.
enum NetworkReading {
    /// One line per interface, sorted by name, such as
    /// `utun4 up point-to-point: ipv4, ipv6-link-local`.
    static func interfaces() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return ["interfaces: unreadable"] }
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
            queue.asyncAfter(deadline: .now() + .milliseconds(Int(timeout.components.seconds * 1000))) {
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
        private let lock = NSLock()
        private var continuation: CheckedContinuation<NWPath?, Never>?

        init(_ continuation: CheckedContinuation<NWPath?, Never>) {
            self.continuation = continuation
        }

        func resume(_ value: NWPath?) {
            let waiting = lock.withLock {
                defer { continuation = nil }
                return continuation
            }
            waiting?.resume(returning: value)
        }
    }
}
