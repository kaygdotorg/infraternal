/// Where this phone stands with its server, and what the screen may offer (#580).

import Foundation

/// A phone that holds an accepted join keeps it across restarts and reuses it.
///
/// Every join adds a device to the server, so a phone that keeps one offers no
/// new join. Only "Forget this device", which the person confirms, or the end of
/// the kept join makes a new one possible.
enum DeviceStanding: Equatable {
    /// No join is kept: the person may join.
    case notJoined
    /// A join is being prepared or waits for approval.
    case joining
    /// The join is being erased; nothing else may start until that ends.
    case forgetting
    /// A join is kept and the tunnel is off.
    case off
    /// A join is kept and the tunnel is up or coming up.
    case on

    /// The standing from what the app knows. Forgetting, then a join in progress,
    /// come first: each owns the screen until it ends.
    static func of(keepsJoin: Bool, joining: Bool, tunnelUp: Bool, forgetting: Bool = false) -> DeviceStanding {
        if forgetting { return .forgetting }
        if joining { return .joining }
        guard keepsJoin else { return .notJoined }
        return tunnelUp ? .on : .off
    }

    /// Whether a new join may start.
    var mayJoin: Bool { self == .notJoined }

    /// Whether a join may rewrite the VPN profile. A running tunnel is asked
    /// first: if it keeps a join, or cannot say, its profile stays as it is.
    static func mayRewriteProfile(tunnelRunning: Bool, extensionKeepsJoin: Bool?) -> Bool {
        !tunnelRunning || extensionKeepsJoin == false
    }

    /// Whether a failed join stops the tunnel it started. Not when the extension
    /// answered that it keeps a join: that tunnel is the kept join's, resumed.
    static func stopsTunnelAfterFailedJoin(extensionKeepsJoin: Bool) -> Bool {
        !extensionKeepsJoin
    }

    /// Whether the app may still use a report it asked for. The tunnel, the profile
    /// or what the app is doing can change while the extension answers.
    static func takesReport(busy: Bool, isShownProfile: Bool, status: TunnelStart.Status) -> Bool {
        !busy && isShownProfile && status == .connected
    }

    /// Whether a join survives the tunnel ending for `reason`. It does not when
    /// the extension has erased it, and then only a new join reconnects.
    static func keepsJoin(after reason: TunnelEnd) -> Bool {
        switch reason {
        case .accessEnded, .savedEnrolmentUnusable, .notJoined:
            false
        case .packetsRefused, .savedEnrolmentUnreadable, .settingsUnconfirmed:
            true
        }
    }
}

/// How the app reads the extension's report beside the tunnel's status.
extension MeshReport {
    /// The report still true at `status`: only a connected tunnel has one. While
    /// it connects again, an earlier "Connected" would be a claim about the past.
    static func current(_ report: MeshReport?, at status: TunnelStart.Status) -> MeshReport? {
        status == .connected ? report : nil
    }

    /// What the screen says about this iPhone's own mesh connection at `status`, until
    /// the extension reports.
    ///
    /// Every status has words, the stopped ones too. iOS stops this tunnel without a reason
    /// when another VPN connects (only one runs at a time), and the extension then has no
    /// end to report. With no words for "disconnected", the row kept saying the tunnel was
    /// on above a Connect button (#726, 2026-12-10). The extension's reason, when it has
    /// one, still replaces these words after the stop.
    ///
    /// The words name whose connection it is. kayg found a bare "VPN on" misleading on
    /// 2026-12-10: it read as this app's connection while another VPN was the one
    /// connected (the owner's words are in TASTE). Never a bare "VPN on" or "VPN off".
    static func words(at status: TunnelStart.Status) -> (title: String, detail: String) {
        switch status {
        case .connected: ("Connecting to your mesh", "Waiting for the server to sign this iPhone in.")
        case .connecting: ("Connecting to your mesh", "This iPhone is joining your mesh.")
        case .reasserting: ("Reconnecting to your mesh", "The connection is coming back.")
        case .disconnected, .disconnecting, .invalid: offWords
        }
    }

    /// What the "This iPhone" row shows: its title, and the line under it, or nil when
    /// the row shows none.
    ///
    /// While the tunnel is up, the extension's report decides the title ("Connected to your
    /// mesh") and no line is shown; `status` and `detail` then still hold the words set
    /// when the tunnel came up, which only stand in until the first report. Diagnostics
    /// use this too: they quoted the raw fields and said "Waiting for the server to sign
    /// this iPhone in" for an iPhone the screen showed as connected (#726, kayg's
    /// diagnostics 2026-12-10).
    static func shown(standing: DeviceStanding, report: MeshReport?, status: String,
                      detail: String) -> (title: String, detail: String?) {
        guard standing == .on else { return (status, detail) }
        return (report?.headline ?? status, nil)
    }

    /// The words while this iPhone keeps a join and its mesh connection is off.
    static let offWords: (title: String, detail: String) =
        ("Not connected to your mesh", "Connect to reach your devices.")
}

/// The join this app knows the extension keeps. It holds no secret: the key and
/// certificate stay in the extension's keychain item.
struct KeptJoin: Codable, Equatable {
    /// The server's address.
    let server: String
    /// The name the device joined under.
    let deviceName: String
    /// The VPN profile the extension ties its saved join to. Another profile, as
    /// after the VPN was removed in Settings, cannot resume it.
    let profile: String
    /// The enrolled device UUID on the server, used to link Console sign-ins (D427).
    let hostId: String?

    /// Creates a kept-join record, optionally carrying the enrolled device UUID.
    init(server: String, deviceName: String, profile: String, hostId: String? = nil) {
        self.server = server
        self.deviceName = deviceName
        self.profile = profile
        self.hostId = hostId
    }

    /// The defaults key the record is stored under.
    static let key = "kept-join"

    /// Reads the record, if it still belongs to `profile`.
    static func load(from defaults: UserDefaults, profile: String?) -> KeptJoin? {
        guard let data = defaults.data(forKey: key),
              let join = try? JSONDecoder().decode(KeptJoin.self, from: data),
              join.profile == profile else { return nil }
        return join
    }

    /// Stores the record.
    func save(to defaults: UserDefaults) {
        if let data = try? JSONEncoder().encode(self) { defaults.set(data, forKey: Self.key) }
    }

    /// Removes any record.
    static func clear(from defaults: UserDefaults) { defaults.removeObject(forKey: key) }
}
