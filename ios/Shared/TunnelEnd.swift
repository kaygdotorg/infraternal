/// Why the Packet Tunnel takes itself down, shared by the extension and the app (#580).

import Foundation

/// A reason the extension reports when it cancels its own tunnel.
///
/// The app turns the code into words itself: the domain and code are what it
/// relies on to cross from the extension's process to its own.
enum TunnelEnd: Int, CaseIterable, CustomNSError, LocalizedError {
    /// The server removed this device, or its certificate expired.
    case accessEnded = 1
    /// The OS kept refusing packets that the mesh delivered.
    case packetsRefused = 2
    /// The saved enrollment expired or failed its checks, and was erased.
    case savedEnrolmentUnusable = 3
    /// The saved enrollment could not be read or started this time. It is kept.
    case savedEnrolmentUnreadable = 4
    /// The tunnel was started with no saved enrollment to resume.
    case notJoined = 5
    /// The OS did not confirm that it had cleared the tunnel's network settings.
    case settingsUnconfirmed = 6

    /// The error domain both processes recognise.
    static let errorDomain = "InfraternalTunnel"

    /// The stable code carried across processes.
    var errorCode: Int { rawValue }

    /// The words shown to the person holding the phone.
    var errorDescription: String? { message }

    /// Attaches the words for system surfaces that read the error directly.
    var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: message] }

    /// What happened and what to do next.
    var message: String {
        switch self {
        case .accessEnded:
            "The server ended this device's access: it was removed, or its certificate expired. Joining again adds a new device; remove the old one on the web."
        case .packetsRefused:
            "iOS kept refusing mesh traffic, so this iPhone left your mesh. Tap Connect to reconnect."
        case .settingsUnconfirmed:
            "iOS didn’t confirm a network change, so this iPhone left your mesh. Tap Connect to reconnect."
        case .savedEnrolmentUnusable:
            "The saved join expired or can no longer be used. Joining again adds a new device; remove the old one on the web."
        case .savedEnrolmentUnreadable:
            "The saved join could not be started. Unlock the phone and connect again."
        case .notJoined:
            "This iPhone isn’t joined to your mesh. Join to reach your devices."
        }
    }

    /// Whether the app may replace its status with a reason it has just fetched.
    ///
    /// The system keeps returning the last reason until a new connection succeeds,
    /// and the answer arrives later, so everything is checked when it arrives: no
    /// join is running, the connection is still the shown profile's, and it is
    /// still down.
    static func mayShow(joining: Bool, isShownProfile: Bool, isDisconnected: Bool) -> Bool {
        !joining && isShownProfile && isDisconnected
    }

    /// Recognise a reason in an error the system hands back, ignoring every other error.
    init?(_ error: Error?) {
        guard let error = error as NSError?, error.domain == Self.errorDomain else { return nil }
        self.init(rawValue: error.code)
    }
}
