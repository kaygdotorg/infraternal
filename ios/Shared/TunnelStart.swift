/// Judges the tunnel statuses seen after the app asks for a start (#580).

import Foundation

/// The progress of one requested tunnel start.
///
/// iOS keeps reporting "disconnected" for a moment after it accepts a start,
/// especially just after a new VPN profile is saved. That is not a failure: a
/// start has failed only if it began and then fell back, so the app waits
/// quietly until then, within its own time limit.
struct TunnelStart {
    /// The statuses the system reports.
    enum Status {
        /// The system has no usable configuration to report on.
        case invalid
        /// No tunnel is running.
        case disconnected
        /// The tunnel is starting.
        case connecting
        /// The tunnel is running.
        case connected
        /// The running tunnel is re-establishing itself.
        case reasserting
        /// The tunnel is stopping.
        case disconnecting
    }

    /// What the app should do next.
    enum Verdict: Equatable {
        /// Look again shortly.
        case waiting
        /// The tunnel is running.
        case up
        /// The start began and ended without a running tunnel.
        case failed
    }

    /// Whether the system has been seen starting the tunnel.
    private var began = false

    /// Takes the next status seen.
    mutating func observe(_ status: Status) -> Verdict {
        switch status {
        case .connected:
            return .up
        case .connecting, .reasserting:
            began = true
            return .waiting
        case .disconnecting:
            return .waiting
        case .disconnected, .invalid:
            return began ? .failed : .waiting
        }
    }
}
