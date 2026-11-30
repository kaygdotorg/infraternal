/// The macOS permissions the app guides a person through (D238, #580).
///
/// A grant counts only when the process that uses it reports it: the infraternal agent
/// for Local Network, the capture app for the two desktop permissions. Opening System
/// Settings proves nothing.

import Foundation

/// One permission the app can help with.
enum Permission: Equatable, CaseIterable {
    /// Direct links to machines on the same network (the infraternal agent).
    case localNetwork
    /// Sharing an app window (the capture app).
    case screenRecording
    /// Controlling a shared window (the capture app).
    case accessibility

    /// The permission's name, as the app says it.
    var name: String {
        switch self {
        case .localNetwork: "Local Network"
        case .screenRecording: "Screen Recording"
        case .accessibility: "Accessibility"
        }
    }

    /// One line about what it lets this Mac do.
    var why: String {
        switch self {
        case .localNetwork: "Lets this Mac connect directly to nearby mesh machines."
        case .screenRecording: "Lets this Mac share an app window."
        case .accessibility: "Lets you control a shared window."
        }
    }

    /// The name macOS shows for the pane on version `major`.
    func paneName(major: Int = ProcessInfo.processInfo.operatingSystemVersion.majorVersion) -> String {
        switch self {
        case .localNetwork: "Privacy & Security > Local Network"
        case .screenRecording: "Privacy & Security > Screen & System Audio Recording"
        // macOS 27 renamed the Accessibility pane.
        case .accessibility:
            major >= 27 ? "Privacy & Security > Device Control and Data Access" : "Privacy & Security > Accessibility"
        }
    }

    /// The entry to turn on in that pane.
    var entry: String {
        self == .localNetwork ? "infraternal" : "InfraternalCaptureHelper"
    }

    /// The System Settings pane.
    var pane: SettingsPane {
        switch self {
        case .localNetwork: .localNetwork
        case .screenRecording: .screenRecording
        case .accessibility: .accessibility
        }
    }

    /// The command's word for asking macOS to show its prompt, where it can.
    var request: String? {
        switch self {
        case .localNetwork: nil
        case .screenRecording: "screen_recording"
        case .accessibility: "accessibility"
        }
    }
}

/// What one permission's row shows.
enum PermissionRow: Equatable {
    /// The app is waiting for the person to turn it on.
    case waiting
    /// It was just confirmed.
    case justGranted
    /// It is on.
    case allowed
    /// It is off, as far as the app knows: offer the step.
    case off
    /// The capture app did not answer the last question.
    case unanswered
}

/// What the capture app says it may do.
struct Permissions: Equatable {
    /// Whether it may read the screen.
    let screenRecording: Bool
    /// Whether it may post input.
    let accessibility: Bool

    /// Whether this permission is granted; `nil` for one the capture app doesn't hold.
    func has(_ permission: Permission) -> Bool? {
        switch permission {
        case .localNetwork: nil
        case .screenRecording: screenRecording
        case .accessibility: accessibility
        }
    }
}

/// Asks up to three times, `pause` apart, until there is an answer. An attempt
/// that took longer than `slow` ran into its own time limit and is not repeated.
@MainActor
func firstAnswer<Answer>(pause: Duration, slow: Duration, _ ask: @MainActor () async -> Answer?) async -> Answer? {
    let clock = ContinuousClock()
    for attempt in 1...3 {
        let started = clock.now
        let answer = await ask()
        if answer != nil || attempt == 3 || Task.isCancelled || started.duration(to: clock.now) > slow {
            return answer
        }
        // sleep: whatever else macOS was launching needs a moment.
        try? await Task.sleep(for: pause)
        if Task.isCancelled { break }
    }
    return nil
}
