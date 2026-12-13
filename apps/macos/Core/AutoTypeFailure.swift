/// The one line a run leaves behind: why it stopped, or that it typed (#888,
/// plan slice S7).
///
/// Every stop says plainly what happened and whether anything was typed, and
/// never names a custom field (its name is vault data), a value, or the app
/// that holds secure input (the holder is an untrusted hint). A run that hit
/// any stop never shows the success note. The success note's app name comes
/// from the press snapshot and is a display hint only: the line is shown in the
/// status panel and never logged.

import Foundation

/// What the status panel says after a run.
enum AutoTypeOutcome: Equatable, Sendable {
    /// Every step was typed into the app named.
    case typed(appName: String)
    /// The run stopped.
    case stopped(AutoTypeStopReason, keysPosted: Int)

    /// The outcome of `result` for a run pressed over `appName`.
    init(_ result: AutoTypeRunResult, appName: String) {
        switch result {
        case .typed: self = .typed(appName: appName)
        case let .stopped(reason, keysPosted): self = .stopped(reason, keysPosted: keysPosted)
        }
    }

    /// Whether this is a stop, drawn as a warning.
    var isStop: Bool {
        if case .stopped = self { return true }
        return false
    }

    /// The line, as one sentence or two.
    var line: String {
        switch self {
        case let .typed(appName):
            return "Typed into \(appName)."
        case let .stopped(reason, keysPosted):
            return Self.stopLine(reason, typedSome: keysPosted > 0)
        }
    }

    /// The stop line for `reason`; `typedSome` says whether any key went out
    /// before it.
    private static func stopLine(_ reason: AutoTypeStopReason, typedSome: Bool) -> String {
        let stopped = typedSome ? "so typing stopped" : "so nothing was typed"
        switch reason {
        case .modifiersHeld:
            return "A key was still held down, \(stopped)."
        case .focusMoved:
            return "The window or field changed, \(stopped)."
        case .titleChanged:
            return "The window's title changed, \(stopped)."
        case .focusDidNotSettle:
            return "The next field didn't take the keyboard in time, \(stopped)."
        case .visibleTextField:
            return "That field shows what you type, \(stopped) before the hidden value."
        case .notASecureField:
            return "That isn't a password field, \(stopped) before the hidden value."
        case .valueUnavailable:
            return "The entry couldn't be read, \(stopped)."
        case .keyRefused:
            return "macOS didn't take a key, \(stopped)."
        case .layoutCannotType:
            return "Your keyboard layout can't type a character in this entry, \(stopped)."
        case let .secureInput(kind):
            return secureInputLine(kind, typedSome: typedSome)
        case .ended:
            return "Auto-type was stopped, \(stopped)."
        case .permissionLost:
            return "Auto-type isn't allowed anymore, \(stopped). Allow it again in System Settings."
        case .identityChanged:
            return "The app changed while typing, \(stopped)."
        case let .unverifiedTarget(kind):
            guard typedSome else { return "This app's signature can't be checked, so nothing was typed." }
            return "This app's signature can't be checked, so typing stopped before \(fieldName(kind))."
        }
    }

    /// How a stop line names the kind of guarded field it stopped before; never
    /// a custom field's own name.
    private static func fieldName(_ kind: AutoTypeGuardedKind) -> String {
        switch kind {
        case .password: "the password"
        case .code: "the one-time code"
        case .protectedField: "a protected field"
        }
    }

    /// The secure-input line: before the first key, or before the kind of
    /// guarded field that refused.
    private static func secureInputLine(_ kind: AutoTypeGuardedKind?, typedSome: Bool) -> String {
        guard typedSome else { return "Secure typing is on, so nothing was typed. Use AutoFill." }
        guard let kind else { return "Secure typing is on, so typing stopped. Use AutoFill." }
        return "Secure typing is on, so typing stopped before \(fieldName(kind)). Use AutoFill."
    }
}
