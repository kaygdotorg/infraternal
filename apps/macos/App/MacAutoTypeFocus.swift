/// The Mac's focus reader for auto-type: which process, window and element
/// have the keyboard, read through Accessibility (#888, plan slice S5).
///
/// It starts from the system-wide element's focused application, then reads
/// that app's focused window and focused element, the element's role and
/// subrole, and the window's title. Every element gets a short messaging
/// timeout before any call, so a hung app makes a read fail (and the run stop)
/// instead of stalling the card. Handles are the elements themselves: two are
/// the same when Core Foundation says they are equal (`CFEqual`, through the
/// elements' own hashing), never by a guessed window number.
///
/// The modifier keys are read from the hardware state, so a key the person is
/// still holding after the shortcut is seen even before any app gets it.

import ApplicationServices
import CoreGraphics

/// Reads focus through Accessibility.
final class MacAutoTypeFocusReader: AutoTypeFocusReader {
    /// How long one Accessibility call may take, in seconds. A default until
    /// measured on mac01 (plan "Measure in the build"); a slower app reads as
    /// unreadable, which fails closed.
    static let messagingTimeout: Float = 0.25

    /// The system-wide element, the start of every read.
    private let system: AXUIElement

    /// A reader with the timeout set on its starting element.
    init() {
        system = AXUIElementCreateSystemWide()
        AXUIElementSetMessagingTimeout(system, Self.messagingTimeout)
    }

    /// The pid of the focused application alone, or 0 when it cannot be read:
    /// one call fewer than ``focus()``, for a snapshot that must name the
    /// process before anything slower runs.
    func focusedPid() -> Int32 {
        guard let app = Self.element(system, kAXFocusedApplicationAttribute) else { return 0 }
        var pid: pid_t = 0
        guard AXUIElementGetPid(app, &pid) == .success, pid > 0 else { return 0 }
        return pid
    }

    /// See ``AutoTypeFocusReader/focus()``.
    func focus() -> AutoTypeFocus {
        guard let app = Self.element(system, kAXFocusedApplicationAttribute) else { return Self.nothing }
        var pid: pid_t = 0
        guard AXUIElementGetPid(app, &pid) == .success, pid > 0 else { return Self.nothing }
        let window = Self.element(app, kAXFocusedWindowAttribute)
        let focused = Self.element(app, kAXFocusedUIElementAttribute)
        return AutoTypeFocus(
            pid: pid,
            window: window.map { AutoTypeUIHandle(raw: $0) },
            element: focused.map { AutoTypeUIHandle(raw: $0) },
            role: focused.flatMap { Self.string($0, kAXRoleAttribute) },
            subrole: focused.flatMap { Self.string($0, kAXSubroleAttribute) },
            title: window.flatMap { Self.string($0, kAXTitleAttribute) }
        )
    }

    /// See ``AutoTypeFocusReader/modifiersHeld()``.
    func modifiersHeld() -> Bool {
        let held = CGEventSource.flagsState(.hidSystemState)
        return !held.intersection([.maskCommand, .maskControl, .maskAlternate, .maskShift]).isEmpty
    }

    #if DEBUG
    /// The focused element's text value, for the Debug probe's read-back of a
    /// test vector typed into another app. Never used outside Debug builds.
    func focusedValue() -> String? {
        guard let app = Self.element(system, kAXFocusedApplicationAttribute),
              let focused = Self.element(app, kAXFocusedUIElementAttribute) else { return nil }
        return Self.string(focused, kAXValueAttribute)
    }
    #endif

    /// Focus when nothing could be read: no process, so every check fails.
    private static let nothing = AutoTypeFocus(pid: 0, window: nil, element: nil, role: nil, subrole: nil, title: nil)

    /// The element in `attribute` of `owner`, with the timeout set, or nil.
    private static func element(_ owner: AXUIElement, _ attribute: String) -> AXUIElement? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(owner, attribute as CFString, &value) == .success, let value,
              CFGetTypeID(value) == AXUIElementGetTypeID() else { return nil }
        let found = value as! AXUIElement
        AXUIElementSetMessagingTimeout(found, messagingTimeout)
        return found
    }

    /// The string in `attribute` of `owner`, or nil.
    private static func string(_ owner: AXUIElement, _ attribute: String) -> String? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(owner, attribute as CFString, &value) == .success else { return nil }
        return value as? String
    }
}
