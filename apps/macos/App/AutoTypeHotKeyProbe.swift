/// The Debug global-shortcut probe for auto-type (#888, plan slice S6): proves
/// that the default shortcut fires while another app is in front, and that the
/// press snapshot reads that app.
///
/// - `-AutoTypeHotKeyProbe` runs in the background with no window, registers
///   the default Type all shortcut, then waits up to 30 s for the press
///   and prints the snapshot (pid, role, subrole, field class, title length,
///   identity kind, whether the process mark was read) and how long the
///   snapshot took. The title itself is never printed: it is the person's
///   window title.
/// - `-AutoTypeHotKeySend` is a second process. It first tries to register the
///   same keys while the listener holds them and prints what the system said:
///   the measured answer to whether an exclusive registration in one app
///   refuses the same keys in another (the row error's path). Then it presses
///   the keys once through the system's event stream, which needs the
///   permission to post events for this Debug build, the same grant as the
///   key-arrival probe (`scripts/macos-autotype-type-probe`). With
///   `-AutoTypeHotKeyRegisterOnly` it only tries the registration, and a person
///   presses the keys.
///
/// Opening the card on the press is not part of this probe: the card is wired
/// to the shortcut in plan slice S8. Release builds have none of this.

#if DEBUG
import CoreGraphics
import Foundation

/// The probe's launch arguments and its run.
@MainActor
enum AutoTypeHotKeyProbe {
    /// Which side of the probe this launch is, or nil for neither.
    enum Role: Equatable {
        /// The background copy that registers and waits.
        case listener
        /// The copy that presses the keys.
        case sender
    }

    /// This launch's role.
    nonisolated static var role: Role? {
        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("-AutoTypeHotKeyProbe") { return .listener }
        if arguments.contains("-AutoTypeHotKeySend") { return .sender }
        return nil
    }

    /// The registrar, kept for the life of the probe.
    private static var keys: MacAutoTypeHotKeys?

    /// Runs this launch's side of the probe.
    static func run() {
        switch role {
        case .listener: listen()
        case .sender: send()
        case nil: break
        }
    }

    /// Registers the default shortcut, checks a second registration is refused,
    /// and waits for the press.
    private static func listen() {
        guard let shortcut = AutoTypeShortcut.standard(.typeAll) else { return finish("fail reason=no-default") }
        let keys = MacAutoTypeHotKeys()
        self.keys = keys
        let failures = keys.apply([.typeAll: shortcut])
        say("AUTOTYPE_HOTKEY_PROBE registered=\(failures[.typeAll].map(String.init(describing:)) ?? "ok") "
            + "keys=\(shortcut.label(keyName: MacAutoTypeLayout.keyName))")
        guard failures.isEmpty else { return finish("fail reason=register") }
        keys.onPress = { press in
            let focus = press.focus
            say("AUTOTYPE_HOTKEY_PROBE pressed action=\(press.action.rawValue) pid=\(focus.pid) "
                + "role=\(focus.role ?? "none") subrole=\(focus.subrole ?? "none") class=\(focus.fieldClass) "
                + "title-chars=\(focus.title?.count ?? 0) identity=\(kind(press.identity)) "
                + "mark=\(press.mark != nil) snapshot-us=\(press.snapshotNanoseconds / 1000)")
            let own = focus.pid == ProcessInfo.processInfo.processIdentifier
            finish(own ? "fail reason=own-app-in-front" : "pass")
        }
        say("AUTOTYPE_HOTKEY_PROBE waiting")
        Task {
            // sleep: the probe's deadline for the press; real by design.
            try? await Task.sleep(nanoseconds: 30_000_000_000)
            finish("timeout")
        }
    }

    /// Tries the same registration from this second process, then presses the
    /// default shortcut once through the system's event stream.
    private static func send() {
        guard let shortcut = AutoTypeShortcut.standard(.typeAll) else { return finish("fail reason=no-default") }
        let other = MacAutoTypeHotKeys()
        let answer = other.apply([.typeAll: shortcut])
        // Let go at once, so this copy never takes the press it is about to send.
        _ = other.apply([:])
        say("AUTOTYPE_HOTKEY_PROBE cross-process-registration="
            + "\(answer[.typeAll].map(String.init(describing:)) ?? "ok")")
        if ProcessInfo.processInfo.arguments.contains("-AutoTypeHotKeyRegisterOnly") { return finish("registered-only") }
        guard let source = CGEventSource(stateID: .hidSystemState),
              let down = CGEvent(keyboardEventSource: source, virtualKey: shortcut.keyCode, keyDown: true),
              let up = CGEvent(keyboardEventSource: source, virtualKey: shortcut.keyCode, keyDown: false) else {
            return finish("fail reason=events")
        }
        let flags: CGEventFlags = [.maskControl, .maskAlternate, .maskCommand]
        for event in [down, up] {
            event.flags = flags
            event.post(tap: .cghidEventTap)
        }
        // Then let go of the modifiers, Command, Option, Control, as a person's
        // hand does. Without these the system state kept all three down after
        // the chord, and the end-to-end run waited out its modifier cap and
        // stopped with modifiersHeld (#888, mac01).
        let releases: [(CGKeyCode, CGEventFlags)] = [
            (0x37, [.maskControl, .maskAlternate]), (0x3A, [.maskControl]), (0x3B, []),
        ]
        for (key, left) in releases {
            guard let release = CGEvent(keyboardEventSource: source, virtualKey: key, keyDown: false) else {
                return finish("fail reason=events")
            }
            release.type = .flagsChanged
            release.flags = left
            release.post(tap: .cghidEventTap)
        }
        say("AUTOTYPE_HOTKEY_PROBE sent keys=\(shortcut.label()) post-events=\(CGPreflightPostEventAccess())")
        guard ProcessInfo.processInfo.arguments.contains("-AutoTypeHotKeyHold") else { return finish("sent") }
        // The end-to-end probe's `held` case: Shift goes down after the
        // chord and stays down past the run's wait for modifiers.
        guard let shiftDown = CGEvent(keyboardEventSource: source, virtualKey: 0x38, keyDown: true),
              let shiftUp = CGEvent(keyboardEventSource: source, virtualKey: 0x38, keyDown: false) else {
            return finish("fail reason=events")
        }
        shiftDown.flags = .maskShift
        shiftDown.post(tap: .cghidEventTap)
        say("AUTOTYPE_HOTKEY_PROBE holding=shift")
        Task { @MainActor in
            // What the run's modifier check reads (MacAutoTypeFocusReader), once
            // the posted Shift has had time to reach the system state, and again
            // just before it is let go: if it never shows, `held` cannot pass.
            // sleep: give the posted event time to land; real by design.
            try? await Task.sleep(nanoseconds: 100_000_000)
            say("AUTOTYPE_HOTKEY_PROBE reader-sees-shift-early=\(Self.shiftSeen())")
            // sleep: hold past the card and the run's modifier cap; real by design.
            try? await Task.sleep(nanoseconds: UInt64(AutoTypeRunTiming.modifierCapMilliseconds + 1_900) * 1_000_000)
            say("AUTOTYPE_HOTKEY_PROBE reader-sees-shift-late=\(Self.shiftSeen())")
            shiftUp.flags = []
            shiftUp.post(tap: .cghidEventTap)
            finish("sent")
        }
    }

    /// Whether the system state the run's modifier check reads has Shift down.
    private static func shiftSeen() -> Bool { CGEventSource.flagsState(.hidSystemState).contains(.maskShift) }

    /// The identity's kind only, never its names.
    private static func kind(_ identity: AutoTypeAppIdentity) -> String {
        switch identity {
        case .team: "team"
        case .apple: "apple"
        case .none: "none"
        }
    }

    /// Prints one probe line at once.
    private static func say(_ line: String) {
        print(line)
        fflush(stdout)
    }

    /// Prints the last line and quits.
    private static func finish(_ result: String) {
        say("AUTOTYPE_HOTKEY_PROBE result=\(result)")
        exit(0)
    }
}
#endif
