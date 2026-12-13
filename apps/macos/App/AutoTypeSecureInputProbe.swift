/// The Debug secure-input probe for auto-type (#888, plan slice S7): answers
/// the paper's open measurements about Secure Event Input on this macOS.
///
/// It reuses the key-arrival probe's stage, started with its secure field
/// focused (`-AutoTypeTypeStage -AutoTypeTypeFocus secure`); a secure field that
/// has the keyboard turns Secure Event Input on. The typist
/// (`-AutoTypeTypeProbe -AutoTypeSecureInputProbe -AutoTypeTypeTarget <pid>`)
/// waits for that field, prints whether secure input is on and the macOS
/// version, then, bypassing the run's fail-closed rule on purpose, sends a fixed
/// vector and Return straight to the stage:
/// - row (a): with the real sink, on the route `-AutoTypeTypeRoute` names;
/// - row (d), for owner question 4 only, with `-AutoTypeAXWrite`: writes the
///   vector as the focused element's Accessibility value, then presses Return.
/// The stage then prints `secure-arrived=true|false`. Rows (b), Terminal's
/// Secure Keyboard Entry in a background window, and (c), whether the S6
/// shortcut fires under secure input, are run by hand with the steps in
/// `scripts/macos-autotype-type-probe`.
///
/// The vectors are fixed test values, not secrets. Release builds have none of
/// this, and the product never bypasses the rule.

#if DEBUG
import ApplicationServices
import Foundation

/// The secure-input probe's typist.
@MainActor
enum AutoTypeSecureInputProbe {
    /// The vector sent as keys.
    nonisolated static let keysVector = "probe-secure-1"
    /// The vector written as an Accessibility value.
    nonisolated static let writeVector = "probe-ax-1"

    /// Whether this launch writes the value instead of posting keys.
    nonisolated static var writes: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeAXWrite") }

    /// What the stage's secure field should hold afterwards.
    nonisolated static var expected: String { writes ? writeVector : keysVector }

    /// Waits for the stage's secure field, sends the vector, and quits.
    static func run() async {
        let permission = MacAutoTypePermission.current()
        guard permission.granted else { return finish("fail reason=permission") }
        let wanted = Int32(AutoTypeTypeProbe.argument("-AutoTypeTypeTarget") ?? "") ?? 0
        guard wanted > 0 else { return finish("fail reason=no-target") }
        let reader = MacAutoTypeFocusReader()
        var ready = false
        for _ in 0..<200 {
            let now = reader.focus()
            if now.pid == wanted, now.fieldClass == .secure {
                ready = true
                break
            }
            await MacAutoTypeClock().wait(milliseconds: 50)
        }
        guard ready else { return finish("fail reason=secure-field-never-focused") }
        let version = ProcessInfo.processInfo.operatingSystemVersion
        say("AUTOTYPE_SECURE_PROBE macos=\(version.majorVersion).\(version.minorVersion) "
            + "secure-input-on=\(MacAutoTypeSecureInput.isOn()) row=\(writes ? "d" : "a") "
            + "route=\(AutoTypeTypeProbe.route == .unicode ? "unicode" : "keycode")")
        guard let sink = MacAutoTypeKeySink(pid: wanted, route: AutoTypeTypeProbe.route, pressed: nil) else {
            return finish("fail reason=sink-refused")
        }
        if writes {
            say("AUTOTYPE_SECURE_PROBE ax-write=\(writeValue(writeVector))")
        } else {
            for scalar in keysVector.unicodeScalars {
                guard sink.post(.scalar(scalar, shift: false), to: wanted) else { return finish("fail reason=key-refused") }
                await MacAutoTypeClock().wait(milliseconds: 10)
            }
        }
        _ = sink.post(.special(.enter, shift: false), to: wanted)
        finish("sent")
    }

    /// Writes `value` as the focused element's value; the status as a number.
    private static func writeValue(_ value: String) -> Int32 {
        let system = AXUIElementCreateSystemWide()
        var focused: CFTypeRef?
        let read = AXUIElementCopyAttributeValue(system, kAXFocusedUIElementAttribute as CFString, &focused)
        guard read == .success, let focused, CFGetTypeID(focused) == AXUIElementGetTypeID() else {
            return read.rawValue
        }
        let element = focused as! AXUIElement
        return AXUIElementSetAttributeValue(element, kAXValueAttribute as CFString, value as CFString).rawValue
    }

    /// Prints one probe line at once.
    private static func say(_ line: String) {
        print(line)
        fflush(stdout)
    }

    /// Prints the last line and quits.
    private static func finish(_ result: String) {
        say("AUTOTYPE_SECURE_PROBE result=\(result)")
        exit(0)
    }
}
#endif
