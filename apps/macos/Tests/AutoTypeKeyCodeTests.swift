/// Tests of how auto-type keys become key events (`Core/AutoTypeKeyCodes.swift`,
/// #888, plan slice S5). The layouts here are small fakes that answer for a
/// few key codes, so the tests need no Mac.

import Foundation

/// A fake layout: `table` answers for (code, shift); everything else makes nothing.
func fakeLayout(_ table: [UInt16: (plain: AutoTypeLayoutOutput, shifted: AutoTypeLayoutOutput)],
                keyboardType: UInt32 = 40) -> AutoTypeLayoutMap {
    AutoTypeLayoutMap.build(keyboardType: keyboardType) { code, shift in
        guard let entry = table[code] else { return .none }
        return shift ? entry.shifted : entry.plain
    }
}

/// Runs every key-event test; called from `main.swift`.
func keyCodeTests() {
    checks.test("special keys have their own codes, and the carrier types nothing") {
        let keys: [AutoTypeSpecialKey] = [.tab, .enter, .escape, .up, .down, .left, .right, .home, .end,
                                          .backspace, .delete] + (1...16).map(AutoTypeSpecialKey.function)
        let codes = keys.map(AutoTypeKeyCode.of)
        checks.equal(Set(codes).count, keys.count)
        checks.equal(AutoTypeKeyCode.of(.tab), 0x30)
        checks.equal(AutoTypeKeyCode.of(.enter), 0x24)
        checks.equal(AutoTypeKeyCode.of(.function(1)), 0x7A)
        checks.equal(AutoTypeKeyCode.of(.function(16)), 0x6A)
        // Code 0 is the A key: an app that ignores the text would get "a".
        checks.expect(AutoTypeKeyCode.unicodeCarrier != 0, "the carrier is not the A key")
        checks.expect(!codes.contains(AutoTypeKeyCode.unicodeCarrier), "the carrier is no key the run presses")
    }

    checks.test("the Unicode route presses the carrier, with Shift only when asked") {
        // The stroke holds no character: the sink takes it from the key itself.
        checks.equal(AutoTypeKeyEvents.stroke(for: .scalar("\u{1F511}", shift: false), route: .unicode, layout: nil),
                     AutoTypeStroke(code: AutoTypeKeyCode.unicodeCarrier, shift: false))
        checks.equal(AutoTypeKeyEvents.stroke(for: .special(.tab, shift: true), route: .unicode, layout: nil),
                     AutoTypeStroke(code: 0x30, shift: true))
        checks.expect(AutoTypeKeyEvents.canType("anything \u{E9}".unicodeScalars, route: .unicode, layout: nil),
                      "the Unicode route types any character")
    }

    checks.test("a layout map keeps one key per character and leaves out accent keys") {
        let layout = fakeLayout([
            0x00: (.scalar("a"), .scalar("A")),
            0x0E: (.scalar("e"), .scalar("E")),
            0x1D: (.scalar("0"), .scalar(")")),
            0x52: (.scalar("0"), .scalar("0")),
            0x32: (.dead, .scalar("~")),
            0x24: (.scalar("\r"), .scalar("\r")),
        ])
        checks.equal(layout.key(for: "a"), AutoTypeLayoutKey(code: 0x00, shift: false))
        checks.equal(layout.key(for: "A"), AutoTypeLayoutKey(code: 0x00, shift: true))
        // The main row beats the keypad.
        checks.equal(layout.key(for: "0"), AutoTypeLayoutKey(code: 0x1D, shift: false))
        checks.equal(layout.key(for: "~"), AutoTypeLayoutKey(code: 0x32, shift: true))
        checks.equal(layout.key(for: "`"), nil)
        checks.equal(layout.key(for: "\r"), nil)
        // The key-code route types what the layout makes, and refuses the rest.
        checks.equal(AutoTypeKeyEvents.stroke(for: .scalar("A", shift: false), route: .keyCode, layout: layout),
                     AutoTypeStroke(code: 0x00, shift: true))
        checks.equal(AutoTypeKeyEvents.stroke(for: .scalar("\u{E9}", shift: false), route: .keyCode, layout: layout), nil)
        checks.expect(!AutoTypeKeyEvents.canType("cafe".unicodeScalars, route: .keyCode, layout: layout),
                      "c and f are not on this layout")
        checks.expect(AutoTypeKeyEvents.canType("Ae0".unicodeScalars, route: .keyCode, layout: layout), "all present")
        checks.expect(!AutoTypeKeyEvents.canType("a".unicodeScalars, route: .keyCode, layout: nil),
                      "no layout, no key-code route")
    }

    checks.test("the key-code route follows the layout, not the key's printed letter") {
        // On a Colemak-style layout the key where QWERTY has E makes F.
        let colemak = fakeLayout([0x0E: (.scalar("f"), .scalar("F")), 0x03: (.scalar("t"), .scalar("T"))])
        checks.equal(AutoTypeKeyEvents.stroke(for: .scalar("f", shift: false), route: .keyCode, layout: colemak)?.code,
                     0x0E)
    }

    checks.test("a shifted main-row key beats a plain keypad key") {
        // Keypad keys act differently in terminals and guests, so `*` is
        // Shift-8 and `+` is Shift-=, even though the keypad makes them unshifted.
        let layout = fakeLayout([
            0x1C: (.scalar("8"), .scalar("*")),
            0x18: (.scalar("="), .scalar("+")),
            0x43: (.scalar("*"), .scalar("*")),
            0x45: (.scalar("+"), .scalar("+")),
            0x4B: (.scalar("/"), .scalar("/")),
        ])
        checks.equal(layout.key(for: "*"), AutoTypeLayoutKey(code: 0x1C, shift: true))
        checks.equal(layout.key(for: "+"), AutoTypeLayoutKey(code: 0x18, shift: true))
        // With no main-block key for it, the keypad still serves.
        checks.equal(layout.key(for: "/"), AutoTypeLayoutKey(code: 0x4B, shift: false))
    }

    checks.test("the map keeps the keyboard type it was read for") {
        // The sink stamps it on each event, so an ISO keyboard's swapped keys
        // make what the map says.
        checks.equal(fakeLayout([:], keyboardType: 41).keyboardType, 41)
    }

    checks.test("no app code ever reads other apps' keys") {
        // Auto-type posts keys and reads focus; it never watches keystrokes.
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        // flagsState is allowed: the run reads whether modifiers are held.
        let forbidden = ["tapCreate", "addGlobalMonitorForEvents", "IOHIDManager", "IOHIDDevice", "keyState("]
        for folder in ["Core", "App", "Shared"] {
            let files = try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent(folder).path)
            for file in files where file.hasSuffix(".swift") {
                let text = try String(contentsOf: root.appendingPathComponent("\(folder)/\(file)"), encoding: .utf8)
                for name in forbidden {
                    checks.expect(!text.contains(name), "\(file) never uses \(name)")
                }
            }
        }
    }

    checks.test("auto-type's permission needs both in-process answers") {
        checks.expect(AutoTypePermission(accessibility: true, postEvents: true).granted, "both")
        checks.expect(!AutoTypePermission(accessibility: true, postEvents: false).granted, "no posting")
        checks.expect(!AutoTypePermission(accessibility: false, postEvents: true).granted, "no reading")
    }
}
