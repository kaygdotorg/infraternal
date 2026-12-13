/// How a typing run's keys become key strokes, as plain data the Mac's key sink
/// posts (#888, plan slice S5).
///
/// Every key is a key down and a key up with their flags set explicitly: empty,
/// or Shift alone, and never Command, Control or Option. A character goes one
/// of two routes, chosen per entry or per app and never guessed from the
/// field's class:
/// - the Unicode route (the default): the event carries the character as its
///   text, on a carrier key that types nothing by itself;
/// - the key-code route: the event is the key that makes the character on the
///   current keyboard layout, for apps that ignore the text. The layout is read
///   once at the start of the run (``AutoTypeLayoutMap``); a character it cannot
///   make, or that needs an accent key first, refuses the whole run before its
///   first key (``AutoTypeStopReason/layoutCannotType``).
///
/// This file has no system calls, so the tables and the route rules are tested
/// without a Mac. The system side is `App/MacAutoTypeKeys.swift` and
/// `App/MacAutoTypeLayout.swift`.

import Foundation

/// The virtual key codes the run uses.
enum AutoTypeKeyCode {
    /// The key a Unicode-route character rides on. It is F20: a key with no
    /// character on any layout and bound to nothing by default, so an app that
    /// ignores the event's text gets a key that does nothing. Code 0, which some
    /// tools use, is the A key, so such an app would get "a" for every
    /// character. A default until measured: the S5 probe records what an app
    /// that ignores the text receives (plan "Measure in the build").
    static let unicodeCarrier: UInt16 = 0x5A

    /// The virtual key code of `key`.
    static func of(_ key: AutoTypeSpecialKey) -> UInt16 {
        switch key {
        case .tab: 0x30
        case .enter: 0x24
        case .escape: 0x35
        case .up: 0x7E
        case .down: 0x7D
        case .left: 0x7B
        case .right: 0x7C
        case .home: 0x73
        case .end: 0x77
        case .backspace: 0x33
        case .delete: 0x75
        case let .function(number): functionKeys[min(max(number, 1), functionKeys.count) - 1]
        }
    }

    /// F1 to F16 in order. The sequence language allows only 1...16; a number
    /// outside it is clamped rather than trapping, and the parser never makes one.
    private static let functionKeys: [UInt16] = [
        0x7A, 0x78, 0x63, 0x76, 0x60, 0x61, 0x62, 0x64,
        0x65, 0x6D, 0x67, 0x6F, 0x69, 0x6B, 0x71, 0x6A,
    ]
}

/// How a run's characters become key events. Chosen per entry or per app.
enum AutoTypeKeyRoute: Equatable, Sendable {
    /// The character rides as the event's text on ``AutoTypeKeyCode/unicodeCarrier``.
    case unicode
    /// The character is the key that makes it on the current layout.
    case keyCode
}

/// What one key of a layout makes, as the layout says.
enum AutoTypeLayoutOutput: Equatable, Sendable {
    /// One character.
    case scalar(Unicode.Scalar)
    /// An accent key: it makes nothing alone and changes the next key.
    case dead
    /// Nothing, or more than one character.
    case none
}

/// The key that makes a character on a layout: its code, and whether Shift is held.
struct AutoTypeLayoutKey: Equatable, Sendable {
    /// The virtual key code.
    let code: UInt16
    /// Whether Shift must be held.
    let shift: Bool
}

/// Which key makes each character on one keyboard layout, with no modifier or
/// with Shift alone. Built once at the start of a run.
struct AutoTypeLayoutMap: Equatable, Sendable {
    /// The key for each character the layout makes.
    let keys: [Unicode.Scalar: AutoTypeLayoutKey]
    /// The keyboard type the layout was read for. The sink stamps it on every
    /// key-code event, because on ISO keyboards the system swaps two key codes
    /// by keyboard type, and a mismatch turns one character into another.
    let keyboardType: UInt32

    /// The keypad's key codes. A keypad key is used only when no key of the main
    /// block makes the character at either Shift level: keypad keys behave
    /// differently in terminals (application keypad mode) and in guests.
    static let keypad: Set<UInt16> = [
        0x41, 0x43, 0x45, 0x47, 0x4B, 0x4C, 0x4E, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5B, 0x5C,
    ]

    /// The key that makes `scalar`, or nil when this layout cannot make it with
    /// one key and at most Shift.
    func key(for scalar: Unicode.Scalar) -> AutoTypeLayoutKey? { keys[scalar] }

    /// Builds the map for `keyboardType` by asking `translate` what each of the
    /// 128 key codes makes. The main block comes first, with no modifier and then
    /// with Shift; the keypad only after it, so `*` is Shift-8, never keypad `*`.
    /// Within a pass the lower code wins, and no Shift beats Shift. An accent
    /// key, and anything that is not exactly one typeable character, is left
    /// out: such a character is then not in the map, and the key-code route
    /// refuses it.
    static func build(keyboardType: UInt32, _ translate: (UInt16, Bool) -> AutoTypeLayoutOutput) -> AutoTypeLayoutMap {
        var keys: [Unicode.Scalar: AutoTypeLayoutKey] = [:]
        let main = (UInt16(0)..<128).filter { !keypad.contains($0) }
        for codes in [main, keypad.sorted()] {
            for shift in [false, true] {
                for code in codes {
                    guard case let .scalar(scalar) = translate(code, shift), AutoTypeSequence.mayType(scalar),
                          keys[scalar] == nil else { continue }
                    keys[scalar] = AutoTypeLayoutKey(code: code, shift: shift)
                }
            }
        }
        return AutoTypeLayoutMap(keys: keys, keyboardType: keyboardType)
    }
}

/// One key to press: its virtual key code and whether Shift is held. The sink
/// posts its key down and key up. It holds no character: on the Unicode route
/// the sink passes the character from the run's key straight to the event, so
/// no copy of a secret's character is kept in a heap array here.
struct AutoTypeStroke: Equatable, Sendable {
    /// The virtual key code.
    let code: UInt16
    /// Whether the Shift flag is set; no other flag ever is.
    let shift: Bool
}

/// Turns a run's keys into strokes.
enum AutoTypeKeyEvents {
    /// The stroke for `key` on `route`, or nil when the key-code route has no key
    /// for the character on `layout` (or no layout). On the Unicode route a
    /// character's stroke is the carrier key; the sink adds the character as text.
    static func stroke(for key: AutoTypeKey, route: AutoTypeKeyRoute, layout: AutoTypeLayoutMap?) -> AutoTypeStroke? {
        switch key {
        case let .special(special, shift):
            return AutoTypeStroke(code: AutoTypeKeyCode.of(special), shift: shift)
        case let .scalar(scalar, shift):
            switch route {
            case .unicode:
                return AutoTypeStroke(code: AutoTypeKeyCode.unicodeCarrier, shift: shift)
            case .keyCode:
                guard let found = layout?.key(for: scalar) else { return nil }
                return AutoTypeStroke(code: found.code, shift: shift || found.shift)
            }
        }
    }

    /// Whether every character can be typed on `route`: always on the Unicode
    /// route, and on the key-code route only when the layout makes each one.
    static func canType(_ scalars: some Sequence<Unicode.Scalar>, route: AutoTypeKeyRoute,
                        layout: AutoTypeLayoutMap?) -> Bool {
        guard route == .keyCode else { return true }
        guard let layout else { return false }
        return scalars.allSatisfy { layout.key(for: $0) != nil }
    }
}

/// The permission auto-type needs, checked in this app's own process: macOS
/// drops posted keys silently without it.
///
/// It is its own type, not a case of ``Permission``: that list is the helper's
/// and the capture app's, shown on This Mac from launch, while this one belongs
/// to the app itself and is asked for only when the person first turns
/// auto-type on (owner question 3's default). Nothing a helper reports can
/// satisfy it: the only way in is the two in-process answers.
struct AutoTypePermission: Equatable, Sendable {
    /// Whether this process is trusted for Accessibility (reading focus).
    let accessibility: Bool
    /// Whether this process may post key events.
    let postEvents: Bool

    /// Whether a run may start.
    var granted: Bool { accessibility && postEvents }

    /// The pane the person turns it on in, the same pane as ``Permission/accessibility``.
    static let pane = SettingsPane.accessibility
}
