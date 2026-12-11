/// What the terminal's extra keys send (#726): the bytes for each key on the iPhone key
/// row, and how the held ctrl and opt keys change the next key.
///
/// Foundation only, so `scripts/ios/test-tunnel` can check it without a simulator. The
/// row that shows these keys is `TerminalKeys.swift` in the app.

import Foundation

/// One key on the row.
enum TerminalKey: CaseIterable, Hashable {
    case escape, tab, control, option, up, down, left, right, pipe, tilde, slash, dash, paste, hideKeyboard

    /// The word the key shows, or nil when it shows an icon.
    var word: String? {
        switch self {
        case .escape: "esc"
        case .pipe: "|"
        case .tilde: "~"
        case .slash: "/"
        case .dash: "-"
        default: nil
        }
    }

    /// The system symbol the key shows when it has no word. ctrl and opt show the control
    /// and option symbols (the web tray's glyphs), at the same size as every other symbol key;
    /// their labels still speak the words (kayg, 2026-12-11, #726).
    var symbol: String? {
        switch self {
        case .tab: "arrow.right.to.line"
        case .control: "control"
        case .option: "option"
        case .up: "arrow.up"
        case .down: "arrow.down"
        case .left: "arrow.left"
        case .right: "arrow.right"
        case .paste: "doc.on.clipboard"
        case .hideKeyboard: "keyboard.chevron.compact.down"
        default: nil
        }
    }

    /// What VoiceOver says.
    var label: String {
        switch self {
        case .escape: "Escape"
        case .tab: "Tab"
        case .control: "Control"
        case .option: "Option"
        case .up: "Up"
        case .down: "Down"
        case .left: "Left"
        case .right: "Right"
        case .pipe: "Pipe"
        case .tilde: "Tilde"
        case .slash: "Slash"
        case .dash: "Dash"
        case .paste: "Paste"
        case .hideKeyboard: "Hide keyboard"
        }
    }

    /// The bytes a plain key sends; nil for keys that act instead (modifiers, Paste,
    /// Hide keyboard). Arrows are the normal-mode cursor sequences.
    var bytes: Data? {
        switch self {
        case .escape: Data([0x1b])
        case .tab: Data([0x09])
        case .up: Data("\u{1b}[A".utf8)
        case .down: Data("\u{1b}[B".utf8)
        case .right: Data("\u{1b}[C".utf8)
        case .left: Data("\u{1b}[D".utf8)
        case .pipe: Data("|".utf8)
        case .tilde: Data("~".utf8)
        case .slash: Data("/".utf8)
        case .dash: Data("-".utf8)
        case .control, .option, .paste, .hideKeyboard: nil
        }
    }
}

/// The held ctrl and opt keys.
///
/// One tap arms a key for the next key typed; a second tap locks it until a third. ctrl
/// turns a single letter (either case), `@[\]^_`, space or `?` into its control byte, and
/// leaves anything else as typed. opt sends Escape before the key, the shell's Meta.
struct TerminalModifiers: Equatable {
    /// A modifier key's state.
    enum Hold: Equatable {
        /// Not held.
        case off
        /// Applies to the next key, then turns off.
        case armed
        /// Applies to every key until tapped again.
        case locked

        /// The state after one tap: off, armed, locked, then off again.
        var tapped: Hold {
            switch self {
            case .off: .armed
            case .armed: .locked
            case .locked: .off
            }
        }
    }

    /// The ctrl key.
    var control: Hold = .off
    /// The opt key.
    var option: Hold = .off

    /// The bytes to send for one key's `bytes`, releasing armed (not locked) modifiers.
    mutating func apply(_ bytes: Data) -> Data {
        var out = bytes
        if control != .off, out.count == 1, let byte = out.first, let code = Self.controlByte(byte) {
            out = Data([code])
        }
        if option != .off { out.insert(0x1b, at: 0) }
        if control == .armed { control = .off }
        if option == .armed { option = .off }
        return out
    }

    /// The control byte for `byte`, or nil when ctrl has no meaning for it.
    static func controlByte(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x61...0x7a: byte - 0x60  // a-z
        case 0x40...0x5f: byte - 0x40  // @, A-Z, [ \ ] ^ _
        case 0x20: 0                   // space is NUL
        case 0x3f: 0x7f                // ? is DEL
        default: nil
        }
    }
}
