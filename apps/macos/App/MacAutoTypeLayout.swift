/// The current keyboard layout, for auto-type's key-code route (#888, plan
/// slice S5).
///
/// ``MacAutoTypeLayout/current()`` asks the layout what each key makes, with no
/// modifier and with Shift, and hands the answers to ``AutoTypeLayoutMap``,
/// which keeps one key per character and leaves out accent keys. A run reads
/// the map once at its start, together with the layout's input source ID; the
/// sink compares ``MacAutoTypeLayout/currentSourceID()`` with that ID before
/// every key, and a key-code run that sees it change stops.
///
/// Why an ID read per key and not a layout-change notification: a distributed
/// notification is held back while the app is in the background, and auto-type
/// always runs while another app is in front, so a counter fed by it would miss
/// a switch made during the run. The ID is read before the map is built, so a
/// switch in between is caught at the first key.
///
/// The input source calls are main-thread only, so this type is `@MainActor`.

import Carbon
import Foundation

/// A layout map with the input source it was read from.
struct MacAutoTypeLayoutSnapshot {
    /// Which key makes each character, and the keyboard type it was read for.
    let map: AutoTypeLayoutMap
    /// The input source ID read before the map was built.
    let sourceID: String
}

/// The keyboard layout as auto-type reads it.
@MainActor
enum MacAutoTypeLayout {
    /// The ID of the current keyboard layout input source, or nil when it cannot
    /// be read. Cheap enough to call before every key.
    static func currentSourceID() -> String? {
        guard let source = TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
              let raw = TISGetInputSourceProperty(source, kTISPropertyInputSourceID) else { return nil }
        return Unmanaged<CFString>.fromOpaque(raw).takeUnretainedValue() as String
    }

    /// The map of the current layout and its source ID, or nil when either
    /// cannot be read (some input methods have no Unicode layout data).
    static func current() -> MacAutoTypeLayoutSnapshot? {
        guard let sourceID = currentSourceID() else { return nil }
        // Shift in the form UCKeyTranslate wants: the Carbon modifier bits shifted down a byte.
        let shiftState = UInt32((shiftKey >> 8) & 0xFF)
        return withLayout { layout, keyboard in
            let map = AutoTypeLayoutMap.build(keyboardType: keyboard) { code, shift in
                translate(layout, code: code, modifiers: shift ? shiftState : 0, keyboard: keyboard)
            }
            return MacAutoTypeLayoutSnapshot(map: map, sourceID: sourceID)
        }
    }

    /// What the Shortcuts page calls key `code` on the current layout: the
    /// character it makes with no modifier, as a capital, or the standard name
    /// of a key that makes none. On a layout that cannot be read, the US name.
    static func keyName(_ code: UInt16) -> String {
        if let special = AutoTypeKeyNames.special[code] { return special }
        let made = withLayout { layout, keyboard in translate(layout, code: code, modifiers: 0, keyboard: keyboard) }
        guard case let .scalar(scalar)? = made, AutoTypeSequence.mayType(scalar), scalar != " " else {
            return AutoTypeKeyNames.us(code)
        }
        return String(scalar).uppercased()
    }

    /// Calls `body` with the current layout's key data and the keyboard type,
    /// or returns nil when the layout has no such data.
    private static func withLayout<Answer>(
        _ body: (UnsafePointer<UCKeyboardLayout>, UInt32) -> Answer
    ) -> Answer? {
        guard let source = TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
              let raw = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData) else { return nil }
        let data = Unmanaged<CFData>.fromOpaque(raw).takeUnretainedValue()
        guard let bytes = CFDataGetBytePtr(data) else { return nil }
        // The data stays alive while `source` is held, which is for this call.
        return withExtendedLifetime(source) {
            body(UnsafeRawPointer(bytes).assumingMemoryBound(to: UCKeyboardLayout.self), UInt32(LMGetKbdType()))
        }
    }

    /// What `code` makes on `layout` with `modifiers`, from a clean accent state.
    private static func translate(_ layout: UnsafePointer<UCKeyboardLayout>, code: UInt16, modifiers: UInt32,
                                  keyboard: UInt32) -> AutoTypeLayoutOutput {
        var deadKeys: UInt32 = 0
        var length = 0
        var chars = [UniChar](repeating: 0, count: 4)
        let status = UCKeyTranslate(layout, code, UInt16(kUCKeyActionDown), modifiers, keyboard, 0,
                                    &deadKeys, chars.count, &length, &chars)
        guard status == noErr else { return .none }
        if length == 0 { return deadKeys != 0 ? .dead : .none }
        let scalars = Array(String(utf16CodeUnits: chars, count: length).unicodeScalars)
        return scalars.count == 1 ? .scalar(scalars[0]) : .none
    }
}
