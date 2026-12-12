/// Auto-type's global shortcuts as data: the actions, their keys, the rules a
/// shortcut must follow, and where this device keeps them (#888, plan slice S6).
///
/// A shortcut is a virtual key code plus modifiers, the form the system's hot
/// key registration takes, so it stays the same physical key whatever layout is
/// selected; its label is drawn from the current layout by the app (see
/// `MacAutoTypeHotKeys`) and falls back to the US names here.
///
/// The rules, all checked here so they are tested without a Mac:
/// - every shortcut holds Command or Control (owner question 2's default). It
///   tightens the paper, which allowed Option alone: chords with only Option
///   were refused by one macOS release, and reportedly stop working while a
///   password field has focus;
/// - no two actions share keys; a clash offers to swap;
/// - keys the system keeps for itself are refused;
/// - keys another app on this device is known to use are allowed with a
///   standing warning, because the binding still works here.
///
/// The shortcuts live in this device's own preferences and are never synced.
/// Each row also has its own on and off switch, and all of auto-type has one
/// more, which is off until the person turns it on.

import Foundation

/// One auto-type action that can have a shortcut.
enum AutoTypeAction: String, CaseIterable, Codable, Sendable {
    /// Types the whole entry into the app in front.
    case typeAll = "type-all"
    /// Opens the card on the user name.
    case userName = "user-name"
    /// Opens the card on the password.
    case password
    /// Opens the card on the one-time code.
    case code
    /// Opens the chooser.
    case chooser
    /// Saves the window in front for an entry.
    case associate

    /// What the Shortcuts page calls it. The one-field actions say "Open on",
    /// because they open the card with that field selected and never type by
    /// themselves.
    var name: String {
        switch self {
        case .typeAll: "Type all"
        case .userName: "Open on user name"
        case .password: "Open on password"
        case .code: "Open on one-time code"
        case .chooser: "Open the chooser"
        case .associate: "Associate this window"
        }
    }
}

/// The modifier keys a shortcut holds.
struct AutoTypeModifiers: OptionSet, Hashable, Codable, Sendable {
    /// The bits.
    let rawValue: UInt8
    /// Control.
    static let control = AutoTypeModifiers(rawValue: 1 << 0)
    /// Option.
    static let option = AutoTypeModifiers(rawValue: 1 << 1)
    /// Shift.
    static let shift = AutoTypeModifiers(rawValue: 1 << 2)
    /// Command.
    static let command = AutoTypeModifiers(rawValue: 1 << 3)

    /// The glyphs in the order macOS menus write them: Control, Option, Shift, Command.
    var glyphs: String {
        (contains(.control) ? "⌃" : "") + (contains(.option) ? "⌥" : "") + (contains(.shift) ? "⇧" : "")
            + (contains(.command) ? "⌘" : "")
    }
}

/// A key combination: a virtual key code and its modifiers.
struct AutoTypeShortcut: Hashable, Codable, Sendable {
    /// The virtual key code (a physical key, whatever the layout).
    let keyCode: UInt16
    /// The modifiers held with it.
    let modifiers: AutoTypeModifiers

    /// The combination as one label, such as ⌃⌥⌘V, with the key named by
    /// `keyName` (the app passes the current layout's name for the key).
    func label(keyName: (UInt16) -> String = AutoTypeKeyNames.us) -> String {
        modifiers.glyphs + keyName(keyCode)
    }

    /// Control, Option and Command with `keyCode`, the shape of every default.
    static func controlOptionCommand(_ keyCode: UInt16) -> AutoTypeShortcut {
        AutoTypeShortcut(keyCode: keyCode, modifiers: [.control, .option, .command])
    }

    /// The default keys of `action`, or nil when it has none until the person
    /// sets one. DEFAULT TO CONFIRM (owner question 1): Type all is
    /// Control-Option-Command-V, in none of the system shortcut lists read;
    /// Control-Command-V was dropped because a terminal app uses it.
    static func standard(_ action: AutoTypeAction) -> AutoTypeShortcut? {
        switch action {
        case .typeAll: controlOptionCommand(AutoTypeKeyNames.v)
        case .userName: controlOptionCommand(0x20)
        case .password: controlOptionCommand(0x23)
        case .code: controlOptionCommand(0x1F)
        case .chooser: controlOptionCommand(0x31)
        case .associate: nil
        }
    }
}

/// US names for key codes, the fallback when the layout cannot name a key, and
/// the names of keys that type no character on any layout.
enum AutoTypeKeyNames {
    /// The V key.
    static let v: UInt16 = 0x09

    /// The names of keys that make no character.
    static let special: [UInt16: String] = [
        0x24: "↩", 0x30: "⇥", 0x31: "Space", 0x33: "⌫", 0x35: "⎋", 0x75: "⌦",
        0x7B: "←", 0x7C: "→", 0x7D: "↓", 0x7E: "↑", 0x73: "↖", 0x77: "↘", 0x74: "⇞", 0x79: "⇟",
        0x7A: "F1", 0x78: "F2", 0x63: "F3", 0x76: "F4", 0x60: "F5", 0x61: "F6", 0x62: "F7", 0x64: "F8",
        0x65: "F9", 0x6D: "F10", 0x67: "F11", 0x6F: "F12", 0x69: "F13", 0x6B: "F14", 0x71: "F15",
        0x6A: "F16", 0x40: "F17", 0x4F: "F18", 0x50: "F19", 0x5A: "F20",
    ]

    /// What each character key is called on a US layout.
    static let usCharacters: [UInt16: String] = [
        0x00: "A", 0x01: "S", 0x02: "D", 0x03: "F", 0x04: "H", 0x05: "G", 0x06: "Z", 0x07: "X", 0x08: "C",
        0x09: "V", 0x0B: "B", 0x0C: "Q", 0x0D: "W", 0x0E: "E", 0x0F: "R", 0x10: "Y", 0x11: "T", 0x12: "1",
        0x13: "2", 0x14: "3", 0x15: "4", 0x16: "6", 0x17: "5", 0x18: "=", 0x19: "9", 0x1A: "7", 0x1B: "-",
        0x1C: "8", 0x1D: "0", 0x1E: "]", 0x1F: "O", 0x20: "U", 0x21: "[", 0x22: "I", 0x23: "P", 0x25: "L",
        0x26: "J", 0x27: "'", 0x28: "K", 0x29: ";", 0x2A: "\\", 0x2B: ",", 0x2C: "/", 0x2D: "N", 0x2E: "M",
        0x2F: ".", 0x32: "`",
    ]

    /// The US name of `code`, or its number when it has none.
    static func us(_ code: UInt16) -> String {
        special[code] ?? usCharacters[code] ?? "Key \(code)"
    }
}

/// Why a shortcut cannot be saved for an action.
enum AutoTypeShortcutRefusal: Equatable, Sendable {
    /// It holds neither Command nor Control.
    case needsCommandOrControl
    /// The system keeps these keys; `use` says for what.
    case system(use: String)
    /// Another action has these keys; a swap would resolve it.
    case taken(by: AutoTypeAction)
}

/// The keys the shortcut rules know about.
enum AutoTypeShortcutTables {
    /// Keys the system keeps for itself, with what it uses them for. A shortcut
    /// cannot take them. The system's own shortcut settings are not read
    /// (undocumented; plan "Measure in the build" item 5), so this table, the
    /// other rows and a failed registration are the whole clash check.
    static let system: [AutoTypeShortcut: String] = [
        AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: .command): "Paste",
        AutoTypeShortcut(keyCode: 0x08, modifiers: .command): "Copy",
        AutoTypeShortcut(keyCode: 0x07, modifiers: .command): "Cut",
        AutoTypeShortcut(keyCode: 0x0C, modifiers: .command): "Quit",
        AutoTypeShortcut(keyCode: 0x0D, modifiers: .command): "Close Window",
        AutoTypeShortcut(keyCode: 0x30, modifiers: .command): "Switch Apps",
        AutoTypeShortcut(keyCode: 0x31, modifiers: .command): "Spotlight",
        AutoTypeShortcut(keyCode: 0x0C, modifiers: [.control, .command]): "Lock Screen",
        AutoTypeShortcut(keyCode: 0x31, modifiers: [.control, .command]): "Emoji & Symbols",
        AutoTypeShortcut(keyCode: 0x03, modifiers: [.control, .command]): "Full Screen",
    ]

    /// Keys another app on this device is known to use, with the warning shown
    /// under a row bound to them. The binding still works here, so it is a
    /// warning and not a refusal. The warning names no app: user copy may not
    /// name another product (owner question pending, #888), so it says what
    /// the keys are commonly used for instead.
    static let otherApps: [AutoTypeShortcut: String] = [
        AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: [.control, .command]):
            "Often used by other apps for Paste escaped text",
    ]
}

/// One action's saved state.
struct AutoTypeShortcutRow: Codable, Equatable, Sendable {
    /// Its keys, or nil when cleared.
    var shortcut: AutoTypeShortcut?
    /// Whether the row's own switch is on.
    var enabled: Bool

    /// The saved fields.
    private enum CodingKeys: String, CodingKey {
        /// ``shortcut``.
        case shortcut
        /// ``enabled``.
        case enabled
    }

    /// A row from its parts.
    init(shortcut: AutoTypeShortcut?, enabled: Bool) {
        self.shortcut = shortcut
        self.enabled = enabled
    }

    /// A saved row. A missing switch reads as on, and keys that cannot be read
    /// as cleared, so one odd row never costs the rest of the book.
    init(from decoder: Decoder) throws {
        let saved = try decoder.container(keyedBy: CodingKeys.self)
        shortcut = (try? saved.decodeIfPresent(AutoTypeShortcut.self, forKey: .shortcut)) ?? nil
        enabled = (try? saved.decodeIfPresent(Bool.self, forKey: .enabled)) ?? true
    }
}

/// Every action's shortcut and switch, and auto-type's own switch: what this
/// device keeps.
struct AutoTypeShortcutBook: Codable, Equatable, Sendable {
    /// Whether auto-type is on at all. Off until the person turns it on; the
    /// permission is asked for then, never at launch (owner question 3).
    var autoTypeOn = false
    /// Whether auto-type has ever been turned on, so the permission prompt is
    /// shown only the first time.
    var everTurnedOn = false
    /// Each action's row, keyed by its raw value. A missing row is the default.
    private var rows: [String: AutoTypeShortcutRow] = [:]

    /// The saved fields.
    private enum CodingKeys: String, CodingKey {
        /// ``autoTypeOn``.
        case autoTypeOn
        /// ``everTurnedOn``.
        case everTurnedOn
        /// The rows.
        case rows
    }

    /// A book with every row at its default and auto-type off.
    init() {}

    /// A saved book. A field missing from older or newer data keeps its
    /// default instead of failing the whole book, so a later version that adds
    /// a field never turns auto-type off or asks for the permission again.
    /// Rows that cannot be read at all are dropped (back to their defaults),
    /// never the book.
    init(from decoder: Decoder) throws {
        let saved = try decoder.container(keyedBy: CodingKeys.self)
        autoTypeOn = try saved.decodeIfPresent(Bool.self, forKey: .autoTypeOn) ?? false
        everTurnedOn = try saved.decodeIfPresent(Bool.self, forKey: .everTurnedOn) ?? false
        rows = (try? saved.decodeIfPresent([String: AutoTypeShortcutRow].self, forKey: .rows)) ?? [:]
    }

    /// The row of `action`.
    func row(_ action: AutoTypeAction) -> AutoTypeShortcutRow {
        rows[action.rawValue] ?? AutoTypeShortcutRow(shortcut: AutoTypeShortcut.standard(action), enabled: true)
    }

    /// The keys of `action`, or nil when cleared.
    func shortcut(_ action: AutoTypeAction) -> AutoTypeShortcut? { row(action).shortcut }

    /// Whether `action`'s keys differ from its default.
    func changed(_ action: AutoTypeAction) -> Bool { shortcut(action) != AutoTypeShortcut.standard(action) }

    /// Whether any action's keys differ from its default.
    var anyChanged: Bool { AutoTypeAction.allCases.contains(where: changed) }

    /// The shortcuts to register now: none while auto-type is off; otherwise
    /// each row that is on and has keys. Should two rows ever hold the same keys
    /// (the rules prevent it; older saved data might not), the first in the
    /// page's order keeps them and the other is left out, so the system never
    /// sees our own duplicate as another app's.
    var active: [AutoTypeAction: AutoTypeShortcut] {
        guard autoTypeOn else { return [:] }
        var found: [AutoTypeAction: AutoTypeShortcut] = [:]
        var taken: Set<AutoTypeShortcut> = []
        for action in AutoTypeAction.allCases {
            let row = row(action)
            if row.enabled, let shortcut = row.shortcut, taken.insert(shortcut).inserted { found[action] = shortcut }
        }
        return found
    }

    /// Why `shortcut` cannot be saved for `action`, or nil when it can.
    func refusal(_ shortcut: AutoTypeShortcut, for action: AutoTypeAction) -> AutoTypeShortcutRefusal? {
        guard !shortcut.modifiers.isDisjoint(with: [.command, .control]) else { return .needsCommandOrControl }
        if let use = AutoTypeShortcutTables.system[shortcut] { return .system(use: use) }
        if let other = AutoTypeAction.allCases.first(where: { $0 != action && self.shortcut($0) == shortcut }) {
            return .taken(by: other)
        }
        return nil
    }

    /// The standing warning under `action`'s row, if its keys are known to
    /// another app.
    func warning(_ action: AutoTypeAction) -> String? {
        shortcut(action).flatMap { AutoTypeShortcutTables.otherApps[$0] }
    }

    /// Saves `shortcut` for `action` when no rule refuses it; returns the refusal otherwise.
    @discardableResult
    mutating func propose(_ shortcut: AutoTypeShortcut, for action: AutoTypeAction) -> AutoTypeShortcutRefusal? {
        if let refusal = refusal(shortcut, for: action) { return refusal }
        set(action, shortcut)
        return nil
    }

    /// Gives `shortcut` to `action`, and `action`'s old keys to `other`, which
    /// held `shortcut`. Refused (returns false) when `shortcut` fails a rule
    /// other than the clash with `other`.
    mutating func swap(_ shortcut: AutoTypeShortcut, for action: AutoTypeAction, with other: AutoTypeAction) -> Bool {
        guard self.shortcut(other) == shortcut, refusal(shortcut, for: action) == .taken(by: other) else { return false }
        let mine = self.shortcut(action)
        set(other, mine)
        set(action, shortcut)
        return true
    }

    /// Sets `action`'s keys without checks; nil clears them.
    mutating func set(_ action: AutoTypeAction, _ shortcut: AutoTypeShortcut?) {
        var row = row(action)
        row.shortcut = shortcut
        rows[action.rawValue] = row
    }

    /// Turns `action`'s own switch on or off.
    mutating func setEnabled(_ action: AutoTypeAction, _ enabled: Bool) {
        var row = row(action)
        row.enabled = enabled
        rows[action.rawValue] = row
    }

    /// Puts `action` back on its default keys, keeping its switch, unless
    /// another row holds them now (after a swap); that clash is returned and
    /// nothing changes, so the caller can offer the swap.
    @discardableResult
    mutating func reset(_ action: AutoTypeAction) -> AutoTypeShortcutRefusal? {
        guard let standard = AutoTypeShortcut.standard(action) else {
            set(action, nil)
            return nil
        }
        return propose(standard, for: action)
    }

    /// Puts every action back on its default keys, which never clash with one
    /// another.
    mutating func resetAll() {
        for action in AutoTypeAction.allCases { set(action, AutoTypeShortcut.standard(action)) }
    }

    /// Turns auto-type on or off. Returns true when this is the first time it
    /// is turned on, which is when the caller asks for the permission.
    mutating func turn(on: Bool) -> Bool {
        autoTypeOn = on
        guard on, !everTurnedOn else { return false }
        everTurnedOn = true
        return true
    }
}

/// Where this device keeps the book: its own preferences, never synced.
struct AutoTypeShortcutStore {
    /// The preferences key, versioned so a later shape can move off it.
    static let key = "autoTypeShortcuts.v1"
    /// The preferences.
    let defaults: UserDefaults

    /// The saved book, or the default one when none is saved or it cannot be read.
    func load() -> AutoTypeShortcutBook {
        guard let data = defaults.data(forKey: Self.key),
              let book = try? JSONDecoder().decode(AutoTypeShortcutBook.self, from: data) else {
            return AutoTypeShortcutBook()
        }
        return book
    }

    /// Saves `book`.
    func save(_ book: AutoTypeShortcutBook) {
        guard let data = try? JSONEncoder().encode(book) else { return }
        defaults.set(data, forKey: Self.key)
    }
}
