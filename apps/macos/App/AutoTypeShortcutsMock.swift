/// A Debug-only mock of the auto-type Shortcuts settings page, with stand-in
/// bindings (#888).
///
/// Opened by the auto-type mock's stage (`-AutoTypeCardMock -AutoTypeScreen
/// shortcuts`, see AutoTypeCardMock.swift). It sits in the app's own sidebar, as a
/// page beside Console and This Mac, and keeps the rules of the web app's Shortcuts
/// settings: every action is one row with its keys on the shared right edge; a click
/// (or Return) records new keys, Delete while recording clears them, Escape keeps
/// them; a changed row shows a dot on its keys' corner with "Changed from" in the
/// tooltip; reset lives in the row's menu and on Delete for the selected row; "Reset
/// all" is the last row, only while something changed, and asks through the shared
/// confirmation.
///
/// Clashes are explained under the row: with another auto-type action (swap or
/// cancel), with a key the system keeps (cancel only), and with another app's
/// command (a standing warning, since the binding still works here). The default
/// keys and the clash list are stand-ins until the clash survey lands.
///
/// The shortcuts for one field open the card with that field selected. They never
/// type by themselves, which is why their names say "Open on".
///
/// `-AutoTypeShortcutsPending` opens the page as if Open on password had just been
/// given Open on user name's keys, so the swap warning can be captured.

#if DEBUG
import SwiftUI

/// A key combination, written the way macOS menus write one: the modifier glyphs in
/// the system's order, then the key.
struct MockCombo: Hashable {
    /// Whether Control is held.
    var control = false
    /// Whether Option is held.
    var option = false
    /// Whether Shift is held.
    var shift = false
    /// Whether Command is held.
    var command = false
    /// The key, as its glyph or capital letter.
    var key: String

    /// The combination as one label, such as ⌃⌥⌘V.
    var label: String {
        (control ? "⌃" : "") + (option ? "⌥" : "") + (shift ? "⇧" : "") + (command ? "⌘" : "") + key
    }

    /// Whether it holds Command, Control or Option, which a shortcut every app hears
    /// needs: without one, the keys would be typed into the app in front as well.
    var hasModifier: Bool { control || option || command }

    /// Control, Option and Command with `key`, the shape of every default here.
    static func controlOptionCommand(_ key: String) -> MockCombo {
        MockCombo(control: true, option: true, command: true, key: key)
    }

    /// The combination a key press makes, or nil for a press that is not a key
    /// a shortcut can use.
    init?(_ press: KeyPress) {
        let modifiers = press.modifiers
        control = modifiers.contains(.control)
        option = modifiers.contains(.option)
        shift = modifiers.contains(.shift)
        command = modifiers.contains(.command)
        switch press.key {
        case .space: key = "Space"
        case .return: key = "↩"
        case .upArrow: key = "↑"
        case .downArrow: key = "↓"
        case .leftArrow: key = "←"
        case .rightArrow: key = "→"
        default:
            // The characters as if no modifier but Shift were held, so ⌃⌥⌘V is V.
            guard let character = press.characters.first, !character.isWhitespace,
                  !character.unicodeScalars.contains(where: { $0.properties.generalCategory == .control })
            else { return nil }
            key = String(character).uppercased()
        }
    }

    /// A combination from its parts.
    init(control: Bool = false, option: Bool = false, shift: Bool = false, command: Bool = false, key: String) {
        self.control = control
        self.option = option
        self.shift = shift
        self.command = command
        self.key = key
    }
}

/// One auto-type action that can have a shortcut.
struct MockShortcut: Identifiable {
    /// A stable name for the action.
    let id: String
    /// What the row calls it.
    let name: String
    /// Its default keys, or nil when it has none until the person sets one.
    let standard: MockCombo?

    /// The auto-type actions, in the order the page lists them. "Type all" is the
    /// proposed ⌃⌥⌘V: ⌃⌘V was dropped because a terminal app uses it.
    static let all: [MockShortcut] = [
        MockShortcut(id: "type-all", name: "Type all", standard: .controlOptionCommand("V")),
        MockShortcut(id: "user-name", name: "Open on user name", standard: .controlOptionCommand("U")),
        MockShortcut(id: "password", name: "Open on password", standard: .controlOptionCommand("P")),
        MockShortcut(id: "code", name: "Open on one-time code", standard: .controlOptionCommand("O")),
        MockShortcut(id: "chooser", name: "Open the chooser", standard: .controlOptionCommand("Space")),
        MockShortcut(id: "associate", name: "Associate this window", standard: nil),
    ]

    /// Keys the system keeps for itself, with what it uses them for. A shortcut
    /// cannot take them. Stand-in data.
    static let system: [MockCombo: String] = [
        MockCombo(command: true, key: "V"): "Paste",
        MockCombo(command: true, key: "C"): "Copy",
        MockCombo(control: true, command: true, key: "Q"): "Lock Screen",
        MockCombo(control: true, command: true, key: "Space"): "Emoji & Symbols",
    ]

    /// Keys another app on this device uses, with the warning shown under a row
    /// bound to them. The binding still works here, so it is a warning and not a
    /// refusal. Stand-in data until the clash survey lands.
    static let otherApps: [MockCombo: String] = [
        MockCombo(control: true, command: true, key: "V"): "Also used by Terminal: Paste escaped text",
    ]
}

/// A clash found while recording, waiting for the person's answer.
struct MockPendingClash {
    /// The action being recorded.
    let id: String
    /// The keys that were pressed.
    let combo: MockCombo
    /// What the row says about the clash.
    let message: String
    /// The other action that has these keys, when a swap would resolve it.
    let swapWith: String?
}

/// The Shortcuts page in the app's sidebar, as it would sit beside This Mac.
struct AutoTypeShortcutsMock: View {
    /// The sidebar, with Shortcuts selected, and the page.
    var body: some View {
        NavigationSplitView {
            // Only Shortcuts exists in the mock; the other rows show where it sits.
            List(selection: .constant(Optional("shortcuts"))) {
                Label("Console", systemImage: "terminal").tag("console")
                Label("This Mac", systemImage: "laptopcomputer").tag("this-mac")
                Label("Shortcuts", systemImage: "keyboard").tag("shortcuts")
            }
            .font(TypeRole.body)
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 280)
        } detail: {
            ShortcutsPage()
        }
    }
}

/// The page itself: the auto-type actions, then the card's own keys.
private struct ShortcutsPage: View {
    /// Each action's keys; nil when cleared. The stand-in starts with Open the
    /// chooser changed to ⌃⌘V, so a changed row and an other-app warning show.
    @State private var bindings: [String: MockCombo?] = Dictionary(
        uniqueKeysWithValues: MockShortcut.all.map { ($0.id, $0.standard) }
    ).merging(["chooser": MockCombo(control: true, command: true, key: "V")]) { $1 }
    /// The selected row.
    @State private var selected: String?
    /// The row recording new keys.
    @State private var recording: String?
    /// A clash waiting for an answer.
    @State private var pending: MockPendingClash?
    /// Whether "Reset all" is asking.
    @State private var confirmingReset = false
    /// Whether the keyboard is on the page.
    @FocusState private var focused: Bool

    /// The page, opening with a pending clash when the launch asked for one.
    init() {
        if ProcessInfo.processInfo.arguments.contains("-AutoTypeShortcutsPending") {
            _selected = State(initialValue: "password")
            _pending = State(initialValue: MockPendingClash(
                id: "password", combo: .controlOptionCommand("U"),
                message: "⌃⌥⌘U is already Open on user name.", swapWith: "user-name"
            ))
        }
    }

    /// The title, the actions, and the card's fixed keys.
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Text("Shortcuts")
                    .font(TypeRole.title)
                    .foregroundStyle(Ink.text)
                    .accessibilityAddTraits(.isHeader)
                group("Auto-type") {
                    ForEach(MockShortcut.all) { shortcut in row(shortcut) }
                    if anyChanged { resetAllRow }
                }
                group("In the card") {
                    FactRow(label: "Move", value: "↑ ↓")
                    FactRow(label: "Show or fold an entry's fields", value: "⇥")
                    FactRow(label: "Type the selection", value: "↩")
                    FactRow(label: "Back, or close", value: "⎋")
                }
            }
            .padding(32)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .background(Ink.background)
        .focusable()
        .focusEffectDisabled()
        .focused($focused)
        .onAppear { focused = true }
        .onKeyPress(phases: .down) { press in handle(press) }
    }

    /// A heading over its rows.
    private func group<Rows: View>(_ title: String, @ViewBuilder _ rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(TypeRole.label)
                .foregroundStyle(Ink.secondary)
                .accessibilityAddTraits(.isHeader)
            RowGroup { rows() }
        }
    }

    /// One action: its name and keys, the row's menu, and any clash under it.
    @ViewBuilder private func row(_ shortcut: MockShortcut) -> some View {
        let combo = bindings[shortcut.id] ?? nil
        let changed = combo != shortcut.standard
        FactRow(
            label: shortcut.name,
            value: recording == shortcut.id ? "Press the new keys" : combo?.label ?? "Not set",
            selected: selected == shortcut.id,
            changedFrom: changed && recording != shortcut.id ? shortcut.standard?.label ?? "not set" : nil
        )
        .contentShape(Rectangle())
        .onTapGesture { record(shortcut.id) }
        .contextMenu {
            if changed {
                Button("Reset to \(shortcut.standard?.label ?? "not set")") { reset(shortcut.id) }
            }
            if combo != nil {
                Button("Clear") { set(shortcut.id, nil) }
            }
        }
        .accessibilityIdentifier("shortcut-\(shortcut.id)")
        if let pending, pending.id == shortcut.id {
            warning(pending.message) {
                if let other = pending.swapWith {
                    IconButton(symbol: "arrow.left.arrow.right", name: "Swap", identifier: "shortcut-swap") {
                        swap(pending, with: other)
                    }
                }
                IconButton(symbol: "xmark", name: "Cancel", identifier: "shortcut-cancel") { self.pending = nil }
            }
        } else if let combo, let message = MockShortcut.otherApps[combo] {
            warning(message) { EmptyView() }
        }
    }

    /// A clash in words under its row, with the answers it offers.
    private func warning<Actions: View>(_ message: String, @ViewBuilder actions: () -> Actions) -> some View {
        HStack(spacing: 8) {
            Label(message, systemImage: "exclamationmark.triangle")
                .font(TypeRole.label)
                .foregroundStyle(Ink.warning)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack(spacing: 0) { actions() }
                .buttonStyle(.plain)
                .focusable(false)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 32)
        .accessibilityElement(children: .contain)
    }

    /// "Reset all": the last row, only while something is changed, asking first.
    private var resetAllRow: some View {
        ActionRow(
            title: "Reset all", detail: nil, symbol: "arrow.counterclockwise", identifier: "shortcut-reset-all"
        ) { confirmingReset = true }
        .popover(isPresented: $confirmingReset, arrowEdge: .bottom) {
            Confirmation(
                question: "Reset all shortcuts?",
                detail: "Every auto-type shortcut goes back to its default.",
                confirmName: "Reset",
                cancel: { confirmingReset = false },
                confirm: {
                    confirmingReset = false
                    for shortcut in MockShortcut.all { reset(shortcut.id) }
                }
            )
        }
    }

    /// Whether any action's keys differ from its default.
    private var anyChanged: Bool {
        MockShortcut.all.contains { (bindings[$0.id] ?? nil) != $0.standard }
    }

    /// Keys on the page: recording takes the next combination; otherwise the arrows
    /// move, Return records and Delete resets the selected row.
    private func handle(_ press: KeyPress) -> KeyPress.Result {
        if let id = recording {
            switch press.key {
            case .escape: recording = nil
            case .delete, .deleteForward: set(id, nil)
            default:
                guard let combo = MockCombo(press) else { return .ignored }
                propose(combo, for: id)
            }
            return .handled
        }
        let ids = MockShortcut.all.map(\.id)
        switch press.key {
        case .upArrow, .downArrow:
            let step = press.key == .upArrow ? -1 : 1
            let index = selected.flatMap { ids.firstIndex(of: $0) }.map { $0 + step } ?? 0
            selected = ids[min(max(index, 0), ids.count - 1)]
        case .return:
            if let selected { record(selected) }
        case .delete, .deleteForward:
            if let selected { reset(selected) }
        case .escape:
            pending = nil
        default:
            return .ignored
        }
        return .handled
    }

    /// Starts recording new keys for `id`.
    private func record(_ id: String) {
        selected = id
        recording = id
        pending = nil
        focused = true
    }

    /// Checks `combo` for `id`: saves it, or explains the clash under the row.
    private func propose(_ combo: MockCombo, for id: String) {
        recording = nil
        if !combo.hasModifier {
            pending = MockPendingClash(
                id: id, combo: combo, message: "Add ⌘, ⌃ or ⌥, so the keys never reach the app in front.", swapWith: nil
            )
        } else if let use = MockShortcut.system[combo] {
            pending = MockPendingClash(
                id: id, combo: combo, message: "The system uses \(combo.label) for \(use).", swapWith: nil
            )
        } else if let other = MockShortcut.all.first(where: { $0.id != id && bindings[$0.id] == combo }) {
            pending = MockPendingClash(
                id: id, combo: combo, message: "\(combo.label) is already \(other.name).", swapWith: other.id
            )
        } else {
            set(id, combo)
        }
    }

    /// Gives `pending`'s keys to its row and this row's old keys to `other`.
    private func swap(_ pending: MockPendingClash, with other: String) {
        let mine = bindings[pending.id] ?? nil
        bindings[other] = .some(mine)
        set(pending.id, pending.combo)
    }

    /// Puts `id` back on its default keys.
    private func reset(_ id: String) {
        set(id, MockShortcut.all.first { $0.id == id }?.standard)
    }

    /// Saves `combo` for `id` at once, and ends any recording or clash.
    private func set(_ id: String, _ combo: MockCombo?) {
        bindings[id] = .some(combo)
        recording = nil
        pending = nil
    }
}
#endif
