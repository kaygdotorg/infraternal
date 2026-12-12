/// The auto-type Shortcuts settings page (#888, plan slice S6).
///
/// It keeps the rules of the web app's Shortcuts settings: every action is one
/// row with its keys on the shared right edge; a click (or Return) records new
/// keys, Delete while recording clears them, Escape keeps them; a changed row
/// shows a dot on its keys' corner with "Changed from" in the tooltip; reset
/// lives in the row's menu and on Delete for the selected row; "Reset all" is
/// the last row, only while something changed, and asks through the shared
/// confirmation. Each row's menu also turns it off or on.
///
/// Clashes are explained under the row: with another auto-type action (swap or
/// cancel), with keys the system keeps or keys without Command or Control
/// (cancel only), and with another app's command (a standing warning, since the
/// binding still works here). A row the system would not register says so under
/// its keys. All of it comes from ``AutoTypeShortcutsModel``; this view only
/// draws it and forwards keys.
///
/// Auto-type is off until the person turns it on here; the permission is asked
/// for then, the first time only (owner question 3's default). While it is on
/// and the permission is missing, a row says where to turn it on.
///
/// The shortcuts for one field open the card with that field selected. They
/// never type by themselves, which is why their names say "Open on".
///
/// In Debug builds the auto-type mock opens this page in a stand-in sidebar
/// (`-AutoTypeCardMock -AutoTypeScreen shortcuts`); `-AutoTypeShortcutsPending`
/// opens it as if Open on password had just been given Open on user name's
/// keys, so the swap warning can be captured. The page is not yet in the main
/// window's sidebar, and nothing is registered outside the Debug mock and
/// probe: a shortcut must not exist before the card behind it (plan S8 wires
/// both for Debug, S9 for release).

import SwiftUI

/// The Shortcuts page: auto-type's switch, its actions, then the card's own keys.
struct AutoTypeShortcutsPage: View {
    /// The shortcuts and their state.
    @ObservedObject var model: AutoTypeShortcutsModel
    /// Records new keys while a row records.
    let recorder: MacAutoTypeShortcutRecorder
    /// The selected row.
    @State private var selected: AutoTypeAction?
    /// Whether "Reset all" is asking.
    @State private var confirmingReset = false
    /// Whether the keyboard is on the page.
    @FocusState private var focused: Bool

    /// The title, the switch, the actions, and the card's fixed keys.
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Text("Shortcuts")
                    .typeRole(.title)
                    .foregroundStyle(Ink.text)
                    .accessibilityAddTraits(.isHeader)
                group("Auto-type") {
                    switchRow
                    if model.book.autoTypeOn, !model.permission.granted { permissionRow }
                    ForEach(AutoTypeAction.allCases, id: \.self) { action in row(action) }
                    if model.book.anyChanged { resetAllRow }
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
        .onAppear {
            focused = true
            model.refreshPermission()
        }
        .onDisappear {
            recorder.stop()
            if model.recording != nil { model.cancelRecording() }
        }
        .onKeyPress(phases: .down) { press in handle(press) }
        .onReceive(NotificationCenter.default.publisher(for: MacAutoTypeShortcutRecorder.appBecameActive)) { _ in
            model.refreshPermission()
        }
    }

    /// A heading over its rows.
    private func group<Rows: View>(_ title: String, @ViewBuilder _ rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .typeRole(.label)
                .foregroundStyle(Ink.secondary)
                .accessibilityAddTraits(.isHeader)
            RowGroup { rows() }
        }
    }

    /// Turns all of auto-type on or off.
    @ViewBuilder private var switchRow: some View {
        if model.book.autoTypeOn {
            ActionRow(title: "Turn off auto-type", detail: "The shortcuts below stop working until you turn it on.",
                      symbol: "keyboard", identifier: "autotype-turn-off") { model.turnOff() }
        } else {
            ActionRow(title: "Turn on auto-type",
                      detail: "Type an entry into the app in front with a shortcut. macOS asks you to allow it.",
                      symbol: "keyboard", identifier: "autotype-turn-on") { model.turnOn() }
        }
    }

    /// Where to allow auto-type while the permission is missing.
    private var permissionRow: some View {
        ActionRow(title: "Allow auto-type in System Settings",
                  detail: "Turn on infraternal in \(Permission.accessibility.paneName()).",
                  symbol: "lock.shield", identifier: "autotype-permission", colour: Ink.warning) { model.openPane() }
    }

    /// One action: its name and keys, the row's menu, and anything said under it.
    @ViewBuilder private func row(_ action: AutoTypeAction) -> some View {
        let shortcut = model.book.shortcut(action)
        let standard = AutoTypeShortcut.standard(action)
        let enabled = model.book.row(action).enabled
        let recording = model.recording == action
        FactRow(
            label: action.name,
            value: recording ? "Press the new keys" : value(shortcut, enabled: enabled),
            selected: selected == action,
            changedFrom: model.book.changed(action) && !recording ? standard.map(label) ?? "not set" : nil,
            quiet: !recording && (!enabled || shortcut == nil || model.failures[action] != nil)
        )
        .contentShape(Rectangle())
        .onTapGesture { record(action) }
        .contextMenu {
            if model.book.changed(action) {
                Button("Reset to \(standard.map(label) ?? "not set")") { model.reset(action) }
            }
            if shortcut != nil {
                Button("Clear") { model.clear(action) }
            }
            Button(enabled ? "Turn Off" : "Turn On") { model.setEnabled(action, !enabled) }
        }
        .accessibilityIdentifier("shortcut-\(action.rawValue)")
        if let pending = model.pending, pending.action == action {
            note(pending.message(keyName: MacAutoTypeLayout.keyName)) {
                if pending.swapWith != nil {
                    IconButton(symbol: "arrow.left.arrow.right", name: "Swap", identifier: "shortcut-swap") {
                        model.swapPending()
                    }
                }
                IconButton(symbol: "xmark", name: "Cancel", identifier: "shortcut-cancel") { model.dismissPending() }
            }
        } else if enabled, model.book.autoTypeOn, let failure = model.failures[action] {
            note(failure.message) { EmptyView() }
        } else if let warning = model.book.warning(action) {
            note(warning) { EmptyView() }
        }
    }

    /// What a row's value says: its keys, "Not set", or "Off".
    private func value(_ shortcut: AutoTypeShortcut?, enabled: Bool) -> String {
        guard let shortcut else { return "Not set" }
        return enabled ? label(shortcut) : "Off"
    }

    /// `shortcut` with its key named by the current layout.
    private func label(_ shortcut: AutoTypeShortcut) -> String {
        shortcut.label(keyName: MacAutoTypeLayout.keyName)
    }

    /// A line under a row, with the answers it offers.
    private func note<Actions: View>(_ message: String, @ViewBuilder actions: () -> Actions) -> some View {
        HStack(spacing: 8) {
            Label(message, systemImage: "exclamationmark.triangle")
                .typeRole(.label)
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
                    model.resetAll()
                }
            )
        }
    }

    /// Keys on the page while not recording (the recorder takes them while a
    /// row records): the arrows move, Return records, Delete resets the
    /// selected row, Escape drops a clash.
    private func handle(_ press: KeyPress) -> KeyPress.Result {
        let actions = AutoTypeAction.allCases
        switch press.key {
        case .upArrow, .downArrow:
            let step = press.key == .upArrow ? -1 : 1
            let index = selected.flatMap { actions.firstIndex(of: $0) }.map { $0 + step } ?? 0
            selected = actions[min(max(index, 0), actions.count - 1)]
        case .return:
            if let selected { record(selected) }
        case .delete, .deleteForward:
            if let selected { model.reset(selected) }
        case .escape:
            model.dismissPending()
        default:
            return .ignored
        }
        return .handled
    }

    /// Starts recording new keys for `action`, until one press arrives.
    private func record(_ action: AutoTypeAction) {
        selected = action
        focused = true
        model.startRecording(action)
        recorder.start { [model, recorder] got in
            recorder.stop()
            switch got {
            case let .shortcut(shortcut): model.recorded(shortcut)
            case .cancel: model.cancelRecording()
            case .clear: model.clearRecording()
            }
        }
    }
}

#if DEBUG
/// The Shortcuts page in a stand-in sidebar, as it would sit beside This Mac,
/// with stand-in state, for the auto-type mock's shots. Nothing is registered
/// and nothing is asked of the system.
struct AutoTypeShortcutsMock: View {
    /// The page's model over the mock's own preferences, emptied at launch.
    @StateObject private var model: AutoTypeShortcutsModel = AutoTypeShortcutsMock.standIn()
    /// The recorder.
    @State private var recorder = MacAutoTypeShortcutRecorder()

    /// The sidebar, with Shortcuts selected, and the page.
    var body: some View {
        NavigationSplitView {
            // Only Shortcuts exists in the mock; the other rows show where it sits.
            List(selection: .constant(Optional("shortcuts"))) {
                Label("Console", systemImage: "terminal").tag("console")
                Label("This Mac", systemImage: "laptopcomputer").tag("this-mac")
                Label("Shortcuts", systemImage: "keyboard").tag("shortcuts")
            }
            .typeRole(.body)
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 280)
        } detail: {
            AutoTypeShortcutsPage(model: model, recorder: recorder)
        }
    }

    /// The stand-in: auto-type on and allowed, Open the chooser changed to
    /// Control-Command-V so a changed row and another app's warning show, and
    /// the swap warning when the launch asked for it.
    @MainActor
    private static func standIn() -> AutoTypeShortcutsModel {
        let suite = "kayg.infraternal.mac.mock.shortcuts"
        let defaults = UserDefaults(suiteName: suite) ?? .standard
        defaults.removePersistentDomain(forName: suite)
        let model = AutoTypeShortcutsModel(store: AutoTypeShortcutStore(defaults: defaults),
                                           readPermission: { AutoTypePermission(accessibility: true, postEvents: true) })
        model.turnOn()
        model.startRecording(.chooser)
        model.recorded(AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: [.control, .command]))
        if ProcessInfo.processInfo.arguments.contains("-AutoTypeShortcutsPending") {
            model.startRecording(.password)
            if let user = AutoTypeShortcut.standard(.userName) { model.recorded(user) }
        }
        return model
    }
}
#endif
