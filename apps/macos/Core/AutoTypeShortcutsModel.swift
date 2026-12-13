/// The Shortcuts page's state and actions, over the shortcut book (#888, plan
/// slice S6).
///
/// The page records keys, explains a clash under its row (swap or cancel),
/// resets rows, turns rows and all of auto-type on and off, and shows a row
/// whose registration failed. Every change is saved to this device's
/// preferences at once and handed to `apply`, which registers the active
/// shortcuts with the system and answers which ones failed. While a row is
/// recording, nothing is registered, so the chord pressed reaches the page and
/// not the shortcut that already holds it.
///
/// The model has no system calls: the app passes the registration, the
/// permission read and request, and the pane opener as closures, so the page's
/// rules are tested without a Mac.

import Combine
import Foundation

/// Why the system would not register a shortcut.
enum AutoTypeHotKeyFailure: Equatable, Sendable {
    /// Another app registered the same keys first.
    case heldElsewhere
    /// The system refused for another reason.
    case refused

    /// What the row says under its keys. The row stays off until the keys
    /// change or the next registration succeeds.
    var message: String {
        switch self {
        case .heldElsewhere: "Another app holds this shortcut, so it's off."
        case .refused: "This shortcut couldn't be turned on."
        }
    }
}

/// Keys a row was given that a rule refused, waiting for the person's answer.
struct AutoTypeShortcutClash: Equatable, Sendable {
    /// The row being recorded.
    let action: AutoTypeAction
    /// The keys that were pressed.
    let shortcut: AutoTypeShortcut
    /// Which rule refused them.
    let refusal: AutoTypeShortcutRefusal

    /// The other row a swap would trade with, when the clash is with one.
    var swapWith: AutoTypeAction? {
        if case let .taken(other) = refusal { return other }
        return nil
    }

    /// What the row says, with keys named by `keyName`.
    func message(keyName: (UInt16) -> String = AutoTypeKeyNames.us) -> String {
        let label = shortcut.label(keyName: keyName)
        switch refusal {
        case .needsCommandOrControl: return "Add ⌘ or ⌃, so the shortcut works everywhere."
        case let .system(use): return "The system uses \(label) for \(use)."
        case let .taken(other): return "\(label) is already used by \(other.name)."
        }
    }
}

/// The Shortcuts page's model.
@MainActor
final class AutoTypeShortcutsModel: ObservableObject {
    /// The saved shortcuts and switches.
    @Published private(set) var book: AutoTypeShortcutBook
    /// The row recording new keys, if any.
    @Published private(set) var recording: AutoTypeAction?
    /// A clash waiting for an answer.
    @Published private(set) var pending: AutoTypeShortcutClash?
    /// Rows the system would not register, with why.
    @Published private(set) var failures: [AutoTypeAction: AutoTypeHotKeyFailure] = [:]
    /// The permission as last read.
    @Published private(set) var permission: AutoTypePermission

    /// Where the book is kept.
    private let store: AutoTypeShortcutStore
    /// Reads the permission in process.
    private let readPermission: () -> AutoTypePermission
    /// Registers exactly these shortcuts (an empty set unregisters all) and
    /// answers which failed.
    var apply: ([AutoTypeAction: AutoTypeShortcut]) -> [AutoTypeAction: AutoTypeHotKeyFailure] = { _ in [:] }
    /// Asks the system for the permission; called only the first time
    /// auto-type is turned on.
    var requestPermission: () -> Void = {}
    /// Opens the pane where the permission is turned on.
    var openPane: () -> Void = {}

    /// A model over `store`, reading the permission with `readPermission`.
    init(store: AutoTypeShortcutStore, readPermission: @escaping () -> AutoTypePermission) {
        self.store = store
        self.readPermission = readPermission
        book = store.load()
        permission = readPermission()
    }

    /// Registers the active shortcuts, or none while a row records.
    func register() {
        failures = apply(recording == nil ? book.active : [:])
    }

    /// Reads the permission again, as when the app comes back to the front.
    func refreshPermission() { permission = readPermission() }

    /// Turns auto-type on, asking for the permission the first time.
    func turnOn() {
        var next = book
        if next.turn(on: true) { requestPermission() }
        commit(next)
        refreshPermission()
    }

    /// Turns auto-type off; nothing stays registered.
    func turnOff() {
        var next = book
        _ = next.turn(on: false)
        commit(next)
    }

    /// Starts recording new keys for `action`.
    func startRecording(_ action: AutoTypeAction) {
        pending = nil
        recording = action
        register()
    }

    /// Ends recording without a change.
    func cancelRecording() {
        recording = nil
        register()
    }

    /// The keys pressed while recording: saved, or held as a clash to explain.
    func recorded(_ shortcut: AutoTypeShortcut) {
        guard let action = recording else { return }
        recording = nil
        var next = book
        if let refusal = next.propose(shortcut, for: action) {
            pending = AutoTypeShortcutClash(action: action, shortcut: shortcut, refusal: refusal)
            register()
        } else {
            commit(next)
        }
    }

    /// Delete while recording: clears the row's keys.
    func clearRecording() {
        guard let action = recording else { return }
        recording = nil
        clear(action)
    }

    /// Gives the pending keys to their row, and that row's old keys to the
    /// row that held them.
    func swapPending() {
        guard let pending, let other = pending.swapWith else { return }
        var next = book
        guard next.swap(pending.shortcut, for: pending.action, with: other) else { return }
        self.pending = nil
        commit(next)
    }

    /// Drops the pending clash; the row keeps its keys.
    func dismissPending() { pending = nil }

    /// Clears `action`'s keys.
    func clear(_ action: AutoTypeAction) {
        var next = book
        next.set(action, nil)
        commit(next)
    }

    /// Puts `action` back on its default keys; when another row holds them
    /// now, the clash waits under the row with a swap, as when recording.
    func reset(_ action: AutoTypeAction) {
        var next = book
        if let refusal = next.reset(action), let standard = AutoTypeShortcut.standard(action) {
            pending = AutoTypeShortcutClash(action: action, shortcut: standard, refusal: refusal)
            return
        }
        commit(next)
    }

    /// Puts every row back on its default keys.
    func resetAll() {
        var next = book
        next.resetAll()
        commit(next)
    }

    /// Turns `action`'s own switch on or off.
    func setEnabled(_ action: AutoTypeAction, _ enabled: Bool) {
        var next = book
        next.setEnabled(action, enabled)
        commit(next)
    }

    /// Saves `next`, ends any clash, and registers again.
    private func commit(_ next: AutoTypeShortcutBook) {
        book = next
        pending = nil
        store.save(next)
        register()
    }
}
