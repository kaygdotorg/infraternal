/// Tests of auto-type's shortcut rules and their storage
/// (`Core/AutoTypeShortcuts.swift`, #888, plan slice S6).

import Foundation

/// A shortcut store over preferences of its own, which the test runner removes.
func shortcutStore() -> AutoTypeShortcutStore {
    let run = ProcessInfo.processInfo.environment["INFRATERNAL_TEST_RUN"] ?? "manual"
    let suite = "infraternal-app-test-\(run)-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defaults.removePersistentDomain(forName: suite)
    return AutoTypeShortcutStore(defaults: defaults)
}

/// Runs every shortcut test; called from `main.swift`.
func shortcutTests() {
    let typeAll = AutoTypeShortcut.controlOptionCommand(AutoTypeKeyNames.v)

    checks.test("the defaults are Control-Option-Command chords, and Associate has none") {
        checks.equal(AutoTypeShortcut.standard(.typeAll)?.label(), "⌃⌥⌘V")
        checks.equal(AutoTypeShortcut.standard(.chooser)?.label(), "⌃⌥⌘Space")
        checks.equal(AutoTypeShortcut.standard(.associate), nil)
        let defaults = AutoTypeAction.allCases.compactMap(AutoTypeShortcut.standard)
        checks.equal(Set(defaults).count, defaults.count)
        let book = AutoTypeShortcutBook()
        for shortcut in defaults {
            checks.expect(AutoTypeShortcutTables.system[shortcut] == nil, "\(shortcut.label()) is not the system's")
        }
        checks.expect(!book.anyChanged, "a new book has nothing changed")
    }

    checks.test("a shortcut must hold Command or Control") {
        var book = AutoTypeShortcutBook()
        let optionOnly = AutoTypeShortcut(keyCode: 0x00, modifiers: [.option])
        let shiftOnly = AutoTypeShortcut(keyCode: 0x00, modifiers: [.shift, .option])
        checks.equal(book.propose(optionOnly, for: .associate), .needsCommandOrControl)
        checks.equal(book.propose(shiftOnly, for: .associate), .needsCommandOrControl)
        checks.equal(book.propose(AutoTypeShortcut(keyCode: 0x00, modifiers: [.control, .option]), for: .associate), nil)
        checks.equal(book.shortcut(.associate)?.label(), "⌃⌥A")
    }

    checks.test("keys the system keeps are refused, and keys another app uses warn") {
        var book = AutoTypeShortcutBook()
        let paste = AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: .command)
        checks.equal(book.propose(paste, for: .typeAll), .system(use: "Paste"))
        checks.equal(book.shortcut(.typeAll), typeAll)
        let escaped = AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: [.control, .command])
        checks.equal(book.propose(escaped, for: .chooser), nil)
        checks.equal(book.warning(.chooser), "Often used by other apps for Paste escaped text")
        checks.equal(book.warning(.typeAll), nil)
    }

    checks.test("a clash with another action offers a swap, which trades the keys") {
        var book = AutoTypeShortcutBook()
        let user = AutoTypeShortcut.standard(.userName)!
        let password = AutoTypeShortcut.standard(.password)!
        checks.equal(book.propose(user, for: .password), .taken(by: .userName))
        checks.equal(book.shortcut(.password), password)
        checks.expect(book.swap(user, for: .password, with: .userName), "swapped")
        checks.equal(book.shortcut(.password), user)
        checks.equal(book.shortcut(.userName), password)
        // A swap with a row that does not hold the keys does nothing.
        checks.expect(!book.swap(typeAll, for: .code, with: .chooser), "chooser does not hold ⌃⌥⌘V")
        // A swap never lets keys past the other rules.
        let paste = AutoTypeShortcut(keyCode: AutoTypeKeyNames.v, modifiers: .command)
        checks.expect(!book.swap(paste, for: .code, with: .typeAll), "system keys are never swapped in")
    }

    checks.test("reset after a swap never gives two rows the same keys") {
        var book = AutoTypeShortcutBook()
        let user = AutoTypeShortcut.standard(.userName)!
        checks.expect(book.swap(user, for: .password, with: .userName), "swapped")
        // User name's default is Password's now: reset offers the clash instead.
        checks.equal(book.reset(.userName), .taken(by: .password))
        checks.equal(book.shortcut(.userName), AutoTypeShortcut.standard(.password))
        _ = book.turn(on: true)
        checks.equal(Set(book.active.values).count, book.active.count)
        // Older data holding a duplicate registers it once, for the first row.
        book.set(.code, user)
        checks.equal(book.active[.password], user)
        checks.equal(book.active[.code], nil)
        book.resetAll()
        checks.expect(!book.anyChanged, "reset all is always free of clashes")
    }

    checks.test("a book saved with fields missing keeps the rest") {
        let store = shortcutStore()
        store.defaults.set(Data(#"{"autoTypeOn":true}"#.utf8), forKey: AutoTypeShortcutStore.key)
        let book = store.load()
        checks.expect(book.autoTypeOn, "kept")
        checks.expect(!book.everTurnedOn, "missing field at its default")
        checks.equal(book.shortcut(.typeAll), AutoTypeShortcut.standard(.typeAll))
        // A row missing its switch reads as on, and keeps its keys.
        let row = #"{"autoTypeOn":true,"rows":{"code":{"shortcut":{"keyCode":0,"modifiers":9}}}}"#
        store.defaults.set(Data(row.utf8), forKey: AutoTypeShortcutStore.key)
        let reloaded = store.load()
        checks.expect(reloaded.autoTypeOn && reloaded.row(.code).enabled, "auto-type and the row stay on")
        checks.equal(reloaded.shortcut(.code), AutoTypeShortcut(keyCode: 0, modifiers: [.control, .command]))
    }

    checks.test("reset puts keys back, and reset all puts every row back") {
        var book = AutoTypeShortcutBook()
        book.set(.typeAll, nil)
        book.set(.code, AutoTypeShortcut(keyCode: 0x00, modifiers: .control))
        checks.expect(book.changed(.typeAll) && book.changed(.code) && book.anyChanged, "two rows changed")
        book.reset(.typeAll)
        checks.equal(book.shortcut(.typeAll), typeAll)
        checks.expect(book.changed(.code), "the other row keeps its change")
        book.resetAll()
        checks.expect(!book.anyChanged, "every row back")
    }

    checks.test("nothing is registered until auto-type is on, and off rows stay off") {
        var book = AutoTypeShortcutBook()
        checks.equal(book.active.count, 0)
        checks.expect(book.turn(on: true), "the first turn on asks for the permission")
        // Five defaults; Associate has no keys.
        checks.equal(book.active.count, 5)
        book.setEnabled(.code, false)
        checks.equal(book.active[.code], nil)
        checks.equal(book.shortcut(.code), AutoTypeShortcut.standard(.code))
        checks.expect(!book.turn(on: false), "turning off never asks")
        checks.equal(book.active.count, 0)
        checks.expect(!book.turn(on: true), "a later turn on does not ask again")
    }

    checks.test("the book is kept in this device's preferences and survives a reload") {
        let store = shortcutStore()
        checks.equal(store.load(), AutoTypeShortcutBook())
        var book = AutoTypeShortcutBook()
        _ = book.turn(on: true)
        book.set(.chooser, AutoTypeShortcut(keyCode: 0x01, modifiers: [.command, .shift]))
        book.setEnabled(.password, false)
        store.save(book)
        checks.equal(store.load(), book)
        // Unreadable data falls back to the defaults, with auto-type off.
        store.defaults.set(Data("not json".utf8), forKey: AutoTypeShortcutStore.key)
        checks.equal(store.load(), AutoTypeShortcutBook())
    }

    checks.test("labels use the layout's key name when given, and US names otherwise") {
        let shortcut = AutoTypeShortcut(keyCode: 0x0E, modifiers: [.control, .command])
        checks.equal(shortcut.label(), "⌃⌘E")
        checks.equal(shortcut.label(keyName: { _ in "F" }), "⌃⌘F")
        checks.equal(AutoTypeKeyNames.us(0x7E), "↑")
        checks.equal(AutoTypeKeyNames.us(0x7F), "Key 127")
        checks.equal(AutoTypeModifiers([.command, .shift, .control, .option]).glyphs, "⌃⌥⇧⌘")
    }
}

/// A page model over fresh preferences, recording what it registers.
@MainActor
final class ShortcutModelHarness {
    /// The model under test.
    let model: AutoTypeShortcutsModel
    /// Every set the model asked to register, in order.
    var applied: [[AutoTypeAction: AutoTypeShortcut]] = []
    /// How many times it asked for the permission.
    var requests = 0
    /// Rows the fake system refuses as held by another app.
    var held: Set<AutoTypeAction> = []
    /// The permission the fake reports.
    var permission = AutoTypePermission(accessibility: false, postEvents: false)

    /// A harness over `store`.
    init(store: AutoTypeShortcutStore = shortcutStore()) {
        var answer: () -> AutoTypePermission = { AutoTypePermission(accessibility: false, postEvents: false) }
        model = AutoTypeShortcutsModel(store: store, readPermission: { answer() })
        answer = { [unowned self] in self.permission }
        model.apply = { [unowned self] set in
            applied.append(set)
            var failed: [AutoTypeAction: AutoTypeHotKeyFailure] = [:]
            for action in set.keys where held.contains(action) { failed[action] = .heldElsewhere }
            return failed
        }
        model.requestPermission = { [unowned self] in
            requests += 1
            permission = AutoTypePermission(accessibility: true, postEvents: true)
        }
    }
}

/// Runs the page model's tests; called from `main.swift`.
func shortcutModelTests() async {
    await checks.asyncTest("turning auto-type on asks once and registers the active rows") {
        let harness = ShortcutModelHarness()
        let model = harness.model
        checks.expect(!model.permission.granted, "no permission before")
        model.turnOn()
        checks.equal(harness.requests, 1)
        checks.expect(model.permission.granted, "read again after the request")
        checks.equal(harness.applied.last?.count, 5)
        model.turnOff()
        checks.equal(harness.applied.last?.count, 0)
        model.turnOn()
        checks.equal(harness.requests, 1)
    }

    await checks.asyncTest("recording unregisters everything until the keys are in") {
        let harness = ShortcutModelHarness()
        let model = harness.model
        model.turnOn()
        model.startRecording(.associate)
        checks.equal(harness.applied.last?.count, 0)
        model.recorded(AutoTypeShortcut(keyCode: 0x00, modifiers: [.control, .command]))
        checks.equal(model.recording, nil)
        checks.equal(harness.applied.last?[.associate], AutoTypeShortcut(keyCode: 0x00, modifiers: [.control, .command]))
        // Escape keeps the keys and registers again.
        model.startRecording(.typeAll)
        model.cancelRecording()
        checks.equal(harness.applied.last?[.typeAll], AutoTypeShortcut.standard(.typeAll))
        // Delete clears them.
        model.startRecording(.typeAll)
        model.clearRecording()
        checks.equal(model.book.shortcut(.typeAll), nil)
        checks.equal(harness.applied.last?[.typeAll], nil)
    }

    await checks.asyncTest("a clash waits under its row, and a swap trades the keys") {
        let harness = ShortcutModelHarness()
        let model = harness.model
        model.turnOn()
        let user = AutoTypeShortcut.standard(.userName)!
        model.startRecording(.password)
        model.recorded(user)
        checks.equal(model.pending?.swapWith, .userName)
        checks.equal(model.pending?.message(), "⌃⌥⌘U is already used by Open on user name.")
        // While it waits, the shortcuts are registered as they were.
        checks.equal(harness.applied.last?[.userName], user)
        model.swapPending()
        checks.equal(model.pending, nil)
        checks.equal(model.book.shortcut(.password), user)
        checks.equal(model.book.shortcut(.userName), AutoTypeShortcut.standard(.password))
        model.startRecording(.code)
        model.recorded(AutoTypeShortcut(keyCode: 0x00, modifiers: .option))
        checks.equal(model.pending?.message(), "Add ⌘ or ⌃, so the shortcut works everywhere.")
        checks.equal(model.pending?.swapWith, nil)
        model.swapPending()
        checks.expect(model.pending != nil, "no swap for a rule refusal")
        model.dismissPending()
        checks.equal(model.book.shortcut(.code), AutoTypeShortcut.standard(.code))
        // Reset of a row whose default another row holds offers the swap back.
        model.reset(.userName)
        checks.equal(model.pending?.swapWith, .password)
        model.swapPending()
        checks.equal(model.book.shortcut(.userName), user)
        checks.equal(model.book.shortcut(.password), AutoTypeShortcut.standard(.password))
    }

    await checks.asyncTest("a shortcut another app holds is shown on its row, and saved changes persist") {
        let store = shortcutStore()
        let harness = ShortcutModelHarness(store: store)
        harness.held = [.chooser]
        harness.model.turnOn()
        checks.equal(harness.model.failures[.chooser], .heldElsewhere)
        checks.equal(harness.model.failures[.chooser]?.message, "Another app holds this shortcut, so it's off.")
        harness.model.setEnabled(.chooser, false)
        checks.equal(harness.model.failures[.chooser], nil)
        harness.model.reset(.chooser)
        let reloaded = ShortcutModelHarness(store: store)
        checks.equal(reloaded.model.book, harness.model.book)
        checks.expect(reloaded.model.book.autoTypeOn, "auto-type stays on across launches")
    }
}
