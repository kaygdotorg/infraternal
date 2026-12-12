/// Tests of the auto-type typing run (`Core/AutoTypeRun.swift`, #888, plan slice S2).
///
/// A fake window stands in for the target app: it has fields with roles, moves
/// focus on Tab, records every key posted to it, and can steal focus, change its
/// title or refuse keys on cue. The paper's section 7 rows about focus,
/// modifiers, roles and stops are checked against its recording.

import Foundation

/// One field of the fake window.
struct FakeField {
    /// The field's handle name.
    var handle: String
    /// Its accessibility role.
    var role: String
    /// Its accessibility subrole.
    var subrole: String?
}

/// A fake target app: the focus reader and the key sink at once.
final class FakeTarget: AutoTypeFocusReader, AutoTypeKeySink {
    /// The app's process id.
    var pid: Int32 = 42
    /// Its fields, in Tab order.
    var fields: [FakeField]
    /// The focused field.
    var current = 0
    /// Whether Tab moves focus to the next field.
    var tabMoves = true
    /// Whether Enter moves focus to the next field.
    var enterMoves = false
    /// The window's title.
    var title: String? = "Sign in"
    /// Every key posted, in order.
    var posted: [AutoTypeKey] = []
    /// How many reads still see another app in front, as after the card closes.
    var readsBeforeFocusReturns = 0
    /// How many reads still see a modifier held.
    var heldReads = 0
    /// After this many keys, a different element takes focus.
    var stealAfterKeys: Int?
    /// After this many keys, the title changes.
    var retitleAfterKeys: Int?
    /// After this many keys, every key is refused.
    var refuseAfterKeys: Int?
    /// Whether the focused element can be read; when false, the reader sees the
    /// process and window but no element, role or subrole, as with a virtual machine.
    var elementReadable = true
    /// After this many keys, the element becomes readable again.
    var readableAfterKeys: Int?
    /// Characters this sink cannot type, as a key-code route whose layout lacks them.
    var refusedScalars: Set<Unicode.Scalar> = []
    /// After this many keys, the focused field stops being secure, as when a
    /// page shows the password it holds.
    var unmaskAfterKeys: Int?
    /// After a key that moves focus, how many reads still see the old field, as
    /// an app that updates its focus late.
    var staleReadsAfterMove = 0
    /// After a key that moves focus, reads flip between the new and the old
    /// field for good, so focus never settles.
    var flipFlopAfterMove = false
    /// The field before the last move, which stale reads still see.
    private var previous = 0
    /// Stale reads left.
    private var staleLeft = 0
    /// Whether reads flip now.
    private var flipping = false
    /// Which way the next flipping read goes.
    private var flip = false

    /// A window with a user name field and a password field.
    init(fields: [FakeField] = [FakeField(handle: "user", role: "AXTextField"),
                                 FakeField(handle: "pass", role: "AXTextField", subrole: "AXSecureTextField")]) {
        self.fields = fields
    }

    /// See ``AutoTypeFocusReader/focus()``.
    func focus() -> AutoTypeFocus {
        if readsBeforeFocusReturns > 0 {
            readsBeforeFocusReturns -= 1
            return AutoTypeFocus(pid: 7, window: AutoTypeUIHandle(raw: "card"), element: nil, role: nil,
                                 subrole: nil, title: nil)
        }
        var shown = current
        if staleLeft > 0 {
            staleLeft -= 1
            shown = previous
        } else if flipping {
            flip.toggle()
            if flip { shown = previous }
        }
        let field = fields[shown]
        if !elementReadable {
            return AutoTypeFocus(pid: pid, window: AutoTypeUIHandle(raw: "window"), element: nil, role: nil,
                                 subrole: nil, title: title)
        }
        return AutoTypeFocus(pid: pid, window: AutoTypeUIHandle(raw: "window"),
                             element: AutoTypeUIHandle(raw: field.handle), role: field.role,
                             subrole: field.subrole, title: title)
    }

    /// See ``AutoTypeFocusReader/modifiersHeld()``.
    func modifiersHeld() -> Bool {
        guard heldReads > 0 else { return false }
        heldReads -= 1
        return true
    }

    /// See ``AutoTypeKeySink/post(_:to:)``.
    func post(_ key: AutoTypeKey, to target: Int32) -> Bool {
        if let refuse = refuseAfterKeys, posted.count >= refuse { return false }
        guard target == pid else { return false }
        posted.append(key)
        let before = current
        if case .special(.tab, false) = key, tabMoves, current + 1 < fields.count { current += 1 }
        if case .special(.enter, _) = key, enterMoves, current + 1 < fields.count { current += 1 }
        if current != before {
            previous = before
            staleLeft = staleReadsAfterMove
            flipping = flipFlopAfterMove
        }
        if posted.count == unmaskAfterKeys { fields[current].subrole = nil }
        if posted.count == stealAfterKeys { fields[current].handle = "thief" }
        if posted.count == retitleAfterKeys { title = "Something else" }
        if posted.count == readableAfterKeys { elementReadable = true }
        return true
    }

    /// See ``AutoTypeKeySink/accepts(_:)``.
    func accepts(_ scalar: Unicode.Scalar) -> Bool { !refusedScalars.contains(scalar) }

    /// See ``AutoTypeKeySink/acceptsEverything``.
    var acceptsEverything: Bool { refusedScalars.isEmpty }

    /// The keys as text, with special keys in angle brackets.
    var typed: String {
        posted.map { key -> String in
            switch key {
            case let .scalar(scalar, shift): return shift ? "^" + String(scalar) : String(scalar)
            case let .special(special, shift): return "<\(shift ? "Shift-" : "")\(special.label)>"
            }
        }.joined()
    }
}

/// Lends values from plain test strings, and zeroes its copy after each loan.
/// Wiping is the real lender's job and is tested on the real locked buffer
/// (`AutoTypeSecretTests`); this fake only lends.
final class FakeValues: AutoTypeValues {
    /// The values, as UTF-16 units so a test can plant a lone surrogate.
    var values: [AutoTypeSequenceField: [UInt16]]
    /// Fields asked for, in order.
    var asked: [AutoTypeSequenceField] = []
    /// Fields this lender holds as protected, whatever the press says.
    var protectedFields: Set<AutoTypeSequenceField> = []
    /// After this many unit reads, counted across every loan, the loan open
    /// then is taken back, as a lock would.
    var takeBackAfterReads: Int?
    /// Unit reads so far, across every loan.
    private(set) var totalReads = 0

    /// Values from strings.
    init(_ values: [AutoTypeSequenceField: String]) {
        self.values = values.mapValues { Array($0.utf16) }
    }

    /// See ``AutoTypeValues/withValue(_:_:)``.
    func withValue(_ field: AutoTypeSequenceField, _ body: @MainActor (AutoTypeUnits) async -> Bool) async -> Bool? {
        asked.append(field)
        guard let units = values[field] else { return nil }
        let buffer = UnsafeMutableBufferPointer<UInt16>.allocate(capacity: max(units.count, 1))
        buffer.initialize(repeating: 0)
        for (index, unit) in units.enumerated() { buffer[index] = unit }
        let loan = FakeLoan()
        let limit = takeBackAfterReads
        let lent = AutoTypeUnits(count: units.count, protected: protectedFields.contains(field)) { [self] index in
            guard loan.open else { return nil }
            loan.reads += 1
            totalReads += 1
            if let limit, totalReads > limit { return nil }
            return buffer[index]
        }
        let result = await body(lent)
        loan.open = false
        for index in buffer.indices { buffer[index] = 0 }
        buffer.deallocate()
        return result
    }
}

/// Whether a fake loan is still open, and how many units were read from it.
final class FakeLoan {
    /// False once `withValue` returned.
    var open = true
    /// Units read so far.
    var reads = 0
}

/// Counts waits instead of sleeping.
final class FakeRunClock: AutoTypeRunClock {
    /// Every wait, in milliseconds, in order.
    var waits: [Int] = []
    /// Called after each wait with how many waits there were, as a lock or stop
    /// handler would fire while the run waits.
    var onWait: (@MainActor (Int) -> Void)?

    /// See ``AutoTypeRunClock/wait(milliseconds:)``.
    func wait(milliseconds: Int) async {
        waits.append(milliseconds)
        if let onWait { await onWait(waits.count) }
    }
}

/// Run guards a test drives: each answer is a closure the test can swap, and
/// the identity is the press's unless a test sets another.
@MainActor
final class FakeGuards {
    /// Whether Secure Event Input is on.
    var secureInputOn: () -> Bool = { false }
    /// Whether the session lets the run go on.
    var live: () -> Bool = { true }
    /// Whether the permission holds.
    var permitted: () -> Bool = { true }
    /// The identity re-resolution answers, or nil for the press's own.
    var identity: AutoTypeAppIdentity?
    /// How many times the run re-resolved the identity.
    private(set) var identityReads = 0

    /// A fake where everything holds. Nonisolated, so a test can make one anywhere.
    nonisolated init() {}

    /// The guards for a run pressed over an app with `pressIdentity`. The
    /// closures hold the fake strongly: a caller may make the guards from a
    /// temporary fake, and the fake never holds the guards, so there is no cycle.
    func make(pressIdentity: AutoTypeAppIdentity) -> AutoTypeRunGuards {
        AutoTypeRunGuards(
            secureInputOn: { self.secureInputOn() },
            live: { self.live() },
            permitted: { self.permitted() },
            identity: { _ in
                self.identityReads += 1
                return self.identity ?? pressIdentity
            }
        )
    }
}

/// Runs `sequence` against `target` and returns the result.
@MainActor
func typeRun(_ sequence: String, _ target: FakeTarget, values: AutoTypeValues? = nil,
             identity: AutoTypeAppIdentity = .team(teamId: "T", signingId: "s"), optOut: Bool = false,
             protected: Set<String> = [], titleRule: String? = nil, clock: FakeRunClock = FakeRunClock(),
             guards: FakeGuards? = nil)
    async throws -> AutoTypeRunResult {
    let parsed = try AutoTypeSequence.parse(sequence).get()
    // The press is taken from the window before any test cue changes it.
    let returning = target.readsBeforeFocusReturns
    target.readsBeforeFocusReturns = 0
    let pressed = target.focus()
    target.readsBeforeFocusReturns = returning
    let press = AutoTypePress(focus: pressed, identity: identity, opaqueOptOut: optOut, protectedFields: protected,
                              titleMatches: { title in titleRule == nil || title == titleRule })
    let run = AutoTypeRun(sequence: parsed, press: press, reader: target, sink: target,
                          values: values ?? FakeValues([.userName: "ann", .password: "p\u{1F511}!"]),
                          clock: clock, guards: (guards ?? FakeGuards()).make(pressIdentity: identity))
    return await run.run()
}

/// Runs every typing-run test; called from `main.swift`.
@MainActor
func runTests() async {
    await checks.asyncTest("the default sequence types user name, Tab, password, Enter") {
        let target = FakeTarget()
        let values = FakeValues([.userName: "ann", .password: "p\u{1F511}!"])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values), .typed)
        checks.equal(target.typed, "ann<Tab>p\u{1F511}!<Enter>")
        // A character above the basic plane is one key, not two.
        checks.equal(target.posted.count, 3 + 1 + 3 + 1)
        checks.equal(values.asked, [.userName, .password])
    }

    await checks.asyncTest("a 40-character password types whole") {
        let target = FakeTarget()
        let long = String(repeating: "aB3$", count: 10)
        checks.equal(try await typeRun("{TAB}{PASSWORD}", target, values: FakeValues([.password: long])), .typed)
        checks.equal(target.typed, "<Tab>" + long)
    }

    await checks.asyncTest("held modifiers: wait for them, and type nothing if they stay down") {
        let waiting = FakeTarget()
        waiting.heldReads = 5
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, waiting), .typed)
        let stuck = FakeTarget()
        stuck.heldReads = Int.max
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, stuck), .stopped(.modifiersHeld, keysPosted: 0))
        checks.equal(stuck.posted.count, 0)
    }

    await checks.asyncTest("focus comes back after the card, within the cap or not at all") {
        let late = FakeTarget()
        late.readsBeforeFocusReturns = 3
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, late), .typed)
        let never = FakeTarget()
        never.readsBeforeFocusReturns = Int.max
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, never), .stopped(.focusMoved, keysPosted: 0))
        checks.equal(never.posted.count, 0)
    }

    await checks.asyncTest("focus stolen inside the password stops at once") {
        let target = FakeTarget()
        target.stealAfterKeys = 6
        let result = try await typeRun(AutoTypeSequence.defaultText, target)
        // ann, Tab, then two password keys before the next check sees the thief.
        checks.equal(result, .stopped(.focusMoved, keysPosted: 6))
        checks.equal(target.typed, "ann<Tab>p\u{1F511}")
    }

    await checks.asyncTest("focus stolen inside the user name stops at the next step") {
        let target = FakeTarget()
        target.stealAfterKeys = 1
        // The user name is not guarded key by key, but the element stays pinned
        // until a Tab, so the next step sees the thief.
        checks.equal(try await typeRun("{USERNAME}x{TAB}{PASSWORD}", target), .stopped(.focusMoved, keysPosted: 3))
        checks.equal(target.typed, "ann")
    }

    await checks.asyncTest("late focus after Tab: old field twice, then the new one twice, types") {
        let target = FakeTarget()
        target.staleReadsAfterMove = 2
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target), .typed)
        checks.equal(target.typed, "ann<Tab>p\u{1F511}!<Enter>")
    }

    await checks.asyncTest("focus that flips between two fields after Tab never settles") {
        let target = FakeTarget()
        target.flipFlopAfterMove = true
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target), .stopped(.focusDidNotSettle, keysPosted: 4))
    }

    await checks.asyncTest("a press with no element or no window types nothing") {
        for focus in [AutoTypeFocus(pid: 42, window: AutoTypeUIHandle(raw: "window"), element: nil, role: nil,
                                    subrole: nil, title: "Sign in"),
                      AutoTypeFocus(pid: 42, window: nil, element: AutoTypeUIHandle(raw: "user"), role: "AXTextField",
                                    subrole: nil, title: "Sign in")] {
            let target = FakeTarget()
            let press = AutoTypePress(focus: focus, identity: .apple(signingId: "a"), opaqueOptOut: false,
                                      protectedFields: [], titleMatches: { _ in true })
            let run = AutoTypeRun(sequence: try AutoTypeSequence.parse(AutoTypeSequence.defaultText).get(), press: press,
                                  reader: target, sink: target, values: FakeValues([.userName: "ann", .password: "pw"]),
                                  clock: FakeRunClock(), guards: FakeGuards().make(pressIdentity: press.identity))
            checks.equal(await run.run(), .stopped(.focusMoved, keysPosted: 0))
            checks.equal(target.posted.count, 0)
        }
    }

    await checks.asyncTest("a field that stops being secure in the middle of a password stops the run") {
        let target = FakeTarget()
        target.unmaskAfterKeys = 5
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target), .stopped(.visibleTextField, keysPosted: 5))
        checks.equal(target.typed, "ann<Tab>p")
    }

    await checks.asyncTest("a field the lender holds as protected is a secret even when the press did not say so") {
        let visible = [FakeField(handle: "pin", role: "AXTextField")]
        let values = FakeValues([.custom("PIN"): "4321"])
        values.protectedFields = [.custom("PIN")]
        checks.equal(try await typeRun("{S:PIN}", FakeTarget(fields: visible), values: values),
                     .stopped(.visibleTextField, keysPosted: 0))
        let secure = [FakeField(handle: "pin", role: "AXTextField", subrole: "AXSecureTextField")]
        checks.equal(try await typeRun("{S:PIN}", FakeTarget(fields: secure), values: values), .typed)
        // A vault that marks the user name or the code protected does not make
        // them secrets: only custom fields take the lender's mark.
        let marked = FakeValues([.userName: "ann", .password: "pw"])
        marked.protectedFields = [.userName]
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, FakeTarget(), values: marked), .typed)
        let code = FakeValues([.code: "123456"])
        code.protectedFields = [.code]
        checks.equal(try await typeRun("{TOTP}", FakeTarget(fields: [FakeField(handle: "otp", role: "AXTextField")]),
                                       values: code), .typed)
    }

    await checks.asyncTest("a character the sink cannot type refuses the whole run before any key") {
        // The password's character is found before the user name is typed.
        let target = FakeTarget()
        target.refusedScalars = ["\u{E9}"]
        let values = FakeValues([.userName: "ann", .password: "caf\u{E9}"])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values),
                     .stopped(.layoutCannotType, keysPosted: 0))
        checks.equal(target.posted.count, 0)
        let literal = FakeTarget()
        literal.refusedScalars = ["\u{E9}"]
        checks.equal(try await typeRun("{USERNAME}caf\u{E9}", literal), .stopped(.layoutCannotType, keysPosted: 0))
        checks.equal(literal.posted.count, 0)
        // A value that cannot be lent at the check also stops before any key.
        let missing = FakeTarget()
        missing.refusedScalars = ["\u{E9}"]
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, missing, values: FakeValues([.userName: "ann"])),
                     .stopped(.valueUnavailable, keysPosted: 0))
        // A sink that types everything lends each value once, at its own step.
        let once = FakeValues([.userName: "ann", .password: "caf\u{E9}"])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, FakeTarget(), values: once), .typed)
        checks.equal(once.asked, [.userName, .password])
    }

    await checks.asyncTest("a value with a control character types none of it") {
        let target = FakeTarget()
        let values = FakeValues([.userName: "ann", .password: "pa\nss"])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values),
                     .stopped(.valueUnavailable, keysPosted: 4))
        checks.equal(target.typed, "ann<Tab>")
    }

    await checks.asyncTest("Tab that leaves focus where it was never types the password") {
        let target = FakeTarget()
        target.tabMoves = false
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target),
                     .stopped(.focusDidNotSettle, keysPosted: 4))
    }

    await checks.asyncTest("a secret never goes into a visible text field") {
        let target = FakeTarget(fields: [FakeField(handle: "user", role: "AXTextField"),
                                         FakeField(handle: "search", role: "AXTextField", subrole: "AXSearchField")])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, optOut: true),
                     .stopped(.visibleTextField, keysPosted: 4))
        let plain = FakeTarget(fields: [FakeField(handle: "user", role: "AXTextField"),
                                        FakeField(handle: "plain", role: "AXTextField")])
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, plain, optOut: true),
                     .stopped(.visibleTextField, keysPosted: 4))
    }

    await checks.asyncTest("an opaque target needs the opt-out and a checked identity") {
        // A terminal: one opaque element that Tab does not move.
        let terminal = [FakeField(handle: "term", role: "AXTextArea")]
        let without = FakeTarget(fields: terminal)
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, without),
                     .stopped(.focusDidNotSettle, keysPosted: 4))
        let opted = FakeTarget(fields: terminal)
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, opted, optOut: true), .typed)
        // With no checked identity the opt-out never applies, and a sequence
        // with a password types nothing at all (owner question 12).
        let noIdentity = FakeTarget(fields: terminal)
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, noIdentity, identity: .none(.adHocSigned),
                                       optOut: true),
                     .stopped(.unverifiedTarget(.password), keysPosted: 0))
        // With no move before it, the opaque class itself refuses a secret.
        let direct = FakeTarget(fields: terminal)
        checks.equal(try await typeRun("{PASSWORD}", direct), .stopped(.notASecureField, keysPosted: 0))
        let directNoIdentity = FakeTarget(fields: terminal)
        checks.equal(try await typeRun("{PASSWORD}", directNoIdentity, identity: .none(.interpreter), optOut: true),
                     .stopped(.unverifiedTarget(.password), keysPosted: 0))
        // The opt-out's own check for an unverified press: a field only the
        // lender marks protected passes the early stop, so the class rule
        // decides, and the opt-out must not let it into the opaque element.
        let lenderOnly = FakeTarget(fields: terminal)
        let pin = FakeValues([.custom("PIN"): "4321"])
        pin.protectedFields = [.custom("PIN")]
        checks.equal(try await typeRun("{S:PIN}", lenderOnly, values: pin, identity: .none(.adHocSigned), optOut: true),
                     .stopped(.notASecureField, keysPosted: 0))
    }

    await checks.asyncTest("an unavailable element counts as unchanged only under the opt-out") {
        // A virtual machine window: the process and window read, the element never does.
        let opted = FakeTarget(fields: [FakeField(handle: "vm", role: "AXGroup")])
        opted.elementReadable = false
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, opted, optOut: true), .typed)
        checks.equal(opted.typed, "ann<Tab>p\u{1F511}!<Enter>")
        // Without the opt-out, focus never counts as back, so nothing is typed.
        let plain = FakeTarget(fields: [FakeField(handle: "vm", role: "AXGroup")])
        plain.elementReadable = false
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, plain), .stopped(.focusMoved, keysPosted: 0))
        // With no checked identity the opt-out does not apply.
        let unverified = FakeTarget(fields: [FakeField(handle: "vm", role: "AXGroup")])
        unverified.elementReadable = false
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, unverified, identity: .none(.adHocSigned),
                                       optOut: true),
                     .stopped(.focusMoved, keysPosted: 0))
        // An element that turns readable mid-password is a change: the run stops.
        let changed = FakeTarget(fields: [FakeField(handle: "vm", role: "AXGroup")])
        changed.elementReadable = false
        changed.readableAfterKeys = 6
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, changed, optOut: true),
                     .stopped(.focusMoved, keysPosted: 6))
    }

    await checks.asyncTest("a value taken back in the middle of a loan stops the run, typing nothing more") {
        let target = FakeTarget()
        let values = FakeValues([.userName: "ann", .password: "secret"])
        // Each value is read once whole before its first key, then key by key:
        // 3 + 3 for the user name, 6 + 2 for the password, then the lock takes it back.
        values.takeBackAfterReads = 14
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values),
                     .stopped(.valueUnavailable, keysPosted: 6))
        checks.equal(target.typed, "ann<Tab>se")
        checks.expect(!target.posted.contains(.scalar("\u{0}", shift: false)), "no NUL key is ever posted")
    }

    await checks.asyncTest("focus stolen during a key delay is seen before the next key") {
        let target = FakeTarget(fields: [FakeField(handle: "pass", role: "AXTextField", subrole: "AXSecureTextField")])
        let clock = FakeRunClock()
        // The second wait is the delay before the third key: a thief takes focus there.
        clock.onWait = { count in if count == 2 { target.fields[0].handle = "thief" } }
        checks.equal(try await typeRun("{DELAY=5}{PASSWORD}", target, values: FakeValues([.password: "p\u{1F511}ss"]),
                                       clock: clock),
                     .stopped(.focusMoved, keysPosted: 2))
        checks.equal(target.typed, "p\u{1F511}")
    }

    await checks.asyncTest("the one-time code may go into a visible field and is still guarded") {
        let code = FakeTarget(fields: [FakeField(handle: "otp", role: "AXTextField")])
        let values = FakeValues([.code: "123456"])
        checks.equal(try await typeRun("{TOTP}", code, values: values), .typed)
        checks.equal(code.typed, "123456")
        let stolen = FakeTarget(fields: [FakeField(handle: "otp", role: "AXTextField")])
        stolen.stealAfterKeys = 2
        checks.equal(try await typeRun("{TOTP}", stolen, values: FakeValues([.code: "123456"])),
                     .stopped(.focusMoved, keysPosted: 2))
        // After a Tab, the code waits for focus to settle like a secret.
        let stuck = FakeTarget(fields: [FakeField(handle: "a", role: "AXTextField"),
                                        FakeField(handle: "b", role: "AXTextField")])
        stuck.tabMoves = false
        checks.equal(try await typeRun("{TAB}{TOTP}", stuck, values: FakeValues([.code: "1"])),
                     .stopped(.focusDidNotSettle, keysPosted: 1))
    }

    await checks.asyncTest("a protected custom field is a secret; an unprotected one is not") {
        let visible = [FakeField(handle: "pin", role: "AXTextField")]
        let values = FakeValues([.custom("PIN"): "4321"])
        checks.equal(try await typeRun("{S:PIN}", FakeTarget(fields: visible), values: values, protected: ["PIN"]),
                     .stopped(.visibleTextField, keysPosted: 0))
        checks.equal(try await typeRun("{S:PIN}", FakeTarget(fields: visible), values: values), .typed)
    }

    await checks.asyncTest("a title that stops matching the rule stops the run") {
        let target = FakeTarget()
        target.retitleAfterKeys = 3
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, titleRule: "Sign in"),
                     .stopped(.titleChanged, keysPosted: 3))
    }

    await checks.asyncTest("another process in front stops the run") {
        let target = FakeTarget()
        target.stealAfterKeys = nil
        let parsed = try AutoTypeSequence.parse("{USERNAME}{TAB}").get()
        let press = AutoTypePress(focus: target.focus(), identity: .apple(signingId: "a"), opaqueOptOut: false,
                                  protectedFields: [], titleMatches: { _ in true })
        target.pid = 99
        let run = AutoTypeRun(sequence: parsed, press: press, reader: target, sink: target,
                              values: FakeValues([.userName: "x"]), clock: FakeRunClock(),
                              guards: FakeGuards().make(pressIdentity: press.identity))
        checks.equal(await run.run(), .stopped(.focusMoved, keysPosted: 0))
    }

    await checks.asyncTest("a refused key, a missing value and a lone surrogate stop the run") {
        let refusing = FakeTarget()
        refusing.refuseAfterKeys = 2
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, refusing), .stopped(.keyRefused, keysPosted: 2))
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, FakeTarget(), values: FakeValues([:])),
                     .stopped(.valueUnavailable, keysPosted: 0))
        let broken = FakeValues([.userName: "ok"])
        broken.values[.password] = [0x61, 0xD800, 0x62]
        // The value is checked whole first, so not even the "a" before the
        // broken surrogate is typed.
        let brokenTarget = FakeTarget()
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, brokenTarget, values: broken),
                     .stopped(.valueUnavailable, keysPosted: 3))
        checks.equal(brokenTarget.typed, "ok<Tab>")
    }

    await checks.asyncTest("Enter before a pause: the pause counts against the settle cap") {
        let quick = FakeTarget()
        quick.enterMoves = true
        checks.equal(try await typeRun("{USERNAME}{ENTER}{DELAY 100}{PASSWORD}", quick), .typed)
        let slow = FakeTarget()
        slow.enterMoves = true
        checks.equal(try await typeRun("{USERNAME}{ENTER}{DELAY \(AutoTypeRunTiming.settleCapMilliseconds)}{PASSWORD}",
                                       slow),
                     .stopped(.focusDidNotSettle, keysPosted: 4))
    }

    await checks.asyncTest("pauses and key delays wait, and Shift reaches the key") {
        let target = FakeTarget()
        let clock = FakeRunClock()
        checks.equal(try await typeRun("{DELAY=20}ab{DELAY 300}+c+{TAB}", target, clock: clock), .typed)
        checks.equal(target.typed, "ab^C<Shift-Tab>")
        // No wait before the first key; 20 ms before each later key; the pause itself.
        checks.equal(clock.waits, [20, 300, 20, 20])
    }
}
