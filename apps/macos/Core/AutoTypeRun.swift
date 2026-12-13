/// The auto-type typing run: it turns a sequence into keys and posts them, one
/// at a time, checking before each one that the keys still go where the person
/// pressed (#888, plan slice S2).
///
/// A run starts after the person picked a row on the card. It knows the press
/// (``AutoTypePress``: the process, window and focused element written down when
/// the shortcut fired) and the sequence (``AutoTypeSequence``). It reaches the
/// system only through three protocols, so tests drive it with fakes and the
/// Mac's own files (`App/MacAutoType*.swift`, slice S5) do the real work:
/// - ``AutoTypeFocusReader`` reads the frontmost process, its focused window and
///   element, the element's role and subrole, the window title and whether a
///   modifier key is held;
/// - ``AutoTypeKeySink`` posts one key to one process;
/// - ``AutoTypeValues`` lends one field's value for the length of a closure.
///
/// The rules are the design paper's (`docs/design/secrets-auto-type.md`,
/// section 1 steps 2, 5 and 6), each with the reason the run stops:
/// 1. Wait until every modifier key is up, within a cap.
/// 2. Before the first key, the process, window and focused element are the
///    ones written down at the press.
/// 3. The focused element stays pinned until the sequence itself moves focus
///    (Tab, Shift-Tab, Enter before a pause). Before a secret after such a step,
///    focus must settle on a *different* element: first a read that differs from
///    the element before the move, then two spaced reads that agree.
/// 4. Before every step, the process and window are unchanged, the title still
///    matches the rule, and (until the sequence moves focus) the element is the
///    pinned one. Before every key of a secret or a one-time code, the process,
///    window and pinned element are unchanged too, and for a secret the element
///    is still a field a secret may go into. A plain value such as the user name
///    is checked at the start of its step only, so a change in the middle of it
///    stops the run at the next step.
/// 5. A secret goes only into a secure text field; a visible text field never
///    gets one; anything else needs the opt-out, and never for an app with no
///    checked identity. A field is a secret when the sequence says so (the
///    password, a field the press lists as protected) or the lender does.
/// 6. A value is checked whole before its first key: a broken surrogate or a
///    character the sequence language refuses (a control character) stops the
///    run with nothing of that value typed.
/// 7. A key the system refuses stops the run.
///
/// Values never become a `String`: the run reads them as UTF-16 units out of
/// the lender's buffer, one character at a time, and keeps nothing after the
/// closure returns. A stop names a reason, never a value or a title.

import Foundation

/// An opaque handle to a window or an on-screen element, compared by identity.
/// The Mac's reader wraps an accessibility element, whose equality is the
/// system's own comparison of the two elements, never a guessed window number.
struct AutoTypeUIHandle: Equatable {
    /// The wrapped handle.
    let raw: AnyHashable
}

/// What a focused element is, for the rule on where a secret may go.
enum AutoTypeFieldClass: Equatable, Sendable {
    /// A secure text field (role `AXTextField`, subrole `AXSecureTextField`).
    case secure
    /// A visible text field, search field or combo box: never gets a secret.
    case visibleText
    /// Anything else, or nothing readable: gets a secret only with the opt-out.
    case opaque

    /// Classifies an element by its accessibility role and subrole.
    static func of(role: String?, subrole: String?) -> AutoTypeFieldClass {
        if role == "AXTextField", subrole == "AXSecureTextField" { return .secure }
        if subrole == "AXSearchField" || subrole == "AXSecureTextField" { return .visibleText }
        switch role {
        case "AXTextField", "AXSearchField", "AXComboBox": return .visibleText
        default: return .opaque
        }
    }
}

/// Focus as read at one moment.
struct AutoTypeFocus: Equatable {
    /// The frontmost process, or 0 when none could be read.
    let pid: Int32
    /// Its focused window, or nil when it could not be read.
    let window: AutoTypeUIHandle?
    /// The focused element inside that window, or nil when it could not be read.
    let element: AutoTypeUIHandle?
    /// The element's accessibility role, if any.
    let role: String?
    /// The element's accessibility subrole, if any.
    let subrole: String?
    /// The window's title as the window states it, or nil. A claim, never proof.
    let title: String?

    /// The element's class for the secret rule.
    var fieldClass: AutoTypeFieldClass { AutoTypeFieldClass.of(role: role, subrole: subrole) }
}

/// What was written down when the shortcut fired, and what this run may do.
struct AutoTypePress {
    /// Focus at the press. Its process, window and element are pinned.
    let focus: AutoTypeFocus
    /// The target app's checked identity. With no identity, the opt-out never applies.
    let identity: AutoTypeAppIdentity
    /// Whether this device has the opt-out that lets a secret go into an opaque
    /// element for this app (or this entry in this app). Local device state.
    let opaqueOptOut: Bool
    /// The names of the entry's custom fields that are marked protected.
    let protectedFields: Set<String>
    /// Whether a window title still matches the rule that matched it; it is
    /// asked before each step. With no title rule it always says yes.
    let titleMatches: (String?) -> Bool
}

/// One key to post: a character, or a special key, with Shift held or not.
enum AutoTypeKey: Equatable, Sendable {
    /// A character, posted as its own text.
    case scalar(Unicode.Scalar, shift: Bool)
    /// A key that is not a character.
    case special(AutoTypeSpecialKey, shift: Bool)
}

/// Reads focus and modifier keys. The real one is the Mac's accessibility reader.
protocol AutoTypeFocusReader {
    /// Focus now.
    func focus() -> AutoTypeFocus
    /// Whether Command, Control, Option or Shift is physically held now.
    func modifiersHeld() -> Bool
}

/// Posts keys. The real one posts system key events to one process.
protocol AutoTypeKeySink {
    /// Posts `key` to process `pid`, and says whether the system took it. A key
    /// that was not taken stops the run. Main actor only, so a sink may make
    /// the system's main-thread-only calls (the keyboard layout) safely.
    @MainActor
    func post(_ key: AutoTypeKey, to pid: Int32) -> Bool
    /// Whether this sink can type `scalar` at all. The key-code route cannot
    /// type a character the keyboard layout does not make.
    func accepts(_ scalar: Unicode.Scalar) -> Bool
    /// Whether ``accepts(_:)`` is true for every character. When it is not, the
    /// run checks the sequence's text and every field's value before the first
    /// key, so a run that cannot finish types nothing at all (not the user name
    /// and then a stop at the password).
    var acceptsEverything: Bool { get }
}

/// The default for sinks that can type any character.
extension AutoTypeKeySink {
    /// Every character can be typed.
    func accepts(_ scalar: Unicode.Scalar) -> Bool { true }
    /// Every character can be typed.
    var acceptsEverything: Bool { true }
}

/// A value on loan: its length, and its UTF-16 units one at a time, for as long
/// as the lender lets them be read.
///
/// The lender can take a value back in the middle of a loan (a lock, sleep or
/// stop wipes it while the run waits between keys). From then on every unit
/// reads as nil, so the run stops instead of typing zeros or a newer value. A
/// loan is also over when the lender's `withValue` returns: a copy of this
/// value kept past that point reads nothing.
struct AutoTypeUnits {
    /// How many units the value had when it was lent.
    let count: Int
    /// Whether the lender knows this value as protected. The run then treats it
    /// as a secret even when the sequence did not, so a lender that resolves a
    /// name differently from the press can never hand a secret over as plain.
    let protected: Bool
    /// Reads one unit, or nil once the loan is over.
    private let read: @MainActor (Int) -> UInt16?

    /// A loan of `count` units read through `read`, which must answer nil once
    /// the loan is over; `protected` says the lender holds it as a secret.
    init(count: Int, protected: Bool, read: @escaping @MainActor (Int) -> UInt16?) {
        self.count = count
        self.protected = protected
        self.read = read
    }

    /// The unit at `index`, or nil when it is out of range or the loan is over.
    @MainActor func unit(at index: Int) -> UInt16? {
        guard index >= 0, index < count else { return nil }
        return read(index)
    }
}

/// Lends field values. The real one reads the open vault into locked memory.
/// It runs on the main actor with the run, so a wipe from a lock or stop
/// handler can only happen while the run waits, never in the middle of a read.
@MainActor
protocol AutoTypeValues {
    /// Calls `body` with `field`'s value on loan, then wipes it. Returns what
    /// `body` returned, or nil when the value cannot be read.
    func withValue(_ field: AutoTypeSequenceField, _ body: @MainActor (AutoTypeUnits) async -> Bool) async -> Bool?
}

/// The checks a run makes besides focus: things outside the target that end
/// it (#888, plan slice S7). Each is a closure so the tests can drive it; the
/// app passes the real ones (`App/MacAutoTypeSecureInput.swift`, the session,
/// the permission and the code-signing resolver). None has a default, so no
/// starter forgets one.
@MainActor
struct AutoTypeRunGuards {
    /// Whether Secure Event Input is on anywhere on this device. Whoever holds
    /// it is never named: the holder's pid is an untrusted hint.
    let secureInputOn: () -> Bool
    /// Whether this run may go on: false once the session ended it (screen
    /// lock, sleep, user switch, app lock, preset change) or a newer run
    /// replaced it. Checked before every key.
    let live: () -> Bool
    /// Whether this process still holds the permission to read focus and post keys.
    let permitted: () -> Bool
    /// The code identity of `pid` now, re-resolved before each guarded group.
    let identity: (Int32) -> AutoTypeAppIdentity
}

/// What a run does while Secure Event Input is on (#888, plan slice S7). One
/// place, read by the run and by the Debug end-to-end probe's expectations, so
/// the two cannot drift apart.
enum AutoTypeSecureInputPolicy {
    /// Whether a run may type while secure input is on. False: it fails closed,
    /// whatever the field or whoever holds it, until S7's probe has measured
    /// on mac01 that posted keys arrive under it, and a reviewed commit relaxes
    /// this for exactly the measured cases and macOS version (plan S7).
    static let typesUnderSecureInput = false
}

/// Waits. The real one sleeps; the tests' one only counts.
protocol AutoTypeRunClock {
    /// Waits `milliseconds`.
    func wait(milliseconds: Int) async
}

/// The run's timings. These are defaults until the build measures them (paper,
/// "Measure in the build", items 1 and 6); each fails closed when it runs out.
enum AutoTypeRunTiming {
    /// How often a wait reads focus or the modifier keys again.
    static let pollMilliseconds = 10
    /// How long the run waits for every modifier key to be released.
    static let modifierCapMilliseconds = 2_000
    /// How long focus may take to come back to the target after the card closes.
    static let focusReturnCapMilliseconds = 1_000
    /// How long focus may take to settle on the next field.
    static let settleCapMilliseconds = 1_000
    /// The gap between the two reads that must agree before focus counts as settled.
    static let settleSpacingMilliseconds = 30
}

/// Why a run stopped. No case carries a value, a title or any text of the sequence.
enum AutoTypeStopReason: Equatable, Sendable {
    /// A modifier key was still held when the cap ran out.
    case modifiersHeld
    /// The process, window or focused element was not the one pinned.
    case focusMoved
    /// The window title no longer matched the rule.
    case titleChanged
    /// After a Tab or Enter, focus did not settle on a different element in time.
    case focusDidNotSettle
    /// A secret would have gone into a visible text field.
    case visibleTextField
    /// A secret would have gone into an element that is not a secure field, with
    /// no opt-out for it.
    case notASecureField
    /// The vault could not lend a value, or the value was not valid text.
    case valueUnavailable
    /// Secure Event Input was on: before the first key (`nil`), or before the
    /// guarded field of that kind. Fail closed until the S7 probe measures
    /// whether posted keys arrive under it (plan S7).
    case secureInput(AutoTypeGuardedKind?)
    /// The session ended the run: a lock, sleep, user switch, app lock or
    /// preset change, or a newer run.
    case ended
    /// The permission to read focus or post keys was taken away.
    case permissionLost
    /// The pinned process's code identity differs from the press's, or can no
    /// longer be resolved to the same one.
    case identityChanged
    /// The press was over an app with no identity this device can check, so a
    /// guarded value of that kind may not go into it: with nothing to compare,
    /// a re-exec of a replaced program at the same path would look unchanged.
    /// Found before the first key when the sequence itself names such a value,
    /// so a form is never left half filled; a field only the lender marks
    /// protected is found at its own group. OWNER CHOICE (morning question 12,
    /// #888): the conservative default refuses before anything is typed; the
    /// alternatives type the plain fields first, or type on when the two
    /// unverified identities are equal.
    case unverifiedTarget(AutoTypeGuardedKind)
    /// The system did not take a key.
    case keyRefused
    /// The sink cannot type a character of the sequence or of a value, as the
    /// key-code route when the keyboard layout lacks it. Found before the
    /// first key, so nothing was typed.
    case layoutCannotType
}

/// The kind of guarded field a run stopped before, for the stop line. A custom
/// field is never named, because its name is vault data.
enum AutoTypeGuardedKind: Equatable, Sendable {
    /// The password.
    case password
    /// The one-time code.
    case code
    /// A protected custom field.
    case protectedField
}

/// How a run ended.
enum AutoTypeRunResult: Equatable, Sendable {
    /// Every step was typed.
    case typed
    /// The run stopped before the end, after posting `keysPosted` keys.
    case stopped(AutoTypeStopReason, keysPosted: Int)
}

/// One typing run. Make one per pick; it is not reused. It runs on the main
/// actor, where the lock and stop handlers that wipe a value also run.
@MainActor
struct AutoTypeRun {
    /// The sequence to type.
    let sequence: AutoTypeSequence
    /// What was written down at the press.
    let press: AutoTypePress
    /// Reads focus.
    let reader: AutoTypeFocusReader
    /// Posts keys.
    let sink: AutoTypeKeySink
    /// Lends values.
    let values: AutoTypeValues
    /// Waits.
    let clock: AutoTypeRunClock
    /// The checks outside focus: secure input, the session, the permission, identity.
    let guards: AutoTypeRunGuards

    /// Types the whole sequence, or stops at the first rule that does not hold.
    func run() async -> AutoTypeRunResult {
        var state = AutoTypeRunState(pinned: press.focus.element)
        guard await modifiersReleased() else { return .stopped(.modifiersHeld, keysPosted: 0) }
        // Before the first key: exactly what was pressed over. Focus comes back
        // to the target asynchronously after the card closes, so wait for it.
        guard await focusReturned() else { return .stopped(.focusMoved, keysPosted: 0) }
        // What is outside the target first, as it is cheap and reads no value:
        // the session, the permission, and secure input, which fails closed
        // whoever holds it.
        if let reason = outsideRefusal() { return .stopped(reason, keysPosted: 0) }
        if guards.secureInputOn(), !AutoTypeSecureInputPolicy.typesUnderSecureInput {
            return .stopped(.secureInput(nil), keysPosted: 0)
        }
        // An app with no checked identity never takes a guarded value, so a
        // sequence that would type one types nothing at all (owner question 12).
        if !press.identity.isVerified, let kind = firstGuardedKind() {
            return .stopped(.unverifiedTarget(kind), keysPosted: 0)
        }
        // Every character the sequence types, as text or from a value, must be
        // typeable by this sink before the first key. This may lend values, so
        // it runs only once the cheap checks pass; each step checks the session
        // again.
        if let reason = await preflight() { return .stopped(reason, keysPosted: 0) }
        for index in sequence.steps.indices {
            if let reason = await step(index, &state) {
                return .stopped(reason, keysPosted: state.keysPosted)
            }
        }
        return .typed
    }

    /// Runs the step at `index`, or returns why the run stops.
    private func step(_ index: Int, _ state: inout AutoTypeRunState) async -> AutoTypeStopReason? {
        if let reason = outsideRefusal() { return reason }
        let now = reader.focus()
        guard samePlace(now) else { return .focusMoved }
        guard press.titleMatches(now.title) else { return .titleChanged }
        // Until the sequence moves focus, the element stays the pinned one.
        if !state.moved, now.element != state.pinned { return .focusMoved }
        switch sequence.steps[index] {
        case let .text(text):
            for scalar in text.unicodeScalars {
                if let reason = await post(.scalar(scalar, shift: false), &state) { return reason }
            }
        case let .shiftedLetter(letter):
            for scalar in String(letter).unicodeScalars {
                if let reason = await post(.scalar(scalar, shift: true), &state) { return reason }
            }
        case let .key(key, shift):
            let moves = sequence.movesFocus(at: index)
            if moves { state.beforeMove = now.element }
            if let reason = await post(.special(key, shift: shift), &state) { return reason }
            if moves {
                state.moved = true
                state.sinceMove = 0
            }
        case let .field(field):
            return await type(field, at: index, &state)
        case let .pause(milliseconds):
            await clock.wait(milliseconds: milliseconds)
            // A pause after a focus-moving key counts against the settle cap
            // (paper "Measure in the build" item 1: fail closed until measured).
            if state.moved { state.sinceMove += milliseconds }
        case let .keyDelay(milliseconds):
            state.keyDelay = milliseconds
        }
        return nil
    }

    /// Types one field's value, with the secret rule and the per-key focus check.
    private func type(_ field: AutoTypeSequenceField, at index: Int,
                      _ state: inout AutoTypeRunState) async -> AutoTypeStopReason? {
        let secret = sequence.isSecret(at: index, protected: press.protectedFields)
        let guarded = secret || field == .code
        let kind: AutoTypeGuardedKind = field == .password ? .password : field == .code ? .code : .protectedField
        if guarded, let reason = await guardStart(secret: secret, kind: kind, &state) { return reason }
        var stop: AutoTypeStopReason?
        var local = state
        let lent = await values.withValue(field) { units in
            // The lender may know a custom field as protected when the press did
            // not: then it is a secret, and the guard runs now, before any key.
            // Only a custom field counts: the password is always a secret, and
            // the paper keeps the user name and the one-time code out of the
            // secure-field rule even when a vault marks them protected.
            let isSecret = secret || (units.protected && field.isCustom)
            if isSecret, !secret, let reason = await guardStart(secret: true, kind: .protectedField, &local) {
                stop = reason
                return false
            }
            if let reason = typeable(units) {
                stop = reason
                return false
            }
            var index = 0
            while index < units.count {
                // Wait first, then read and check: a lock, a stop or a focus
                // change during the key delay is seen before this key, never
                // after it was read.
                await pace(&local)
                guard let decoded = AutoTypeRun.scalar(in: units, at: index) else {
                    stop = .valueUnavailable
                    return false
                }
                let (scalar, width) = decoded
                // A lock moves focus to the login window: say the run was
                // stopped, not that the field changed.
                guard guards.live() else {
                    stop = .ended
                    return false
                }
                if guarded || isSecret, let reason = keyRefusal(reader.focus(), secret: isSecret, pinned: local.pinned) {
                    stop = reason
                    return false
                }
                if let reason = send(.scalar(scalar, shift: false), &local) {
                    stop = reason
                    return false
                }
                index += width
            }
            return true
        }
        state = local
        if let stop { return stop }
        return lent == nil ? .valueUnavailable : nil
    }

    /// The checks before a guarded value's first key: after a move, wait for
    /// focus to settle and pin it; then the focus must be the pinned element,
    /// and for a secret a field a secret may go into; then, with the field
    /// confirmed, the session must still allow the run, secure input must be
    /// off, the press must have had a checked identity, and the process's code
    /// identity must still be the press's. Returns why not, or nil.
    private func guardStart(secret: Bool, kind: AutoTypeGuardedKind,
                            _ state: inout AutoTypeRunState) async -> AutoTypeStopReason? {
        if state.moved {
            // Focus was moved on purpose: wait for it to land, then pin it.
            guard let settled = await settle(after: state.beforeMove, used: state.sinceMove) else {
                // A lock during the settle takes focus away too: report it.
                return outsideRefusal() ?? .focusDidNotSettle
            }
            state.pinned = settled.element
            state.moved = false
            state.sinceMove = 0
        }
        // A lock or a stop during the settle says so, before the focus check a
        // lock would also fail and before a loan the ended session would refuse.
        if let reason = outsideRefusal() { return reason }
        if let reason = keyRefusal(reader.focus(), secret: secret, pinned: state.pinned) { return reason }
        // After the settle, so these see the state of the field that will
        // receive the value (plan rule 5).
        if guards.secureInputOn(), !AutoTypeSecureInputPolicy.typesUnderSecureInput { return .secureInput(kind) }
        // The per-key process mark misses a re-exec of the same path after the
        // file there was replaced; the code identity, once per group, does not.
        // An unverified press has nothing that would tell the two programs
        // apart, so it refuses (plan rule: "differs or cannot be resolved").
        guard press.identity.isVerified else { return .unverifiedTarget(kind) }
        guard guards.identity(press.focus.pid) == press.identity else { return .identityChanged }
        return nil
    }

    /// The kind of the first guarded value the sequence names, in step order:
    /// the password, the one-time code, or a custom field the press knows is
    /// protected. Nil when it names none. Kinds match `type`'s.
    private func firstGuardedKind() -> AutoTypeGuardedKind? {
        for index in sequence.steps.indices {
            guard case let .field(field) = sequence.steps[index] else { continue }
            if field == .password { return .password }
            if field == .code { return .code }
            if sequence.isSecret(at: index, protected: press.protectedFields) { return .protectedField }
        }
        return nil
    }

    /// Why the run may not go on for reasons outside the target: the session
    /// ended it, or the permission is gone. Nil when it may.
    private func outsideRefusal() -> AutoTypeStopReason? {
        guard guards.live() else { return .ended }
        guard guards.permitted() else { return .permissionLost }
        return nil
    }

    /// Why the next key of a guarded value may not go to `focus`: not the pinned
    /// element, or, for a secret, not a field a secret may go into. One read
    /// serves both checks, so the class judged is the pinned element's own.
    private func keyRefusal(_ focus: AutoTypeFocus, secret: Bool, pinned: AutoTypeUIHandle?) -> AutoTypeStopReason? {
        guard sameElement(focus, as: pinned) else { return .focusMoved }
        return secret ? secretRefusal(focus) : nil
    }

    /// Why the lent value cannot be typed, or nil when every character is whole,
    /// may be typed and is accepted by the sink. Read once before the value's
    /// first key, so a broken value types nothing at all.
    private func typeable(_ units: AutoTypeUnits) -> AutoTypeStopReason? {
        var index = 0
        while index < units.count {
            guard let decoded = Self.scalar(in: units, at: index), AutoTypeSequence.mayType(decoded.0) else {
                return .valueUnavailable
            }
            guard sink.accepts(decoded.0) else { return .layoutCannotType }
            index += decoded.1
        }
        return nil
    }

    /// The check before the first key: the sequence's own text, and, when the
    /// sink cannot type every character, each field's value too, lent once just
    /// to read its characters. Returns why the run cannot finish, or nil.
    private func preflight() async -> AutoTypeStopReason? {
        guard sequenceTypeable() else { return .layoutCannotType }
        guard !sink.acceptsEverything else { return nil }
        for case let .field(field) in sequence.steps {
            var reason: AutoTypeStopReason?
            let lent = await values.withValue(field) { units in
                reason = typeable(units)
                return reason == nil
            }
            if let reason { return reason }
            if lent == nil { return .valueUnavailable }
        }
        return nil
    }

    /// Whether the sink accepts every character of the sequence's own text.
    private func sequenceTypeable() -> Bool {
        sequence.steps.allSatisfy { step in
            switch step {
            case let .text(text): text.unicodeScalars.allSatisfy { sink.accepts($0) }
            case let .shiftedLetter(letter): String(letter).unicodeScalars.allSatisfy { sink.accepts($0) }
            default: true
            }
        }
    }

    /// Why a secret may not go into the element in `focus`, or nil when it may.
    private func secretRefusal(_ focus: AutoTypeFocus) -> AutoTypeStopReason? {
        switch focus.fieldClass {
        case .secure: return nil
        case .visibleText: return .visibleTextField
        case .opaque: return optedOut ? nil : .notASecureField
        }
    }

    /// Posts one key after the current key delay, counting it.
    private func post(_ key: AutoTypeKey, _ state: inout AutoTypeRunState) async -> AutoTypeStopReason? {
        await pace(&state)
        return send(key, &state)
    }

    /// Waits the current key delay before every key after the first.
    private func pace(_ state: inout AutoTypeRunState) async {
        if state.keysPosted > 0, state.keyDelay > 0 { await clock.wait(milliseconds: state.keyDelay) }
    }

    /// Posts one key at once, counting it.
    private func send(_ key: AutoTypeKey, _ state: inout AutoTypeRunState) -> AutoTypeStopReason? {
        // The session's stop hook: a lock or sleep stops keys that read no
        // value too (Tab, literal text, Enter), not only the next loan.
        guard guards.live() else { return .ended }
        guard sink.post(key, to: press.focus.pid) else { return .keyRefused }
        state.keysPosted += 1
        return nil
    }

    /// Waits until no modifier key is held, within the cap.
    private func modifiersReleased() async -> Bool {
        var waited = 0
        while reader.modifiersHeld() {
            guard waited < AutoTypeRunTiming.modifierCapMilliseconds else { return false }
            await clock.wait(milliseconds: AutoTypeRunTiming.pollMilliseconds)
            waited += AutoTypeRunTiming.pollMilliseconds
        }
        return true
    }

    /// Waits until focus is back on the process, window and element written down
    /// at the press, within the focus-return cap.
    private func focusReturned() async -> Bool {
        var waited = 0
        while !sameElement(reader.focus(), as: press.focus.element) {
            guard waited < AutoTypeRunTiming.focusReturnCapMilliseconds else { return false }
            await clock.wait(milliseconds: AutoTypeRunTiming.pollMilliseconds)
            waited += AutoTypeRunTiming.pollMilliseconds
        }
        return true
    }

    /// Waits for focus to land on an element other than `before`, then for two
    /// spaced reads to agree on it, all within the settle cap less `used`, the
    /// time already spent in pauses since the focus-moving key. Returns the
    /// settled focus, or nil when the cap ran out or the process or window changed.
    ///
    /// With the opt-out for an opaque target (a terminal, a virtual machine),
    /// Tab does not move the accessibility element, so there the element only has
    /// to stay unchanged, and an unavailable one to stay unavailable (paper
    /// section 1, step 6, class 3).
    private func settle(after before: AutoTypeUIHandle?, used: Int) async -> AutoTypeFocus? {
        var waited = 0
        let cap = AutoTypeRunTiming.settleCapMilliseconds - used
        guard cap > 0 else { return nil }
        while waited <= cap {
            let first = reader.focus()
            guard samePlace(first) else { return nil }
            let moved = first.element != nil && first.element != before
            let stayedOpaque = optedOut && first.fieldClass == .opaque && first.element == before
            if moved || stayedOpaque {
                await clock.wait(milliseconds: AutoTypeRunTiming.settleSpacingMilliseconds)
                waited += AutoTypeRunTiming.settleSpacingMilliseconds
                let second = reader.focus()
                guard samePlace(second) else { return nil }
                if second.element == first.element, waited <= cap { return second }
                continue
            }
            await clock.wait(milliseconds: AutoTypeRunTiming.pollMilliseconds)
            waited += AutoTypeRunTiming.pollMilliseconds
        }
        return nil
    }

    /// Whether `focus` is in the pinned process and window.
    private func samePlace(_ focus: AutoTypeFocus) -> Bool {
        focus.pid > 0 && focus.pid == press.focus.pid && focus.window != nil && focus.window == press.focus.window
    }

    /// Whether this device's opt-out for an opaque target applies to this run:
    /// it is set, and the target's identity was checked. Never for an app with
    /// no usable identity.
    private var optedOut: Bool { press.opaqueOptOut && press.identity.isVerified }

    /// Whether `focus` is in the pinned process and window, on `element`.
    ///
    /// An element that cannot be read never counts as the same, with one
    /// exception from the paper (section 1, step 6, class 3): under the opt-out,
    /// a target whose element is unavailable (the usual case for a virtual
    /// machine or a remote desktop) counts as unchanged while it stays
    /// unavailable, because the process and window are still pinned.
    private func sameElement(_ focus: AutoTypeFocus, as element: AutoTypeUIHandle?) -> Bool {
        guard samePlace(focus) else { return false }
        guard let element else { return optedOut && focus.element == nil }
        return focus.element == element
    }

    /// The character starting at `index` and how many units it takes (1, or 2 for
    /// a surrogate pair), or nil for a lone surrogate.
    /// A unit that cannot be read (the loan is over) gives nil too.
    static func scalar(in units: AutoTypeUnits, at index: Int) -> (Unicode.Scalar, Int)? {
        guard let unit = units.unit(at: index) else { return nil }
        switch unit {
        case 0xD800...0xDBFF:
            guard let low = units.unit(at: index + 1) else { return nil }
            guard (0xDC00...0xDFFF).contains(low) else { return nil }
            let value = 0x10000 + ((UInt32(unit) - 0xD800) << 10) + (UInt32(low) - 0xDC00)
            return Unicode.Scalar(value).map { ($0, 2) }
        case 0xDC00...0xDFFF:
            return nil
        default:
            return Unicode.Scalar(UInt32(unit)).map { ($0, 1) }
        }
    }
}

/// What a run carries from step to step.
struct AutoTypeRunState {
    /// The element keys must go to while the sequence has not moved focus.
    var pinned: AutoTypeUIHandle?
    /// Whether the sequence moved focus since the element was last pinned.
    var moved = false
    /// The element just before the last focus-moving key.
    var beforeMove: AutoTypeUIHandle?
    /// Time spent in pauses since the last focus-moving key, in milliseconds.
    var sinceMove = 0
    /// The wait between keys set by `{DELAY=n}`, in milliseconds.
    var keyDelay = 0
    /// How many keys were posted.
    var keysPosted = 0

    /// A state that starts pinned on `pinned`.
    init(pinned: AutoTypeUIHandle?) {
        self.pinned = pinned
    }
}

/// Which fields a lender's protected mark can make secret.
extension AutoTypeSequenceField {
    /// Whether this is a custom field (`{S:name}`).
    var isCustom: Bool {
        if case .custom = self { return true }
        return false
    }
}
