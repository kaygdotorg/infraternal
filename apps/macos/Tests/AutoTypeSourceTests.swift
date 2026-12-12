/// Tests of the live card source over a fake vault (`Core/AutoTypeSource.swift`,
/// #888, plan slice S4).

import Foundation

/// Runs every live-source test; called from `main.swift`.
@MainActor
func sourceTests() async {
    let now = Date(timeIntervalSince1970: 2_000_000)
    let app = "team:T:org.example.App"
    let vault = AutoTypeVaultID(raw: "v")
    let press = AutoTypePressTarget(app: "Example", pid: 42, identity: .team(teamId: "T", signingId: "org.example.App"),
                                    title: "Sign in \u{2013} Example")
    func source(_ fake: FakeVault, preset: AutoTypePresetRead = .found(AutoTypeDeviceSettings(preset: .balanced, askEveryTime: [])),
                marks: AutoTypeMarks? = nil, holds: AutoTypeHolds? = nil, route: AutoTypeUnlockRoute = .touchID,
                target: AutoTypePressTarget? = nil, action: AutoTypeCardAction = .typeAll,
                clock: (() -> Date)? = nil) -> LiveAutoTypeSource {
        LiveAutoTypeSource(press: target ?? press, action: action, vault: fake, presets: FakePresetStore(preset),
                           marks: marks ?? AutoTypeMarks(store: FakeMarkStore()), route: route,
                           holds: holds ?? AutoTypeHolds(lastUse: now), now: clock ?? { now })
    }
    let plain = AutoTypeVaultInfo(id: vault, gated: false, hasSecondPassword: false)
    let shared = AutoTypeVaultInfo(id: vault, gated: true, hasSecondPassword: false)

    checks.test("unlocked in Balanced, the card lists entries and a reviewed rule's match") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [titleRule(app)]), vaultEntry("b")])
        let live = source(fake)
        checks.equal(live.gate, .open)
        checks.equal(live.entries.map(\.id), [eid("a"), eid("b")])
        checks.equal(live.matches, [AutoTypeMatch(entry: eid("a"), kind: .rule)])
    }

    checks.test("while locked or gated, entries and matches are empty") {
        let locked = FakeVault(open: false, vaults: [plain], entries: [vaultEntry("a", rules: [titleRule(app)])])
        let first = source(locked, holds: AutoTypeHolds(lastUse: nil))
        checks.equal(first.gate, .touchID)
        checks.expect(first.entries.isEmpty && first.matches.isEmpty, "nothing listed while locked")
        let careful = source(FakeVault(vaults: [plain], entries: [vaultEntry("a")]),
                             preset: .found(AutoTypeDeviceSettings(preset: .careful, askEveryTime: [])))
        checks.equal(careful.gate, .touchID)
        checks.expect(careful.entries.isEmpty, "Careful lists nothing before Touch ID")
        careful.unlock()
        checks.equal(careful.gate, .open)
        checks.equal(careful.entries.count, 1)
        // A corrupt preset is Careful too.
        checks.equal(source(FakeVault(vaults: [plain], entries: [vaultEntry("a")]), preset: .corrupt).gate, .touchID)
    }

    checks.test("the passkey route, no route, and a second password each have their own gate") {
        let fake = FakeVault(open: false, vaults: [plain], entries: [vaultEntry("a")])
        checks.equal(source(fake, holds: AutoTypeHolds(lastUse: nil), route: .passkey).gate, .passkey)
        checks.equal(source(fake, holds: AutoTypeHolds(lastUse: nil), route: .none).gate, .unavailable)
        let second = FakeVault(vaults: [AutoTypeVaultInfo(id: vault, gated: false, hasSecondPassword: true)],
                               entries: [vaultEntry("a")])
        let live = source(second)
        checks.equal(live.gate, .secondPassword)
        checks.expect(live.entries.isEmpty, "nothing listed behind the second password")
        live.unlock()
        checks.equal(live.gate, .secondPassword)
    }

    checks.test("a vault's data cannot clear the device's Ask every time switch") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a")])
        let live = source(fake, preset: .found(AutoTypeDeviceSettings(preset: .relaxed, askEveryTime: [vault])))
        checks.equal(live.gate, .touchID)
    }

    checks.test("a rule for another app, or no identity, never matches") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [titleRule("team:T:org.example.Other")])])
        checks.equal(source(fake).matches, [])
        let none = AutoTypePressTarget(app: "Example", pid: 42, identity: .none(.adHocSigned), title: press.title)
        let ruled = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [titleRule(app)])])
        checks.equal(source(ruled, target: none).matches, [])
    }

    checks.test("an imported rule is unreviewed and never preselected; a reviewed trusted one is") {
        let rule = titleRule(app)
        let fake = FakeVault(vaults: [shared], entries: [vaultEntry("a", rules: [rule]), vaultEntry("b")])
        let marks = AutoTypeMarks(store: FakeMarkStore())
        let first = source(fake, marks: marks)
        checks.equal(first.matches, [AutoTypeMatch(entry: eid("a"), kind: .unreviewed)])
        checks.equal(AutoTypeCardPlan.make(target: first.target, entries: first.entries, matches: first.matches,
                                           action: .typeAll).selection, nil)
        marks.associated(rule, vault: vault, entry: eid("a"), trusted: true)
        let second = source(fake, marks: marks)
        checks.equal(AutoTypeCardPlan.make(target: second.target, entries: second.entries, matches: second.matches,
                                           action: .typeAll).selection, .entry(eid("a")))
    }

    checks.test("associating saves a rules.v1 rule, reviewed here, trusted only when asked") {
        let fake = FakeVault(vaults: [shared], entries: [vaultEntry("a"), vaultEntry("b")])
        let marks = AutoTypeMarks(store: FakeMarkStore())
        let live = source(fake, marks: marks, action: .associate)
        live.associate(entry: eid("b"), field: nil, pattern: "* \u{2013} Example", trusted: false)
        checks.equal(fake.saved.count, 1)
        checks.equal(fake.saved.first?.0.source, .rulesV1)
        checks.equal(live.matches, [AutoTypeMatch(entry: eid("b"), kind: .rule)])
        // Only wildcards: the whole app, never saved.
        live.associate(entry: eid("a"), field: nil, pattern: "*", trusted: true)
        checks.equal(fake.saved.count, 1)
        // No identity: nothing saved at all.
        let none = AutoTypePressTarget(app: "X", pid: 42, identity: .none(.unsigned), title: "Sign in")
        let other = FakeVault(vaults: [plain], entries: [vaultEntry("a")])
        source(other, target: none).associate(entry: eid("a"), field: nil, pattern: "Sign in", trusted: true)
        checks.equal(other.saved.count, 0)
    }

    await checks.asyncTest("a pick hands the run a parsed sequence and a lender over the vault") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a")],
                             values: [eid("a"): [.userName: "ann", .password: "pw"]])
        let live = source(fake)
        var request: AutoTypeTypeRequest?
        live.onType = { request = $0 }
        live.type(entry: eid("a"), field: nil)
        guard let request else { return checks.expect(false, "a run was asked for") }
        checks.equal(request.sequence.summary, try AutoTypeSequence.parse(AutoTypeSequence.defaultText).map(\.summary).get())
        let target = FakeTarget()
        let run = AutoTypeRun(sequence: request.sequence, press: AutoTypePress(
            focus: target.focus(), identity: press.identity, opaqueOptOut: false,
            protectedFields: request.protectedFields, titleMatches: { _ in true }),
            reader: target, sink: target, values: request.values, clock: FakeRunClock(),
            guards: FakeGuards().make(pressIdentity: press.identity))
        // The lender refuses while core dumps are on in this test process, so
        // turn them off as the app does at launch.
        _ = AutoTypeSecret.disableCoreDumps()
        checks.equal(await run.run(), .typed)
        checks.equal(target.typed, "ann<Tab>pw<Enter>")
        // One field from the card's field row.
        live.type(entry: eid("a"), field: AutoTypeFieldID(raw: "std:password"))
        checks.equal(live.refusal, nil)
    }

    checks.test("an unreviewed custom sequence from a shared vault is refused, not typed") {
        let custom = AutoTypeSequenceSource(vault: vault, scope: .entry, entry: eid("a"), definingGroup: "",
                                            windowPattern: "", text: "{PASSWORD}{ENTER}")
        let fake = FakeVault(vaults: [shared], entries: [vaultEntry("a", sequence: custom)])
        let live = source(fake)
        var asked = 0
        live.onType = { _ in asked += 1 }
        live.type(entry: eid("a"), field: nil)
        checks.equal(live.refusal, .sequenceNotReviewed)
        checks.equal(asked, 0)
    }

    checks.test("the source's listing holds no secret") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [titleRule(app)])],
                             values: [eid("a"): [.password: "hunter2-secret"]])
        let live = source(fake)
        var dumped = ""
        dump(live.entries, to: &dumped)
        dump(live.matches, to: &dumped)
        checks.expect(!dumped.contains("hunter2"), "no value in the listing")
    }

    checks.test("Touch ID never stands in for a second password, even after the app's clock ran out") {
        let second = AutoTypeVaultInfo(id: vault, gated: false, hasSecondPassword: true)
        let fake = FakeVault(open: false, vaults: [second], entries: [vaultEntry("a")])
        var holds = AutoTypeHolds(lastUse: now.addingTimeInterval(-20 * 60))
        holds.secondPasswordTyped[vault] = now.addingTimeInterval(-20 * 60)
        let live = source(fake, holds: holds)
        checks.equal(live.gate, .touchID)
        live.unlock()
        checks.equal(live.gate, .secondPassword)
        checks.expect(live.entries.isEmpty, "nothing listed behind the second password")
        live.type(entry: eid("a"), field: nil)
        checks.equal(live.refusal, .gateClosed)
        checks.equal(live.currentHolds.lastUse, now)
    }

    checks.test("in Careful a second password typed during this press opens its vault for this press only") {
        let second = AutoTypeVaultInfo(id: vault, gated: false, hasSecondPassword: true)
        let careful = AutoTypePresetRead.found(AutoTypeDeviceSettings(preset: .careful, askEveryTime: []))
        let fake = FakeVault(vaults: [second], entries: [vaultEntry("a")])
        let live = source(fake, preset: careful)
        checks.equal(live.gate, .secondPassword)
        live.secondPasswordTyped(vault)
        checks.equal(live.gate, .touchID)
        live.unlock()
        checks.equal(live.gate, .open)
        checks.equal(live.entries.map(\.id), [eid("a")])
        // The next press asks again: Careful never keeps it.
        let next = source(fake, preset: careful, holds: live.currentHolds)
        checks.equal(next.gate, .secondPassword)
    }

    checks.test("one vault behind its second password leaves the others listed") {
        let other = AutoTypeVaultID(raw: "w")
        let fake = FakeVault(vaults: [plain, AutoTypeVaultInfo(id: other, gated: false, hasSecondPassword: true)],
                             entries: [vaultEntry("a"), vaultEntry("b", vault: "w", rules: [titleRule(app)])])
        let live = source(fake)
        checks.equal(live.gate, .open)
        checks.equal(live.entries.map(\.id), [eid("a")])
        checks.equal(live.matches, [])
        checks.expect(live.secondPasswordWaiting, "the card is told a vault waits for its second password")
        live.type(entry: eid("b"), field: nil)
        checks.equal(live.refusal, .gateClosed)
        live.secondPasswordTyped(other)
        checks.equal(live.entries.map(\.id), [eid("a"), eid("b")])
        checks.expect(!live.secondPasswordWaiting, "nothing waits once it is typed")
        // An empty vault behind its second password is not worth a row.
        let empty = FakeVault(vaults: [plain, AutoTypeVaultInfo(id: other, gated: false, hasSecondPassword: true)],
                              entries: [vaultEntry("a")])
        checks.expect(!source(empty).secondPasswordWaiting, "no row for a vault with no entries")
    }

    checks.test("a card left open past the app's close time types nothing") {
        var clock = now
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a")])
        let live = source(fake, clock: { clock })
        checks.equal(live.gate, .open)
        var typed = 0
        live.onType = { _ in typed += 1 }
        clock = now.addingTimeInterval(AutoTypePreset.balanced.appCloseAfter + 1)
        live.type(entry: eid("a"), field: nil)
        checks.equal(live.refusal, .gateClosed)
        checks.equal(typed, 0)
        checks.equal(live.gate, .touchID)
        checks.expect(!live.associate(entry: eid("a"), field: nil, pattern: "* \u{2013} Example", trusted: false),
                      "nothing saved past the close time")
    }

    checks.test("picking the sequence row of a shared entry still needs its review") {
        let custom = AutoTypeSequenceSource(vault: vault, scope: .entry, entry: eid("a"), definingGroup: "",
                                            windowPattern: "", text: "{PASSWORD}{ENTER}")
        let fake = FakeVault(vaults: [shared], entries: [vaultEntry("a", sequence: custom)])
        let live = source(fake)
        var typed = 0
        live.onType = { _ in typed += 1 }
        live.type(entry: eid("a"), field: AutoTypeFieldID(raw: "seq"))
        checks.equal(live.refusal, .sequenceNotReviewed)
        checks.equal(typed, 0)
    }

    await checks.asyncTest("a custom field's name is typed as one field, never read as sequence text") {
        let odd = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "custom:PIN}{ENTER"), label: "PIN", role: .other,
                                       shown: .hidden, protected: true)
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a", extra: [odd])])
        let live = source(fake)
        var request: AutoTypeTypeRequest?
        live.onType = { request = $0 }
        live.type(entry: eid("a"), field: odd.id)
        checks.equal(request?.sequence.steps, [.field(.custom("PIN}{ENTER"))])
        // The vault's own lookup marks a field protected that the entry did not
        // list: the loan says so, and the run treats it as a secret.
        let pin = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "custom:PIN"), label: "PIN", role: .other,
                                       shown: .text("PIN"))
        let looked = FakeVault(vaults: [plain], entries: [vaultEntry("b", extra: [pin])],
                               values: [eid("b"): [.custom("PIN"): "4321"]])
        looked.vaultProtected = [eid("b"): ["PIN"]]
        let pinSource = source(looked)
        var pinRequest: AutoTypeTypeRequest?
        pinSource.onType = { pinRequest = $0 }
        pinSource.type(entry: eid("b"), field: pin.id)
        _ = AutoTypeSecret.disableCoreDumps()
        var seenProtected = false
        _ = await pinRequest?.values.withValue(.custom("PIN")) { units in
            seenProtected = units.protected
            return true
        }
        checks.expect(seenProtected, "the loan carries the vault's protection")
        // A field rule naming a key the entry has no row for never matches.
        let ghost = titleRule(app, field: "std:totp")
        checks.equal(source(FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [ghost])])).matches, [])
    }

    checks.test("an association's own sequence is typed, and needs its review in a shared vault") {
        let assoc = AutoTypeSequenceSource(vault: vault, scope: .association, entry: eid("a"), definingGroup: "",
                                           windowPattern: "* \u{2013} Example", text: "{PASSWORD}{ENTER}")
        let rule = titleRule(app, assoc: "h1")
        let plainFake = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [rule], associations: ["h1": assoc])])
        let live = source(plainFake)
        checks.equal(live.matches, [AutoTypeMatch(entry: eid("a"), kind: .rule)])
        var request: AutoTypeTypeRequest?
        live.onType = { request = $0 }
        live.type(entry: eid("a"), field: nil)
        checks.equal(request?.sequence.summary, try AutoTypeSequence.parse(assoc.text).map(\.summary).get())
        // In a shared vault the same association is refused until reviewed.
        let sharedFake = FakeVault(vaults: [shared], entries: [vaultEntry("a", rules: [rule], associations: ["h1": assoc])])
        let gatedLive = source(sharedFake)
        gatedLive.type(entry: eid("a"), field: nil)
        checks.equal(gatedLive.refusal, .sequenceNotReviewed)
        // A rule naming an association the entry no longer has never matches.
        let lost = FakeVault(vaults: [plain], entries: [vaultEntry("a", rules: [titleRule(app, assoc: "gone")])])
        checks.equal(source(lost).matches, [])
    }

    checks.test("associating says whether it saved: nothing over a window with no title") {
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a")])
        let untitled = AutoTypePressTarget(app: "Example", pid: 42, identity: press.identity, title: nil)
        checks.expect(!source(fake, target: untitled).associate(entry: eid("a"), field: nil, pattern: nil, trusted: false),
                      "an app-only rule is not saved")
        checks.equal(fake.saved.count, 0)
        checks.expect(!source(fake).associate(entry: eid("a"), field: nil, pattern: "Other \u{2013} Site", trusted: false),
                      "a rule that would not pick this window is not saved")
        checks.equal(fake.saved.count, 0)
        checks.expect(source(fake).associate(entry: eid("a"), field: nil, pattern: "* \u{2013} Example", trusted: false),
                      "a titled rule is saved")
    }

    checks.test("another named sequence is neither typed nor bound until it is defined") {
        let named = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "seq2"), label: "Second sequence", role: .sequence,
                                         shown: .sequence(["Password"]))
        let fake = FakeVault(vaults: [plain], entries: [vaultEntry("a", extra: [named])])
        let live = source(fake)
        var typed = 0
        live.onType = { _ in typed += 1 }
        live.type(entry: eid("a"), field: named.id)
        checks.equal(live.refusal, .notFound)
        checks.equal(typed, 0)
        checks.expect(!live.associate(entry: eid("a"), field: named.id, pattern: "* \u{2013} Example", trusted: false),
                      "no rule for a named sequence")
        checks.equal(fake.saved.count, 0)
    }
}
