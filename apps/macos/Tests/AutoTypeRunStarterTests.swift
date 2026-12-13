/// Tests of the run's starter (`Core/AutoTypeRunStarter.swift`, #888, plan
/// slice S8): the session's stop hook is really wired, a missing sink types
/// nothing, the lender is wiped and forgotten afterwards, and one line is shown.

import Foundation

/// A starter over `target` and `session` whose guards hold, with the stop hook
/// the starter passes in; `shown` collects the lines.
@MainActor
private func starter(_ target: FakeTarget, _ session: AutoTypeSession, clock: FakeRunClock = FakeRunClock(),
                     sink: Bool = true, shown: @escaping (AutoTypeOutcome) -> Void) -> AutoTypeRunStarter {
    AutoTypeRunStarter(
        session: session, reader: target, makeSink: { _ in sink ? target : nil }, clock: clock,
        makeGuards: { live in
            AutoTypeRunGuards(secureInputOn: { false }, live: live, permitted: { true },
                              identity: { _ in .team(teamId: "T", signingId: "s") })
        },
        show: shown
    )
}

/// A request for `sequence` with a real lender over `values`.
@MainActor
private func request(_ sequence: String, _ values: [AutoTypeSequenceField: String],
                     protected: Set<String> = []) throws -> AutoTypeTypeRequest {
    let lender = AutoTypeSecretValues(read: fieldReader(values), protected: { _ in false }, coreDumpsOff: { true })
    return AutoTypeTypeRequest(entry: eid("a"), sequence: try AutoTypeSequence.parse(sequence).get(),
                               protectedFields: protected, values: lender)
}

/// The run target for a press over `target` now.
@MainActor
private func runTarget(_ target: FakeTarget) -> AutoTypeRunTarget {
    AutoTypeRunTarget(focus: target.focus(), identity: .team(teamId: "T", signingId: "s"), opaqueOptOut: false,
                      appName: "Mail")
}

/// Runs every starter test; called from `main.swift`.
@MainActor
func starterTests() async {
    await checks.asyncTest("the starter types, shows the success note, and forgets and wipes the lender") {
        let target = FakeTarget()
        let session = AutoTypeSession()
        var shown: [AutoTypeOutcome] = []
        let typing = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let result = await starter(target, session) { shown.append($0) }.start(typing, on: runTarget(target), epoch: 0)
        checks.equal(result, .typed)
        checks.equal(target.typed, "ann<Tab>pw<Enter>")
        checks.equal(shown, [.typed(appName: "Mail")])
        checks.expect(!session.runIsLive(typing.values), "the session forgot the run")
        checks.expect(typing.values.revoked, "the lender is wiped")
    }

    await checks.asyncTest("a lock mid-run stops the next key through the session's stop hook") {
        // The hook is the session's, not a constant: end() during the settle
        // after the Tab stops the run before the password.
        let target = FakeTarget()
        let session = AutoTypeSession()
        let clock = FakeRunClock()
        clock.onWait = { _ in if target.posted.count == 4 { session.end(.screenLocked) } }
        var shown: [AutoTypeOutcome] = []
        let typing = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let result = await starter(target, session, clock: clock) { shown.append($0) }
            .start(typing, on: runTarget(target), epoch: 0)
        checks.equal(result, .stopped(.ended, keysPosted: 4))
        checks.equal(target.typed, "ann<Tab>")
        checks.equal(shown, [.stopped(.ended, keysPosted: 4)])
        // A lock between plain keys stops them too.
        let plain = FakeTarget()
        let plainSession = AutoTypeSession()
        let plainClock = FakeRunClock()
        plainClock.onWait = { _ in if plain.posted.count == 2 { plainSession.end(.sleep) } }
        let keys = try request("{DELAY=5}abcd", [:])
        let plainResult = await starter(plain, plainSession, clock: plainClock) { _ in }.start(keys, on: runTarget(plain), epoch: 0)
        checks.equal(plainResult, .stopped(.ended, keysPosted: 2))
    }

    await checks.asyncTest("a newer run ends the older one") {
        let target = FakeTarget()
        let session = AutoTypeSession()
        let clock = FakeRunClock()
        let newer = try request("{USERNAME}", [.userName: "bob"])
        clock.onWait = { _ in if target.posted.count == 4 { session.runStarted(newer.values) } }
        let older = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let olderResult = await starter(target, session, clock: clock) { _ in }.start(older, on: runTarget(target), epoch: 0)
        checks.equal(olderResult, .stopped(.ended, keysPosted: 4))
    }

    await checks.asyncTest("a sleep after the pick, before the run registers, types nothing") {
        // The press began at epoch 0; the session ended before start() ran,
        // so the end found no lender, and the starter must refuse and wipe.
        let target = FakeTarget()
        let session = AutoTypeSession()
        let epoch = session.epoch
        session.end(.sleep)
        var shown: [AutoTypeOutcome] = []
        let typing = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let result = await starter(target, session) { shown.append($0) }.start(typing, on: runTarget(target), epoch: epoch)
        checks.equal(result, .stopped(.ended, keysPosted: 0))
        checks.equal(target.posted.count, 0)
        checks.equal(shown, [.stopped(.ended, keysPosted: 0)])
        checks.expect(typing.values.revoked && !session.runIsLive(typing.values), "wiped, never registered")
    }

    await checks.asyncTest("no sink types nothing, and the lender is still wiped") {
        let target = FakeTarget()
        let session = AutoTypeSession()
        var shown: [AutoTypeOutcome] = []
        let typing = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let result = await starter(target, session, sink: false) { shown.append($0) }
            .start(typing, on: runTarget(target), epoch: 0)
        checks.equal(result, .stopped(.keyRefused, keysPosted: 0))
        checks.equal(target.posted.count, 0)
        checks.equal(shown, [.stopped(.keyRefused, keysPosted: 0)])
        checks.expect(typing.values.revoked && !session.runIsLive(typing.values), "wiped and forgotten")
    }

    await checks.asyncTest("the press's title must hold, and protected fields come from the request") {
        let retitled = FakeTarget()
        retitled.retitleAfterKeys = 3
        let login = try request(AutoTypeSequence.defaultText, [.userName: "ann", .password: "pw"])
        let titled = await starter(retitled, AutoTypeSession()) { _ in }.start(login, on: runTarget(retitled), epoch: 0)
        checks.equal(titled, .stopped(.titleChanged, keysPosted: 3))
        let visible = FakeTarget(fields: [FakeField(handle: "pin", role: "AXTextField")])
        let pin = try request("{S:PIN}", [.custom("PIN"): "4321"], protected: ["PIN"])
        let guarded = await starter(visible, AutoTypeSession()) { _ in }.start(pin, on: runTarget(visible), epoch: 0)
        checks.equal(guarded, .stopped(.visibleTextField, keysPosted: 0))
    }
}

/// Runs the controller's pure checks; called from `main.swift`.
@MainActor
func controllerTests() {
    checks.test("each shortcut opens the card for its own action") {
        let pairs: [(AutoTypeAction, AutoTypeCardAction)] = [
            (.typeAll, .typeAll), (.userName, .userName), (.password, .password), (.code, .code),
            (.chooser, .chooser), (.associate, .associate),
        ]
        for (action, card) in pairs { checks.equal(MacAutoTypeController.cardAction(action), card) }
    }
}
