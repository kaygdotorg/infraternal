/// Tests of what ends an auto-type card or run early
/// (`Core/AutoTypeSession.swift`, `MacAutoTypeLifecycle` in `App/MacSystem.swift`,
/// #888, plan slice S4).

import AppKit

/// Runs every session test; called from `main.swift`.
@MainActor
func sessionTests() async {
    let now = Date(timeIntervalSince1970: 3_000_000)
    let vault = AutoTypeVaultID(raw: "v")

    await checks.asyncTest("a lock wipes the value on loan, refuses the rest, closes the card and locks the app") {
        var holds = AutoTypeHolds(lastUse: now)
        holds.secondPasswordTyped[vault] = now
        let session = AutoTypeSession(holds: holds)
        var closed = 0
        session.cardOpened { closed += 1 }
        let values = AutoTypeSecretValues(read: fieldReader([.userName: "ann", .password: "pw"]), protected: { _ in false },
                                          coreDumpsOff: { true })
        session.runStarted(values)
        var during: UInt16? = 1
        let lent = await values.withValue(.userName) { units in
            session.end(.screenLocked)
            during = units.unit(at: 0)
            return true
        }
        checks.equal(lent, true)
        checks.equal(during, nil)
        checks.equal(await values.withValue(.password) { _ in true }, nil)
        checks.equal(closed, 1)
        checks.equal(session.holds, AutoTypeHolds(lastUse: nil))
        // A second end closes nothing more.
        session.end(.sleep)
        checks.equal(closed, 1)
    }

    checks.test("a looser preset keeps the clocks; a tighter one locks the app") {
        var holds = AutoTypeHolds(lastUse: now)
        holds.secondPasswordTyped[vault] = now
        let loose = AutoTypeSession(holds: holds)
        var closed = 0
        loose.cardOpened { closed += 1 }
        loose.end(.presetChanged(from: .careful, to: .relaxed))
        checks.equal(loose.holds, holds)
        // Any preset change closes the open card, looser too.
        checks.equal(closed, 1)
        let tight = AutoTypeSession(holds: holds)
        tight.end(.presetChanged(from: .relaxed, to: .balanced))
        checks.equal(tight.holds, AutoTypeHolds(lastUse: nil))
    }

    await checks.asyncTest("a run that stops late never drops the lender of the run after it") {
        let session = AutoTypeSession(holds: AutoTypeHolds(lastUse: now))
        let reader = fieldReader([.userName: "ann", .password: "pw"])
        let first = AutoTypeSecretValues(read: reader, protected: { _ in false }, coreDumpsOff: { true })
        let second = AutoTypeSecretValues(read: reader, protected: { _ in false }, coreDumpsOff: { true })
        session.runStarted(first)
        session.runStarted(second)
        session.runEnded(first)
        var during: UInt16? = 1
        _ = await second.withValue(.password) { units in
            session.end(.screenLocked)
            during = units.unit(at: 0)
            return true
        }
        checks.equal(during, nil)
    }

    checks.test("one card at a time, and a late close or stale clocks change nothing") {
        let session = AutoTypeSession(holds: AutoTypeHolds(lastUse: now))
        var closedOld = 0
        var closedNew = 0
        let old = session.cardOpened { closedOld += 1 }
        session.cardOpened { closedNew += 1 }
        checks.equal(closedOld, 1)
        session.cardClosed(old)
        session.end(.screenLocked)
        checks.equal(closedNew, 1)
        // Clocks from a press made before that lock are ignored.
        let before = session.epoch - 1
        session.update(AutoTypeHolds(lastUse: now), epoch: before)
        checks.equal(session.holds, AutoTypeHolds(lastUse: nil))
        session.update(AutoTypeHolds(lastUse: now), epoch: session.epoch)
        checks.equal(session.holds, AutoTypeHolds(lastUse: now))
    }

    checks.test("the Mac's sleep, screen and user-switch events end the session") {
        let names = [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                     NSWorkspace.sessionDidResignActiveNotification]
        for name in names {
            let session = AutoTypeSession(holds: AutoTypeHolds(lastUse: now))
            var closed = 0
            session.cardOpened { closed += 1 }
            let lifecycle = MacAutoTypeLifecycle(session: session)
            NSWorkspace.shared.notificationCenter.post(name: name, object: nil)
            checks.equal(closed, 1)
            checks.equal(session.holds.lastUse, nil)
            withExtendedLifetime(lifecycle) {}
        }
    }
}
