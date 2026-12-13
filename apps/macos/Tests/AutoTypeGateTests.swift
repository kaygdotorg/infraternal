/// Tests of the auto-type unlock gate (`Core/AutoTypeGate.swift`, #888, plan
/// slice S4): the paper's preset table, its two rules that come first, and the
/// clocks.

import Foundation

/// A fake preset store answering one fixed read.
@MainActor
final class FakePresetStore: AutoTypePresetStore {
    /// The answer.
    var answer: AutoTypePresetRead

    /// A store that answers `answer`.
    init(_ answer: AutoTypePresetRead) { self.answer = answer }

    /// See ``AutoTypePresetStore/read()``.
    func read() -> AutoTypePresetRead { answer }
}

/// Runs every gate test; called from `main.swift`.
@MainActor
func gateTests() {
    let now = Date(timeIntervalSince1970: 1_000_000)
    let vault = AutoTypeVaultID(raw: "v")
    let unlocked = AutoTypeHolds(lastUse: now.addingTimeInterval(-10))
    let locked = AutoTypeHolds(lastUse: nil)
    func settings(_ preset: AutoTypePreset, ask: Bool = false) -> AutoTypeDeviceSettings {
        AutoTypeDeviceSettings(preset: preset, askEveryTime: ask ? [vault] : [])
    }
    func decide(_ settings: AutoTypeDeviceSettings, _ holds: AutoTypeHolds, second: Bool = false,
                route: AutoTypeUnlockRoute = .touchID, at time: Date? = nil) -> AutoTypeGateDecision {
        AutoTypeGate.decide(vault: vault, hasSecondPassword: second, settings: settings, holds: holds,
                            route: route, now: time ?? now)
    }

    checks.test("the preset table: unlocked Relaxed and Balanced open, Careful asks every press") {
        checks.equal(decide(settings(.relaxed), unlocked), .open)
        checks.equal(decide(settings(.balanced), unlocked), .open)
        checks.equal(decide(settings(.careful), unlocked), .ask(.touchID, .careful))
        for preset in AutoTypePreset.allCases {
            checks.equal(decide(settings(preset), locked), .ask(.touchID, .locked))
        }
    }

    checks.test("Ask every time asks in every preset, from the device's switch") {
        checks.equal(decide(settings(.relaxed, ask: true), unlocked), .ask(.touchID, .askEveryTime))
        checks.equal(decide(settings(.balanced, ask: true), unlocked), .ask(.touchID, .askEveryTime))
        checks.equal(decide(settings(.careful, ask: true), unlocked), .ask(.touchID, .careful))
        // Another vault's switch does not count for this one.
        let other = AutoTypeDeviceSettings(preset: .relaxed, askEveryTime: [AutoTypeVaultID(raw: "w")])
        checks.equal(decide(other, unlocked), .open)
    }

    checks.test("a missing, corrupt or unreadable preset means Careful") {
        for answer in [AutoTypePresetRead.missing, .corrupt, .failed] {
            let read = FakePresetStore(answer).read()
            checks.equal(read.settings.preset, .careful)
            checks.equal(decide(read.settings, unlocked), .ask(.touchID, .careful))
        }
        checks.equal(FakePresetStore(.found(settings(.relaxed))).read().settings.preset, .relaxed)
    }

    checks.test("the second password: its own fixed clock, never replaced, never slid") {
        var holds = unlocked
        // Never typed: asked for, even in Relaxed with the app unlocked.
        checks.equal(decide(settings(.relaxed), holds, second: true), .secondPassword)
        holds.secondPasswordTyped[vault] = now.addingTimeInterval(-60)
        checks.equal(decide(settings(.relaxed), holds, second: true), .open)
        checks.equal(decide(settings(.balanced), holds, second: true), .open)
        // Balanced keeps it 5 minutes from typing, Relaxed 15; Careful never.
        let later = now.addingTimeInterval(5 * 60)
        checks.equal(decide(settings(.balanced), AutoTypeGate.afterPress(holds, now: later), second: true, at: later),
                     .secondPassword)
        checks.equal(decide(settings(.relaxed), AutoTypeGate.afterPress(holds, now: later), second: true, at: later), .open)
        checks.equal(decide(settings(.careful), holds, second: true), .secondPassword)
        // A press never slides it.
        let pressed = AutoTypeGate.afterPress(holds, now: now)
        checks.equal(pressed.secondPasswordTyped[vault], holds.secondPasswordTyped[vault])
        // A locked app asks for the unlock first; the second password comes after.
        checks.equal(decide(settings(.relaxed), AutoTypeHolds(lastUse: nil, secondPasswordTyped: holds.secondPasswordTyped),
                            second: true), .ask(.touchID, .locked))
    }

    checks.test("a press slides the app's clock; the app closes after the preset's idle time") {
        let idle = AutoTypeHolds(lastUse: now.addingTimeInterval(-14 * 60))
        checks.equal(decide(settings(.balanced), idle), .open)
        checks.equal(decide(settings(.balanced), idle, at: now.addingTimeInterval(60)), .ask(.touchID, .locked))
        let slid = AutoTypeGate.afterPress(idle, now: now)
        checks.equal(decide(settings(.balanced), slid, at: now.addingTimeInterval(60)), .open)
        checks.equal(decide(settings(.careful), AutoTypeHolds(lastUse: now.addingTimeInterval(-2 * 60))),
                     .ask(.touchID, .locked))
        // A clock that runs backwards counts as closed.
        checks.equal(decide(settings(.relaxed), AutoTypeHolds(lastUse: now.addingTimeInterval(10))), .ask(.touchID, .locked))
        // A press on a locked app does not unlock it.
        checks.equal(AutoTypeGate.afterPress(locked, now: now).lastUse, nil)
    }

    checks.test("with no way to ask, a gate that must ask refuses; the passkey is a route") {
        checks.equal(decide(settings(.careful), unlocked, route: .none), .refused)
        checks.equal(decide(settings(.relaxed), locked, route: .none), .refused)
        checks.equal(decide(settings(.relaxed), unlocked, route: .none), .open)
        checks.equal(decide(settings(.careful), unlocked, route: .passkey), .ask(.passkey, .careful))
    }

    checks.test("tightening the preset closes the opened vaults; loosening keeps them") {
        var holds = unlocked
        holds.secondPasswordTyped[vault] = now
        let tighter = AutoTypeGate.afterPresetChange(holds, from: .relaxed, to: .balanced)
        checks.equal(tighter, AutoTypeHolds(lastUse: nil, secondPasswordTyped: [:]))
        checks.equal(AutoTypeGate.afterPresetChange(holds, from: .balanced, to: .careful).lastUse, nil)
        checks.equal(AutoTypeGate.afterPresetChange(holds, from: .careful, to: .relaxed), holds)
    }
}
