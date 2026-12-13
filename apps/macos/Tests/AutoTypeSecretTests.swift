/// Tests of the locked secret buffer (`Core/AutoTypeSecret.swift`, #888, plan slice S3).

import Foundation

/// A vault reader that answers the password with `values[0]`, writing nothing
/// and returning the full length when it does not fit, as the real one must.
func secretReader(_ values: [String]) -> AutoTypeSecretValues.Reader {
    fieldReader(values.first.map { [.password: $0] } ?? [:])
}

/// A vault reader that answers each field in `values`, with the same rules.
func fieldReader(_ values: [AutoTypeSequenceField: String]) -> AutoTypeSecretValues.Reader {
    { field, units in
        guard let value = values[field] else { return nil }
        let wanted = Array(value.utf16)
        guard wanted.count <= units.count else { return wanted.count }
        for (index, unit) in wanted.enumerated() { units[index] = unit }
        return wanted.count
    }
}

/// Runs every secret-buffer test; called from `main.swift`.
@MainActor
func secretTests() async {
    await checks.asyncTest("a filled buffer lends its value and wipes to zero") {
        let secret = try AutoTypeSecret(capacity: 40)
        let value = Array("p\u{1F511}ss".utf16)
        checks.expect(secret.fill { units in
            for (index, unit) in value.enumerated() { units[index] = unit }
            return value.count
        }, "fill takes a value within the capacity")
        checks.equal(secret.count, value.count)
        let lent = await secret.withValue(protected: false) { units in (0..<units.count).compactMap { units.unit(at: $0) } }
        checks.equal(lent, value)
        checks.expect(!secret.isZero, "the value is in the pages before a wipe")
        secret.wipe()
        checks.expect(secret.isZero, "every byte is zero after a wipe")
        checks.equal(secret.count, 0)
        checks.equal(await secret.withValue(protected: false) { $0.count }, nil)
    }

    await checks.asyncTest("a wiped or never-filled buffer lends nothing, an empty fill lends empty") {
        let fresh = try AutoTypeSecret(capacity: 4)
        checks.equal(await fresh.withValue(protected: false) { _ in true }, nil)
        checks.expect(fresh.fill { _ in 0 }, "an empty value is a value")
        checks.equal(await fresh.withValue(protected: false) { $0.count }, 0)
        fresh.wipe()
        checks.equal(await fresh.withValue(protected: false) { _ in true }, nil)
    }

    await checks.asyncTest("a wipe in the middle of a loan ends it; a kept loan reads nothing") {
        let secret = try AutoTypeSecret(capacity: 8)
        _ = secret.fill { units in
            for (index, unit) in "abcd".utf16.enumerated() { units[index] = unit }
            return 4
        }
        var kept: AutoTypeUnits?
        let reads = await secret.withValue(protected: false) { units -> [UInt16?] in
            kept = units
            let first = units.unit(at: 0)
            secret.wipe()
            return [first, units.unit(at: 1), units.unit(at: 3)]
        }
        checks.equal(reads, [0x61, nil, nil])
        checks.equal(kept?.unit(at: 0), nil)
        _ = secret.fill { units in
            units[0] = 0x7A
            return 1
        }
        // A refill in the middle of a loan ends it too: the old loan never reads
        // the new value.
        let afterRefill = await secret.withValue(protected: false) { units -> [UInt16?] in
            let refilled = secret.fill { units in
                units[0] = 0x79
                return 1
            }
            return refilled ? [units.unit(at: 0)] : []
        }
        checks.equal(afterRefill, [nil])
        // After a loan ends normally, a kept copy reads nothing either.
        _ = secret.fill { units in
            units[0] = 0x7A
            return 1
        }
        let after = await secret.withValue(protected: false) { $0 }
        checks.equal(after?.unit(at: 0), nil)
    }

    checks.test("pages that cannot be locked are never used") {
        do {
            _ = try AutoTypeSecret(capacity: 8, lock: { _, _ in -1 })
            checks.expect(false, "a buffer was made from unlocked pages")
        } catch {
            checks.equal(error as? AutoTypeSecretError, .cannotLock)
        }
    }

    await checks.asyncTest("a count outside the capacity is refused and wiped") {
        let secret = try AutoTypeSecret(capacity: 4)
        checks.expect(!secret.fill { units in
            units[0] = 0x41
            return 5
        }, "over capacity")
        checks.expect(secret.isZero && secret.count == 0, "nothing kept after a refused fill")
        checks.expect(!secret.fill { units in
            units[0] = 0x41
            return -1
        }, "negative count")
        checks.expect(secret.isZero && secret.count == 0 && !secret.isFilled, "nothing kept after a negative count")
    }

    checks.test("bad capacities are refused") {
        for capacity in [0, -1, AutoTypeSecret.maxCapacity + 1] {
            do {
                _ = try AutoTypeSecret(capacity: capacity)
                checks.expect(false, "capacity \(capacity) was accepted")
            } catch {
                checks.equal(error as? AutoTypeSecretError, .badCapacity)
            }
        }
        checks.expect((try? AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity)) != nil, "the cap itself works")
    }

    checks.test("no textual form shows the value") {
        let secret = try AutoTypeSecret(capacity: 8)
        _ = secret.fill { units in
            for (index, unit) in "hunter2".utf16.enumerated() { units[index] = unit }
            return 7
        }
        var dumped = ""
        dump(secret, to: &dumped)
        for text in [String(describing: secret), String(reflecting: secret), "\(secret)", dumped] {
            checks.expect(!text.contains("hunter2"), "hidden: \(text)")
            checks.equal(text.contains("AutoTypeSecret(hidden)"), true)
        }
        checks.equal(Mirror(reflecting: secret).children.count, 0)
    }

    await checks.asyncTest("the lender types a value from a fresh locked buffer and wipes it") {
        let target = FakeTarget(fields: [FakeField(handle: "pass", role: "AXTextField", subrole: "AXSecureTextField")])
        var made: [AutoTypeSecret] = []
        let values = AutoTypeSecretValues(read: secretReader(["p\u{1F511}ss"]), protected: { _ in false }, makeBuffer: {
            let secret = try AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity)
            made.append(secret)
            return secret
        }, coreDumpsOff: { true })
        checks.equal(try await typeRun("{PASSWORD}", target, values: values), .typed)
        checks.equal(target.typed, "p\u{1F511}ss")
        checks.equal(made.count, 1)
        checks.expect(made.allSatisfy { $0.isZero && !$0.isFilled }, "the buffer was wiped after the loan")
    }

    await checks.asyncTest("the lender refuses before the first key: too long, unlockable, core dumps on") {
        let secure = [FakeField(handle: "pass", role: "AXTextField", subrole: "AXSecureTextField")]
        let long = String(repeating: "a", count: AutoTypeSecret.maxCapacity + 1)
        let tooLong = FakeTarget(fields: secure)
        checks.equal(try await typeRun("{PASSWORD}", tooLong,
                                       values: AutoTypeSecretValues(read: secretReader([long]), protected: { _ in false }, coreDumpsOff: { true })),
                     .stopped(.valueUnavailable, keysPosted: 0))
        let exact = FakeTarget(fields: secure)
        let full = String(repeating: "a", count: AutoTypeSecret.maxCapacity)
        checks.equal(try await typeRun("{PASSWORD}", exact,
                                       values: AutoTypeSecretValues(read: secretReader([full]), protected: { _ in false }, coreDumpsOff: { true })),
                     .typed)
        let unlocked = FakeTarget(fields: secure)
        let noLock = AutoTypeSecretValues(read: secretReader(["pass"]), protected: { _ in false }, makeBuffer: {
            try AutoTypeSecret(capacity: 8, lock: { _, _ in -1 })
        }, coreDumpsOff: { true })
        checks.equal(try await typeRun("{PASSWORD}", unlocked, values: noLock), .stopped(.valueUnavailable, keysPosted: 0))
        let dumping = FakeTarget(fields: secure)
        checks.equal(try await typeRun("{PASSWORD}", dumping,
                                       values: AutoTypeSecretValues(read: secretReader(["pass"]), protected: { _ in false }, coreDumpsOff: { false })),
                     .stopped(.valueUnavailable, keysPosted: 0))
        for target in [tooLong, unlocked, dumping] { checks.equal(target.posted.count, 0) }
    }

    await checks.asyncTest("each field gets a fresh buffer, wiped after its group") {
        let target = FakeTarget()
        var made: [AutoTypeSecret] = []
        let values = AutoTypeSecretValues(read: fieldReader([.userName: "ann", .password: "p\u{1F511}ss"]), protected: { _ in false }, makeBuffer: {
            let secret = try AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity)
            made.append(secret)
            return secret
        }, coreDumpsOff: { true })
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values), .typed)
        checks.equal(target.typed, "ann<Tab>p\u{1F511}ss<Enter>")
        checks.equal(made.count, 2)
        checks.expect(made.count == 2 && made[0] !== made[1], "two distinct buffers")
        checks.expect(made.allSatisfy { $0.isZero && !$0.isFilled }, "both wiped")
    }

    await checks.asyncTest("a stop between groups keeps the next secret from being read") {
        let target = FakeTarget()
        var made: [AutoTypeSecret] = []
        let values = AutoTypeSecretValues(read: fieldReader([.userName: "ann", .password: "secret"]), protected: { _ in false }, makeBuffer: {
            let secret = try AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity)
            made.append(secret)
            return secret
        }, coreDumpsOff: { true })
        let clock = FakeRunClock()
        // The first wait is the pause after Tab: a lock fires there.
        clock.onWait = { count in if count == 1 { values.wipeNow() } }
        checks.equal(try await typeRun("{USERNAME}{TAB}{DELAY 50}{PASSWORD}", target, values: values, clock: clock),
                     .stopped(.valueUnavailable, keysPosted: 4))
        checks.equal(target.typed, "ann<Tab>")
        checks.equal(made.count, 1)
        checks.expect(values.revoked && made.allSatisfy { $0.isZero }, "revoked, and the user name buffer is zero")
    }

    await checks.asyncTest("a stop in the middle of the password ends it at the next key") {
        let target = FakeTarget(fields: [FakeField(handle: "pass", role: "AXTextField", subrole: "AXSecureTextField")])
        var made: [AutoTypeSecret] = []
        let values = AutoTypeSecretValues(read: secretReader(["p\u{1F511}ss"]), protected: { _ in false }, makeBuffer: {
            let secret = try AutoTypeSecret(capacity: AutoTypeSecret.maxCapacity)
            made.append(secret)
            return secret
        }, coreDumpsOff: { true })
        let clock = FakeRunClock()
        // A wait comes before every key after the first; the lock fires in the
        // wait before the third key, so the third key is never read or posted.
        clock.onWait = { count in if count == 2 { values.wipeNow() } }
        let result = try await typeRun("{DELAY=5}{PASSWORD}", target, values: values, clock: clock)
        checks.equal(result, .stopped(.valueUnavailable, keysPosted: 2))
        checks.equal(target.typed, "p\u{1F511}")
        checks.expect(made.allSatisfy { $0.isZero }, "the password buffer is zero")
    }

    await checks.asyncTest("one loan at a time: a second loan while one is open is refused") {
        let values = AutoTypeSecretValues(read: fieldReader([.userName: "ann", .password: "pw"]), protected: { _ in false }, coreDumpsOff: { true })
        var inner: Bool?? = .none
        let outer = await values.withValue(.userName) { _ in
            inner = await values.withValue(.password) { _ in true }
            return true
        }
        checks.equal(outer, true)
        checks.equal(inner, .some(nil))
    }

    await checks.asyncTest("the lender passes the vault's protected mark to the loan and the run") {
        let reader = fieldReader([.custom("PIN"): "4321"])
        let lender = { AutoTypeSecretValues(read: reader, protected: { $0 == .custom("PIN") }, coreDumpsOff: { true }) }
        var seen: Bool?
        _ = await lender().withValue(.custom("PIN")) { units in
            seen = units.protected
            return true
        }
        checks.equal(seen, true)
        let visible = FakeTarget(fields: [FakeField(handle: "pin", role: "AXTextField")])
        checks.equal(try await typeRun("{S:PIN}", visible, values: lender()), .stopped(.visibleTextField, keysPosted: 0))
        let secure = FakeTarget(fields: [FakeField(handle: "pin", role: "AXTextField", subrole: "AXSecureTextField")])
        checks.equal(try await typeRun("{S:PIN}", secure, values: lender()), .typed)
    }

    checks.test("the core-limit call sets 0, and the app calls it at launch") {
        checks.expect(AutoTypeSecret.disableCoreDumps(), "RLIMIT_CORE is 0")
        checks.expect(AutoTypeSecret.coreDumpsAreOff, "read back live")
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let delegate = try String(contentsOf: app.appendingPathComponent("App/MacAppDelegate.swift"), encoding: .utf8)
        let launch = delegate.components(separatedBy: "func applicationDidFinishLaunching").dropFirst().first ?? ""
        let body = launch.components(separatedBy: "\n    }\n").first ?? ""
        checks.expect(body.contains("AutoTypeSecret.disableCoreDumps()"), "called in applicationDidFinishLaunching")
    }

    // The probes' stage is the Debug app's only window. A fresh launch leaves
    // the scene unshown until a reopen arrives, so a stage that never asks
    // prints no ready line and every live probe dies with "the stage never
    // became ready" (found on mac01, #888). The Debug-only probe types are not
    // in this harness, so the launch code is checked as text.
    checks.test("the probes' stage asks for its window at launch, like the card mock") {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let delegate = try String(contentsOf: app.appendingPathComponent("App/MacAppDelegate.swift"), encoding: .utf8)
        let launch = delegate.components(separatedBy: "func applicationDidFinishLaunching").dropFirst().first ?? ""
        let body = launch.components(separatedBy: "\n    }\n").first ?? ""
        let reopenLine = body.components(separatedBy: "Self.askToReopen()").first?
            .components(separatedBy: "} else if").last ?? ""
        checks.expect(reopenLine.contains("AutoTypeTypeProbe.role == .stage"), "the stage role reaches askToReopen")
        checks.expect(reopenLine.contains("AutoTypeMockOptions.requested"), "the card mock still reaches it")
    }

    // The probes' shots are taken in both looks on a Mac shared with other
    // work, so the look must come from the launch, never from the Mac's own
    // setting: the launch applies it before any Debug role starts, and the
    // script hands it to both the login form and the probe with the card.
    checks.test("the probes draw in the look the launch asks for") {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let delegate = try String(contentsOf: app.appendingPathComponent("App/MacAppDelegate.swift"), encoding: .utf8)
        let launch = delegate.components(separatedBy: "func applicationDidFinishLaunching").dropFirst().first ?? ""
        let beforeRoles = launch.components(separatedBy: "AutoTypeTypeProbe.role == .typist").first ?? ""
        checks.expect(beforeRoles.contains("AutoTypeEndToEndProbe.look"), "the look is read before the first role")
        checks.expect(beforeRoles.contains("NSApp.appearance"), "and applied to the app")
        let script = try String(
            contentsOf: app.deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("scripts/macos-autotype-type-probe"),
            encoding: .utf8
        )
        let e2e = script.components(separatedBy: "\ne2e)\n").dropFirst().first?.components(separatedBy: "\n    ;;").first ?? ""
        checks.expect(
            e2e.components(separatedBy: "-AutoTypeAppearance \"$e2e_look\"").count - 1 == 2,
            "the stage and the e2e probe both get the look"
        )
    }

    checks.test("no app code ever turns secure event input on") {
        let core = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        for folder in ["Core", "App", "Shared"] {
            let files = try FileManager.default.contentsOfDirectory(atPath: core.appendingPathComponent(folder).path)
            for file in files where file.hasSuffix(".swift") {
                let text = try String(contentsOf: core.appendingPathComponent("\(folder)/\(file)"), encoding: .utf8)
                checks.expect(!text.contains("EnableSecureEventInput"), "\(file) never enables secure input")
            }
        }
    }
}
