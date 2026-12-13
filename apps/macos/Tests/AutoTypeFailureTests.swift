/// Tests of how a run fails outside the target and what it says afterwards:
/// secure input, the session's stop hook, the permission, the code identity,
/// and the status line (`Core/AutoTypeFailure.swift`, #888, plan slice S7).

import Foundation

/// Runs every failure test; called from `main.swift`.
@MainActor
func failureTests() async {
    await checks.asyncTest("secure input on before the run types nothing") {
        let target = FakeTarget()
        let guards = FakeGuards()
        guards.secureInputOn = { true }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, guards: guards),
                     .stopped(.secureInput(nil), keysPosted: 0))
        checks.equal(target.posted.count, 0)
    }

    await checks.asyncTest("secure input on before the password stops before it, after the settle") {
        let target = FakeTarget()
        let guards = FakeGuards()
        // On once the user name and Tab are out.
        guards.secureInputOn = { target.posted.count >= 4 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, guards: guards),
                     .stopped(.secureInput(.password), keysPosted: 4))
        checks.equal(target.typed, "ann<Tab>")
    }

    await checks.asyncTest("secure input is judged after the settle, not before it") {
        // On right after the Tab, off once the settle has waited: the check
        // sees the field after the settle, so the password types.
        let early = FakeTarget()
        let earlyClock = FakeRunClock()
        var waitsAfterTab = 0
        earlyClock.onWait = { _ in if early.posted.count == 4 { waitsAfterTab += 1 } }
        let earlyGuards = FakeGuards()
        earlyGuards.secureInputOn = { early.posted.count == 4 && waitsAfterTab == 0 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, early, clock: earlyClock, guards: earlyGuards),
                     .typed)
        checks.expect(waitsAfterTab > 0, "the settle waited")
        // Off right after the Tab, on once the settle has waited: it stops.
        let late = FakeTarget()
        let lateClock = FakeRunClock()
        var lateWaits = 0
        lateClock.onWait = { _ in if late.posted.count == 4 { lateWaits += 1 } }
        let lateGuards = FakeGuards()
        lateGuards.secureInputOn = { late.posted.count == 4 && lateWaits > 0 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, late, clock: lateClock, guards: lateGuards),
                     .stopped(.secureInput(.password), keysPosted: 4))
    }

    await checks.asyncTest("secure input names the one-time code and a field only the lender marks protected") {
        let otp = FakeTarget(fields: [FakeField(handle: "user", role: "AXTextField"),
                                      FakeField(handle: "otp", role: "AXTextField")])
        let onCode = FakeGuards()
        onCode.secureInputOn = { otp.posted.count >= 4 }
        checks.equal(try await typeRun("{USERNAME}{TAB}{TOTP}", otp,
                                       values: FakeValues([.userName: "ann", .code: "123456"]), guards: onCode),
                     .stopped(.secureInput(.code), keysPosted: 4))
        // The press does not know PIN is protected; the lender does.
        let pin = FakeTarget()
        let values = FakeValues([.userName: "ann", .custom("PIN"): "4321"])
        values.protectedFields = [.custom("PIN")]
        let onPin = FakeGuards()
        onPin.secureInputOn = { pin.posted.count >= 4 }
        checks.equal(try await typeRun("{USERNAME}{TAB}{S:PIN}", pin, values: values, guards: onPin),
                     .stopped(.secureInput(.protectedField), keysPosted: 4))
        checks.equal(pin.typed, "ann<Tab>")
    }

    await checks.asyncTest("secure input fails closed for a secure field, a visible field and an opted-out opaque one") {
        let secure = FakeTarget()
        let on = FakeGuards()
        on.secureInputOn = { secure.posted.count >= 4 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, secure, guards: on),
                     .stopped(.secureInput(.password), keysPosted: 4))
        // A visible field already refuses a secret, whatever secure input says.
        let visible = FakeTarget(fields: [FakeField(handle: "user", role: "AXTextField"),
                                          FakeField(handle: "plain", role: "AXTextField")])
        let onVisible = FakeGuards()
        onVisible.secureInputOn = { visible.posted.count >= 4 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, visible, optOut: true, guards: onVisible),
                     .stopped(.visibleTextField, keysPosted: 4))
        // The opt-out lets a secret into an opaque element, but never past secure input.
        let opaque = FakeTarget(fields: [FakeField(handle: "term", role: "AXTextArea")])
        let onOpaque = FakeGuards()
        onOpaque.secureInputOn = { true }
        checks.equal(try await typeRun("{PASSWORD}", opaque, optOut: true, guards: onOpaque),
                     .stopped(.secureInput(nil), keysPosted: 0))
        // The same opted-out opaque element at the password's own check.
        let terminal = FakeTarget(fields: [FakeField(handle: "term", role: "AXTextArea")])
        let onTerminal = FakeGuards()
        onTerminal.secureInputOn = { terminal.posted.count >= 4 }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, terminal, optOut: true, guards: onTerminal),
                     .stopped(.secureInput(.password), keysPosted: 4))
    }

    await checks.asyncTest("the cheap checks run before the preflight lends any value") {
        // A sink that cannot type everything makes the preflight lend values.
        let target = FakeTarget()
        target.refusedScalars = ["\u{E9}"]
        let values = FakeValues([.userName: "ann", .password: "pw"])
        let ended = FakeGuards()
        ended.live = { false }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values, guards: ended),
                     .stopped(.ended, keysPosted: 0))
        checks.equal(values.asked, [])
        let secure = FakeGuards()
        secure.secureInputOn = { true }
        let refusing = FakeTarget()
        refusing.refusedScalars = ["\u{E9}"]
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, refusing, values: values, guards: secure),
                     .stopped(.secureInput(nil), keysPosted: 0))
        checks.equal(values.asked, [])
    }

    await checks.asyncTest("a lock during the settle says the run was stopped, not that the entry was unreadable") {
        let target = FakeTarget()
        let values = FakeValues([.userName: "ann", .password: "pw"])
        let clock = FakeRunClock()
        var locked = false
        clock.onWait = { _ in
            // The lock fires while the run waits for focus after the Tab, and
            // the ended session no longer lends.
            if target.posted.count == 4, !locked {
                locked = true
                values.values[.password] = nil
            }
        }
        let guards = FakeGuards()
        guards.live = { !locked }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, values: values, clock: clock,
                                       guards: guards),
                     .stopped(.ended, keysPosted: 4))
        checks.expect(locked, "the lock fired during the settle")
        // A screen lock also puts the login window in front, so the settle
        // never finishes: still the run was stopped, not a slow field.
        let moved = FakeTarget()
        let movedClock = FakeRunClock()
        var screenLocked = false
        movedClock.onWait = { _ in
            if moved.posted.count == 4, !screenLocked {
                screenLocked = true
                moved.pid = 99
            }
        }
        let movedGuards = FakeGuards()
        movedGuards.live = { !screenLocked }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, moved, clock: movedClock, guards: movedGuards),
                     .stopped(.ended, keysPosted: 4))
        // During a key delay inside the password, the same.
        let typing = FakeTarget()
        let typingClock = FakeRunClock()
        var typingLocked = false
        typingClock.onWait = { _ in
            if typing.posted.count == 6, !typingLocked {
                typingLocked = true
                typing.pid = 99
            }
        }
        let typingGuards = FakeGuards()
        typingGuards.live = { !typingLocked }
        checks.equal(try await typeRun("{USERNAME}{TAB}{DELAY=10}{PASSWORD}", typing, clock: typingClock,
                                       guards: typingGuards),
                     .stopped(.ended, keysPosted: 6))
    }

    await checks.asyncTest("a stop from the session stops keys that read no value") {
        let target = FakeTarget()
        let guards = FakeGuards()
        guards.live = { target.posted.count < 2 }
        checks.equal(try await typeRun("ab{TAB}cd{ENTER}", target, guards: guards), .stopped(.ended, keysPosted: 2))
        checks.equal(target.typed, "ab")
        let before = FakeTarget()
        let ended = FakeGuards()
        ended.live = { false }
        checks.equal(try await typeRun("ab", before, guards: ended), .stopped(.ended, keysPosted: 0))
    }

    await checks.asyncTest("a lost permission stops the run") {
        let target = FakeTarget()
        let guards = FakeGuards()
        guards.permitted = { false }
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, guards: guards),
                     .stopped(.permissionLost, keysPosted: 0))
        let later = FakeTarget()
        let lost = FakeGuards()
        lost.permitted = { later.posted.count < 3 }
        // Checked at each step: ann goes out whole, then the Tab step stops.
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, later, guards: lost),
                     .stopped(.permissionLost, keysPosted: 3))
    }

    await checks.asyncTest("the code identity is re-checked once per guarded group") {
        let target = FakeTarget()
        let guards = FakeGuards()
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, guards: guards), .typed)
        // One guarded group (the password), not one read per key.
        checks.equal(guards.identityReads, 1)
        let changed = FakeTarget()
        let other = FakeGuards()
        other.identity = .team(teamId: "T", signingId: "other")
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, changed, guards: other),
                     .stopped(.identityChanged, keysPosted: 4))
        let gone = FakeTarget()
        let unresolved = FakeGuards()
        unresolved.identity = .none(.invalidSignature)
        checks.equal(try await typeRun(AutoTypeSequence.defaultText, gone, guards: unresolved),
                     .stopped(.identityChanged, keysPosted: 4))
    }

    await checks.asyncTest("a press with no checked identity types nothing when the sequence has a guarded value") {
        // Equal unverified readings prove nothing: a replaced program at the
        // same path reads the same, so the password is refused, and before the
        // user name, so no form is left half filled (owner question 12).
        for identity: AutoTypeAppIdentity in [.none(.adHocSigned), .none(.unsigned), .apple(signingId: ""),
                                              .team(teamId: "", signingId: "s")] {
            let target = FakeTarget()
            let guards = FakeGuards()
            checks.equal(try await typeRun(AutoTypeSequence.defaultText, target, identity: identity, guards: guards),
                         .stopped(.unverifiedTarget(.password), keysPosted: 0))
            checks.equal(target.posted.count, 0)
            checks.equal(guards.identityReads, 0)
        }
        let code = FakeTarget(fields: [FakeField(handle: "otp", role: "AXTextField")])
        checks.equal(try await typeRun("{TOTP}", code, values: FakeValues([.code: "123456"]),
                                       identity: .none(.unsigned)),
                     .stopped(.unverifiedTarget(.code), keysPosted: 0))
        // A custom field the press knows is protected counts too.
        let pin = FakeTarget()
        checks.equal(try await typeRun("{USERNAME}{TAB}{S:PIN}", pin,
                                       values: FakeValues([.userName: "ann", .custom("PIN"): "4321"]),
                                       identity: .none(.unsigned), protected: ["PIN"]),
                     .stopped(.unverifiedTarget(.protectedField), keysPosted: 0))
        // One only the lender marks is found at its own group, after the plain ones.
        let lenderPin = FakeTarget()
        let lenderValues = FakeValues([.userName: "ann", .custom("PIN"): "4321"])
        lenderValues.protectedFields = [.custom("PIN")]
        checks.equal(try await typeRun("{USERNAME}{TAB}{S:PIN}", lenderPin, values: lenderValues,
                                       identity: .none(.unsigned)),
                     .stopped(.unverifiedTarget(.protectedField), keysPosted: 4))
        // A sequence of plain fields still types.
        let plain = FakeTarget()
        checks.equal(try await typeRun("{USERNAME}{TAB}{USERNAME}", plain, identity: .none(.unsigned)), .typed)
    }

    await checks.asyncTest("the session's stop hook ends a run on a lock or a newer run") {
        let session = AutoTypeSession()
        let reader = fieldReader([.userName: "ann"])
        let first = AutoTypeSecretValues(read: reader, protected: { _ in false }, coreDumpsOff: { true })
        let second = AutoTypeSecretValues(read: reader, protected: { _ in false }, coreDumpsOff: { true })
        checks.expect(!session.runIsLive(first), "not started")
        session.runStarted(first)
        checks.expect(session.runIsLive(first), "live once started")
        session.runStarted(second)
        checks.expect(!session.runIsLive(first) && session.runIsLive(second), "a newer run ends the old one")
        session.end(.screenLocked)
        checks.expect(!session.runIsLive(second), "a lock ends it")
    }

    checks.test("each stop says whether anything was typed, and a stop never says it typed") {
        let reasons: [AutoTypeStopReason] = [
            .modifiersHeld, .focusMoved, .titleChanged, .focusDidNotSettle, .visibleTextField, .notASecureField,
            .valueUnavailable, .keyRefused, .layoutCannotType, .secureInput(nil), .secureInput(.password),
            .ended, .permissionLost, .identityChanged, .unverifiedTarget(.password),
        ]
        for reason in reasons {
            let none = AutoTypeOutcome(.stopped(reason, keysPosted: 0), appName: "Mail")
            let some = AutoTypeOutcome(.stopped(reason, keysPosted: 3), appName: "Mail")
            checks.expect(none.isStop && some.isStop, "\(reason) is a stop")
            checks.expect(none.line.contains("nothing was typed"), "\(reason) with no keys: \(none.line)")
            checks.expect(!none.line.contains("Typed into") && !some.line.contains("Typed into"), "no success note")
            checks.expect(!some.line.contains("Mail"), "the app name is only in the success note")
        }
        checks.equal(AutoTypeOutcome(.typed, appName: "Mail").line, "Typed into Mail.")
        checks.expect(!AutoTypeOutcome(.typed, appName: "Mail").isStop, "typed is no stop")
    }

    checks.test("no app code logs or crashes with a message outside a Debug build, so no line or app name reaches a log") {
        // The success note's app name is a display hint from the press, and a
        // stop line may say which field it stopped before: neither is logged.
        // Only the Debug probes print, and only fixed vectors and verdicts.
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        // Every file the app is built from (scripts/macos-app-bundle), not only
        // those named for auto-type: the line and the app name will be wired
        // into the delegate and the app model. Crash messages count, as they
        // land in crash reports, and so do calls on a logger made elsewhere.
        let calls = ["print(", "print (", "debugPrint(", "dump(", "NSLog", "os_log", "Logger(", ".log(", "fputs(",
                     "FileHandle.standardError", "FileHandle.standardOutput", "fatalError(", "preconditionFailure(",
                     "precondition(", "assertionFailure(", ".notice(", ".info(", ".fault(", ".error(", ".debug(",
                     ".critical(", ".trace("]
        // The terminal's latency log, which carries only millisecond counts.
        let allowed = ["Logger(subsystem: \"org.infraternal\", category: \"terminal-latency\")",
                       ".notice(\"key_to_pty_output_ms="]
        var files: [URL] = []
        for folder in ["Core", "App", "Shared"] {
            let base = root.appendingPathComponent(folder)
            guard let walk = FileManager.default.enumerator(atPath: base.path) else { continue }
            for case let file as String in walk where file.hasSuffix(".swift") {
                files.append(base.appendingPathComponent(file))
            }
        }
        let shared = root.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("ios/Shared")
        for file in ["DeviceName", "ConsoleEnrollment", "NativeConsole", "NativeTerminal", "TerminalColourCode",
                     "AppFonts", "WebFont", "WebFonts"] {
            files.append(shared.appendingPathComponent("\(file).swift"))
        }
        var scanned = 0
        for url in files {
            scanned += 1
            let file = url.lastPathComponent
            let text = try String(contentsOf: url, encoding: .utf8)
            // One entry per open #if: whether its live branch is Debug only.
            var debug: [Bool] = []
            for (number, raw) in text.components(separatedBy: "\n").enumerated() {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("#if") {
                    debug.append(line == "#if DEBUG")
                } else if line.hasPrefix("#else") || line.hasPrefix("#elseif"), !debug.isEmpty {
                    debug[debug.count - 1] = false
                } else if line.hasPrefix("#endif"), !debug.isEmpty {
                    debug.removeLast()
                } else if !line.hasPrefix("//"), !debug.contains(true), !allowed.contains(where: { line.hasPrefix($0) }) {
                    for call in calls where line.contains(call) {
                        checks.expect(false, "\(file):\(number + 1) logs outside #if DEBUG: \(call)")
                    }
                }
            }
        }
        checks.expect(scanned > 35, "scanned the app's files (\(scanned))")
    }

    checks.test("an unverified app's stop names the kind of field, never the app") {
        checks.equal(AutoTypeOutcome(.stopped(.unverifiedTarget(.password), keysPosted: 4), appName: "Mail").line,
                     "This app's signature can't be checked, so typing stopped before the password.")
        checks.equal(AutoTypeOutcome(.stopped(.unverifiedTarget(.code), keysPosted: 0), appName: "Mail").line,
                     "This app's signature can't be checked, so nothing was typed.")
    }

    checks.test("secure input says which kind of field it stopped before, never a custom name") {
        let line = { (kind: AutoTypeGuardedKind?, keys: Int) in
            AutoTypeOutcome(.stopped(.secureInput(kind), keysPosted: keys), appName: "Mail").line
        }
        checks.equal(line(nil, 0), "Secure typing is on, so nothing was typed. Use AutoFill.")
        checks.equal(line(nil, 4), "Secure typing is on, so typing stopped. Use AutoFill.")
        checks.equal(line(.password, 0), "Secure typing is on, so nothing was typed. Use AutoFill.")
        checks.equal(line(.password, 4), "Secure typing is on, so typing stopped before the password. Use AutoFill.")
        checks.equal(line(.code, 4), "Secure typing is on, so typing stopped before the one-time code. Use AutoFill.")
        checks.equal(line(.protectedField, 4),
                     "Secure typing is on, so typing stopped before a protected field. Use AutoFill.")
    }
}
