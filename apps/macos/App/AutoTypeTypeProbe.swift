/// The Debug key-arrival probe for auto-type (#888, plan slice S5): proves that
/// the keys the run posts arrive, exactly, in another app.
///
/// Two copies of the Debug mock run at once, so the target is a separate
/// process, as a real one is:
/// - the stage (`-AutoTypeTypeStage`) shows a window with a plain text field
///   and a secure text field, focuses the plain one, and, when Return arrives
///   in the secure one, prints what each field received, the time between its
///   first and last change, and whether both match the fixed test vectors;
/// - the typist (`-AutoTypeTypeProbe -AutoTypeTypeTarget <pid>`) runs in the
///   background with no window, waits for the stage's plain field to have the
///   keyboard, and runs the real ``AutoTypeRun`` with the real sink and focus
///   reader over the sequence user name, Tab, password, Enter. With
///   `-AutoTypeTypeTarget front` it types only the user name into whatever field
///   has the keyboard (a text editor, say) and reads it back through Accessibility.
///   `-AutoTypeTypeRoute keycode` uses the key-code route instead of Unicode.
///
/// The values are fixed test vectors, not secrets, which is why they may be
/// printed: the point is to see exactly what arrived. The typist needs the
/// Accessibility permission for this Debug build; the stage needs nothing.
/// `scripts/macos-autotype-type-probe` builds, runs and judges it, and says how
/// the permission is granted and revoked. Release builds have none of this.

#if DEBUG
import Foundation
import SwiftUI

/// The probe's launch arguments and its fixed vectors.
enum AutoTypeTypeProbe {
    /// Which side of the probe this launch is, or nil for neither.
    enum Role: Equatable {
        /// The window that receives the keys.
        case stage
        /// The background copy that types into it.
        case typist
    }

    /// This launch's role.
    static var role: Role? {
        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("-AutoTypeTypeStage") { return .stage }
        if arguments.contains("-AutoTypeTypeProbe") { return .typist }
        return nil
    }

    /// The value after `flag` in the launch arguments, if any.
    static func argument(_ flag: String) -> String? {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    /// Whether `run` must stop before the password: the stage's password is
    /// a secure field, which turns Secure Event Input on, and the run may not
    /// type under it until S7's reviewed relax (AutoTypeSecureInputPolicy).
    static var runStopsBeforePassword: Bool { !AutoTypeSecureInputPolicy.typesUnderSecureInput }

    /// What the typist's run must end with against the stage: everything, or
    /// the name and Tab, then a stop before the password.
    static var runExpected: AutoTypeRunResult {
        runStopsBeforePassword ? .stopped(.secureInput(.password), keysPosted: userName.unicodeScalars.count + 1)
            : .typed
    }

    /// The route the typist uses.
    static var route: AutoTypeKeyRoute { argument("-AutoTypeTypeRoute") == "keycode" ? .keyCode : .unicode }

    /// The user name vector: ASCII.
    static let userName = "probe-user-1"

    /// The password vector, 40 characters. On the Unicode route it has a
    /// character above the basic plane; the key-code route types only letters
    /// and digits, which every layout makes.
    static func password(_ route: AutoTypeKeyRoute) -> String {
        let tail = "Abcdefghij0123456789Klmnopqrstuv0123"
        return route == .unicode ? "p\u{1F511}s-" + tail : "pass" + tail
    }

    /// The characters of `text` as hex code points, so any character prints plainly.
    static func scalars(_ text: String) -> String {
        text.unicodeScalars.map { String($0.value, radix: 16) }.joined(separator: ",")
    }

    /// Prints one probe line at once.
    static func say(_ line: String) {
        print(line)
        fflush(stdout)
    }
}

/// The stage: a plain and a secure field, and a report when Return arrives.
///
/// For the end-to-end probe (`AutoTypeEndToEndProbe.swift`) it also takes
/// `-AutoTypeEndToEndCase`: `visible` shows the password field's text,
/// `steal` moves its own focus to the password field shortly after launch,
/// while the card is open, and every case judges what arrived against that
/// case's expected fields and reports whether the clipboard changed.
struct AutoTypeTypeStageView: View {
    /// Which field has the keyboard.
    private enum Field: Hashable {
        /// The plain text field.
        case plain
        /// The secure text field.
        case secure
    }

    /// The plain field's text.
    @State private var plain = ""
    /// The secure field's text.
    @State private var secure = ""
    /// The focused field.
    @FocusState private var focus: Field?
    /// When each field changed, in order.
    @State private var changes: [Field: [Date]] = [:]
    /// Whether the report was printed.
    @State private var reported = false
    /// The clipboard's change count at launch.
    @State private var clipboard = MacClipboardWatch.changeCount()
    /// The end-to-end case, if this stage serves that probe.
    private let endToEnd = AutoTypeEndToEndProbe.requested ? AutoTypeEndToEndProbe.requestedCase : nil

    /// How long the stage waits for Return before it reports a timeout.
    static let deadline: TimeInterval = 30
    /// How long the stage waits when the run is expected to stop before the
    /// password: long enough for the name and Tab, and no Return will come.
    static let stopDeadline: TimeInterval = 10

    /// The two fields, the plain one focused.
    var body: some View {
        Form {
            TextField("User name", text: $plain).focused($focus, equals: .plain)
            if endToEnd == .visible {
                TextField("Password", text: $secure).focused($focus, equals: .secure)
                    .onSubmit { report(timedOut: false) }
            } else {
                SecureField("Password", text: $secure).focused($focus, equals: .secure)
                    .onSubmit { report(timedOut: false) }
            }
        }
        .padding(24)
        .onChange(of: plain) { _, _ in changes[.plain, default: []].append(Date()) }
        .onChange(of: secure) { _, _ in changes[.secure, default: []].append(Date()) }
        .onAppear {
            // The secure-input probe (AutoTypeSecureInputProbe.swift) starts in the secure field.
            let wanted: Field = AutoTypeTypeProbe.argument("-AutoTypeTypeFocus") == "secure" ? .secure : .plain
            Task { @MainActor in
                // On a fresh launch the window is attached after onAppear, and
                // SwiftUI drops a focus set before that: the field never got
                // the keyboard and the typist waited in vain (#888, mac01). So
                // ask until the focus reads back, then say ready; a stage that
                // still has none after 2 s says so, and the typist reports it.
                // sleep: the window server attaches the window on its own time.
                for _ in 0..<40 where focus != wanted {
                    focus = wanted
                    await MacAutoTypeClock().wait(milliseconds: 50)
                }
                // The scripts read the ready line's pid up to the line's end.
                if focus != wanted { AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE focus=none") }
                AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE ready pid=\(ProcessInfo.processInfo.processIdentifier)")
            }
            if endToEnd == .steal {
                // The probe says when its card is open; the stage then moves
                // its own focus, as a page might while the card is up.
                DistributedNotificationCenter.default().addObserver(
                    forName: AutoTypeEndToEndProbe.cardOpenedNotice, object: nil, queue: .main
                ) { _ in MainActor.assumeIsolated { focus = .secure } }
            }
            Task { @MainActor in
                // sleep: the stage's deadline is a real wait by design; the
                // typist is another process and only Return ends it sooner.
                let ownDeadline = AutoTypeTypeProbe.runStopsBeforePassword ? Self.stopDeadline : Self.deadline
                let deadline = endToEnd == nil ? ownDeadline : AutoTypeEndToEndProbe.stageDeadline
                try? await Task.sleep(nanoseconds: UInt64(deadline * 1_000_000_000))
                report(timedOut: true)
            }
        }
    }

    /// Prints what each field received and the result, then quits.
    private func report(timedOut: Bool) {
        guard !reported else { return }
        reported = true
        let route = AutoTypeTypeProbe.route
        for (name, field, text) in [("plain", Field.plain, plain), ("secure", Field.secure, secure)] {
            let times = changes[field] ?? []
            let span = times.count > 1 ? Int(times[times.count - 1].timeIntervalSince(times[0]) * 1000) : 0
            let perKey = times.count > 1 ? span / (times.count - 1) : 0
            AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE field=\(name) chars=\(text.count) changes=\(times.count) "
                + "first-to-last-ms=\(span) per-key-ms=\(perKey) received=\(AutoTypeTypeProbe.scalars(text))")
        }
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE clipboard-changed=\(MacClipboardWatch.changeCount() != clipboard)")
        if let endToEnd {
            // The run stops before Return in most cases, so the deadline is a
            // normal end here, and what arrived decides.
            let want = AutoTypeEndToEndProbe.expectedFields(endToEnd)
            let match = plain == want.plain && secure == want.secure && MacClipboardWatch.changeCount() == clipboard
            AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE result=\(match ? "pass" : "fail") case=\(endToEnd.rawValue)")
            exit(0)
        }
        if AutoTypeTypeProbe.argument("-AutoTypeTypeFocus") == "secure" {
            AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE secure-arrived=\(secure == AutoTypeSecureInputProbe.expected)")
        }
        // While the run may not type under secure input (S7), the password
        // field must stay empty and Return never comes, so the deadline is the
        // normal end and what arrived decides; otherwise Return ends it.
        let stops = AutoTypeTypeProbe.runStopsBeforePassword
        let match = plain == AutoTypeTypeProbe.userName && secure == (stops ? "" : AutoTypeTypeProbe.password(route))
            && MacClipboardWatch.changeCount() == clipboard
        let result = timedOut && !stops ? "timeout" : (match ? "pass" : "fail")
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_STAGE result=\(result) route=\(route == .unicode ? "unicode" : "keycode")")
        exit(0)
    }
}

/// The typist: the real run, sink and reader, against the stage or the front app.
@MainActor
enum AutoTypeTypist {
    /// Types once, prints what happened and quits.
    static func run() async {
        if ProcessInfo.processInfo.arguments.contains("-AutoTypeSecureInputProbe") {
            return await AutoTypeSecureInputProbe.run()
        }
        let route = AutoTypeTypeProbe.route
        let permission = MacAutoTypePermission.current()
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE accessibility=\(permission.accessibility) "
            + "post-events=\(permission.postEvents)")
        guard permission.granted else { return finish("fail reason=permission") }
        let target = AutoTypeTypeProbe.argument("-AutoTypeTypeTarget") ?? ""
        let front = target == "front"
        let wanted = Int32(target) ?? 0
        guard front || wanted > 0 else { return finish("fail reason=no-target") }
        let reader = MacAutoTypeFocusReader()
        let me = ProcessInfo.processInfo.processIdentifier
        // Wait for the target's field to have the keyboard: the stage's plain
        // field, or any field of the front app other than this one.
        var pressed: AutoTypeFocus?
        for _ in 0..<200 {
            let now = reader.focus()
            let ready = front ? now.pid > 0 && now.pid != me && now.element != nil
                : now.pid == wanted && now.fieldClass == .visibleText
            if ready {
                pressed = now
                break
            }
            await MacAutoTypeClock().wait(milliseconds: 50)
        }
        guard let pressed else { return finish("fail reason=target-never-focused") }
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE pressed pid=\(pressed.pid) role=\(pressed.role ?? "none") "
            + "subrole=\(pressed.subrole ?? "none") class=\(pressed.fieldClass)")
        guard let sink = MacAutoTypeKeySink(pid: pressed.pid, route: route, pressed: nil) else {
            return finish("fail reason=sink-refused")
        }
        // Built from scalars: the doc check counts brace characters, even in strings.
        let userOnly = String(Unicode.Scalar(UInt8(0x7B))) + "USERNAME" + String(Unicode.Scalar(UInt8(0x7D)))
        let text = front ? userOnly : AutoTypeSequence.defaultText
        guard case let .success(sequence) = AutoTypeSequence.parse(text) else { return finish("fail reason=sequence") }
        let vectors: [AutoTypeSequenceField: String] = [
            .userName: AutoTypeTypeProbe.userName, .password: AutoTypeTypeProbe.password(route),
        ]
        let values = AutoTypeSecretValues(read: { field, units in
            guard let value = vectors[field] else { return nil }
            let wanted = Array(value.utf16)
            guard wanted.count <= units.count else { return wanted.count }
            for (index, unit) in wanted.enumerated() { units[index] = unit }
            return wanted.count
        }, protected: { _ in false })
        // The identity as the run's per-group re-check will read it. The run
        // refuses a password into an app with no checkable signature before any
        // key (owner question 12), and an ad hoc build is one: say so rather
        // than judge a run that never reached the typing path (question 13).
        let identity = AutoTypeCodeIdentityResolver(resolver: CodeIdentityResolver<MacCodeSigning>.system)
            .identity(ofProcess: pressed.pid)
        if !front, !identity.isVerified {
            return finish("fail reason=unverified-target (sign the build with a Developer ID, question 13)")
        }
        let press = AutoTypePress(focus: pressed, identity: identity, opaqueOptOut: false,
                                  protectedFields: [], titleMatches: { _ in true })
        // What the front field held before the run. The read-back must find
        // exactly this plus the name: a field that already ended in the name
        // (an earlier run's document behind the new one) once passed with no
        // key arriving (#888, mac01). The caret is assumed at the end, as in a
        // fresh document.
        let before = front ? reader.focusedValue() ?? "" : ""
        let started = Date()
        // No session in the probe: the run is live until it ends by itself.
        let result = await AutoTypeRun(sequence: sequence, press: press, reader: reader, sink: sink, values: values,
                                       clock: MacAutoTypeClock(),
                                       guards: MacAutoTypeSecureInput.guards(live: { true })).run()
        let took = Int(Date().timeIntervalSince(started) * 1000)
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE run=\(result) ms=\(took)")
        // The sink's own per-key checks (process mark, layout source ID),
        // timed apart from the run: the price every key pays before it is posted.
        let rounds = 500
        let mark = MacProcessMark.of(pressed.pid)
        let checkStart = DispatchTime.now().uptimeNanoseconds
        for _ in 0..<rounds {
            _ = mark?.held(by: pressed.pid)
            _ = MacAutoTypeLayout.currentSourceID()
        }
        let perKey = (DispatchTime.now().uptimeNanoseconds - checkStart) / UInt64(rounds) / 1000
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE per-key-checks-us=\(perKey)")
        if front {
            // Posted keys reach the app's queue, not its text: right after the
            // run the field still read empty although every key arrived
            // (#888, mac01, a 5 ms run into a text editor). Read again until
            // the name shows or 2 s pass.
            let wanted = before + AutoTypeTypeProbe.userName
            var back = reader.focusedValue() ?? ""
            for _ in 0..<40 where back != wanted {
                // sleep: the target applies the keys on its own run loop.
                await MacAutoTypeClock().wait(milliseconds: 50)
                back = reader.focusedValue() ?? ""
            }
            let match = back == wanted
            // Only lengths and the match: the field may hold the person's own text.
            AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE before-chars=\(before.unicodeScalars.count) "
                + "read-back-chars=\(back.unicodeScalars.count) match=\(match)")
            return finish(match ? "pass" : "fail reason=read-back")
        }
        // The stage judges what arrived; this judges how the run ended.
        finish(result == AutoTypeTypeProbe.runExpected ? "pass" : "fail reason=unexpected-end")
    }

    /// Prints the typist's last line and quits.
    private static func finish(_ result: String) {
        AutoTypeTypeProbe.say("AUTOTYPE_TYPE_PROBE result=\(result)")
        exit(0)
    }
}
#endif
