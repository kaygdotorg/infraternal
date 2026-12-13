/// The Debug end-to-end probe for auto-type (#888, plan slice S8): the whole
/// path from a real shortcut press to the keys in another app, with the real
/// controller, card, run, sink, reader, guards and status line, over a
/// stand-in vault that holds only the probe's fixed vectors.
///
/// Three copies of the Debug mock take part:
/// - the stage (`-AutoTypeTypeStage`, from the key-arrival probe) shows the
///   login form and reports what each field received, and whether the
///   clipboard changed;
/// - this copy (`-AutoTypeEndToEndProbe`) runs in the background, registers
///   the default shortcuts through ``MacAutoTypeController``, waits for the
///   press, and picks the first entry on the card as a person would;
/// - the sender (`-AutoTypeHotKeySend`, from the shortcut probe) presses the
///   default Type all shortcut once.
///
/// `-AutoTypeEndToEndCase positive|steal|held|visible` names what the run must
/// do, and the probe judges it:
/// - `positive`: the login form. Focusing the stage's secure field turns
///   Secure Event Input on, and the run fails closed under it until S7's probe
///   relaxes that for the measured macOS version, so today the user name and
///   Tab are typed and the run stops before the password with the
///   secure-typing line. Which outcome passes is read from the policy the run
///   itself reads (``AutoTypeSecureInputPolicy``), never loosened here;
/// - `steal`: the stage moves its own focus while the card is open, so the
///   run types nothing;
/// - `held`: the sender keeps a modifier down past the run's wait, so the run
///   types nothing;
/// - `visible`: the stage's password field shows its text, so the run stops
///   before the password.
///
/// Secure input held by another process is a manual case (turn on a
/// terminal's secure keyboard entry, then `positive`): this app never turns
/// secure input on itself, and a test checks the source for it.
///
/// The run refuses a password or code for an app with no checkable signature
/// before any key (owner question 12), and a Debug build signed ad hoc is
/// such an app. So `positive` and `visible` need the stage signed with a
/// Developer ID (`INFRATERNAL_PROBE_SIGN_IDENTITY` at `build`, owner question
/// 13); against an unverified stage they stop at once with
/// `reason=unverified-target` and say so, rather than pass on a run that never
/// reached the typing path. The probe never gives the stage an identity it
/// does not have.
///
/// It prints only fixed vectors, timings, reasons and verdicts, never the
/// status line, which names the stage's app. Release builds have none of this.

#if DEBUG
import Foundation

/// The probe's launch arguments, its stand-in vault and its verdict.
@MainActor
enum AutoTypeEndToEndProbe {
    /// The cases the probe can run.
    enum Case: String, Sendable {
        /// The login form, as a person would type into it.
        case positive
        /// The stage moves focus while the card is open.
        case steal
        /// A modifier stays down past the run's wait.
        case held
        /// The password field shows its text.
        case visible
    }

    /// Whether this launch is the probe.
    nonisolated static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeEndToEndProbe") }

    /// The case asked for; positive when none is named.
    nonisolated static var requestedCase: Case {
        AutoTypeTypeProbe.argument("-AutoTypeEndToEndCase").flatMap(Case.init(rawValue:)) ?? .positive
    }

    /// The look the probe's windows are drawn in, from `-AutoTypeAppearance
    /// light|dark` (the card mock's argument): true for dark, false for
    /// light, nil for the Mac's own. It lets the login form and the live card
    /// be shot in both looks without changing the shared Mac's setting.
    nonisolated static var look: Bool? {
        switch AutoTypeTypeProbe.argument("-AutoTypeAppearance") {
        case "dark": true
        case "light": false
        default: nil
        }
    }

    /// Whether the run types under Secure Event Input: the run's own policy.
    nonisolated static var secureTypingRelaxed: Bool { AutoTypeSecureInputPolicy.typesUnderSecureInput }

    /// How long the probe waits for the press before it gives up.
    static let deadlineSeconds: UInt64 = 30
    /// Posted by the probe when its card is open, so the `steal` stage moves
    /// its focus while the card is up. Carries nothing.
    nonisolated static let cardOpenedNotice = Notification.Name("org.infraternal.autotype-e2e.card-opened")

    /// How long the stage waits before it reports what arrived: past the
    /// press, the card, the run's longest wait and the status line.
    nonisolated static let stageDeadline: TimeInterval = 15

    /// What the stage's two fields must hold after this case's run. Read by
    /// the stage, from the same policy as ``expected(_:)``.
    nonisolated static func expectedFields(_ probeCase: Case) -> (plain: String, secure: String) {
        let user = AutoTypeTypeProbe.userName
        switch probeCase {
        case .positive: return secureTypingRelaxed ? (user, AutoTypeTypeProbe.password(.unicode)) : (user, "")
        case .steal, .held: return ("", "")
        case .visible: return (user, "")
        }
    }

    /// The controller, kept for the probe's life.
    private static var controller: MacAutoTypeController?
    /// When the card opened.
    private static var cardOpened: Date?
    /// When the pick was made.
    private static var picked: Date?
    /// When the system took the run's first key.
    private static var firstKey: Date?

    /// Registers the default shortcuts and waits for the press.
    static func run() {
        let vault = AutoTypeProbeVault()
        let controller = MacAutoTypeController(
            vault: vault, presets: AutoTypeDemoPresets(AutoTypeDeviceSettings(preset: .balanced, askEveryTime: [])),
            marks: AutoTypeMarks(store: AutoTypeDemoMarks()), route: .none,
            // Unlocked just now, so Balanced opens the card without asking:
            // the probe cannot answer Touch ID.
            holds: AutoTypeHolds(lastUse: Date())
        )
        self.controller = controller
        var shortcuts: [AutoTypeAction: AutoTypeShortcut] = [:]
        if let typeAll = AutoTypeShortcut.standard(.typeAll) { shortcuts[.typeAll] = typeAll }
        let failures = controller.apply(shortcuts)
        AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE case=\(requestedCase.rawValue) registered="
            + (failures.isEmpty ? "ok" : "failed"))
        guard failures.isEmpty else { return finish("fail reason=registration") }
        controller.onCardOpened = { source, press, openNanoseconds in
            cardOpened = Date()
            AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE pid=\(ProcessInfo.processInfo.processIdentifier) "
                + "press-to-snapshot-us=\(press.snapshotNanoseconds / 1_000) "
                + "snapshot-to-card-us=\(openNanoseconds / 1_000)")
            // Typing a password into an app with no checkable signature is
            // refused before any key; say why instead of judging a run that
            // never reached the typing path.
            if requestedCase == .positive || requestedCase == .visible, !source.target.identity.isVerified {
                source.close()
                return finish("fail reason=unverified-target (sign the build with a Developer ID, question 13)")
            }
            if requestedCase == .steal {
                DistributedNotificationCenter.default().postNotificationName(
                    cardOpenedNotice, object: nil, userInfo: nil, deliverImmediately: true)
            }
            // Pick as a person would, once the card has drawn: the first entry,
            // the whole sequence.
            Task { @MainActor in
                // sleep: a person's pick comes after the card has drawn; real by design.
                try? await Task.sleep(nanoseconds: 300_000_000)
                guard let entry = source.entries.first?.id else { return finish("fail reason=no-entry") }
                picked = Date()
                AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE card-to-pick-ms=\(ms(cardOpened, picked)) "
                    + "refusal=\(source.refusal.map(String.init(describing:)) ?? "none")")
                source.type(entry: entry, field: nil)
            }
        }
        controller.onFirstKey = { firstKey = Date() }
        controller.onRunEnded = { result in judge(result) }
        AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE waiting")
        Task { @MainActor in
            // sleep: the probe's deadline is a real wait by design; the press
            // comes from another process.
            try? await Task.sleep(nanoseconds: deadlineSeconds * 1_000_000_000)
            finish("timeout")
        }
    }

    /// What the run must end with for this case.
    static func expected(_ probeCase: Case) -> AutoTypeRunResult {
        let userAndTab = AutoTypeTypeProbe.userName.unicodeScalars.count + 1
        switch probeCase {
        case .positive:
            return secureTypingRelaxed ? .typed : .stopped(.secureInput(.password), keysPosted: userAndTab)
        case .steal: return .stopped(.focusMoved, keysPosted: 0)
        case .held: return .stopped(.modifiersHeld, keysPosted: 0)
        case .visible: return .stopped(.visibleTextField, keysPosted: userAndTab)
        }
    }

    /// Prints the run's end and the verdict, then quits.
    private static func judge(_ result: AutoTypeRunResult) {
        let summary: String
        switch result {
        case .typed: summary = "typed keys=all"
        case let .stopped(reason, keys): summary = "stopped reason=\(reason) keys=\(keys)"
        }
        AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE run=\(summary) pick-to-first-key-ms=\(ms(picked, firstKey)) "
            + "first-key-to-end-ms=\(ms(firstKey, Date())) pick-to-end-ms=\(ms(picked, Date()))")
        finish(result == expected(requestedCase) ? "pass" : "fail")
    }

    /// Milliseconds from `start` to `end`, or -1 when either is missing.
    private static func ms(_ start: Date?, _ end: Date?) -> Int {
        guard let start, let end else { return -1 }
        return Int(end.timeIntervalSince(start) * 1000)
    }

    /// Prints the last line and quits after the status line has had its time.
    private static func finish(_ result: String) {
        AutoTypeTypeProbe.say("AUTOTYPE_E2E_PROBE result=\(result)")
        Task { @MainActor in
            // sleep: keep the status line up for the screen recording; real by design.
            try? await Task.sleep(nanoseconds: MacAutoTypeStatus.seconds * 1_000_000_000)
            exit(0)
        }
    }
}

/// The probe's stand-in vault: one open, ungated vault with one entry whose
/// user name and password are the key-arrival probe's fixed vectors.
@MainActor
final class AutoTypeProbeVault: AutoTypeVault {
    /// The vault's id.
    nonisolated static let id = AutoTypeVaultID(raw: "probe")

    /// Always open.
    let isOpen = true
    /// The one vault.
    let vaults = [AutoTypeVaultInfo(id: AutoTypeProbeVault.id, gated: false, hasSecondPassword: false)]
    /// The one entry, with no rule, so the card lists it with nothing preselected.
    let entries: [AutoTypeVaultEntry]

    /// The only entry's id.
    private let entry: AutoTypeEntryID

    /// The vault with its one entry, the mock's first stand-in.
    init() {
        let summary = AutoTypeMockSource.standIn(.short)[0]
        entry = summary.id
        entries = [AutoTypeVaultEntry(vault: Self.id, summary: summary, rules: [], sequence: nil, protectedFields: [])]
    }

    /// See ``AutoTypeVault/open()``.
    func open() -> Bool { true }

    /// Writes the fixed vector for `field` into `units`, or answers the length
    /// needed when it does not fit, as the real vault does.
    func read(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID,
              into units: UnsafeMutableBufferPointer<UInt16>) -> Int? {
        guard entry == self.entry else { return nil }
        let value: String
        switch field {
        case .userName: value = AutoTypeTypeProbe.userName
        case .password: value = AutoTypeTypeProbe.password(.unicode)
        default: return nil
        }
        let wanted = Array(value.utf16)
        guard wanted.count <= units.count else { return wanted.count }
        for (index, unit) in wanted.enumerated() { units[index] = unit }
        return wanted.count
    }

    /// Rules are never saved by the probe.
    func save(_ rule: AutoTypeRule, for entry: AutoTypeEntryID) -> Bool { false }

    /// No custom field is protected.
    func isProtected(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID) -> Bool { false }
}
#endif
