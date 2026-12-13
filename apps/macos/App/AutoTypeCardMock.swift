/// A Debug-only stage for the auto-type card, fed with stand-in entries (#888).
///
/// The real card (AutoTypeCard.swift) draws whatever an `AutoTypeCardSource` hands
/// it. Until the source that reads the vault exists, this file is its only source:
/// every name, title and field here is made up, nothing reads a vault, a window or
/// a key, and Return only says under the card what would be typed. Release builds
/// do not contain it.
///
/// Launch a Debug build with `-AutoTypeCardMock`. Optional arguments pick the
/// variant it opens in:
///
/// - `-AutoTypeState verified|tie|unverified|careful|expanded|long`: one of the
///   review states at once. `verified` is a trusted rule's entry preselected;
///   `tie` is two such entries, so nothing is preselected; `unverified` is an app
///   with no code-signing identity, so every match is unverified, nothing is
///   preselected and trusting a rule is off with its reason; `careful` is the
///   Touch ID step before the list; `expanded` shows the first entry's rows, as
///   after Tab; `long` has names far wider than the card, to check they truncate.
///   The arguments below, given after it, change one part of the state.
/// - `-AutoTypeScreen card|shortcuts`: the card, or the Shortcuts settings page
///   (AutoTypeShortcutsPage.swift);
/// - `-AutoTypeTitle short|long|unreadable`: how much of the window title is read;
/// - `-AutoTypeMatch associated|tie|title|unreviewed|none`: how the entries matched;
/// - `-AutoTypeIdentity team|apple|unsigned|adhoc|interpreter`: what the app's code
///   signature says;
/// - `-AutoTypeNames short|long`: the length of the app's and the entries' names;
/// - `-AutoTypePreset balanced|careful`;
/// - `-AutoTypeAppearance system|light|dark`;
/// - `-AutoTypeStep choose|expanded|password|entry|field|rule|done`: where the card
///   opens, from the chooser, its rows after Tab and the password shortcut, to each
///   step of associating the window with an entry, and the chooser right after one;
/// - `-AutoTypeChrome window|floating`: the card in a window frame with its close
///   button, or as a bare floating card;
/// - `-AutoTypeInPanel`: keep the panel's live sharing type, `.none`, so a screen
///   capture must come out without the card;
/// - `-AutoTypePanelOnly`: no stage window; the app runs as an accessory and
///   shows only the card's panel at the pointer, over whatever app is in front,
///   and quits once the card closes;
/// - `-AutoTypeFocusProbe`: with `-AutoTypePanelOnly`, print where focus is
///   before the card opens, while it is open, after Escape and (the card opens
///   again) after Return, judge it and quit (`AutoTypeFocusProbe`);
/// - `-AutoTypeCaptureProbe`: keep the live sharing type too, print each panel's
///   window-server sharing state once the card is shown, and quit with 0 when
///   every panel is unshared (`AutoTypeCaptureProbe`).
///
/// The menus under the stage switch the same variants while it runs.
///
/// The card always opens in its real panel, `AutoTypePanel`. Only this mock, with
/// made-up data, lets screen captures show it, so its screenshots can be taken.

#if DEBUG
import SwiftUI

/// The variant a reviewer is looking at.
struct AutoTypeMockOptions: Hashable {
    /// Which mock fills the window.
    enum Screen: String, CaseIterable, Hashable {
        /// The chooser card over a stand-in page.
        case card
        /// The Shortcuts settings page.
        case shortcuts
    }

    /// How much of the target window's title can be read.
    enum Title: String, CaseIterable, Hashable {
        /// A short title that fits.
        case short
        /// A title far too long for the card.
        case long
        /// No readable title: only the app is known.
        case unreadable
    }

    /// How the entries were matched to the window.
    enum Match: String, CaseIterable, Hashable {
        /// A trusted and reviewed rule for this app and title, for the first entry.
        case associated
        /// Two entries with such a rule each: a tie, so nothing is preselected.
        case tie
        /// The title alone looks like the first entry's site: a hint, never proof.
        case title
        /// A rule from an imported or shared vault that nobody reviewed on this device.
        case unreviewed
        /// Nothing matched: every entry is listed alike.
        case unmatched = "none"
    }

    /// What the target app's code signature says.
    enum Identity: String, CaseIterable, Hashable {
        /// A Developer ID or App Store app.
        case team
        /// An app Apple signed as part of the system.
        case apple
        /// No signature at all.
        case unsigned
        /// An ad hoc signature.
        case adhoc
        /// A shared runtime that runs other programs' code.
        case interpreter
    }

    /// How long the names are.
    enum Names: String, CaseIterable, Hashable {
        /// Names that fit.
        case short
        /// Names far wider than the card.
        case long
    }

    /// The device's preset, which decides whether a press asks for Touch ID.
    enum Preset: String, CaseIterable, Hashable {
        /// Opens the card at once while the app is unlocked.
        case balanced
        /// Asks for Touch ID on every press.
        case careful
    }

    /// Which appearance the stage is drawn in.
    enum Look: String, CaseIterable, Hashable {
        /// Follows the device.
        case system
        /// Always light.
        case light
        /// Always dark.
        case dark
    }

    /// Where the card opens.
    enum Step: String, CaseIterable, Hashable {
        /// The chooser.
        case choose
        /// The chooser with the first entry's rows shown, as after Tab.
        case expanded
        /// The chooser as the password shortcut opens it.
        case password
        /// Associating: picking the entry.
        case entry
        /// Associating: picking what the entry types.
        case field
        /// Associating: the rule, ready to confirm.
        case rule
        /// The chooser right after an association, saying so on the entry.
        case done
    }

    /// The review states `-AutoTypeState` names, each a set of the variants above.
    enum State: String, CaseIterable, Hashable {
        /// A trusted rule's entry, preselected.
        case verified
        /// Two trusted rules: nothing preselected.
        case tie
        /// An app with no code-signing identity.
        case unverified
        /// Careful's Touch ID step.
        case careful
        /// The first entry's rows shown.
        case expanded
        /// Names wider than the card.
        case long
    }

    /// Which mock is shown.
    var screen: Screen = .card
    /// How much of the title can be read.
    var title: Title = .short
    /// How the entries matched.
    var match: Match = .associated
    /// What the app's signature says.
    var identity: Identity = .team
    /// How long the names are.
    var names: Names = .short
    /// The preset.
    var preset: Preset = .balanced
    /// The appearance.
    var look: Look = .system
    /// Where the card opens.
    var step: Step = .choose
    /// The frame around the card.
    var chrome: AutoTypeCardChrome = .window

    /// Whether this launch asked for the mock instead of the app.
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeCardMock") }

    /// Whether this launch asked for the card in the real panel too.
    static var inPanel: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeInPanel") }

    /// Whether this launch asked for the card's panel alone, with no stage.
    static var panelOnly: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypePanelOnly") }

    /// Whether this launch asked for the live source over the demo vault
    /// (`-AutoTypeSource live`) instead of the mock source, so std can shoot the
    /// card the real source builds (plan slice S4).
    static var liveSource: Bool {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: "-AutoTypeSource"), index + 1 < arguments.count else { return false }
        return arguments[index + 1] == "live"
    }

    /// The variant named by the launch arguments: a state first, then any single
    /// argument on top of it.
    static func fromLaunch() -> AutoTypeMockOptions {
        var options = AutoTypeMockOptions()
        if let state: State = argument("-AutoTypeState") { options.apply(state) }
        options.screen = argument("-AutoTypeScreen") ?? options.screen
        options.title = argument("-AutoTypeTitle") ?? options.title
        options.match = argument("-AutoTypeMatch") ?? options.match
        options.identity = argument("-AutoTypeIdentity") ?? options.identity
        options.names = argument("-AutoTypeNames") ?? options.names
        options.preset = argument("-AutoTypePreset") ?? options.preset
        options.look = argument("-AutoTypeAppearance") ?? options.look
        options.step = argument("-AutoTypeStep") ?? options.step
        options.chrome = argument("-AutoTypeChrome") ?? options.chrome
        return options
    }

    /// Sets the variants that make up `state`.
    mutating func apply(_ state: State) {
        switch state {
        case .verified: match = .associated
        case .tie: match = .tie
        case .unverified: (match, identity) = (.associated, .unsigned)
        case .careful: preset = .careful
        case .expanded: step = .expanded
        case .long: (names, title) = (.long, .long)
        }
    }

    /// The launch argument that follows `name`, read as one of `Value`'s cases.
    private static func argument<Value: RawRepresentable>(_ name: String) -> Value? where Value.RawValue == String {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: name), index + 1 < arguments.count else { return nil }
        return Value(rawValue: arguments[index + 1])
    }
}

/// The card's source for the mock: stand-in entries and matches, and Return
/// reported in words instead of typed.
@MainActor
final class AutoTypeMockSource: AutoTypeCardSource {
    /// The stand-in window.
    let target: AutoTypeTarget
    /// The stand-in entries.
    let entries: [AutoTypeEntrySummary]
    /// The matches; an association made in the card adds one.
    @Published private(set) var matches: [AutoTypeMatch]
    /// The shortcut the card is opened as.
    let action: AutoTypeCardAction
    /// Whether the card waits for Touch ID; "unlocking" opens it at once.
    @Published private(set) var gate: AutoTypeCardGate
    /// What Return would have typed, in words, shown under the card.
    @Published var said: String?
    /// Closes the card, told how: Escape (the source's `close()`) or a header
    /// action.
    var closeCard: (AutoTypeMockClose) -> Void = { _ in }
    /// Shows the Shortcuts settings page in the stage's place.
    var showShortcuts: () -> Void = {}
    /// Called after a Return typed, once `said` says what; the focus probe
    /// listens to it.
    var typed: () -> Void = {}

    /// A source for `options`.
    init(_ options: AutoTypeMockOptions) {
        let entries = AutoTypeMockSource.standIn(options.names)
        self.entries = entries
        target = AutoTypeTarget(
            app: options.names == .long ? "Example Corporation Internal Tools Workspace Browser Edition" : AutoTypeMockSource.appName,
            title: AutoTypeMockSource.title(options.title),
            identity: AutoTypeMockSource.identity(options.identity)
        )
        let first = entries[0].id, second = entries[1].id
        var initial: [AutoTypeMatch] = switch options.match {
        case .associated: [AutoTypeMatch(entry: first, kind: .trustedRule)]
        case .tie: [AutoTypeMatch(entry: first, kind: .trustedRule), AutoTypeMatch(entry: second, kind: .trustedRule)]
        case .title: [AutoTypeMatch(entry: first, kind: .titleOnly)]
        case .unreviewed: [AutoTypeMatch(entry: first, kind: .unreviewed)]
        case .unmatched: []
        }
        // Right after associating the third entry: its new rule is reviewed but
        // not trusted, so it leads its group unverified.
        if options.step == .done { initial = [AutoTypeMatch(entry: entries[2].id, kind: .rule)] }
        _matches = Published(wrappedValue: initial)
        action = switch options.step {
        case .password: .password
        case .entry, .field, .rule: .associate
        default: .typeAll
        }
        _gate = Published(wrappedValue: options.preset == .careful ? .touchID : .open)
    }

    /// Opens the gate as if Touch ID had passed.
    func unlock() { gate = .open }

    /// Says what would be typed, naming the field and never a value.
    func type(entry: AutoTypeEntryID, field: AutoTypeFieldID?) {
        guard let summary = entries.first(where: { $0.id == entry }) else { return }
        let row = field.flatMap { key in summary.fields.first { $0.id == key } } ?? summary.field(.defaultSequence)
        said = "Would type \(row?.label.lowercased() ?? "the sequence") of \(summary.name)."
        typed()
    }

    /// Adds the rule as a match: trusted when the switch was on, otherwise a
    /// reviewed rule that is still unverified.
    @discardableResult
    func associate(entry: AutoTypeEntryID, field: AutoTypeFieldID?, pattern: String?, trusted: Bool) -> Bool {
        matches = matches.filter { $0.entry != entry }
            + [AutoTypeMatch(entry: entry, kind: trusted ? .trustedRule : .rule, field: field)]
        said = nil
        return true
    }

    /// Closes the card, as the real source does, and says on the stage which
    /// entry would open in Secrets.
    func openInSecrets(entry: AutoTypeEntryID?) {
        let name = entry.flatMap { id in entries.first { $0.id == id }?.name }
        said = name.map { "Would open \($0) in Secrets." } ?? "Would open Secrets."
        closeCard(.headerAction)
    }

    /// Closes the card, as the real source does, and shows the mock's Shortcuts
    /// settings page in the stage's place.
    func openShortcuts() {
        said = "Would open the Shortcuts settings."
        closeCard(.headerAction)
        showShortcuts()
    }

    /// Closes the card. The card calls this on Escape; the panel calls it too,
    /// on a click elsewhere or on its close button, which the panel-only run
    /// tells apart by watching the panel.
    func close() { closeCard(.escape) }

    /// The app's name: the device's default browser's, so the mock names no app in
    /// code, or "Browser".
    static var appName: String {
        URL(string: "https://example.com").flatMap(OtherApps.defaultApp(for:))?.name ?? "Browser"
    }

    /// The app's icon, as `appName`.
    static var appIcon: Image {
        URL(string: "https://example.com").flatMap(OtherApps.defaultApp(for:)).map { Image(nsImage: $0.icon) }
            ?? Image(systemName: "globe")
    }

    /// A made-up window title of the asked length.
    static func title(_ title: AutoTypeMockOptions.Title) -> String? {
        switch title {
        case .short: "Sign in \u{2013} Example"
        case .long: "Sign in to your account \u{2013} Example Corporation internal tools portal, staging environment, region two \u{2013} Example"
        case .unreadable: nil
        }
    }

    /// The identity the mock's signature option stands for.
    static func identity(_ identity: AutoTypeMockOptions.Identity) -> AutoTypeAppIdentity {
        switch identity {
        case .team: .team(teamId: "EXAMPLE123", signingId: "org.example.browser")
        case .apple: .apple(signingId: "org.example.system-app")
        case .unsigned: .none(.unsigned)
        case .adhoc: .none(.adHocSigned)
        case .interpreter: .none(.interpreter)
        }
    }

    /// The stand-in entries. The first is the one matched to the window.
    static func standIn(_ names: AutoTypeMockOptions.Names) -> [AutoTypeEntrySummary] {
        let long = names == .long
        return [
            entry("e1", long ? "Example sign-in for the internal tools portal, staging environment" : "Example sign-in",
                  long ? "kayg.with.a.very.long.address@subdomain.example.com" : "kayg@example.com", "globe", extra: [
                      field("code", "One-time code", .code, .code("Time-based, 6 digits")),
                      field("recovery", "Recovery email", .other, .text("kayg@example.org")),
                      field("pin", "PIN", .other, .hidden, protected: true),
                      field("url", "URL", .other, .text("https://example.com/sign-in")),
                  ]),
            entry("e2", "Example staging", "deploy", "globe"),
            entry("e3", "Example admin", "admin@example.com", "globe", extra: [
                field("code", "One-time code", .code, .code("Time-based, 6 digits")),
            ]),
            entry("e4", "Personal mail", "kayg@example.org", "envelope", extra: [
                field("recovery", "Recovery email", .other, .empty),
            ]),
        ]
    }

    /// An entry with its sequence, user name and password, then `extra`.
    private static func entry(
        _ id: String, _ name: String, _ userName: String, _ symbol: String, extra: [AutoTypeFieldSummary] = []
    ) -> AutoTypeEntrySummary {
        AutoTypeEntrySummary(
            id: AutoTypeEntryID(raw: id), name: name, userName: userName, symbol: symbol,
            fields: [
                field("sequence", "Sequence", .defaultSequence, .sequence(["User name", "Tab", "Password", "Enter"])),
                field("std:username", "User name", .userName, .text(userName)),
                field("std:password", "Password", .password, .hidden),
            ] + extra
        )
    }

    /// One row of an entry.
    private static func field(
        _ id: String, _ label: String, _ role: AutoTypeFieldRole, _ shown: AutoTypeFieldShown, protected: Bool = false
    ) -> AutoTypeFieldSummary {
        AutoTypeFieldSummary(id: AutoTypeFieldID(raw: id), label: label, role: role, shown: shown, protected: protected)
    }
}

/// The demo vault behind `-AutoTypeSource live`: the mock's stand-in entries in
/// an open vault, with title rules for the mock's app as the match variant
/// asks. It has no values, and the live source's picks are never typed here: no
/// run is started. Rules made on the card are kept in memory.
///
/// The variants follow the mock's: `associated` is one trusted rule, `tie` two,
/// `unreviewed` one rule in a shared vault with no mark, `none` no rule. The
/// live source has no title-only hint yet (plan slice S9), so `title` shows no
/// match here, unlike the mock.
@MainActor
final class AutoTypeDemoVault: AutoTypeVault {
    /// The demo vault's id.
    static let id = AutoTypeVaultID(raw: "demo")
    /// The mock app's identity key, as a rule names it.
    static let appKey = "team:EXAMPLE123:org.example.browser"

    /// Whether the vault is open.
    var isOpen: Bool
    /// The one demo vault, shared only for the `unreviewed` variant, with no
    /// second password.
    let vaults: [AutoTypeVaultInfo]
    /// The stand-in entries.
    private var stored: [AutoTypeVaultEntry]

    /// The demo's title rule.
    static let rule = AutoTypeRule(app: appKey, patternKind: .windowTitle, pattern: "* \u{2013} Example",
                                   fieldKey: "", assocHash: "", source: .rulesV1)

    /// A demo vault with `names` and the rules `match` asks for, open or not.
    init(names: AutoTypeMockOptions.Names, match: AutoTypeMockOptions.Match, open: Bool) {
        isOpen = open
        vaults = [AutoTypeVaultInfo(id: Self.id, gated: match == .unreviewed, hasSecondPassword: false)]
        let ruled = match == .tie ? 2 : (match == .associated || match == .unreviewed ? 1 : 0)
        stored = AutoTypeMockSource.standIn(names).enumerated().map { index, summary in
            AutoTypeVaultEntry(vault: Self.id, summary: summary, rules: index < ruled ? [Self.rule] : [],
                               sequence: nil, protectedFields: [])
        }
    }

    /// See ``AutoTypeVault/entries``.
    var entries: [AutoTypeVaultEntry] { isOpen ? stored : [] }

    /// See ``AutoTypeVault/open()``.
    func open() -> Bool {
        isOpen = true
        return true
    }

    /// The demo has no values to read; a pick types nothing in the mock.
    func read(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID,
              into units: UnsafeMutableBufferPointer<UInt16>) -> Int? { nil }

    /// Keeps a rule made on the card in memory, for this run of the mock.
    func save(_ rule: AutoTypeRule, for entry: AutoTypeEntryID) -> Bool {
        guard let index = stored.firstIndex(where: { $0.summary.id == entry }) else { return false }
        let old = stored[index]
        stored[index] = AutoTypeVaultEntry(vault: old.vault, summary: old.summary, rules: old.rules + [rule],
                                           sequence: old.sequence, protectedFields: old.protectedFields)
        return true
    }

    /// The demo has no values, so none is protected; it would type nothing anyway.
    func isProtected(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID) -> Bool { false }

    /// The live source for the mock's variant: its window, preset and identity,
    /// with the variant's rules reviewed and trusted, except `unreviewed`, which
    /// has no mark at all.
    static func source(for options: AutoTypeMockOptions) -> LiveAutoTypeSource {
        let marks = AutoTypeMarks(store: AutoTypeDemoMarks())
        let vault = AutoTypeDemoVault(names: options.names, match: options.match, open: true)
        if options.match != .unreviewed {
            for entry in vault.stored where !entry.rules.isEmpty {
                marks.associated(rule, vault: id, entry: entry.summary.id, trusted: true)
            }
        }
        let press = AutoTypePressTarget(
            app: AutoTypeMockSource.appName, pid: 0, identity: AutoTypeMockSource.identity(options.identity),
            title: AutoTypeMockSource.title(options.title)
        )
        let preset: AutoTypePreset = options.preset == .careful ? .careful : .balanced
        return LiveAutoTypeSource(
            press: press, action: .typeAll, vault: vault,
            presets: AutoTypeDemoPresets(AutoTypeDeviceSettings(preset: preset, askEveryTime: [])),
            marks: marks, route: .touchID, holds: AutoTypeHolds(lastUse: Date())
        )
    }
}

/// The demo's marks, kept in memory as canonical messages.
@MainActor
final class AutoTypeDemoMarks: AutoTypeMarkStore {
    /// The marks.
    private var marks: Set<AutoTypeMarkMessage> = []
    /// See ``AutoTypeMarkStore/contains(_:)``.
    func contains(_ mark: AutoTypeMarkMessage) -> Bool { marks.contains(mark) }
    /// See ``AutoTypeMarkStore/insert(_:)``.
    func insert(_ mark: AutoTypeMarkMessage) { marks.insert(mark) }
    /// See ``AutoTypeMarkStore/remove(_:)``.
    func remove(_ mark: AutoTypeMarkMessage) { marks.remove(mark) }
}

/// The demo's preset record: fixed.
@MainActor
final class AutoTypeDemoPresets: AutoTypePresetStore {
    /// The record.
    private let settings: AutoTypeDeviceSettings
    /// A store holding `settings`.
    init(_ settings: AutoTypeDeviceSettings) { self.settings = settings }
    /// See ``AutoTypePresetStore/read()``.
    func read() -> AutoTypePresetRead { .found(settings) }
}

/// The mock's window: a stand-in sign-in page with the card in its real panel
/// over it, or the Shortcuts page, with the variant menus under it.
///
/// The card opens in `AutoTypePanel`, so the screenshots show the real frame and
/// its buttons. The panel lets captures show it here, which only this mock, with
/// made-up data, may do; with `-AutoTypeInPanel` it keeps the live setting, so a
/// capture must come out without the card. A click outside the card closes it as
/// in use; changing a variant, or "Open the card", opens a new one, as a new press
/// would.
struct AutoTypeCardMockStage: View {
    /// The variant shown.
    @State private var options = AutoTypeMockOptions.fromLaunch()
    /// Opens the card in its panel.
    @State private var presenter = AutoTypeCardPresenter()
    /// The open card's source, so the stage can say what Return would type.
    @State private var source: AutoTypeMockSource?
    /// The open live source, under `-AutoTypeSource live`.
    @State private var live: LiveAutoTypeSource?
    /// The menus bar's height once laid out, or 0 before.
    @State private var menusHeight: CGFloat = 0

    /// The screen asked for, and the menus.
    var body: some View {
        Group {
            switch options.screen {
            case .card: cardStage
            case .shortcuts: AutoTypeShortcutsMock()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Ink.background)
        .safeAreaInset(edge: .bottom) { controls }
        .preferredColorScheme(scheme)
        // On appear and on every variant change, open the card. The presenter
        // waits for this window to be on screen before placing the card over it.
        .task(id: options) { open() }
    }

    /// The page the card floats over, what Return would type, and the button
    /// that opens the card again.
    private var cardStage: some View {
        ScrollView {
            VStack(spacing: 16) {
                // At the top, so what a header action did shows once the card
                // closes, without scrolling.
                if let source { SaidLine(source: source) }
                StandInPage()
                Button("Open the card") { open() }
                    .buttonStyle(QuietButtonStyle())
                    .keyboardShortcut(.space, modifiers: [])
            }
            .padding(32)
            .frame(maxWidth: .infinity)
        }
    }

    /// Opens a new card for the current variant, or closes it on the Shortcuts page.
    private func open() {
        presenter.dismiss()
        guard options.screen == .card else {
            source = nil
            return
        }
        if AutoTypeMockOptions.liveSource {
            let next = AutoTypeDemoVault.source(for: options)
            next.onClose = { [presenter] in presenter.dismiss() }
            live = next
            presenter.show(
                AutoTypeCard(source: next, icon: AutoTypeMockSource.appIcon, chrome: options.chrome), source: next,
                chrome: options.chrome, capturable: !AutoTypeMockOptions.inPanel && !AutoTypeCaptureProbe.requested,
                overMainWindow: true, dark: dark, keepClearBelow: menusHeight > 0 ? menusHeight : 120
            )
            return
        }
        let next = AutoTypeMockSource(options)
        next.closeCard = { [presenter] _ in presenter.dismiss() }
        let screen = $options.screen
        next.showShortcuts = { screen.wrappedValue = .shortcuts }
        source = next
        presenter.show(
            MockCards.card(for: options, source: next), source: next, chrome: options.chrome,
            capturable: !AutoTypeMockOptions.inPanel && !AutoTypeCaptureProbe.requested,
            overMainWindow: true, dark: dark,
            // The menus wrap to three rows of about 110 points at the default
            // width; until the bar is measured, keep that clear.
            keepClearBelow: menusHeight > 0 ? menusHeight : 120
        )
    }

    /// Whether the menu asked for dark, light, or nil to follow the device.
    private var dark: Bool? {
        switch options.look {
        case .system: nil
        case .light: false
        case .dark: true
        }
    }

    /// The variant menus, in a bar of their own under the stage. They never take
    /// the keyboard from the card.
    ///
    /// The bar is solid, with the card colour and a hairline, so the menus read in
    /// both appearances and nothing of the stage shows through them. The menus
    /// wrap onto as many lines as the window's width needs, so none is cut off at
    /// an edge, and the stage above ends where the bar starts, so the bar never
    /// covers the card or the last row of the Shortcuts page.
    private var controls: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 16, alignment: .leading)], alignment: .leading, spacing: 8) {
            menu("Screen", $options.screen, AutoTypeMockOptions.Screen.allCases)
            menu("Title", $options.title, AutoTypeMockOptions.Title.allCases)
            menu("Match", $options.match, AutoTypeMockOptions.Match.allCases)
            menu("Identity", $options.identity, AutoTypeMockOptions.Identity.allCases)
            menu("Names", $options.names, AutoTypeMockOptions.Names.allCases)
            menu("Preset", $options.preset, AutoTypeMockOptions.Preset.allCases)
            menu("Step", $options.step, AutoTypeMockOptions.Step.allCases)
            menu("Look", $options.look, AutoTypeMockOptions.Look.allCases)
            menu("Frame", $options.chrome, AutoTypeCardChrome.allCases)
        }
        .typeRole(.label)
        .foregroundStyle(Ink.text)
        .focusable(false)
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(Ink.card)
        .overlay(alignment: .top) { Rectangle().fill(Ink.line).frame(height: 1) }
        // The bar's height, which the card must stay above.
        .background {
            GeometryReader { bar in
                Color.clear
                    .onAppear { menusHeight = bar.size.height }
                    .onChange(of: bar.size.height) { _, height in menusHeight = height }
            }
        }
    }

    /// One menu over the cases of a variant, named by their launch-argument words.
    private func menu<Value: RawRepresentable & Hashable>(
        _ name: String, _ value: Binding<Value>, _ cases: [Value]
    ) -> some View where Value.RawValue == String {
        Picker(name, selection: value) {
            ForEach(cases, id: \.self) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.menu)
        .fixedSize()
    }

    /// The colour scheme the menu asked for; nil follows the device.
    private var scheme: ColorScheme? {
        switch options.look {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

/// What the card would have done, under the stand-in page.
private struct SaidLine: View {
    /// The open card's source.
    @ObservedObject var source: AutoTypeMockSource

    /// The last thing Return or a header action would have done, if any.
    var body: some View {
        Text(source.said ?? " ").typeRole(.label).foregroundStyle(Ink.secondary)
    }
}

/// How the mock's card closed, as the panel-only run's focus probe prints it.
enum AutoTypeMockClose: String {
    /// Escape, through the source's `close()`.
    case escape
    /// Return typed the selected row.
    case enter
    /// One of the header actions, which close the card before they act.
    case headerAction = "header-action"
    /// The panel's close button.
    case closeButton = "close-button"
    /// A click elsewhere took the key window from the panel.
    case outsideClick = "outside-click"
}

/// The mock with no stage, `-AutoTypePanelOnly`: the card's panel alone over the
/// app in front, as a real press shows it, and the focus probe's driver.
///
/// It opens the card at the pointer once launching finishes. Without the probe
/// it quits when the card closes. With `-AutoTypeFocusProbe` it records focus
/// before and while the card is open, then after the first close, which must
/// be Escape; it opens the card again, and the second close must be Return.
/// Every close is printed with its cause. A close any other way, such as a
/// click elsewhere, which would also leave the card, fails the probe at once:
/// the probe is about the keys, so only the two key presses may pass.
@MainActor
final class AutoTypePanelOnlyRun {
    /// The one run, kept alive while the app runs.
    private static var current: AutoTypePanelOnlyRun?

    /// The variant to show.
    private let options = AutoTypeMockOptions.fromLaunch()
    /// Opens the card in its panel.
    private let presenter = AutoTypeCardPresenter()
    /// The focus probe's judgement so far, from the snapshot before the card
    /// first opened. Nil without the probe.
    private var judged: AutoTypeFocusRun?
    /// Whether the first close has been seen, so the next must be Return's.
    private var escaped = false
    /// How the panel itself is closing the card, set just before it asks the
    /// source to. The panel's click elsewhere and close button reach the source
    /// as the same `close()` as Escape; this tells them apart.
    private var panelClose: AutoTypeMockClose?

    /// Starts the run.
    ///
    /// The first card opens one main-queue turn after launching finishes, and
    /// focus before it is taken then, not during launch, so whatever launching
    /// itself does to focus is over and shows on its own `launched` line.
    static func start() {
        let run = AutoTypePanelOnlyRun()
        current = run
        if AutoTypeFocusProbe.requested { AutoTypeFocusProbe.report("launched", AutoTypeFocusProbe.snapshot()) }
        DispatchQueue.main.async { run.open() }
    }

    /// Opens a card for the variant, and records focus once it is up.
    private func open() {
        if AutoTypeFocusProbe.requested, judged == nil {
            let before = AutoTypeFocusProbe.snapshot()
            AutoTypeFocusProbe.report("before", before)
            judged = AutoTypeFocusRun(before: before, me: AutoTypeFocusProbe.me)
        }
        let source = AutoTypeMockSource(options)
        source.closeCard = { [weak self] cause in self?.closed(by: cause) }
        source.typed = { [weak self] in self?.closed(by: .enter) }
        presenter.show(
            MockCards.card(for: options, source: source), source: source, chrome: options.chrome,
            capturable: !AutoTypeMockOptions.inPanel && !AutoTypeCaptureProbe.requested && !AutoTypeFocusProbe.requested,
            overMainWindow: false, dark: nil
        )
        watchPanel(source)
        guard judged != nil else { return }
        // Focus straight after the panel was ordered front and made key, in
        // the same turn: activation seen here came from showing the panel.
        let shown = AutoTypeFocusProbe.snapshot()
        AutoTypeFocusProbe.report(escaped ? "shown-again" : "shown", shown)
        judge { $0.open(shown) }
        // The window server makes the panel key once this turn has ended.
        DispatchQueue.main.async { [self] in
            let open = AutoTypeFocusProbe.snapshot()
            AutoTypeFocusProbe.report(escaped ? "open-again" : "open", open)
            judge { $0.open(open) }
        }
    }

    /// Judges one stage, after counting any activation of this app since
    /// launch: the probe watches for it from before launching finishes, and a
    /// single one fails the run.
    private func judge(_ stage: (inout AutoTypeFocusRun) -> Void) {
        guard var run = judged else { return }
        if AutoTypeFocusProbe.activations > 0 { run.activated() }
        stage(&run)
        judged = run
    }

    /// Notes, just before the panel closes the card, that it was the panel:
    /// a click elsewhere (only while the card is not waiting for Touch ID,
    /// whose prompt takes the key window without closing it, as the presenter
    /// rules) or the close button. The presenter opens the panel at once when
    /// it is not over a window, so it is there to watch.
    private func watchPanel(_ source: AutoTypeMockSource) {
        guard let panel = presenter.panel else { return }
        let resigned = panel.resigned, closeRequested = panel.closeRequested
        panel.resigned = { [weak self, weak source] in
            if source?.gate == .open { self?.panelClose = .outsideClick }
            resigned()
        }
        panel.closeRequested = { [weak self] in
            self?.panelClose = .closeButton
            closeRequested()
        }
    }

    /// The card closed, told how: record focus with the cause, then open again
    /// or finish. The first close must be Escape and the second Return; any
    /// other cause fails.
    private func closed(by told: AutoTypeMockClose) {
        let cause = panelClose ?? told
        panelClose = nil
        presenter.dismiss()
        guard judged != nil else {
            exit(0)
        }
        let expected: AutoTypeMockClose = escaped ? .enter : .escape
        DispatchQueue.main.async { [self] in
            let after = AutoTypeFocusProbe.snapshot()
            AutoTypeFocusProbe.report(escaped ? "after-enter" : "after-escape", after, cause: cause.rawValue)
            judge { $0.closed(after, expectedCause: cause == expected) }
            if escaped || cause != expected { AutoTypeFocusProbe.finish(passed: judged?.passed ?? false) }
            escaped = true
            open()
        }
    }
}

/// The Debug launches that run with no window of their own: the key-arrival
/// probe's typist, the shortcut probe, the status shot and the end-to-end
/// probe's controller. Each one shows the
/// placeholder below, which closes the app's only window, and ends itself with
/// `exit` when it is done.
///
/// The app's one scene is a SwiftUI `Window`, and an app whose only scene is a
/// `Window` quits when that window closes. So without a hold, these launches
/// quit the moment the placeholder closes its window, before their panel shows
/// or their timer runs out (mac01, 2026-12-12: the status shot exited at 0 s
/// with no panel in any frame). MacAppDelegate keeps them alive while this is
/// true. The card mock's panel-only mode is left out on purpose: it already
/// survives launch, and its focus probe relies on the app asking to quit when
/// the card closes. Release builds have none of this.
@MainActor
enum AutoTypeWindowless {
    /// True when this launch is one of the windowless runs above.
    static var requested: Bool {
        guard AutoTypeTypeProbe.role != .stage else { return false }
        return AutoTypeTypeProbe.role == .typist || AutoTypeHotKeyProbe.role != nil
            || AutoTypeStatusShot.requested != nil || AutoTypeEndToEndProbe.requested
    }
}

/// Stands in for the stage window in panel-only mode: it closes its own window
/// as soon as SwiftUI shows it, so the only window is the card's panel.
struct AutoTypePanelOnlyPlaceholder: View {
    /// Closes a window SwiftUI opened.
    @Environment(\.dismissWindow) private var dismissWindow

    /// Nothing, and the window gone.
    var body: some View {
        Color.clear.onAppear { dismissWindow(id: "main") }
    }
}

/// The card for each variant's step.
@MainActor
private enum MockCards {
    /// A card for `source`, opened where `options.step` says.
    static func card(for options: AutoTypeMockOptions, source: AutoTypeMockSource) -> AutoTypeCard<AutoTypeMockSource> {
        let entries = source.entries
        let plan = AutoTypeCardPlan.make(
            target: source.target, entries: entries, matches: source.matches, action: source.action
        )
        let icon = AutoTypeMockSource.appIcon
        let chrome = options.chrome
        let third = entries[2].id
        let thirdFirst = entries[2].fields.first.map { AutoTypeCardRow.field(third, $0.id) }
        switch options.step {
        case .choose, .password:
            return AutoTypeCard(source: source, icon: icon, chrome: chrome)
        case .expanded:
            // The keyboard in the first entry's rows, on its default sequence, as
            // after Tab; with nothing preselected, nothing is selected there either.
            let first = plan.order.first
            let row = first.flatMap { id in entries.first { $0.id == id }?.fields.first.map { AutoTypeCardRow.field(id, $0.id) } }
            return AutoTypeCard(source: source, icon: icon, chrome: chrome, step: .choose, selection: plan.selection == nil ? nil : row)
        case .entry:
            return AutoTypeCard(source: source, icon: icon, chrome: chrome, step: .pickEntry, selection: .entry(third))
        case .field:
            return AutoTypeCard(source: source, icon: icon, chrome: chrome, step: .pickField(third), selection: thirdFirst)
        case .rule:
            return AutoTypeCard(source: source, icon: icon, chrome: chrome, step: .rule(third, nil), selection: .entry(third))
        case .done:
            return AutoTypeCard(
                source: source, icon: icon, chrome: chrome, step: .choose, selection: .entry(third), announce: "Associated"
            )
        }
    }
}

/// A made-up sign-in page for the card to float over, so its glass has colour and
/// words behind it.
private struct StandInPage: View {
    /// A coloured band, a title and two empty fields on a card.
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            LinearGradient(colors: [Ink.accent, Ink.good], startPoint: .leading, endPoint: .trailing)
                .frame(height: 96)
            VStack(alignment: .leading, spacing: 12) {
                Text("Sign in").typeRole(.title).foregroundStyle(Ink.text)
                field("Email")
                field("Password")
            }
            .padding(.horizontal, 32)
            Spacer(minLength: 0)
        }
        .frame(width: 600, height: 480)
        .background(Ink.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(Ink.line))
        .accessibilityHidden(true)
    }

    /// An empty field under its label, drawn the way `FlowField` draws one.
    private func field(_ label: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).typeRole(.label).foregroundStyle(Ink.secondary)
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Ink.line)
                .frame(height: 36)
        }
    }
}
#endif
