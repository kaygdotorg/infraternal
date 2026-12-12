/// The auto-type card: the glass window a press of the auto-type shortcut opens
/// over the window in front (#888, D491).
///
/// The card names the app and, where it can be read, the window's title. It is
/// wider than tall, in two columns: the matching entries on the left, the matched
/// one first, and on the right what the selected entry can type, its default
/// sequence first and each field masked. It types only after the person picks a
/// row. It draws whatever an `AutoTypeCardSource` hands it, and decides order and
/// preselection with `AutoTypeCardPlan` (Core/AutoTypeCardModel.swift), so the
/// rules can be tested without a screen. In this version only the Debug mock feeds
/// it (AutoTypeCardMock.swift); nothing here reads a vault or posts a key.
///
/// Keys: Up and Down move inside a column. Right or Tab goes from an entry to its
/// rows, Left or Shift-Tab back to the entries. Return types the selected entry's
/// default sequence or the selected row. Escape closes. While associating, Return
/// on an entry goes to its rows and Return on a row goes on to the rule; Escape
/// goes back one step.
///
/// What the card never holds: a secret value, a secret's length, a one-time code
/// or seed, or a sequence's literal text. Its state is entry and field ids; every
/// secret is drawn as the same eight dots and read out as "hidden", and nothing
/// reveals it. The live card sits in `AutoTypePanel`, whose `sharingType` is
/// `.none`. Nothing from the card is logged.

import SwiftUI

/// What surrounds the card on screen. A release build has only the window frame;
/// the bare floating card is kept in Debug builds so the mock can still compare
/// the two.
enum AutoTypeCardChrome: String, CaseIterable, Hashable {
    /// A window frame with its window buttons at the top left: the glass is the
    /// window's content, and the frame gives it its edge, corner and shadow.
    case window
    #if DEBUG
    /// A bare floating card that draws its own edge and shadow, with no frame.
    /// Debug builds only, for the mock's comparison.
    case floating
    #endif
}

/// Where the card is: choosing what to type, or one step of associating the window.
enum AutoTypeCardStep: Hashable {
    /// The chooser.
    case choose
    /// Associating: which entry, with the keyboard in the entries column.
    case pickEntry
    /// Associating: what `entry` types here, with the keyboard in its rows.
    case pickField(AutoTypeEntryID)
    /// Associating: the rule for `entry`, typing `field` or the whole entry, ready
    /// to confirm.
    case rule(AutoTypeEntryID, AutoTypeFieldID?)
}

/// Hands the card the metrics its presenter chose for the screen it opens on
/// (AutoTypeCardPlacement). A card drawn without a presenter, such as in a
/// preview, is the ideal size.
private struct AutoTypeCardMetricsKey: EnvironmentKey {
    /// The ideal card.
    static let defaultValue = AutoTypeCardMetrics.ideal
}

/// Where the window's buttons sit, so the header can be built around them.
/// In window coordinates measured from the top left: `leading` is the button's
/// right edge and `centre` its vertical middle.
struct AutoTypeCardTitleBar: Equatable {
    /// The right edge of the last window button.
    var leading: CGFloat
    /// The buttons' vertical middle, from the top.
    var centre: CGFloat
    /// Where the button sits in a titled panel when it could not be measured.
    static let standard = AutoTypeCardTitleBar(leading: 60, centre: 14)
}

/// Hands the card the window buttons' place, measured by the presenter.
private struct AutoTypeCardTitleBarKey: EnvironmentKey {
    /// The standard place.
    static let defaultValue = AutoTypeCardTitleBar.standard
}

/// The card's metrics in the environment.
extension EnvironmentValues {
    /// Where the window's buttons sit over the card.
    var autoTypeCardTitleBar: AutoTypeCardTitleBar {
        get { self[AutoTypeCardTitleBarKey.self] }
        set { self[AutoTypeCardTitleBarKey.self] = newValue }
    }

    /// The card's size and columns for the screen it is on. It is fixed while the
    /// card is open, so moving the selection or switching steps never moves the
    /// header or the columns.
    var autoTypeCardMetrics: AutoTypeCardMetrics {
        get { self[AutoTypeCardMetricsKey.self] }
        set { self[AutoTypeCardMetricsKey.self] = newValue }
    }
}

/// The sizes the auto-type card counts its rows by, in the fonts in effect.
enum AutoTypeCardRows {
    /// The heights of a column heading, an entry row and a stacked field row in
    /// `fonts`: each row's padding and gaps (`heading(_:colour:)`, `ActionRow`,
    /// the stacked `FactRow`) plus the lines of text it holds. With the system
    /// monospaced font this came to 32, 50 and 47 points, the sizes once read
    /// off the mac01 shots; a settings font with taller lines adds to them, so
    /// the card never cuts a row that would have fitted.
    static func heights(_ fonts: AppFonts) -> (heading: CGFloat, entry: CGFloat, field: CGFloat) {
        func line(_ type: TypeRole) -> CGFloat { type.lineHeight(in: fonts) }
        // A heading: 12 above and 4 below its one line.
        let heading = 12 + line(.group) + 4
        // An entry: 8 above and below, the name and its detail 2 apart.
        let entry = 8 + line(.button) + 2 + line(.label) + 8
        // A stacked field: 6 above and below, the label and value 2 apart, 44 at least.
        let field = max(44, 6 + line(.label) + 2 + line(.body) + 6)
        return (heading, entry, field)
    }
}

/// The card over one press.
struct AutoTypeCard<Source: AutoTypeCardSource>: View {
    /// What the card shows, and what it asks to type.
    @ObservedObject var source: Source
    /// The app's icon beside its name, when the caller could read one.
    let icon: Image?
    /// The frame around the card, which decides where its glass ends and whether
    /// the header leaves room for the window's buttons.
    let chrome: AutoTypeCardChrome
    /// The fonts set in the app's settings, read once as the card opens
    /// (`LookFonts.current()`): every word on the card draws in them (#888).
    let fonts: AppFonts

    /// The step the card is on.
    @State private var step: AutoTypeCardStep
    /// The selected row. An entry row puts the keyboard in the entries column, a
    /// field row in the rows column, and the rows column shows the selected
    /// entry's rows. Nil until the person picks one when no row may be
    /// preselected, so the first arrow key selects the first entry.
    @State private var selection: AutoTypeCardRow?
    /// A row saying what just happened, and its words, for a moment.
    @State private var notice: (row: AutoTypeCardRow, words: String)?
    /// Counts notices, so an older one's timer does not clear a newer one.
    @State private var noticeCount = 0
    /// The title pattern of the rule being made.
    @State private var pattern: String
    /// Whether the rule being made is trusted ("Preselect this next time").
    @State private var trusted = false
    /// Whether the keyboard is on the card.
    @FocusState private var focused: Bool
    /// The card's size and columns for this screen.
    @Environment(\.autoTypeCardMetrics) private var metrics
    /// Where the window's buttons sit over the header.
    @Environment(\.autoTypeCardTitleBar) private var titleBar

    /// A card for `source` as a press opens it: the chooser with the plan's
    /// preselection, or association mode for the Associate shortcut.
    init(source: Source, icon: Image? = nil, chrome: AutoTypeCardChrome = .window) {
        let plan = AutoTypeCardPlan.make(
            target: source.target, entries: source.entries, matches: source.matches, action: source.action
        )
        self.init(
            source: source,
            icon: icon,
            chrome: chrome,
            step: source.action == .associate ? .pickEntry : .choose,
            selection: source.action == .associate ? plan.order.first.map(AutoTypeCardRow.entry) : plan.selection
        )
    }

    /// A card for `source` opening on `step` with `selection` selected and
    /// `announce` said on it for a moment. The Debug mock uses it to open each
    /// state directly.
    init(
        source: Source, icon: Image?, chrome: AutoTypeCardChrome = .window, step: AutoTypeCardStep,
        selection: AutoTypeCardRow?, announce: String? = nil
    ) {
        self.source = source
        self.icon = icon
        self.chrome = chrome
        fonts = LookFonts.current()
        _step = State(initialValue: step)
        _selection = State(initialValue: selection)
        _notice = State(initialValue: announce.flatMap { words in selection.map { (row: $0, words: words) } })
        _pattern = State(initialValue: AutoTypeCard.suggestedPattern(source.target.title))
    }

    /// The header, then the content: any reason line and the step's columns,
    /// on one inner card inset evenly from the window's edges.
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .modifier(FrostedCard())
                .padding([.horizontal, .bottom], FrostedCard.inset)
                .padding(.top, FrostedCard.inset)
        }
        .frame(width: metrics.width, height: height, alignment: .topLeading)
        .cardGlass(chrome)
        // Text with no role of its own reads as body text, and every role draws
        // in the settings fonts: the card sits in its own panel, outside the
        // app window's root, so it hands them down itself.
        .typeRole(.body)
        .environment(\.appFonts, fonts)
        // Since macOS 14 a focusable view takes focus on a click anywhere inside
        // it, so while the title pattern is edited the card stops being focusable
        // and the click and the typing reach the text field.
        .focusable(!editsPattern)
        .focusEffectDisabled()
        .focused($focused)
        .onAppear { focused = true }
        .onChange(of: source.gate) { _, gate in opened(gate) }
        .onKeyPress(phases: [.down, .repeat]) { press in handle(press) }
        // Escape inside the rule's text field reaches the card here instead.
        .onExitCommand { back() }
    }

    /// Under the header: any reason line, then Touch ID or the step's columns.
    @ViewBuilder private var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            // The rule step shows the reason under the switch it turns off instead.
            if let reason = source.target.identity.unverifiedReason, !onRuleStep {
                reasonLine(reason).padding(.horizontal, 16)
            }
            if !source.gate.isOpen {
                gateRow
                Spacer(minLength: 0)
            } else {
                switch step {
                case .choose, .pickEntry, .pickField:
                    if !metrics.oneColumn {
                        columns(left: entriesColumn, right: rowsColumn)
                    } else if case .field? = selection {
                        // One column: the selected entry's rows take the entries'
                        // place while the keyboard is in them; Left goes back.
                        rowsColumn.frame(maxHeight: .infinity, alignment: .top)
                    } else {
                        entriesColumn.frame(maxHeight: .infinity, alignment: .top)
                    }
                case let .rule(entry, field):
                    if metrics.oneColumn {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 0) {
                                ruleFacts(entry, field)
                                ruleEditor(entry, field)
                            }
                            .padding(.bottom, 8)
                        }
                    } else {
                        columns(left: ruleFacts(entry, field), right: ruleEditor(entry, field))
                    }
                }
            }
        }
    }

    // MARK: - Parts

    /// Whether the rule step's title field has the keyboard: the card then
    /// leaves the keys to it, and Escape still arrives through onExitCommand.
    private var editsPattern: Bool {
        if case .rule = step, source.target.title != nil, source.gate == .open { return true }
        return false
    }

    /// The plan for the source as it is now.
    private var plan: AutoTypeCardPlan {
        AutoTypeCardPlan.make(
            target: source.target, entries: source.entries, matches: source.matches, action: source.action
        )
    }

    /// The entry with `id`.
    private func summary(_ id: AutoTypeEntryID) -> AutoTypeEntrySummary? {
        source.entries.first { $0.id == id }
    }

    /// Whether the card is on the rule step.
    private var onRuleStep: Bool {
        if case .rule = step { return true }
        return false
    }

    /// Whether the step is one of associating's.
    private var associating: Bool { step != .choose }

    /// The card's height: what its content needs, between a floor and the
    /// height its placement allows, so a short list leaves no empty band at the
    /// bottom and the card stays wider than tall.
    ///
    /// The content is counted, not measured, so the height does not change as the
    /// selection moves: the entries column by its headings and rows, the rows
    /// column by the entry with the most fields. The row sizes come from the
    /// fonts in effect (`AutoTypeCardRows`), plus the card's inset above and below
    /// it; a column taller than its share scrolls as before. The rule
    /// step and the Touch ID step keep the full height.
    private var height: CGFloat {
        let full = metrics.height
        guard source.gate == .open, !onRuleStep else { return full }
        let (heading, entryRow, fieldRow) = AutoTypeCardRows.heights(fonts)
        let bottom: CGFloat = 8
        let current = plan
        let entries = associating
            ? heading + CGFloat(current.order.count) * entryRow
            : current.sections.reduce(0) { $0 + heading + CGFloat($1.entries.count) * entryRow }
        let fields = heading + CGFloat(source.entries.map(\.fields.count).max() ?? 0) * fieldRow
        let header = chrome == .window ? 2 * titleBar.centre : 50
        let reason: CGFloat = source.target.identity.unverifiedReason == nil ? 0 : 28
        // The card's inset above and below it.
        let frame = 2 * FrostedCard.inset
        let content = header + frame + reason + max(entries, fields) + bottom
        return min(full, max(240, content.rounded(.up)))
    }

    /// The app's icon, name and quoted title, then the card's actions.
    ///
    /// In a window frame the header is one row on the window buttons' line: it
    /// starts just after them and is centred on their middle, so the window's own
    /// buttons read as the first thing in the card's header. The title bar stays
    /// the system's (no toolbar, whose glass would take the header actions'
    /// clicks, and no drawn buttons). The Debug floating card has no buttons and
    /// keeps the taller two-line header.
    @ViewBuilder private var header: some View {
        if chrome == .window {
            HStack(spacing: 8) {
                if let icon {
                    icon.resizable().scaledToFit().frame(width: 18, height: 18)
                }
                titleWords(stacked: false)
                Spacer(minLength: 12)
                headerActions
            }
            .frame(height: 2 * titleBar.centre)
            .padding(.leading, titleBar.leading + 12)
            .padding(.trailing, 12)
        } else {
            HStack(spacing: 12) {
                if let icon {
                    icon.resizable().scaledToFit().frame(width: 28, height: 28)
                }
                titleWords(stacked: true)
                Spacer(minLength: 12)
                headerActions
            }
            .padding(.leading, 16)
            .padding(.trailing, 12)
            .padding(.top, 14)
        }
    }

    /// The widest the app's name may be on the one-line header: 38 per cent of
    /// the strip left for the name and title, at least 80 points, but never
    /// more than the whole strip. The name is fixed at its size, so a cap wider
    /// than the strip would push the header actions off a narrow card.
    private var appNameCap: CGFloat {
        // The row's paddings, then the actions: three 28 point buttons with 4
        // points between them, the spacer's 12 point minimum and the row's 8
        // point spacing on both sides of it. The icon, when there is one, is
        // 18 points plus 8 points of spacing.
        var strip = metrics.width - (titleBar.leading + 12) - 12
        strip -= (3 * 28 + 2 * 4) + 12 + 2 * 8
        if icon != nil { strip -= 18 + 8 }
        return min(max(0, strip), max(80, (strip * 0.38).rounded(.down)))
    }

    /// The app's name and the window's quoted title, side by side on one line or
    /// stacked on two, read out as one sentence.
    @ViewBuilder private func titleWords(stacked: Bool) -> some View {
        let target = source.target
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 8))
        layout {
            if stacked {
                Text(target.app).typeRole(.button).foregroundStyle(Ink.text).lineLimit(1)
            } else {
                // On one line the app's name takes at most its share of the strip,
                // cut at its end, so a long name never crowds the title down to
                // its last letter; a short name keeps its own width.
                Text(target.app).typeRole(.button).foregroundStyle(Ink.text).lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: appNameCap, alignment: .leading)
                    .fixedSize(horizontal: true, vertical: false)
            }
            if let title = target.title {
                // Middle truncation keeps both the start of a long title and
                // its end, where apps usually put the site or document name.
                Text("\u{201C}\(title)\u{201D}")
                    .typeRole(.label)
                    .foregroundStyle(Ink.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(target.title.map { "\(target.app), the window says \($0)" } ?? target.app)
    }

    /// The actions at the header's trailing edge: associate this window, open the
    /// selected entry in Secrets, and the Shortcuts settings. Each is an icon with
    /// its name as tooltip and label. None of them types.
    @ViewBuilder private var headerActions: some View {
        HStack(spacing: 4) {
            if source.gate == .open && step == .choose {
                IconButton(
                    symbol: "link", name: "Associate \(source.target.subject) with an entry",
                    identifier: "autotype-associate"
                ) { startAssociating() }
                .keyboardShortcut("l", modifiers: .command)
            }
            if source.gate == .open {
                IconButton(
                    symbol: "arrow.up.forward.app",
                    name: selection == nil ? "Open Secrets" : "Open this entry in Secrets",
                    identifier: "autotype-open-secrets"
                ) { source.openInSecrets(entry: selection?.entry) }
                // No key: Command-O is the app's Open in Browser command.
            }
            IconButton(symbol: "keyboard", name: "Shortcuts", identifier: "autotype-shortcuts") {
                source.openShortcuts()
            }
            .keyboardShortcut(",", modifiers: .command)
        }
    }

    /// The two columns side by side, with a hairline between them.
    private func columns<Left: View, Right: View>(left: Left, right: Right) -> some View {
        HStack(alignment: .top, spacing: 0) {
            left.frame(width: metrics.entries ?? AutoTypeCardMetrics.idealEntries, alignment: .topLeading)
            Rectangle().fill(Ink.line).frame(width: 1).padding(.vertical, 8)
            right.frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .frame(maxHeight: .infinity, alignment: .top)
    }

    /// Careful's step before the list: one row that asks for Touch ID. The list
    /// is not drawn until the source opens the gate.
    @ViewBuilder private var gateRow: some View {
        switch source.gate {
        case .open:
            EmptyView()
        case .touchID:
            ActionRow(
                title: "Unlock with Touch ID",
                detail: "Asked before any entry shows.",
                symbol: "touchid",
                identifier: "autotype-touch-id",
                selected: true,
                accessory: "return",
                singleLine: true
            ) { source.unlock() }
            .padding(.top, 8)
        case .passkey:
            ActionRow(
                title: "Unlock with your passkey",
                detail: "Asked before any entry shows.",
                symbol: "person.badge.key",
                identifier: "autotype-passkey",
                selected: true,
                accessory: "return",
                singleLine: true
            ) { source.unlock() }
            .padding(.top, 8)
        case .secondPassword:
            ActionRow(
                title: "Type this vault's second password in Secrets",
                detail: "Touch ID or your passkey can't stand in for it.",
                symbol: "lock.rectangle",
                identifier: "autotype-second-password",
                selected: true,
                accessory: "return",
                singleLine: true
            ) { source.openInSecrets(entry: nil) }
            .padding(.top, 8)
        case .unavailable:
            reasonLine("This device can't ask for Touch ID or a passkey, so auto-type can't open.")
                .padding(.horizontal, 16)
                .padding(.top, 8)
        }
    }

    /// The left column: each group of entries under its heading, or every entry
    /// while associating. It scrolls, and follows the selection.
    private var entriesColumn: some View {
        let current = plan
        return ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if associating {
                        heading("Associate \(source.target.subject) with")
                        ForEach(current.order, id: \.self) { id in entryRow(id) }
                    } else {
                        ForEach(current.sections, id: \.heading) { section in
                            heading(section.heading, colour: section.warns ? Ink.warning : Ink.secondary)
                            ForEach(section.entries, id: \.self) { id in entryRow(id) }
                        }
                        // A vault behind its second password stays closed while
                        // the others list: say so, with the way in.
                        if source.secondPasswordWaiting {
                            ActionRow(
                                title: "Some entries need a vault's second password",
                                detail: "Open Secrets to type it.",
                                symbol: "lock.rectangle",
                                identifier: "autotype-second-password-waiting",
                                selected: false,
                                accessory: nil,
                                singleLine: true
                            ) { source.openInSecrets(entry: nil) }
                        }
                    }
                }
                .padding(.bottom, 8)
            }
            .onChange(of: selection) { _, row in
                if let id = row?.entry { reader.scrollTo(AutoTypeCardRow.entry(id)) }
            }
        }
    }

    /// One entry in the left column: its icon, name and user name.
    @ViewBuilder private func entryRow(_ id: AutoTypeEntryID) -> some View {
        if let entry = summary(id) {
            let row = AutoTypeCardRow.entry(id)
            // The entry whose rows show on the right stays marked while the
            // keyboard is in them, so the two columns read as one choice.
            let current = selection == row || selection?.entry == id
            ActionRow(
                title: entry.name,
                detail: notice?.row == row ? notice?.words : entry.userName,
                symbol: entry.symbol,
                identifier: "autotype-entry-\(id.raw)",
                selected: current,
                accessory: selection == row ? "return" : nil,
                singleLine: true
            ) { click(row) }
            .id(row)
        }
    }

    /// The right column: what the selected entry can type, or a line saying how
    /// to pick an entry when none is selected.
    @ViewBuilder private var rowsColumn: some View {
        if let id = selection?.entry, let entry = summary(id) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    heading(associating ? "What \(entry.name) types here" : entry.name)
                    ForEach(entry.fields, id: \.id) { field in fieldRow(entry, field) }
                }
                .padding(.bottom, 8)
            }
        } else {
            // Two lines of even length, broken where the sense breaks. On one line
            // the hint is about 374 points in the default fonts and the column
            // holds about 362, so it wraps anyway, and the system's line breaker
            // then left "can type." alone on the second line. It still takes the
            // column's width, so a narrow column wraps each line in place.
            Text("Pick an entry with \u{2191} \u{2193}\nto see what it can type.")
                .typeRole(.label)
                .foregroundStyle(Ink.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
        }
    }

    /// One row of `entry` in the right column: its label, and under it the
    /// value, the mask for a secret, the names a sequence types, or a quiet
    /// "Empty". Every row has the same two lines, so none looks unfinished.
    private func fieldRow(_ entry: AutoTypeEntrySummary, _ field: AutoTypeFieldSummary) -> some View {
        let row = AutoTypeCardRow.field(entry.id, field.id)
        return FactRow(
            label: field.label,
            value: field.shownText,
            selected: selection == row,
            accessory: selection == row ? "return" : nil,
            stacked: true,
            quiet: field.isEmpty
        )
        .contentShape(Rectangle())
        .onTapGesture { click(row) }
        .accessibilityLabel(field.accessibilityLabel)
        .accessibilityIdentifier("autotype-field-\(entry.id.raw)-\(field.id.raw)")
    }

    /// The rule step's left column: the rule as it will be saved.
    private func ruleFacts(_ id: AutoTypeEntryID, _ field: AutoTypeFieldID?) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            heading("The rule")
            FactRow(label: "Entry", value: summary(id)?.name ?? "")
            FactRow(label: "Types", value: field.flatMap { key in summary(id)?.fields.first { $0.id == key }?.label } ?? "Everything")
            FactRow(label: "App", value: source.target.app)
        }
    }

    /// The rule step's right column: the title pattern, editable and checked
    /// against this window as it is typed, the switch that trusts the rule, and
    /// the buttons.
    @ViewBuilder private func ruleEditor(_ id: AutoTypeEntryID, _ field: AutoTypeFieldID?) -> some View {
        let target = source.target
        let offReason = AutoTypeCardPlan.trustOffReason(target)
        let canTrust = offReason == nil
        VStack(alignment: .leading, spacing: 0) {
            if let title = target.title {
                FlowField(
                    label: "Window title", prompt: "* \u{2013} Example", text: $pattern,
                    identifier: "autotype-rule-pattern", submit: { associate(id, field) }
                )
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 8)
                FactRow(label: "This window", value: AutoTypeTitlePattern.matches(pattern, title) ? "Matches" : "Doesn't match")
            }
            VStack(alignment: .leading, spacing: 4) {
                Toggle("Preselect this next time", isOn: canTrust ? $trusted : .constant(false))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .typeRole(.label)
                    .foregroundStyle(canTrust ? Ink.text : Ink.secondary)
                    .disabled(!canTrust)
                    .accessibilityIdentifier("autotype-rule-trust")
                if let offReason {
                    reasonLine(offReason)
                } else if trusted {
                    reasonLine("Any page or program can set a title like this one.")
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            HStack(spacing: 16) {
                // Return comes from the title field's submit, or from handle(_:) when
                // there is no field, so the button takes no default-action key as well.
                Button("Associate") { associate(id, field) }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(!ruleMatches)
                Button("Back") { back() }
                    .buttonStyle(QuietButtonStyle())
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
        }
    }

    /// A warning in one line: why something is off, or what a choice risks.
    private func reasonLine(_ words: String) -> some View {
        Label(words, systemImage: "exclamationmark.triangle")
            .typeRole(.label)
            .foregroundStyle(Ink.warning)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 4)
            .accessibilityIdentifier("autotype-reason")
    }

    /// A group's heading.
    private func heading(_ words: String, colour: Color = Ink.secondary) -> some View {
        Text(words)
            .typeRole(.group)
            .foregroundStyle(colour)
            .lineLimit(1)
            .truncationMode(.middle)
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 4)
            .accessibilityAddTraits(.isHeader)
    }

    // MARK: - Rules

    /// The title pattern an association starts from: the title's last part after
    /// a dash, which is where apps usually put the site, or the whole title.
    static func suggestedPattern(_ title: String?) -> String {
        guard let title else { return "" }
        if let dash = title.range(of: " \u{2013} ", options: .backwards) {
            return "* \u{2013} " + title[dash.upperBound...]
        }
        return title
    }

    /// Whether the rule being made matches this window and has fixed text: a rule
    /// that would not pick the window it was made in, or that is only `*`, is
    /// never saved. With no readable title there is nothing to match, and a rule
    /// for the whole app is never saved, so no rule can be made.
    private var ruleMatches: Bool {
        guard let title = source.target.title else { return false }
        return AutoTypeTitlePattern.matches(pattern, title)
    }

    // MARK: - Keys

    /// The rows Up and Down move through: the entries, or the selected entry's rows.
    private var column: [AutoTypeCardRow] {
        if case let .field(id, _)? = selection {
            return (summary(id)?.fields ?? []).map { AutoTypeCardRow.field(id, $0.id) }
        }
        return source.entries.isEmpty ? [] : plan.order.map(AutoTypeCardRow.entry)
    }

    /// Acts on one key. Nothing animates: keyboard actions land at once.
    private func handle(_ press: KeyPress) -> KeyPress.Result {
        if !source.gate.isOpen {
            switch (press.key, source.gate) {
            case (.return, .touchID), (.return, .passkey): source.unlock()
            case (.return, .secondPassword): source.openInSecrets(entry: nil)
            case (.escape, _): source.close()
            default: return .ignored
            }
            return .handled
        }
        if case .rule = step {
            // The rule step opens only over a window with a title; its text field
            // has the keys, and Escape arrives through onExitCommand.
            return .ignored
        }
        switch press.key {
        case .upArrow: move(-1)
        case .downArrow: move(1)
        case .rightArrow: intoRows()
        case .leftArrow: toEntries()
        case .tab where press.modifiers.contains(.shift): toEntries()
        case .tab: intoRows()
        // Shift-Tab can arrive as the back-tab character instead.
        case KeyEquivalent("\u{19}"): toEntries()
        case .return:
            if let selection { pick(selection) }
        case .escape: back()
        default: return .ignored
        }
        return .handled
    }

    /// Moves the selection by `offset` inside its column, stopping at either end.
    /// With nothing selected, the first key selects the first entry, so no row is
    /// picked for the person.
    private func move(_ offset: Int) {
        let all = column
        guard let current = selection, let index = all.firstIndex(of: current) else {
            selection = all.first
            return
        }
        selection = all[min(max(index + offset, 0), all.count - 1)]
    }

    /// From an entry to its first row, its default sequence.
    private func intoRows() {
        guard case let .entry(id)? = selection, let first = summary(id)?.fields.first else { return }
        selection = .field(id, first.id)
        if step == .pickEntry { step = .pickField(id) }
    }

    /// From a row back to its entry.
    private func toEntries() {
        guard case let .field(id, _)? = selection else { return }
        selection = .entry(id)
        if case .pickField = step { step = .pickEntry }
    }

    /// A click: selects the row, and picks it if it was already selected.
    private func click(_ row: AutoTypeCardRow) {
        focused = true
        if selection == row {
            pick(row)
        } else {
            selection = row
            if case let .field(id, _) = row, step == .pickEntry { step = .pickField(id) }
            if case .entry = row, case .pickField = step { step = .pickEntry }
        }
    }

    /// Return on `row`: types it in the chooser, or goes on a step while
    /// associating.
    private func pick(_ row: AutoTypeCardRow) {
        selection = row
        focused = true
        switch (step, row) {
        case (.choose, _):
            let request = row.typeRequest
            source.type(entry: request.entry, field: request.field)
        case (.pickEntry, .entry), (.pickField, .entry):
            intoRows()
        case let (.pickEntry, .field(id, field)), let (.pickField, .field(id, field)):
            // With no window title there is nothing a rule could match: say so on
            // the row instead of opening a step whose rule would never be saved.
            guard source.target.title != nil else {
                say("This window has no title to match", on: row)
                return
            }
            // The default sequence binds the rule to the whole entry.
            let whole = summary(id)?.fields.first { $0.id == field }?.role == .defaultSequence
            step = .rule(id, whole ? nil : field)
            trusted = false
        default:
            break
        }
    }

    /// After Touch ID: the source may hand over its entries only now, so the
    /// selection is worked out again from the plan, as a press opening an
    /// unlocked card would, and the keyboard comes back to the card.
    private func opened(_ gate: AutoTypeCardGate) {
        guard gate == .open else { return }
        let current = plan
        if source.action == .associate {
            step = .pickEntry
            selection = current.order.first.map(AutoTypeCardRow.entry)
        } else {
            step = .choose
            selection = current.selection
        }
        focused = true
    }

    /// Opens the association steps on the entry the chooser had selected.
    private func startAssociating() {
        step = .pickEntry
        selection = (selection?.entry ?? plan.order.first).map(AutoTypeCardRow.entry)
        pattern = AutoTypeCard.suggestedPattern(source.target.title)
        trusted = false
        focused = true
    }

    /// Saves the rule, and goes back to the chooser with the entry selected and
    /// saying for a moment whether it was saved. "Associated" shows only when the
    /// source saved the rule.
    private func associate(_ id: AutoTypeEntryID, _ field: AutoTypeFieldID?) {
        guard ruleMatches else { return }
        let canTrust = AutoTypeCardPlan.trustOffReason(source.target) == nil
        let saved = source.associate(entry: id, field: field, pattern: pattern, trusted: canTrust && trusted)
        step = .choose
        selection = .entry(id)
        focused = true
        say(saved ? "Associated" : "Nothing was saved for this window", on: .entry(id))
    }

    /// Escape: one step back, and from the chooser, closes the card.
    private func back() {
        switch step {
        case .choose:
            source.close()
        case .pickEntry:
            step = .choose
        case let .pickField(id):
            step = .pickEntry
            selection = .entry(id)
        case let .rule(id, field):
            let first = summary(id)?.fields.first?.id
            step = .pickField(id)
            selection = (field ?? first).map { AutoTypeCardRow.field(id, $0) }
        }
        focused = true
    }

    /// Shows `words` on `row` in place of its detail, for a moment.
    private func say(_ words: String, on row: AutoTypeCardRow) {
        notice = (row: row, words: words)
        noticeCount += 1
        let count = noticeCount
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            if noticeCount == count { notice = nil }
        }
    }
}

/// The card's material.
extension View {
    /// The card's glass for `chrome`. See `CardGlass`.
    func cardGlass(_ chrome: AutoTypeCardChrome) -> some View { modifier(CardGlass(chrome: chrome)) }
}

/// The one card inside the window that holds the card's content, below the
/// header: any reason line, and the entries and details columns with a hairline
/// between them (TASTE "The auto-type panel is a card inside its window").
///
/// It is frosted glass in the theme's colours (owner, 2026-12-12: "inner card
/// with a divider = frosted blur theme tinted"): the system material, then the
/// theme's card colour over it, then a breath of the accent, with the theme's
/// hairline and the grouped rows' 14 point continuous corners, as `RowGroup`
/// draws them. It sits inset 12 points (the 4 point grid) from the window's
/// edges and from the header.
///
/// The card colour is what keeps text behind the window from being read
/// through the card (TASTE "Glass shows colour, never legible text") and what
/// keeps the card's own text at its contrast over any backdrop, so it is the
/// larger part: the window's liquid glass has already blurred what is behind
/// it, the material blurs it again, and only colour and shape come through.
private struct FrostedCard: ViewModifier {
    /// The even space between the window's edges (and the header) and the
    /// card.
    static let inset: CGFloat = 12
    /// The card's corners: the grouped rows' radius.
    private let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
    /// Light or dark, which sets how much card colour covers the material.
    @Environment(\.colorScheme) private var scheme

    /// The content clipped to the card, on its frosted, tinted fill, with its
    /// hairline.
    func body(content: Content) -> some View {
        content
            .clipShape(shape)
            .background {
                ZStack {
                    shape.fill(.regularMaterial)
                    // Light card colour is white, so it needs more cover to hide
                    // a dark page behind; the dark card is near the dark page.
                    shape.fill(Ink.card.opacity(scheme == .light ? 0.72 : 0.62))
                    shape.fill(Ink.accent.opacity(scheme == .light ? 0.05 : 0.08))
                }
            }
            .overlay(shape.strokeBorder(Ink.line))
    }
}

/// The window's material: the system's liquid glass, plain (owner, 2026-12-12:
/// "macos window = liquid glass"). The theme lives on the frosted card inside
/// (`FrostedCard`); the glass shows only as the frame around it and behind the
/// header, so the page behind shows through as colour, never as text (TASTE
/// "Glass shows colour, never legible text").
///
/// In a window frame the glass fills the window, which clips it to its own
/// corners and draws the hairline and shadow, so an icon's soft edge cannot
/// cross it. The Debug-only floating card draws them itself, with the content
/// clipped to its shape. Before macOS 26 there is no liquid glass, and the
/// window takes the regular material.
private struct CardGlass: ViewModifier {
    /// The frame around the card.
    let chrome: AutoTypeCardChrome

    /// The content on the glass for `chrome`.
    func body(content: Content) -> some View {
        #if DEBUG
        if chrome == .floating {
            floating(content)
        } else {
            framed(content)
        }
        #else
        framed(content)
        #endif
    }

    /// The glass inside a window frame. The window clips to its own corner
    /// radius, so the glass is a plain rectangle and adds no second edge inside
    /// the frame's.
    @ViewBuilder
    private func framed(_ content: Content) -> some View {
        if #available(macOS 26.0, *) {
            content.glassEffect(.regular, in: Rectangle())
        } else {
            content.background(.regularMaterial)
        }
    }

    #if DEBUG
    /// The floating card's shape.
    private let shape = RoundedRectangle(cornerRadius: 20, style: .continuous)

    /// The bare floating card: clipped to its shape, on the glass, with the
    /// hairline and soft shadow it draws itself. Debug builds only.
    @ViewBuilder
    private func floating(_ content: Content) -> some View {
        let clipped = content.clipShape(shape)
        if #available(macOS 26.0, *) {
            clipped
                .glassEffect(.regular, in: shape)
                .overlay(shape.strokeBorder(Ink.line))
                .shadow(color: .black.opacity(0.12), radius: 24, y: 8)
        } else {
            clipped
                .background(.regularMaterial, in: shape)
                .overlay(shape.strokeBorder(Ink.line))
                .shadow(color: .black.opacity(0.18), radius: 24, y: 8)
        }
    }
    #endif
}
