/// Search on the iPhone (#726, D487): the round button at the right of the one bar opens
/// it, as the web phone's Search button opens the command palette.
///
/// kayg, 2026-12-10: "and where is the search button on the bottom tab bar?" D487 puts it
/// third in the bar: the round sidebar button, the pill, then Search.
///
/// What it finds is what the app can go to today: its sections, the hosts that can start
/// a terminal, the server's open terminals, the mesh peers and the Settings pages. The web
/// palette also lists docs, canvas windows and actions; those come with the sections that
/// own them. Matching runs in the shared Rust search core (D425) through the client
/// core's `NativeSearchIndex`, so a typo forgives the same way on the phone and the web.
/// The catalogue is a few dozen rows, so each keystroke queries it synchronously; the
/// core's sliced scan is for catalogues far larger than this.
///
/// The field takes focus when the sheet opens, so the keyboard comes up at once, as the
/// web palette does. Choosing a row, or Return for the first one, closes the sheet, then
/// goes there.

import SwiftUI

/// One place Search can go to.
struct SearchItem: Identifiable {
    /// Unique within one catalogue; also the search core's row id.
    let id: UInt32
    /// The row's name.
    let title: String
    /// A second line: what the row is, or where it runs.
    let detail: String?
    /// The row's system symbol.
    let symbol: String
    /// Whether the row can be chosen now. An offline host is listed, dimmed, as the
    /// Console's own New terminal row is, and never opens a terminal that cannot start.
    var enabled = true
    /// The heading the row is listed under.
    let group: SearchGroup
    /// Extra words that find the row, such as "terminal" for a host.
    let keywords: String
    /// Goes there. Runs after the sheet has closed.
    let go: () -> Void

    /// A row of a catalogue; `enabled` is last so most rows can leave it out.
    init(id: UInt32, title: String, detail: String?, symbol: String, group: SearchGroup,
         keywords: String, enabled: Bool = true, go: @escaping () -> Void) {
        self.id = id
        self.title = title
        self.detail = detail
        self.symbol = symbol
        self.group = group
        self.keywords = keywords
        self.enabled = enabled
        self.go = go
    }
}

/// The headings Search lists rows under, in this order.
enum SearchGroup: String, CaseIterable {
    case sections = "Sections"
    case hosts = "Hosts"
    case terminals = "Terminals"
    case peers = "Mesh peers"
    case settings = "Settings"
}

/// The search sheet: a field at the top and the matching rows under their headings.
struct AppSearchSheet: View {
    /// Everything Search can find, as it was when the sheet opened. The shell rebuilds
    /// its catalogue on every change while the sheet is up (a host comes online, a
    /// terminal ends), and the search core knows rows by their position in it; keeping the
    /// first catalogue keeps every id pointing at the row it was indexed with (Neon P2).
    @State private var items: [SearchItem]

    /// Opens on `items`, which the sheet keeps for as long as it is up.
    init(items: [SearchItem]) {
        _items = State(initialValue: items)
    }

    /// Closes the sheet.
    @Environment(\.dismiss) private var dismiss
    /// What the person typed.
    @State private var query = ""
    /// The field's focus, set on open so the keyboard comes up at once.
    @FocusState private var focused: Bool
    /// The rows matching `query`, best first; every row while it is empty.
    @State private var matches: [SearchItem] = []
    /// The shared search core's catalogue of `items`.
    @State private var index = NativeSearchIndex()
    /// Whether the core accepted the catalogue; if not, a plain substring match stands in.
    @State private var indexed = false
    /// The chosen row's action, run once the sheet has gone.
    @State private var chosen: (() -> Void)?
    /// The theme whose colours the field and the close button take.
    @Environment(\.appTheme) private var theme
    /// The account's background, which shows through the field's glass.
    @Environment(\.appPaint) private var paint

    /// The field's glass, solved for what can be behind it (`SolvedGlass`): its tint and
    /// the text colours that reach 4.5:1 on it, or the theme's solid card.
    private var glass: GlassSolver.Solution { SolvedGlass.solution(theme: theme, paint: paint) }

    /// The field and the close button, from the same glass parts as the one bar (D487): a
    /// 52 pt capsule and a 52 pt round button.
    ///
    /// Our own field, not `.searchable`: on iOS 26 the system field adds its own round ×
    /// (its cancel) beside the field while it has focus, hides the navigation bar that
    /// would hold a close button, and ignores SwiftUI's font. Here the × only clears the
    /// text, and closing the sheet is a downward chevron, so the two never look alike.
    private var header: some View {
        GlassEffectContainer(spacing: 10) {
            HStack(spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").foregroundStyle(Color(web: glass.colours["fg2"] ?? theme.fg2))
                        .accessibilityHidden(true)
                    // The prompt fits the field at 375 pt in the app's face (TASTE: text never
                    // ends in an ellipsis). The web palette's longer prompt lists actions,
                    // which the phone does not find yet.
                    // The prompt is the text colour at full strength (Q-GLASS-DARK (ii),
                    // 2026-12-10): the system placeholder grey measured 1.65:1 on the light
                    // glass and 1.97:1 on the dark, and the theme's text at 70% measured
                    // 3.06 to 3.46:1 over Aurora in every dark theme. Typed text takes the
                    // same colour; the glass under both is solved for 4.5:1.
                    TextField("Search", text: $query,
                              prompt: Text(AppSearchSheet.prompt).foregroundStyle(Color(web: glass.colours["fg"] ?? theme.fg)))
                        .foregroundStyle(Color(web: glass.colours["fg"] ?? theme.fg))
                        .focused($focused)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .submitLabel(.go)
                        .onSubmit { if let first = matches.first(where: \.enabled) { choose(first) } }
                        .accessibilityIdentifier("search-field")
                    if !query.isEmpty {
                        Button { query = "" } label: {
                            Image(systemName: "xmark.circle.fill").foregroundStyle(Color(web: glass.colours["fg2"] ?? theme.fg2))
                                .frame(width: 44, height: 44).contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear text")
                    }
                }
                .padding(.leading, 16)
                .padding(.trailing, query.isEmpty ? 16 : 4)
                .frame(height: 52)
                .solvedGlass(glass, tint: theme.glassTint, in: .capsule)
                Button { dismiss() } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 20, weight: .medium))
                        .foregroundStyle(Color(web: glass.colours["fg"] ?? theme.fg))
                        .frame(width: 52, height: 52)
                }
                .solvedGlass(glass, tint: theme.glassTint, in: .circle)
                .accessibilityLabel("Close search")
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 16)
        .padding(.bottom, 4)
    }

    /// The field, then the rows under their headings, or a line saying nothing matched.
    var body: some View {
        List {
            if matches.isEmpty {
                Text("Nothing matches \u{201C}\(query)\u{201D}").secondaryText()
                    .appRow()
            } else if query.isEmpty {
                ForEach(SearchGroup.allCases, id: \.self) { group in
                    let rows = matches.filter { $0.group == group }
                    if !rows.isEmpty {
                        Section(heading: group.rawValue) { ForEach(rows) { row($0) } }
                    }
                }
            } else {
                // Ranked best first, across headings, as the web palette does.
                Section { ForEach(matches) { row($0) } }
            }
        }
        .listStyle(.insetGrouped)
        .appListLook()
        .safeAreaInset(edge: .top, spacing: 0) { header }
        // The app's face for the headings, rows and the empty line; a sheet does not inherit
        // the shell's font.
        .canvasFont()
        .onAppear {
            indexed = (try? index.replace(input: items.map { item in
                NativeSearchRow(id: item.id, text: "\(item.title) \(item.detail ?? "") \(item.keywords)",
                                title: item.title, group: item.group.rawValue, queryOnly: false)
            })) != nil
            match()
            focused = true
        }
        .onChange(of: query) { match() }
        // Runs the chosen row once and forgets it, so a sheet shown again starts clean.
        .onDisappear {
            let go = chosen
            chosen = nil
            go?()
        }
    }

    /// One row: symbol, name and its second line. Choosing it closes the sheet.
    private func row(_ item: SearchItem) -> some View {
        Button { choose(item) } label: {
            // The app's list look: the canvas font, primary text, the accent only on the
            // symbol (the Mesh and Console rows do the same).
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title).canvasFont()
                    if let detail = item.detail {
                        Text(detail).canvasFont(.footnote).secondaryText()
                    }
                }
            } icon: {
                Image(systemName: item.symbol).foregroundStyle(.tint)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(!item.enabled)
        // The shared card material the Mesh and Console rows use.
        .appRow()
        .accessibilityIdentifier("search-\(item.group.rawValue)-\(item.title)")
    }

    /// Closes the sheet, then goes to `item` once it has gone.
    private func choose(_ item: SearchItem) {
        chosen = item.go
        dismiss()
    }

    /// The field's prompt.
    static let prompt = "Hosts and sessions"

    /// Refreshes `matches` for the current query.
    private func match() {
        let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            matches = items
            return
        }
        let byID = Dictionary(items.map { ($0.id, $0) }) { first, _ in first }
        if indexed, let window = try? index.window(text: text, ranked: true, offset: 0, limit: 60) {
            matches = window.ids.compactMap { byID[$0] }
        } else {
            matches = items.filter {
                "\($0.title) \($0.detail ?? "") \($0.keywords)".localizedStandardContains(text)
            }
        }
    }
}

