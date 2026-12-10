/// Search on the iPhone (#726, D487): the round button at the right of the one bar opens
/// it, as the web phone's Search button opens the command palette.
///
/// kayg, 2026-12-10: "and where is the search button on the bottom tab bar?" D487 puts it
/// third in the bar: the round section button, the pill, then Search.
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
/// web palette does. Choosing a row closes the sheet, then goes there.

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
    /// The heading the row is listed under.
    let group: SearchGroup
    /// Extra words that find the row, such as "terminal" for a host.
    let keywords: String
    /// Goes there. Runs after the sheet has closed.
    let go: () -> Void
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
    /// Everything Search can find, built by the shell when the sheet opens.
    let items: [SearchItem]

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

    /// The field, then the rows under their headings, or a line saying nothing matched.
    var body: some View {
        NavigationStack {
            List {
                if matches.isEmpty {
                    Text("Nothing matches \u{201C}\(query)\u{201D}").font(.canvas()).foregroundStyle(.secondary)
                } else if query.isEmpty {
                    ForEach(SearchGroup.allCases, id: \.self) { group in
                        let rows = matches.filter { $0.group == group }
                        if !rows.isEmpty {
                            Section(group.rawValue) { ForEach(rows) { row($0) } }
                        }
                    }
                } else {
                    // Ranked best first, across headings, as the web palette does.
                    Section { ForEach(matches) { row($0) } }
                }
            }
            .listStyle(.insetGrouped)
            .appListLook()
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always),
                        prompt: "Go to a host, a session or an action")
            .searchFocused($focused)
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .navigationTitle("Search")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close", systemImage: "xmark") { dismiss() }
                }
            }
        }
        .onAppear {
            indexed = (try? index.replace(input: items.map { item in
                NativeSearchRow(id: item.id, text: "\(item.title) \(item.detail ?? "") \(item.keywords)",
                                title: item.title, group: item.group.rawValue, queryOnly: false)
            })) != nil
            match()
            focused = true
        }
        .onChange(of: query) { match() }
        .onDisappear { chosen?() }
    }

    /// One row: symbol, name and its second line. Choosing it closes the sheet.
    private func row(_ item: SearchItem) -> some View {
        Button {
            chosen = item.go
            dismiss()
        } label: {
            // The app's list look: the canvas font, primary text, the accent only on the
            // symbol (the Mesh and Console rows do the same).
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title).font(.canvas())
                    if let detail = item.detail {
                        Text(detail).font(.canvas(.footnote)).foregroundStyle(.secondary)
                    }
                }
            } icon: {
                Image(systemName: item.symbol).foregroundStyle(.tint)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("search-\(item.group.rawValue)-\(item.title)")
    }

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
