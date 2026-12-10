/// The iPhone Console (#726, D452): sign in with a passkey, see the server's open
/// terminals and the hosts that can start one, and open a terminal full screen.
///
/// Laid out like the web phone Console, built only from system parts (kayg, I1: "use
/// native system swiftui elements for all"): an inset grouped `List` with the system's row
/// metrics, system section headers, and the system toolbar menu. The account's look comes
/// from `AppLook`. The Mac keeps the shared `NativeConsole`; both drive one
/// `NativeConsoleModel`, so the wire and session rules stay in one place.
///
/// What the list can show is what the terminal core reports: the server's census of its
/// own open sessions (ids only) and the hosts that can run a shell. A terminal opened on
/// another host is not in the census, so the app remembers which host it opened it on for
/// as long as the app runs.

import SwiftUI

/// Where the Console's navigation stack can go.
enum ConsoleRoute: Hashable {
    /// A terminal, full screen: the session to show, or nil for the one being opened.
    case terminal(String?)
}

/// The app-run memory of which host each terminal was opened on, for the second title
/// line and the bar's pill. The server's census carries ids only.
@MainActor
final class ConsolePlaces: ObservableObject {
    /// Host name by session id, for terminals opened from this app.
    @Published private(set) var hostBySession: [String: String] = [:]
    /// The host an open request is waiting on, applied to the next selected session.
    private var pendingHost: String?

    /// Notes that the next selected session was opened on `host`.
    func opening(on host: String) { pendingHost = host }

    /// Records the selected session against the host it was opened on, if one is waiting.
    func selected(_ id: String) {
        guard let host = pendingHost else { return }
        hostBySession[id] = host
        pendingHost = nil
    }

    /// The host `id` runs on: the remembered one, else the server (the census lists only
    /// the server's own sessions).
    func host(of id: String, server: String) -> String { hostBySession[id] ?? server }
}

/// A short, stable name for a session the census lists by id only.
func consoleSessionName(_ id: String) -> String { "Terminal \(id.prefix(8))" }

/// The server's host name, for headings: `test.ssh.kayg.org` rather than the full URL.
func consoleServerName(_ origin: String) -> String {
    URLComponents(string: origin)?.host ?? origin
}

/// The Console page: signed out, a server address and the passkey button; signed in, the
/// server's terminals and the hosts, with the terminal one tap away.
struct PhoneConsole: View {
    /// The shared session and terminal state.
    @ObservedObject var model: NativeConsoleModel
    /// Which host each terminal from this app was opened on.
    @ObservedObject var places: ConsolePlaces
    /// The navigation stack, so the bar can open and leave the terminal.
    @Binding var path: [ConsoleRoute]
    /// The terminal's key row and keyboard.
    let keys: TerminalKeys

    /// The Console's navigation stack: sign-in or the terminal list, then a terminal.
    var body: some View {
        NavigationStack(path: $path) {
            Group {
                if model.hasCredential { signedIn } else { signedOut }
            }
            .listStyle(.insetGrouped)
            .appListLook()
            .canvasTitle("Console")
            .navigationDestination(for: ConsoleRoute.self) { route in
                switch route {
                case .terminal(let id): PhoneTerminal(model: model, places: places, keys: keys, wanted: id)
                }
            }
        }
        .onChange(of: model.selected) { _, id in
            guard let id else { return }
            places.selected(id)
        }
    }

    /// The server address and the passkey button, with any reason sign-in waits.
    private var signedOut: some View {
        List {
            Section {
                TextField("HTTPS server address", text: $model.origin)
                    .textContentType(.URL)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    // A UIKit text field sizes Maple Mono to its full line height, which made
                    // this row 54.3 pt against Settings.app's 52. Measured on the iOS 27
                    // simulator (snapshot rects, rows snap to the 1/3 pt grid): 0.8 pt off each
                    // side gives 53.0, 1.0 gives 52.3, 1.2 gives 52.0, the system's row.
                    .padding(.vertical, -1.2)
                    .appRow()
            } header: {
                Text("Server")
            } footer: {
                Text(model.signInBlockedReason ?? signInWords)
            }
            Section {
                Button {
                    Task { await model.signIn() }
                } label: {
                    Label("Sign in with passkey", systemImage: "person.badge.key")
                        // The glyph would take the accent it sits on; the title is already white.
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .controlSize(.large)
                .disabled(model.busy || model.origin.isEmpty || model.blocksSignIn)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            } footer: {
                statusFooter
            }
        }
    }

    /// Why the passkey is asked for. A joined iPhone asks again because approving the device
    /// and signing in are separate steps for now; kayg chose one tap when the approval
    /// happens on this phone (#726, 2026-12-09), and until that lands the screen says so.
    private var signInWords: String {
        model.enrollment.hostId != nil
            ? "This iPhone is approved. Sign in once more to open terminals."
            : "Sign in to open terminals on your hosts."
    }

    /// One section for the server's own terminals and one for each host that can run one.
    private var signedIn: some View {
        let server = consoleServerName(model.origin)
        let terminalHosts = model.hosts.filter { !$0.device }
        return List {
            Section {
                newTerminal(on: nil, named: server, online: model.connected)
                ForEach(model.sessions, id: \.self) { id in
                    sessionRow(id)
                }
            } header: {
                Text(server)
            } footer: {
                statusFooter
            }
            ForEach(terminalHosts, id: \.id) { host in
                Section(host.name) {
                    newTerminal(on: host.id, named: host.name, online: model.connected && host.online)
                    if let id = model.selected, !model.sessions.contains(id),
                       places.host(of: id, server: server) == host.name {
                        sessionRow(id)
                    }
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu("More", systemImage: "ellipsis") {
                    if let name = model.identity?.displayName {
                        Text(name)
                    }
                    Button("Sign out", systemImage: "rectangle.portrait.and.arrow.right", role: .destructive) {
                        Task { await model.signOut() }
                    }
                    .disabled(model.busy)
                }
                // A plain system toolbar button: the app's accent would fill its glass.
                .tint(nil)
            }
        }
    }

    /// Starts a terminal on `host` (nil: the server) and opens it once the server agrees.
    private func newTerminal(on host: String?, named name: String, online: Bool) -> some View {
        Button {
            places.opening(on: name)
            model.open(host: host)
            path = [.terminal(nil)]
        } label: {
            LabeledContent {
                if !online { Text("Offline") }
            } label: {
                Label("New terminal", systemImage: "plus")
            }
        }
        .disabled(!online)
        .appRow()
    }

    /// One open terminal, as a system navigation row. The shown one says so.
    private func sessionRow(_ id: String) -> some View {
        NavigationLink(value: ConsoleRoute.terminal(id)) {
            LabeledContent {
                if model.selected == id { Text("Open") }
            } label: {
                Label(consoleSessionName(id), systemImage: "terminal")
            }
        }
        .appRow()
    }

    /// The connection's state in words, with Retry once the automatic tries are spent.
    @ViewBuilder
    private var statusFooter: some View {
        if !model.status.isEmpty || model.canRetry {
            VStack(alignment: .leading, spacing: 8) {
                if !model.status.isEmpty { Text(model.status) }
                if model.canRetry { Button("Retry", action: model.retryConnection) }
            }
        }
    }
}

/// One terminal, full screen: the session's name over its host in the title, and the
/// system keyboard with the terminal's own traits.
struct PhoneTerminal: View {
    /// The signed-in Console that owns the connection and the screen.
    @ObservedObject var model: NativeConsoleModel
    /// Which host each terminal was opened on, for the title.
    @ObservedObject var places: ConsolePlaces
    /// The key row on the keyboard, with its held modifiers.
    let keys: TerminalKeys
    /// The session this page was opened for; nil shows whichever the server selects next.
    let wanted: String?
    /// The theme's page colour behind the terminal.
    @Environment(\.appTheme) private var theme

    /// The terminal view with its insets, title and key row.
    var body: some View {
        let server = consoleServerName(model.origin)
        let id = model.selected
        NativeTerminalSurface(screen: model.screen, input: model.input, resize: model.resize) { view in
            keys.attach(to: view, theme: theme)
            // The theme's page, text and sixteen ANSI colours, as the web terminal draws them.
            view.clearColor = AppLook.metalColour(theme.bg)
            view.colours = TerminalColours(ink: AppLook.inkColour(theme.fg), page: AppLook.inkColour(theme.bg),
                                           ansi: (theme.ansi + theme.bright).map(AppLook.inkColour))
        }
            .terminalInsets()
            .accessibilityLabel("Terminal")
            .background(Color(web: theme.bg))
            .safeAreaInset(edge: .top, spacing: 0) {
                if model.inputUnconfirmed {
                    // The server did not confirm the last input; say so until it is read.
                    HStack {
                        Text("Check your last input. The server didn’t confirm it.").font(.canvas(.footnote))
                        Spacer()
                        Button("Dismiss", action: model.dismissInputWarning).font(.canvas(.footnote))
                    }
                    .padding(.horizontal)
                    .padding(.vertical, 8)
                    .background(.bar)
                } else if !model.status.isEmpty {
                    Text(model.status).font(.canvas(.footnote))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(.bar)
                }
            }
            .task(id: wanted) {
                // Attach when the page opens, not when the row is touched, so a swipe back
                // part way leaves the shown terminal as it was.
                if let wanted, model.selected != wanted { model.select(wanted) }
            }
            .navigationTitle(id.map(consoleSessionName) ?? "Terminal")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    // The session's name over its host: two lines, never one joined string.
                    VStack(spacing: 0) {
                        Text(id.map(consoleSessionName) ?? "Terminal").font(.canvas(semibold: true))
                        if let id {
                            Text(places.host(of: id, server: server)).font(.canvas(.footnote))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .lineLimit(1)
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(.isHeader)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu("More", systemImage: "ellipsis") {
                        if model.sessions.count > 1 {
                            Section("Terminals on \(server)") {
                                ForEach(model.sessions, id: \.self) { other in
                                    Button(consoleSessionName(other), systemImage: other == id ? "checkmark" : "terminal") {
                                        model.select(other)
                                    }
                                }
                            }
                        }
                        Button("New terminal", systemImage: "plus") {
                            places.opening(on: server)
                            model.open(host: nil)
                        }
                        .disabled(!model.connected)
                        Button("Paste", systemImage: "doc.on.clipboard") {
                            if let text = UIPasteboard.general.string { model.input(Data(text.utf8)) }
                        }
                        .disabled(!model.ready)
                    }
                    .tint(nil)
                }
            }
    }
}

extension View {
    /// Runs the Console's connection while the app is active, the same lifecycle the
    /// shared `NativeConsole` gives the Mac: restore and keep the session, follow the
    /// network route, relink when this iPhone’s enrollment changes (D427), and keep the
    /// sign-in form on the server this iPhone joined (#726).
    func consoleLifecycle(_ model: NativeConsoleModel, enrollment: ConsoleEnrollment, joinedServer: String?,
                          phase: ScenePhase) -> some View {
        onChange(of: enrollment) { _, updated in
            Task { await model.updateEnrollment(updated) }
        }
        .onChange(of: joinedServer, initial: true) { _, server in
            model.followJoinedServer(server)
        }
        .task(id: phase == .active ? model.revision : -1) {
            if phase == .active { await model.watch() }
        }
        .task(id: phase == .active) {
            if phase == .active { await model.monitorPath() }
        }
    }
}
