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

import os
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
    /// The theme, for the no-private-path note's colour on the page background.
    @Environment(\.appTheme) private var theme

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
                case .terminal(let id):
                    PhoneTerminal(model: model, keys: keys, wanted: id) { forward in
                        if let next = model.neighbour(of: model.selected, forward: forward) { path = [.terminal(next)] }
                    }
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
                SectionHeading("Server")
            } footer: {
                Text(model.signInBlockedReason ?? signInWords)
            }
            Section {
                ProminentButton {
                    Task { await model.signIn() }
                } title: {
                    Label("Sign in with passkey", systemImage: "person.badge.key")
                }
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
                SectionHeading(server)
            } footer: {
                statusFooter
            }
            ForEach(terminalHosts, id: \.id) { host in
                Section(heading: host.name) {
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
    ///
    /// While a terminal waits for a private path (#893) the row is dimmed: a new terminal
    /// could only be refused the same way, and the note under the list says why. It says
    /// "Offline" only when the device really is offline. The first tap, before the app
    /// knows, opens the terminal page, which shows the same note.
    ///
    /// A disabled row looks disabled: its title and its plus take the theme's secondary
    /// text colour (`Theme.secondaryText`, contrast-checked at 4.5:1 on rows in every
    /// theme, TASTE readability) instead of full ink and the accent, so it never reads as
    /// tappable. A disabled button draws no pressed highlight.
    private func newTerminal(on host: String?, named name: String, online: Bool) -> some View {
        let enabled = online && !model.noPrivatePath
        return Button {
            places.opening(on: name)
            model.open(host: host)
            path = [.terminal(nil)]
        } label: {
            LabeledContent {
                if !online { Text("Offline") }
            } label: {
                if enabled {
                    Label("New terminal", systemImage: "plus")
                } else {
                    Label("New terminal", systemImage: "plus").secondaryText()
                }
            }
        }
        .disabled(!enabled)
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
    /// While a terminal waits for a private path (#893) it says so first; that wait needs
    /// no Retry, because the model keeps asking on its own.
    @ViewBuilder
    private var statusFooter: some View {
        if model.noPrivatePath || !model.status.isEmpty || model.canRetry {
            VStack(alignment: .leading, spacing: 8) {
                // The footer sits on the page background (a gradient in some themes), where the
                // system's grey footer colour reads too faintly; the theme's text colour is the
                // one contrast-checked against that page.
                if model.noPrivatePath {
                    Text(NativeConsoleModel.noPrivatePathMessage).foregroundStyle(Color(web: theme.fg))
                }
                if !model.status.isEmpty { Text(model.status) }
                if model.canRetry { Button("Retry", action: model.retryConnection) }
            }
        }
    }
}

/// One terminal, full screen, with the system keyboard and the terminal's own traits. Its
/// name, host and actions are in the one bar's window pill (`terminalPage`).
struct PhoneTerminal: View {
    /// The signed-in Console that owns the connection and the screen.
    @ObservedObject var model: NativeConsoleModel
    /// The key row on the keyboard, with its held modifiers.
    let keys: TerminalKeys
    /// The session this page was opened for; nil shows whichever the server selects next.
    let wanted: String?
    /// Steps to the next window (true) or the previous one (false), from the terminal's
    /// two-finger swipe.
    let step: (Bool) -> Void
    /// The theme's page colour behind the terminal.
    @Environment(\.appTheme) private var theme
    /// The two-finger swipe on the terminal, kept for the view's life.
    @State private var swipe = TwoFingerWindowSwipe(step: { _ in })

    /// The terminal view with its insets and key row.
    var body: some View {
        let id = model.selected
        NativeTerminalSurface(screen: model.screen, input: model.input, resize: model.resize) { view in
            keys.attach(to: view, theme: theme)
            swipe.step = step
            swipe.attach(to: view)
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
                        Text("Check your last input. The server didn’t confirm it.").canvasFont(.footnote)
                        Spacer()
                        Button("Dismiss", action: model.dismissInputWarning).canvasFont(.footnote)
                    }
                    .padding(.horizontal)
                    .padding(.vertical, 8)
                    .background(.bar)
                } else if model.noPrivatePath {
                    // No private path to the device yet (#893): the shell keeps running and
                    // the model keeps asking, so this is a calm note, not an error.
                    Text(NativeConsoleModel.noPrivatePathMessage).canvasFont(.footnote)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.horizontal)
                        .padding(.vertical, 8)
                        .background(.bar)
                } else if !model.status.isEmpty {
                    Text(model.status).canvasFont(.footnote)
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
            .terminalPage(title: id.map(consoleSessionName) ?? "Terminal")
    }
}

extension View {
    /// A terminal page's chrome: no top bar at all (#726, D487).
    ///
    /// kayg, 2026-12-10: "why is the top area a band instead of it being just pills/buttons
    /// floating over text?" The page had the system navigation bar with the session's name
    /// and host as a title and a More menu. D487 already makes the one bottom bar's window
    /// pill the page bar, as on the web phone, which has no top bar: the pill shows the
    /// session and its host, its menu holds the other terminals and what More held, and
    /// it rides on the keyboard while typing. Back is the system's back swipe, or the
    /// pill menu's Back to Console. The title stays for VoiceOver and the back gesture's
    /// label. A row of floating controls on top (D487's rejected C) would be a change to
    /// the decision, so it is not drawn here.
    ///
    /// The page keeps its rows clear of the bar (KEEP_CLEAR, as on the web): it measures how
    /// far it reaches under the bar and adds that much to its own safe area, so the bar's
    /// inset does not have to reach it through the navigation stack (round 1 measured that
    /// it does not: the rows ran 58 pt under the bar, 50 with the keyboard up). Measured,
    /// not a constant, so the padding falls to 0 if the inset ever does arrive.
    func terminalPage(title: String) -> some View {
        modifier(TerminalPageChrome(title: title))
    }

    /// Runs the Console's connection while the app is active, the same lifecycle the
    /// shared `NativeConsole` gives the Mac: restore and keep the session, follow the
    /// network route, relink when this iPhone’s enrollment changes (D427), keep the
    /// sign-in form on the server this iPhone joined (#726), and ask for a private path
    /// again at once when the app comes back to the foreground (#893).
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
        .onChange(of: phase) { _, now in
            model.foregroundChanged(active: now == .active)
        }
    }
}

/// Keeps the system's edge swipe back on a page whose navigation bar is hidden (#726).
///
/// A navigation controller refuses its interactive pops while its bar is hidden, so the
/// terminal page (`terminalPage`, no top bar) lost the way back that every other pushed
/// page has. Placed behind such a page, this invisible view stands a proxy in as the
/// delegate of both pop gestures (from the edge, and from anywhere on the page) while the
/// page is in a window, letting a swipe begin whenever there is a page to go back to, and
/// gives each gesture its own delegate back when the last such page leaves. Nothing else
/// about the gestures changes: the system still runs
/// the pop, its animation and its cancel.
///
/// A view, not a controller: a view always learns when it joins or leaves a window, and
/// finds the navigation controller up its responder chain (checked on the Simulator: the
/// chain runs through NavigationStackHostingController to the stack's
/// UINavigationController). A page swapped for the next window (Q-PILL-TERM) can join
/// before the old one leaves, so pages share one proxy and count themselves in and out.
///
/// Rejected: a transparent, empty navigation bar (it still takes the top of the page and
/// its back button would float there, D487's rejected C), and a swipe of our own (it
/// would not match the system's tracking or its cancel).
private struct BackSwipeKeeper: UIViewRepresentable {
    /// The invisible view.
    func makeUIView(context: Context) -> Keeper { Keeper() }
    /// Nothing to update.
    func updateUIView(_ view: Keeper, context: Context) {}

    /// Joins the pop gesture's proxy while the page is in a window.
    final class Keeper: UIView {
        /// The gestures this page counted itself into, while it is in a window.
        private var joined: [UIGestureRecognizer] = []

        /// Clear, and lets every touch through to the page.
        override init(frame: CGRect) {
            super.init(frame: frame)
            isUserInteractionEnabled = false
        }

        /// Not built from a storyboard.
        required init?(coder: NSCoder) { nil }

        /// In a window: join the proxy. Out of one: leave it.
        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window == nil {
                joined.forEach(PopSwipeProxy.leave)
                joined = []
            } else if joined.isEmpty {
                guard let navigation = sequence(first: self as UIResponder, next: \.next)
                    .lazy.compactMap({ $0 as? UINavigationController }).first else {
                    Self.log.error("no navigation controller above the terminal page; its back swipe stays off")
                    return
                }
                // Both of the system's back swipes: the one from the edge, and the one that
                // starts anywhere on the page. With the edge one alone proxied, a swipe from
                // the edge never reached the proxy and the page stayed; with both, it goes
                // back (Simulator, round 4).
                joined = [navigation.interactivePopGestureRecognizer, navigation.interactiveContentPopGestureRecognizer]
                    .compactMap { $0 }
                for gesture in joined { PopSwipeProxy.join(gesture, navigation: navigation) }
            }
        }

        /// Says when the page cannot find its navigation controller.
        private static let log = Logger(subsystem: "org.kayg.infraternal", category: "back-swipe")
    }
}

/// The pop gesture's stand-in delegate while pages without a bar are shown.
@MainActor
private final class PopSwipeProxy: NSObject, UIGestureRecognizerDelegate {
    /// The gesture's own delegate, given back when the last page leaves.
    private weak var original: UIGestureRecognizerDelegate?
    /// The stack the gesture pops.
    private weak var navigation: UINavigationController?
    /// How many pages without a bar are in a window.
    private var pages = 0

    /// The proxy standing in for each gesture now. One stack, so one entry in practice.
    private static var standing: [ObjectIdentifier: PopSwipeProxy] = [:]

    /// A page joins: the first one puts the proxy in place.
    static func join(_ gesture: UIGestureRecognizer, navigation: UINavigationController?) {
        let key = ObjectIdentifier(gesture)
        let proxy = standing[key] ?? PopSwipeProxy()
        if standing[key] == nil {
            proxy.original = gesture.delegate
            proxy.navigation = navigation
            standing[key] = proxy
            gesture.delegate = proxy
        }
        proxy.pages += 1
    }

    /// A page leaves: the last one gives the gesture its own delegate back.
    static func leave(_ gesture: UIGestureRecognizer) {
        let key = ObjectIdentifier(gesture)
        guard let proxy = standing[key] else { return }
        proxy.pages -= 1
        guard proxy.pages <= 0 else { return }
        if gesture.delegate === proxy { gesture.delegate = proxy.original }
        standing[key] = nil
    }

    /// A swipe back begins whenever there is a page under this one.
    ///
    /// The proxy answers nothing else, and passes nothing on to the gesture's own
    /// delegate: with every other call forwarded to it (dbaaac247c), it still refused the
    /// swipe while the bar was hidden. Measured on the Simulator by hand, with both
    /// gestures proxied: forwarding on, the page stayed; forwarding off, it went back.
    func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        (navigation?.viewControllers.count ?? 0) > 1
    }

}

/// `terminalPage`'s chrome: no navigation bar, the edge swipe back kept, and the rows
/// clear of the shell's bar.
private struct TerminalPageChrome: ViewModifier {
    /// The page's title, for VoiceOver and the back gesture's label.
    let title: String
    /// Where the shell's bar starts, in screen points; nil while it is not shown.
    @Environment(\.shellBarTop) private var barTop
    /// Where the page ends, in screen points.
    @State private var bottom: CGFloat = 0

    /// The page with its padding, title and keeper.
    func body(content: Content) -> some View {
        content
            .safeAreaPadding(.bottom, max(0, bottom - (barTop ?? bottom)))
            .onGeometryChange(for: CGFloat.self) { $0.frame(in: .global).maxY } action: { bottom = $0 }
            .navigationTitle(title)
            .toolbar(.hidden, for: .navigationBar)
            // Hiding the bar also stops UIKit's edge swipe back; this keeps it.
            .background(BackSwipeKeeper())
    }
}

extension NativeConsoleModel {
    /// The terminal one step from `id` in the server's list: the next one, or the
    /// previous one. Nil at either end, since stepping never wraps (the web's window step,
    /// Q-PILL-TERM), and nil for an id the list does not hold.
    func neighbour(of id: String?, forward: Bool) -> String? {
        guard let id, let at = sessions.firstIndex(of: id) else { return nil }
        let to = at + (forward ? 1 : -1)
        return sessions.indices.contains(to) ? sessions[to] : nil
    }
}
