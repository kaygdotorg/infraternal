/// Person sign-in and terminal transport shared by the Mac and iPhone apps.

import AuthenticationServices
import Network
import Security
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// Stores the person credential in an app-only password item.
private enum PersonKeychain {
    /// Match the same item on read, update and delete.
    private static var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.infraternal.person-session",
            kSecAttrAccount as String: Bundle.main.bundleIdentifier ?? "infraternal",
            kSecAttrSynchronizable as String: false,
            // Only the signed app's default application-identifier group can read this.
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// Restore a saved session while keeping the secret out of preferences.
    static func read() throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        guard status == errSecSuccess else {
            // A fresh install, or a build that can't use Keychain, has nothing saved (#804).
            if SavedSignInRead(status: status) == .nothingSaved { return nil }
            throw ConsoleFailure.keychain(status)
        }
        guard let data = result as? Data else { throw ConsoleFailure.keychain(status) }
        return data
    }

    /// Add the credential or atomically replace the previous value.
    static func save(_ data: Data) throws {
        let value: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let updated = SecItemUpdate(query as CFDictionary, value as CFDictionary)
        if updated == errSecSuccess { return }
        guard updated == errSecItemNotFound else { throw ConsoleFailure.keychain(updated) }
        let item = query.merging(value) { _, new in new }
        let added = SecItemAdd(item as CFDictionary, nil)
        guard added == errSecSuccess else { throw ConsoleFailure.keychain(added) }
    }

    /// Remove the credential after the server confirms revocation.
    static func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || SavedSignInRead(status: status) == .nothingSaved else {
            throw ConsoleFailure.keychain(status)
        }
    }
}

/// Local failure reasons suitable for the Console's status line.
private enum ConsoleFailure: Error {
    /// Keychain could not read, save, or remove the credential; carries the system status.
    case keychain(OSStatus)
    /// The system could not open the browser sheet.
    case systemSheet
    /// The HTTPS or WebSocket response could not be used.
    case transport
    /// The current socket can no longer keep outgoing frames in order.
    case queue
}

/// The network layer sends explicit credentials only to the URLs supplied by Rust.
private final class ConsoleNetwork: Sendable {
    /// Both HTTP and the WebSocket use one ephemeral session with no cookie or credential cache.
    private let session: URLSession

    /// Initialize once before refresh and sign-out can call into the same transport.
    init() {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 20
        session = URLSession(configuration: config, delegate: ConsoleRedirects(), delegateQueue: nil)
    }

    /// Create the system request from the validated Rust request.
    private func request(_ core: HttpRequest) throws -> URLRequest {
        guard let url = URL(string: core.url) else { throw ConsoleFailure.transport }
        var request = URLRequest(url: url)
        request.httpMethod = core.method
        request.httpShouldHandleCookies = false
        for (key, value) in core.headers { request.setValue(value, forHTTPHeaderField: key) }
        if !core.body.isEmpty { request.httpBody = core.body }
        return request
    }

    /// Collect the bounded reply for the Rust session parser.
    func post(_ core: HttpRequest) async throws -> HttpResponse {
        let (stream, response) = try await session.bytes(for: request(core))
        guard let status = (response as? HTTPURLResponse)?.statusCode else { throw ConsoleFailure.transport }
        var data = Data()
        for try await byte in stream {
            guard data.count < 16 * 1024 else { throw ConsoleFailure.transport }
            data.append(byte)
        }
        return HttpResponse(status: UInt16(status), body: data, retryAfterSeconds: nil)
    }

    /// Connect the authenticated WebSocket with the mux's existing frame limit.
    func socket(_ core: HttpRequest) throws -> URLSessionWebSocketTask {
        let socket = session.webSocketTask(with: try request(core))
        socket.maximumMessageSize = 4 * 1024 * 1024 + 10
        return socket
    }

    /// Invalidate the session when its Console is torn down to release the delegate.
    func close() { session.invalidateAndCancel() }
}

/// Reject redirects so the initiating origin is the only receiver of a credential.
private final class ConsoleRedirects: NSObject, URLSessionTaskDelegate {
    /// Refuse the proposed URL before URLSession makes a second request.
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Retains the window that started the system authentication sheet.
@MainActor
private final class ConsoleAnchor: NSObject, ASWebAuthenticationPresentationContextProviding {
    /// The window returned until the system sheet completes.
    private let window: ASPresentationAnchor

    /// Only create a provider once there is a visible app window.
    init(window: ASPresentationAnchor) { self.window = window }

    /// Leave presentation to the system using the initiating window.
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window }
}

/// Controls platform presentation and delegates session state and wire rules to Rust.
@MainActor
final class NativeConsoleModel: NSObject, ObservableObject {
    /// The origin to sign into when there is no saved session.
    @Published var origin: String
    /// Identity shown only after the server confirms the current credential.
    @Published private(set) var identity: PersonIdentity?
    /// Keep sign-out available while restoring a saved credential offline.
    @Published private(set) var hasCredential = false
    /// The account's live local-server sessions.
    @Published private(set) var sessions: [String] = []
    /// Online hosts authorized to run a terminal.
    @Published private(set) var hosts: [TerminalHost] = []
    /// The selected shell, including a terminal that ended while visible.
    @Published private(set) var selected: String?
    /// Whether the link can accept terminal actions.
    @Published private(set) var connected = false
    /// Whether the terminal can receive keyboard input.
    @Published private(set) var ready = false
    /// Keeps sign-in and sign-out from overlapping.
    @Published private(set) var busy = false
    /// Feedback from the current action or connection.
    @Published private(set) var status = ""
    /// Offer a manual retry when the bounded reconnect burst is spent.
    @Published private(set) var canRetry = false
    /// Keep the warning visible while switching or reconnecting.
    @Published private(set) var inputUnconfirmed = false
    /// What the Console knows of the account's look. Apps that draw the account's
    /// Appearance follow this. A disconnect keeps it; only the session ending drops it.
    @Published private(set) var accountLook: AccountLookState = .unheard
    /// Which mesh nodes the server sees online, by node id (#726). The Mesh list marks a
    /// peer Offline from this. A node missing here is unknown, never offline. A short
    /// disconnect keeps the last list, as for the look, so a reconnect doesn't flicker the
    /// rows; the next Welcome subscribes again and its snapshot replaces it. Once the
    /// reconnect burst is spent, or there is no network, the list is dropped: nobody is
    /// watching any more, so it would mark hosts Offline on stale facts (Neon P2). Signing
    /// out drops it too.
    @Published private(set) var hostPresence: [UInt64: Bool] = [:]
    /// The shared native screen fed by the Rust transport.
    let screen = NativeTerminalScreen()

    /// Pinned session capability. It is only persisted through Keychain.
    private var person: PersonSession?
    /// Current enrollment state driving sign-in gating and relink checks (D427, J1722 P2-D, P3-C).
    @Published private(set) var enrollment: ConsoleEnrollment
    /// Shared enrollment/session linkage state machine tested on both platforms.
    private var enrollmentCoordinator: ConsoleEnrollmentCoordinator
    /// One mux state machine for this signed-in account.
    private var terminal = TerminalClient()
    /// Authentication and socket I/O.
    private let network = ConsoleNetwork()
    /// The system authentication sheet lives through its callback.
    private var sheet: ASWebAuthenticationSession?
    /// The system auth session keeps a weak reference to its provider.
    private var sheetAnchor: ConsoleAnchor?
    /// Complete the sheet exactly once, including a synchronous start refusal.
    private var sheetResult: CheckedContinuation<String, any Error>?
    /// Only the visible Console runs a socket pump.
    private var socket: URLSessionWebSocketTask?
    /// Serialized outbound messages for the active socket.
    private var outbox: AsyncStream<Data>.Continuation?
    /// Whether Keychain restoration has been attempted.
    private var restored = false
    /// Wait for the path monitor's first event before starting network work.
    private var pathAvailable = false
    /// Ignore late path events or teardown from a previous foreground task.
    private var pathMonitorID: ObjectIdentifier?
    /// Only a stable connection replenishes the automatic retry budget.
    private var connectedAt: ContinuousClock.Instant?

    /// Prefill the machine's server and current enrollment state.
    init(origin: String, enrollment: ConsoleEnrollment = .notEnrolled) {
        self.origin = origin
        self.enrollment = enrollment
        self.enrollmentCoordinator = ConsoleEnrollmentCoordinator(enrollment: enrollment)
        super.init()
    }

    /// Plain explanation when sign-in is blocked by unknown status or missing host ID (J1722 P2-D).
    var signInBlockedReason: String? {
        enrollmentCoordinator.signInBlockedReason
    }

    /// True when sign-in is disabled until enrollment status and host ID are known.
    var blocksSignIn: Bool {
        enrollmentCoordinator.blocksSignIn
    }

    /// Update enrollment state and relink only when the shared coordinator requires it (J1722 P2-A, P3-C).
    func updateEnrollment(_ updated: ConsoleEnrollment) async {
        let needsRelink = enrollmentCoordinator.updateEnrollment(updated)
        enrollment = enrollmentCoordinator.enrollment
        guard needsRelink, person != nil else { return }
        await signOutForRelink()
    }

    /// Point the sign-in form at the server this device joined (#726).
    ///
    /// The Console signs in to the same server the VPN joined, so a joined phone never
    /// offers another server's address. An open session keeps its own server: if it
    /// belongs to another join, its host ID differs and `updateEnrollment` relinks it.
    func followJoinedServer(_ server: String?) {
        guard let server, !server.isEmpty, person == nil, !busy, origin != server else { return }
        origin = server
    }

    /// End a session whose host linkage no longer matches this enrolled device.
    private func signOutForRelink() async {
        guard !busy, person != nil else { return }
        busy = true
        defer { busy = false }
        await relinkActiveSession()
    }

    /// Revoke and clear the active session so the person can sign in linked to the current host ID.
    private func relinkActiveSession() async {
        guard let active = person else { return }
        _ = try? await network.post(active.signOutRequest())
        clearSession()
        status = "Sign in again to link Console to this device."
    }

    deinit { network.close() }

    /// The last selected session is a hint scoped to the authenticated identity.
    private var selectionKey: String? {
        guard let person, let identity else { return nil }
        return "native-console-selection|\(person.server())|\(identity.userId)"
    }

    /// Follow route changes while this Console is active. An offline route arms no timer.
    func monitorPath() async {
        let monitor = NWPathMonitor()
        let id = ObjectIdentifier(monitor)
        pathMonitorID = id
        pathAvailable = false
        let (paths, changes) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
        monitor.pathUpdateHandler = { path in changes.yield(path.status == .satisfied) }
        monitor.start(queue: .init(label: "org.infraternal.console.path"))
        defer {
            changes.finish()
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            if pathMonitorID == id {
                pathMonitorID = nil
                pathAvailable = false
            }
        }
        for await available in paths {
            guard !Task.isCancelled, pathMonitorID == id else { return }
            let wasAvailable = pathAvailable
            pathAvailable = available
            // Only wake or retry on offline->online or when manual retry is armed;
            // never tear down an already connected socket on a routine path update.
            if available && (!wasAvailable || canRetry) && !connected {
                retryConnection()
            }
        }
    }

    /// A route change or explicit action starts another bounded burst.
    func retryConnection() {
        canRetry = false
        revision += 1
    }

    /// Acknowledge the warning independently of the connection status.
    func dismissInputWarning() { inputUnconfirmed = false }

    /// Run only while the Console is visible and the app is active.
    func watch() async {
        if !restored {
            restored = true
            do {
                if let record = try PersonKeychain.read() {
                    let saved = try PersonSession.restore(record: record)
                    if enrollmentCoordinator.didSaveSession(hostId: saved.hostId()) {
                        _ = try? await network.post(saved.signOutRequest())
                        try? PersonKeychain.remove()
                        enrollmentCoordinator.didClearSession()
                        accountLook = .signedOut
                        hostPresence = [:]
                        status = "Sign in again to link Console to this device."
                    } else {
                        person = saved
                        hasCredential = true
                        origin = saved.server()
                    }
                } else {
                    // No sign-in survived (a restore, a removed item): no account's look may either.
                    accountLook = .signedOut
                    hostPresence = [:]
                }
            } catch {
                status = "Couldn’t read your saved sign-in."
            }
        }
        var attempt: UInt8 = 0
        while !Task.isCancelled {
            guard let person, !busy else {
                // SwiftUI restarts this task when sign-in supplies a credential.
                return
            }
            guard pathAvailable else {
                status = "Waiting for a network connection…"
                hostPresence = [:]
                return
            }
            connectedAt = nil
            do {
                try await verify(person)
                try Task.checkCancellation()
                if selected == nil, let key = selectionKey, let saved = UserDefaults.standard.string(forKey: key) {
                    do {
                        apply(try terminal.select(session: saved))
                    } catch TerminalError.InvalidFrame {
                        UserDefaults.standard.removeObject(forKey: key)
                    }
                }
                try await pump(person)
            } catch ClientError.ServerReply(let status) where status == 401 {
                clearSession()
                self.status = "Your sign-in ended. Sign in again."
                return
            } catch {
                if Task.isCancelled { return }
                status = "Reconnecting…"
            }
            if let connectedAt, connectedAt.duration(to: .now) >= .seconds(30) { attempt = 0 }
            guard let delay = terminalRetryDelay(attempt: attempt, online: pathAvailable) else {
                status = "Couldn’t connect to the server."
                canRetry = true
                hostPresence = [:]
                return
            }
            do { try await Task.sleep(for: .seconds(delay)) }
            catch { return }
            attempt += 1
        }
    }

    /// Run the app-only passkey handoff and save the accepted credential.
    func signIn() async {
        guard !busy, person == nil else { return }
        if let reason = signInBlockedReason {
            status = reason
            return
        }
        restored = true
        busy = true
        status = ""
        defer { busy = false }
        do {
            let attempt = try PersonSignIn(origin: origin, hostId: enrollmentCoordinator.hostId)
            let callback = try await authenticate(attempt)
            let session = try attempt.finish(response: await network.post(attempt.redeemRequest(callback: callback)))
            do {
                try await verify(session)
                try PersonKeychain.save(session.keychainRecord())
            } catch {
                _ = try? await network.post(session.signOutRequest())
                identity = nil
                throw error
            }
            person = session
            hasCredential = true
            origin = session.server()
            revision += 1
            // Re-check against the latest enrollment in case status arrived while the sheet was open (J1722 P2-D).
            if enrollmentCoordinator.didSaveSession(hostId: session.hostId()) {
                await relinkActiveSession()
            }
        } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
            status = ""
        } catch ClientError.InvalidInput {
            status = "Check the HTTPS server address and try again."
        } catch let ConsoleFailure.keychain(code) {
            status = SavedSignInRead.saveFailure(status: code)
        } catch {
            status = "Couldn’t sign in. Check the server and try again."
        }
    }

    /// Revoke the native session on the server before dropping its Keychain item.
    func signOut() async {
        guard !busy, let person else { return }
        busy = true
        defer { busy = false }
        do {
            let response = try await network.post(person.signOutRequest())
            guard (200..<300).contains(response.status) || response.status == 401 else { throw ConsoleFailure.transport }
            clearSession()
        } catch {
            status = "Couldn’t sign out. Check your connection and try again."
            if !connected {
                canRetry = true
            }
        }
    }

    /// Recreate the SwiftUI socket task when the stored credential changes.
    @Published private(set) var revision = 0

    /// Start or resume a terminal through the core, leaving any detached shell running.
    func open(host: String?) { run { try terminal.open(host: host) } }

    /// Attach to the person's selected terminal.
    func select(_ id: String) { run { try terminal.select(session: id) } }

    /// Send terminal bytes through the core. No local echo is manufactured.
    func input(_ bytes: Data) {
        guard ready else { return }
        screen.markInput(bytes)
        run { try terminal.input(bytes: bytes) }
    }

    /// Report pixel-aligned cell dimensions for this view.
    func resize(cols: UInt16, rows: UInt16, width: UInt16, height: UInt16) {
        run { try terminal.resize(cols: cols, rows: rows, width: width, height: height) }
    }

    /// Present the pinned origin in a private system sheet.
    private func authenticate(_ attempt: PersonSignIn) async throws -> String {
        guard let url = URL(string: attempt.authorizationUrl()), let window = activeWindow() else {
            throw ConsoleFailure.systemSheet
        }
        return try await withCheckedThrowingContinuation { continuation in
            sheetResult = continuation
            let auth = ASWebAuthenticationSession(url: url, callback: .customScheme(personCallbackScheme())) { url, error in
                Task { @MainActor in self.finishSheet(url: url, error: error) }
            }
            let provider = ConsoleAnchor(window: window)
            sheetAnchor = provider
            auth.presentationContextProvider = provider
            auth.prefersEphemeralWebBrowserSession = true
            sheet = auth
            if !auth.start() { finishSheet(url: nil, error: ConsoleFailure.systemSheet) }
        }
    }

    /// Release the system sheet and deliver its one result.
    private func finishSheet(url: URL?, error: (any Error)?) {
        guard let result = sheetResult else { return }
        sheetResult = nil
        sheet = nil
        sheetAnchor = nil
        if let url { result.resume(returning: url.absoluteString) }
        else { result.resume(throwing: error ?? ConsoleFailure.systemSheet) }
    }

    /// The system sheet attaches to this app's active window.
    private func activeWindow() -> ASPresentationAnchor? {
        #if os(macOS)
        return NSApp.keyWindow
        #else
        return UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows).first(where: \.isKeyWindow)
        #endif
    }

    /// Refresh and confirm session authority without a second passkey prompt.
    private func verify(_ session: PersonSession) async throws {
        let response = try await network.post(session.refreshRequest())
        try Task.checkCancellation()
        identity = try session.refreshResult(response: response)
    }

    /// Remove all state belonging to the ended session, even if Keychain reports an error.
    private func clearSession() {
        let previousSocket = socket
        socket = nil
        outbox?.finish()
        outbox = nil
        previousSocket?.cancel(with: .goingAway, reason: nil)
        person = nil
        identity = nil
        hasCredential = false
        enrollmentCoordinator.didClearSession()
        terminal = TerminalClient()
        selected = nil
        sessions = []
        hosts = []
        connected = false
        ready = false
        canRetry = false
        inputUnconfirmed = false
        screen.reset()
        accountLook = .signedOut
        hostPresence = [:]
        revision += 1
        do {
            try PersonKeychain.remove()
            status = ""
        } catch {
            status = "Signed out. Keychain couldn’t remove the saved sign-in."
        }
    }

    /// One reader and one ordered writer own the active socket until either fails.
    private func pump(_ person: PersonSession) async throws {
        let active = try network.socket(person.terminalRequest())
        let (messages, sender) = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingOldest(128))
        socket = active
        outbox = sender
        defer {
            sender.finish()
            active.cancel(with: .goingAway, reason: nil)
            if socket === active {
                socket = nil
                outbox = nil
                connected = false
                ready = false
                try? terminal.disconnect()
            }
        }
        active.resume()
        try publish(terminal.connect())
        try await withTaskCancellationHandler {
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask {
                    for await message in messages { try await active.send(.data(message)) }
                }
                group.addTask { @MainActor [weak self] in
                    while !Task.isCancelled {
                        guard case let .data(data) = try await active.receive(),
                              let self, self.socket === active else { throw ConsoleFailure.transport }
                        try self.publish(self.terminal.receive(message: data))
                    }
                }
                defer {
                    active.cancel(with: .goingAway, reason: nil)
                    group.cancelAll()
                }
                _ = try await group.next()
            }
        } onCancel: {
            active.cancel(with: .goingAway, reason: nil)
            sender.finish()
        }
    }

    /// Apply presentation updates before granting the host more output credit.
    private func publish(_ update: TerminalUpdate) throws {
        apply(update)
        for message in update.messages {
            guard let outbox, case .enqueued = outbox.yield(message) else {
                socket?.cancel(with: .goingAway, reason: nil)
                throw ConsoleFailure.queue
            }
        }
    }

    /// Update the selected native view without duplicating terminal wire state.
    private func apply(_ update: TerminalUpdate) {
        var changed = false
        for event in update.events {
            switch event {
            case .connected:
                connected = true
                connectedAt = .now
                status = ""
            case let .sessions(ids): sessions = ids
            case let .hosts(hosts): self.hosts = hosts
            case let .selected(id):
                selected = id
                ready = false
                screen.reset()
                changed = true
                if let key = selectionKey { UserDefaults.standard.set(id, forKey: key) }
            case let .output(data):
                screen.write(data)
                changed = true
            case let .snapshot(data):
                screen.write(data)
                changed = true
            case .ready:
                ready = true
                changed = true
                status = ""
            case .catchingUp:
                ready = false
                status = "Catching up…"
            case .inputUnconfirmed:
                inputUnconfirmed = true
            case .ended:
                ready = false
                status = "Terminal ended."
                if let key = selectionKey { UserDefaults.standard.removeObject(forKey: key) }
            case let .accessEnded(reason):
                // Final for this terminal, but the shell keeps running: keep the
                // remembered selection so the person can come back after signing in.
                ready = false
                status = reason
            case .openRefused: status = "This server couldn’t open a terminal."
            case .disconnected: socket?.cancel(with: .goingAway, reason: nil)
            case let .look(look): accountLook = .account(look)
            case let .presence(hosts):
                hostPresence = Dictionary(hosts.map { ($0.node, $0.online) }) { _, last in last }
            }
        }
        if changed { screen.present?() }
    }

    /// Forward a user action and show a short, credential-free failure.
    private func run(_ command: () throws -> TerminalUpdate) {
        do { try publish(command()) }
        catch TerminalError.InputLimit { status = "Terminal input is full. Try a smaller paste." }
        catch { status = "The terminal is still connecting." }
    }
}

/// The thin native Console shared by both platforms.
struct NativeConsole: View {
    /// Keep the protocol and terminal state for the life of this window.
    @StateObject private var model: NativeConsoleModel
    /// The system deactivates the app while a web sheet is open.
    @Environment(\.scenePhase) private var phase

    /// Current device enrollment state driving Console linkage (D427, J1722 P2-D).
    private let enrollment: ConsoleEnrollment

    /// Seed the sign-in address and device enrollment state from the enclosing app.
    init(server: String = "", enrollment: ConsoleEnrollment = .notEnrolled) {
        self.enrollment = enrollment
        _model = StateObject(wrappedValue: NativeConsoleModel(origin: server, enrollment: enrollment))
    }

    /// Show passkey sign-in, then the live session controls and terminal.
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.hasCredential {
                HStack {
                    Text(model.identity?.displayName ?? model.origin)
                    Spacer()
                    Button("Sign out") { Task { await model.signOut() } }.disabled(model.busy)
                }
                HStack {
                    Menu("New terminal") {
                        Button("Server") { model.open(host: nil) }
                        ForEach(model.hosts, id: \.id) { host in
                            Button(host.name) { model.open(host: host.id) }
                        }
                    }.disabled(!model.connected)
                    Menu("Sessions") {
                        ForEach(model.sessions, id: \.self) { id in
                            Button(String(id.prefix(8))) { model.select(id) }
                        }
                    }.disabled(model.sessions.isEmpty || !model.connected)
                    #if os(iOS)
                    PasteButton(payloadType: String.self) { strings in
                        model.input(Data(strings.joined().utf8))
                    }.disabled(!model.ready)
                    #endif
                }
                NativeTerminalSurface(screen: model.screen, input: model.input, resize: model.resize)
                    .accessibilityLabel("Terminal")
            } else {
                TextField("HTTPS server address", text: $model.origin)
                    .textContentType(.URL)
                    .autocorrectionDisabled()
                Button("Sign in with passkey") { Task { await model.signIn() } }
                    .disabled(model.busy || model.origin.isEmpty || model.blocksSignIn)
                if let reason = model.signInBlockedReason {
                    Text(reason).font(.footnote)
                }
            }
            if !model.status.isEmpty { Text(model.status).font(.footnote) }
            if model.canRetry { Button("Retry", action: model.retryConnection) }
            if model.inputUnconfirmed {
                HStack {
                    Text("Check your last input. The server didn’t confirm it.").font(.footnote)
                    Button("Dismiss", action: model.dismissInputWarning)
                }
            }
        }
        .padding()
        .onChange(of: enrollment) { _, updated in
            Task { await model.updateEnrollment(updated) }
        }
        .task(id: phase == .active ? model.revision : -1) {
            if phase == .active { await model.watch() }
        }
        .task(id: phase == .active) {
            if phase == .active { await model.monitorPath() }
        }
    }
}

/// What the Console knows of the account's look (A1, #726).
enum AccountLookState: Equatable {
    /// Nothing heard this session yet: keep the look this device saved.
    case unheard
    /// The signed-in account's look, or nil when it has none this version can read, so
    /// the app shows the D390 defaults.
    case account(AccountLook?)
    /// The session ended: the app forgets the account's look and shows the defaults.
    case signedOut
}
