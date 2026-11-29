/// A small iOS app for approving a device join and showing its live link status (#580).

import AuthenticationServices
import Foundation
import NetworkExtension
import SwiftUI
import UIKit
import os

@main
/// The application entry point and root scene for the join screen.
struct InfraternalApp: App {
    /// Owns the join flow while SwiftUI redraws its status.
    @StateObject private var model = JoinModel()

    /// Shows the app's single device-join screen.
    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
        }
    }
}

/// Holds the URLSession approval flow and the extension's current link status.
@MainActor
final class JoinModel: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    /// Records join timings and measured extension memory values. They are for the
    /// log only and never appear on the screen.
    private let logger = Logger(subsystem: "org.kayg.infraternal.ios", category: "memory")
    /// Rejects redirects so an approval or join capability stays on its origin.
    private let redirectDelegate = NoHTTPRedirects()
    /// Uses in-memory networking state without carrying cookies between joins.
    private lazy var httpSession = URLSession(
        configuration: .ephemeral,
        delegate: redirectDelegate,
        delegateQueue: nil
    )
    /// The public HTTPS origin the user wants to join.
    @Published var server = "https://test.ssh.kayg.org"
    /// The device label the owner sees in the approval sheet.
    @Published var deviceName = DeviceName.suggested(from: UIDevice.current.name)
    /// The latest join or link state shown on screen.
    @Published var status = "Not joined"
    /// A short explanation of the current state.
    @Published var detail = "This device's key stays inside the VPN extension."
    /// Whether an approval and join operation is in progress.
    @Published var busy = false
    /// The request the server is holding for approval, while there is one.
    @Published var waiting: WaitingApproval?

    /// Whether this screen has a VPN profile it can stop.
    var hasManager: Bool { manager != nil }

    /// The app-owned VPN profile currently loaded from Network Extension.
    private var manager: NETunnelProviderManager?
    /// The server's approval sheet while an owner reviews the device request.
    private var authSession: ASWebAuthenticationSession?
    /// The current approval and join task, cancelled when the user stops the tunnel.
    private var joinTask: Task<Void, Never>?

    /// Starts the extension, obtains its device facts and asks the server for approval.
    func beginJoin() {
        guard !busy else { return }
        let name = deviceName
        guard (1...DeviceName.longest).contains(name.count), name.allSatisfy(DeviceName.allowed.contains) else {
            status = "Join failed"
            detail = "Use 1–128 letters (A–Z), digits, periods, underscores or hyphens in the device name."
            return
        }
        busy = true
        status = "Starting"
        detail = "Preparing a key for this device."
        joinTask = Task { [weak self] in
            guard let self else { return }
            let before = self.manager
            await self.runJoin(deviceName: name)
            // A stopped attempt must not clear the handle of the one that replaced it.
            guard !Task.isCancelled else { return }
            self.joinTask = nil
            // If this attempt started a tunnel that has already ended itself, say why.
            if let current = self.manager, current !== before {
                self.showTunnelEnd(of: current.connection)
            }
        }
    }

    /// Opens the approval page on this device, for a person whose passkey is here.
    func approveHere() {
        guard let waiting else { return }
        do {
            try openApprovalPage(waiting.link)
        } catch {
            detail = String(describing: error)
        }
    }

    /// Stops the Packet Tunnel and removes the VPN profile.
    func stop() {
        waiting = nil
        joinTask?.cancel()
        joinTask = nil
        authSession?.cancel()
        authSession = nil
        Task { await stopAndRemoveProfile() }
    }

    /// Shows why the tunnel ended whenever the extension takes it down itself.
    func watchTunnel() async {
        for await change in NotificationCenter.default.notifications(named: .NEVPNStatusDidChange) {
            guard let connection = change.object as? NEVPNConnection,
                  connection === manager?.connection else { continue }
            showTunnelEnd(of: connection)
        }
    }

    /// Replaces the link status with the extension's reason. A stop without one,
    /// such as the person turning the VPN off, leaves the screen as it is, and a
    /// join in progress owns the screen until it finishes.
    private func showTunnelEnd(of connection: NEVPNConnection) {
        guard connection.status == .disconnected else { return }
        // Only the identity crosses into the completion; the connection itself is
        // read again on the main actor.
        let asked = ObjectIdentifier(connection)
        connection.fetchLastDisconnectError { [weak self] error in
            guard let end = TunnelEnd(error) else { return }
            Task { @MainActor in
                guard let self, let shown = self.manager?.connection,
                      TunnelEnd.mayShow(
                          joining: self.joinTask != nil,
                          isShownProfile: ObjectIdentifier(shown) == asked,
                          isDisconnected: shown.status == .disconnected
                      ) else { return }
                self.status = "Disconnected"
                self.detail = end.message
            }
        }
    }

    /// Loads this app's existing profile so the stop action also works after relaunch.
    func loadExistingProfile() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            // The system returns only this app's own profiles.
            manager = managers.first
            if let connection = manager?.connection { showTunnelEnd(of: connection) }
            if manager?.connection.status == .connected {
                status = "VPN on"
                detail = "You can stop the VPN below."
            }
        } catch {
            detail = "The VPN profile could not be loaded."
        }
    }

    /// Provides the app's window for the server-owned passkey approval sheet.
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow) ?? ASPresentationAnchor()
    }

    /// Runs the complete approval and device-link exchange.
    private func runJoin(deviceName: String) async {
        // A tunnel started only for this join is stopped again if the join fails.
        var startedHere: NETunnelProviderSession?
        do {
            let origin = try serverOrigin(input: server)
            let (tunnel, wasRunning) = try await startExtension(deviceName: deviceName)
            if !wasRunning { startedHere = tunnel }
            let facts = try await sendProviderMessage(tunnel, command: "enrolment")
            if let bytes = try? await sendProviderMessage(tunnel, command: "memory"),
               let reading = try? JSONDecoder().decode(JoinResult.self, from: bytes),
               !reading.memorySamples.isEmpty {
                updateMemory(reading.memorySamples)
            }
            let join = try MachineJoin(server: origin, deviceName: deviceName, request: facts)

            let started = try await send(join.startRequest())
            let approval = try join.onStart(reply: started)
            guard let link = URL(string: approval.approvalUrl) else { throw JoinFlowError.badURL }
            status = "Waiting for approval"
            detail = "The VPN connects after the approval."
            waiting = WaitingApproval(link: link, words: approval.matchWords)

            let clock = ContinuousClock()
            let invitation = try await ApprovalWait.run(
                until: clock.now.advanced(by: .seconds(Int64(clamping: approval.expiresInSeconds))),
                clock: clock,
                pause: { try await Task.sleep(for: $0) },
                poll: { () async throws -> ApprovalWait.Poll<String> in
                    let request = try join.redeemRequest()
                    let response = try await self.send(request)
                    switch try join.onRedeem(reply: response) {
                    case .pending: return .pending(.seconds(2))
                    case let .retryAfter(seconds): return .pending(.seconds(max(1, seconds ?? 2)))
                    case let .invitation(json): return .approved(json)
                    }
                }
            )
            guard let invitation else { throw JoinFlowError.approvalExpired }
            waiting = nil
            authSession?.cancel()
            authSession = nil
            status = "Joining"
            detail = "Approved. Connecting to the server."
            let result = try await sendProviderMessage(tunnel, invitation: invitation)
            let payload = try JSONDecoder().decode(JoinResult.self, from: result)
            updateMemory(payload.memorySamples)
            status = payload.status
            guard payload.status == "Connected" else {
                throw JoinFlowError.provider(payload.failure ?? "The server connection did not open.")
            }
            detail = "This device is connected to the mesh."
            logger.notice("J1312_JOIN elapsed_ms=\(payload.joinElapsedMilliseconds ?? 0, privacy: .public)")
            busy = false
        } catch {
            // A stopped attempt must not clear the request of the one that replaced it.
            if !Task.isCancelled { waiting = nil }
            authSession?.cancel()
            authSession = nil
            startedHere?.stopVPNTunnel()
            if Task.isCancelled {
                status = "Not joined"
                detail = "The VPN has stopped."
            } else {
                status = "Join failed"
                detail = String(describing: error)
            }
            busy = false
        }
    }

    /// Logs the extension's measured footprint, which `scripts/ios/check-memory`
    /// reads against its limit.
    private func updateMemory(_ samples: [MemorySample]) {
        for sample in samples {
            guard let bytes = sample.bytes else { continue }
            logger.notice("J1312_MEMORY phase=\(sample.phase, privacy: .public) bytes=\(bytes, privacy: .public)")
        }
    }

    /// Waits for the VPN interface to close before removing this app's profile.
    private func stopAndRemoveProfile() async {
        guard let manager else { return }
        if let session = manager.connection as? NETunnelProviderSession {
            // Erase the saved key while the extension can still be asked. A stopped
            // one erases it at its next start, which a new profile makes stale.
            if session.status == .connected {
                _ = try? await sendProviderMessage(session, command: "forget")
            }
            session.stopVPNTunnel()
            for _ in 0..<50 {
                if session.status == .disconnected || session.status == .invalid { break }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }
        do {
            try await manager.removeFromPreferences()
            self.manager = nil
            status = "Not joined"
            detail = "The VPN has stopped."
            busy = false
        } catch {
            detail = "The tunnel profile could not be removed."
            busy = false
        }
    }

    /// Creates and starts the Packet Tunnel provider with no included routes.
    private func startExtension(
        deviceName: String
    ) async throws -> (session: NETunnelProviderSession, wasRunning: Bool) {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = managers.first ?? NETunnelProviderManager()
        let tunnelProtocol = NETunnelProviderProtocol()
        guard let tunnelIdentifier = Bundle.main.object(
            forInfoDictionaryKey: "InfraternalTunnelBundleIdentifier"
        ) as? String, !tunnelIdentifier.isEmpty else {
            throw JoinFlowError.extensionUnavailable
        }
        tunnelProtocol.providerBundleIdentifier = tunnelIdentifier
        tunnelProtocol.serverAddress = "Infraternal device join"
        // The extension ties its saved enrollment to this id, so a removed profile
        // or a reinstall never resumes an old one.
        let saved = (manager.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["profile"] as? String
        tunnelProtocol.providerConfiguration = [
            "hostname": deviceName,
            "profile": saved ?? UUID().uuidString,
        ]
        manager.protocolConfiguration = tunnelProtocol
        manager.localizedDescription = "Infraternal"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        guard let session = manager.connection as? NETunnelProviderSession else {
            throw JoinFlowError.extensionUnavailable
        }
        let wasRunning = session.status == .connected
        // Tell the extension this start is for a new join, not a resume.
        try session.startVPNTunnel(options: ["join": NSNumber(value: true)])
        self.manager = manager
        try await waitUntilConnected(session)
        return (session, wasRunning)
    }

    /// Waits quietly, for up to a minute, for the extension to be running. The
    /// extension holds this device's new key while the join waits for approval.
    private func waitUntilConnected(_ session: NETunnelProviderSession) async throws {
        var start = TunnelStart()
        for _ in 0..<300 {
            switch start.observe(TunnelStart.Status(session.status)) {
            case .up: return
            case .failed: throw JoinFlowError.extensionUnavailable
            case .waiting: try await Task.sleep(for: .milliseconds(200))
            }
        }
        throw JoinFlowError.extensionUnavailable
    }

    /// Opens the server page in Apple's system authentication sheet.
    private func openApprovalPage(_ url: URL) throws {
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: "infraternal") { [weak self] _, _ in
            Task { @MainActor in self?.authSession = nil }
        }
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = false
        authSession = session
        guard session.start() else {
            authSession = nil
            throw JoinFlowError.approvalPageUnavailable
        }
    }

    /// Sends one FFI-built request through the platform's ordinary HTTPS trust.
    private func send(_ request: HttpRequest) async throws -> HttpResponse {
        guard let url = URL(string: request.url) else { throw JoinFlowError.badURL }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = request.method
        urlRequest.allHTTPHeaderFields = request.headers
        urlRequest.httpBody = request.body
        urlRequest.httpShouldHandleCookies = false
        let (body, response) = try await httpSession.data(for: urlRequest)
        guard let http = response as? HTTPURLResponse else { throw JoinFlowError.badResponse }
        let retry = http.value(forHTTPHeaderField: "Retry-After").flatMap(UInt64.init)
        return HttpResponse(status: UInt16(clamping: http.statusCode), body: body, retryAfterSeconds: retry)
    }

    /// Calls the extension and returns its bytes or final link status.
    private func sendProviderMessage(
        _ session: NETunnelProviderSession,
        command: String? = nil,
        invitation: String? = nil
    ) async throws -> Data {
        let message = ProviderMessage(command: command, invitation: invitation)
        let encoded = try JSONEncoder().encode(message)
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(encoded) { response in
                    guard let response else {
                        continuation.resume(throwing: JoinFlowError.badResponse)
                        return
                    }
                    if let envelope = try? JSONDecoder().decode(ProviderReply.self, from: response) {
                        if let error = envelope.error {
                            continuation.resume(throwing: JoinFlowError.provider(error))
                        } else if let data = envelope.data {
                            continuation.resume(returning: data)
                        } else if let result = envelope.result {
                            continuation.resume(returning: result)
                        } else {
                            continuation.resume(returning: response)
                        }
                    } else {
                        continuation.resume(returning: response)
                    }
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

/// A request that waits for approval: its link and the words that identify it.
struct WaitingApproval {
    /// The server's approval page for this one request. It approves nothing
    /// without the owner's passkey.
    let link: URL
    /// The words the approval page must show.
    let words: [String]
}

/// One command that the app sends to its packet tunnel provider.
private struct ProviderMessage: Encodable {
    /// A control request for enrollment facts or the extension's idle footprint.
    let command: String?
    /// The approved join invitation passed to Rust in the extension.
    let invitation: String?
}

/// A provider reply carrying enrollment bytes, link status, or a safe error.
private struct ProviderReply: Decodable {
    /// Enrollment or status bytes wrapped by some provider replies.
    let data: Data?
    /// Alternate provider payload field used by the simulator transport.
    let result: Data?
    /// Safe error text returned when an extension step cannot complete.
    let error: String?
}

/// The status and measured values returned after the Rust link opens.
private struct JoinResult: Decodable {
    /// Human-readable extension link state.
    let status: String
    /// Round-trip time of the Rust device-link ping.
    let rttMilliseconds: UInt64?
    /// Time from receiving the invitation to the first successful link ping.
    let joinElapsedMilliseconds: UInt64?
    /// Physical-footprint readings collected by the extension.
    let memorySamples: [MemorySample]
    /// Where a failed join stopped, in words safe to show.
    let failure: String?
}

/// One phys_footprint sample returned from the Packet Tunnel extension.
private struct MemorySample: Decodable {
    /// Stage name that identifies when the extension was measured.
    let phase: String
    /// Physical-footprint byte count, absent if task_info did not return it.
    let bytes: UInt64?
}

/// Errors from the join flow.
private enum JoinFlowError: Error, CustomStringConvertible {
    case extensionUnavailable
    case approvalExpired
    case approvalPageUnavailable
    case badURL
    case badResponse
    case provider(String)

    /// A short error message that never includes HTTP response data or tokens.
    var description: String {
        switch self {
        case .extensionUnavailable: "The Packet Tunnel extension could not start."
        case .approvalExpired: "The device approval expired before it was approved."
        case .approvalPageUnavailable: "The server's approval page could not be opened."
        case .badURL: "The server returned an invalid request URL."
        case .badResponse: "The server or extension returned an invalid response."
        case let .provider(reason): "The extension could not finish the device join: \(reason)"
        }
    }
}

/// Reads the system's tunnel status into the app's own, which tests can drive.
private extension TunnelStart.Status {
    /// An unknown future status counts as invalid.
    init(_ status: NEVPNStatus) {
        switch status {
        case .disconnected: self = .disconnected
        case .connecting: self = .connecting
        case .connected: self = .connected
        case .reasserting: self = .reasserting
        case .disconnecting: self = .disconnecting
        case .invalid: self = .invalid
        @unknown default: self = .invalid
        }
    }
}

/// The one screen for starting the join and reading the current extension state.
private struct ContentView: View {
    /// The join flow and display state owned by the root app scene.
    @ObservedObject var model: JoinModel

    /// Presents server, device, join and measured memory state in one form.
    var body: some View {
        NavigationStack {
            Form {
                // While a request waits, the address cannot change: its words and
                // the ways to approve it take the top of the screen.
                if model.waiting == nil {
                    Section("Server") {
                        TextField("https://server.example", text: $model.server)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            .autocorrectionDisabled()
                        TextField("Device name", text: $model.deviceName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }
                Section("Device link") {
                    Label(model.status, systemImage: model.status == "Connected" ? "checkmark.circle.fill" : "network")
                    Text(model.detail).font(.footnote).foregroundStyle(.secondary)
                }
                if let waiting = model.waiting {
                    ApprovalSections(waiting: waiting, approveHere: model.approveHere)
                }
                Section {
                    Button("Join device", action: model.beginJoin)
                        .disabled(model.busy)
                    Button("Stop and remove VPN profile", role: .destructive, action: model.stop)
                        .disabled(!model.hasManager)
                }
            }
            .navigationTitle("Infraternal")
            .navigationBarTitleDisplayMode(.inline)
        }
        .fontDesign(.monospaced)
        .task { await model.loadExistingProfile() }
        .task { await model.watchTunnel() }
    }
}

/// The match words of a waiting request and the three ways to approve it: on
/// this device, by sending the link, or by showing its QR code to another one.
private struct ApprovalSections: View {
    /// The request that waits.
    let waiting: WaitingApproval
    /// Opens the approval page on this device.
    let approveHere: () -> Void

    /// Words first, because they are what the person compares.
    var body: some View {
        Section {
            // One word to a line, so no screen width breaks the row unevenly.
            VStack(spacing: 4) {
                ForEach(Array(waiting.words.enumerated()), id: \.offset) { _, word in
                    Text(word)
                }
            }
            .font(.title3.weight(.semibold))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Match words: \(waiting.words.joined(separator: ", "))")
        } header: {
            Text("Match words")
        } footer: {
            Text("Approve only if the approval page shows these words.")
        }
        Section {
            Button(action: approveHere) {
                Label("Approve on this device", systemImage: "person.badge.key")
            }
            ShareLink(item: waiting.link) {
                Label("Share approval link", systemImage: "square.and.arrow.up")
            }
            if let code = QRCode.image(for: waiting.link.absoluteString) {
                Image(decorative: code, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 220)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .accessibilityElement()
                    .accessibilityLabel("QR code of the approval link")
            }
        } header: {
            Text("Approve")
        } footer: {
            Text("Only the owner of the server can approve, with a passkey. The link ends after 10 minutes.")
        }
    }
}

/// A URLSession delegate that never follows redirects carrying join capabilities.
private final class NoHTTPRedirects: NSObject, URLSessionTaskDelegate {
    /// Returns the redirect response to the caller without forwarding its request body.
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
