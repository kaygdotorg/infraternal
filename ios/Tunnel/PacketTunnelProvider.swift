/// The Packet Tunnel provider: device join, saved enrollment and mesh tunnel (#580).

import Foundation
import Darwin
import Network
import NetworkExtension
import os

/// Owns the Rust join key and authenticated control connection.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    /// Records why a join stopped, in the words the app shows.
    private let logger = Logger(subsystem: "org.kayg.infraternal.ios", category: "join")
    /// Every start, join step, connection attempt and stop, with how long each took, in
    /// a file that outlives the extension so "Share diagnostics" still has the run that
    /// went wrong after a restart (#726). Each line also goes to the system log.
    private let journal = DiagnosticJournal(
        file: URL.applicationSupportDirectory.appending(path: "Diagnostics/tunnel.log"),
        echo: { Logger(subsystem: "org.kayg.infraternal.ios", category: "tunnel").notice("\($0, privacy: .public)") }
    )
    /// Rejects redirects so the one-time invitation stays on its approved origin.
    private let redirectDelegate = NoHTTPRedirects()
    /// Uses temporary networking state without inheriting app or browser cookies.
    private lazy var httpSession = URLSession(
        configuration: .ephemeral,
        delegate: redirectDelegate,
        delegateQueue: nil
    )
    /// The enrollment in charge: a new join once the app asks for one, otherwise a
    /// restored one.
    private var enrolled: Enrolled?
    /// The enrollment whose node is installed.
    private var meshEnrolment: Enrolled?
    /// The saved enrollment, in this extension's own keychain item.
    private let vault = EnrolmentVault(store: KeychainStore())
    /// The VPN profile this tunnel serves. A saved enrollment belongs to one profile.
    private var profile = ""
    /// Set by a stop, so work still starting installs nothing.
    private var stopping = false
    /// Serializes session publication against an asynchronous tunnel stop.
    private let sessionLock = NSLock()
    /// The active public HTTPS carrier and its encrypted byte pumps.
    private var control: HTTPSDeviceControl?
    /// The mesh worker belongs to the provider and persists across control carriers.
    private var meshSession: DeviceMeshSession?
    /// Retired mesh workers that may still be stopping.
    private let teardowns = Teardowns()
    /// Settings clears waiting for the system.
    fileprivate lazy var settingsClears = SettingsClears(unconfirmed: { [weak self] in
        self?.cancelTunnelWithError(TunnelEnd.settingsUnconfirmed)
    })
    /// One packet pump for the lifetime of the mesh interface.
    private var packetPump: PacketPump?
    /// Reconnects the device control stream after a transport loss.
    private var reconnect: Task<Void, Never>?
    /// Watches the default network so a usable replacement need not wait for a keepalive timeout.
    private var pathMonitor: NWPathMonitor?
    /// Relay path and sleep state for this provider run.
    private var relayUnderlay = RelayUnderlayState()
    /// The readable device label sent to the server for owner approval.
    private var hostname = "iPhone"
#if INFRATERNAL_RELAY_DIAGNOSTICS
    /// Local identity for diagnostics across two reads of the same provider.
    private let diagnosticsInstance = UUID()
#endif

    /// Brings up a route-free tunnel, then resumes the saved enrollment unless the
    /// app started the tunnel to join anew.
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration
        hostname = configuration?["hostname"] as? String ?? hostname
        settingsClears.tunnelStarting()
        let profile = configuration?["profile"] as? String ?? ""
        sessionLock.withLock {
            self.profile = profile
            stopping = false
            enrolled = nil
            cachedHostId = nil
            relayUnderlay.reset()
        }
        let forget = (options?["forget"] as? NSNumber)?.boolValue ?? false
        let join = (options?["join"] as? NSNumber)?.boolValue ?? false
        let plan = StartPlan.of(join: join, forget: forget, savedHere: !forget && holdsSavedJoin(profile))
        journal.note("tunnel start: plan \(plan), join asked \(join), forget asked \(forget)")
        if plan == .joinFresh {
            do {
                try eraseSavedJoin()
            } catch {
                journal.note("tunnel start failed: the old join could not be erased")
                completionHandler(error)
                return
            }
        }
        let settingUp = journal.begin("tunnel.settings")

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.7.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = []
        settings.ipv4Settings = ipv4
        setTunnelNetworkSettings(settings) { [weak self] error in
            settingUp.end(error == nil ? "ok" : "refused: \(error.map { String(describing: $0) } ?? "")")
            completionHandler(error)
            if error == nil && plan == .resume { self?.resumeSavedEnrolment() }
        }
    }

    /// The enrolled device UUID cached in memory so 2 s status reports never read Keychain (J1722 P3-A).
    private var cachedHostId: String?

    /// Erase the saved join and mesh directory and clear the cached host ID (J1722 P3-B).
    private func eraseSavedJoin() throws {
        sessionLock.withLock { self.cachedHostId = nil }
        try vault.eraseJoin(meshDirectory: Self.meshDirectoryURL)
    }

    /// Forget one saved enrollment key handle and clear the cached host ID (J1722 P3-B).
    private func forgetSavedJoin(keyHandle: Data) {
        sessionLock.withLock { self.cachedHostId = nil }
        vault.forget(keyHandle: keyHandle)
    }

    /// Extract the device's `host_id` from a saved enrollment JSON payload, the
    /// bytes Rust's `stored_enrolment` returned.
    private static func extractHostId(from enrolment: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: enrolment) as? [String: Any] else {
            return nil
        }
        return json["host_id"] as? String
    }

    /// Starts the saved enrollment's node and keeps trying to reach the server. No
    /// packet moves until the server's policy arrives, as after a first join.
    private func resumeSavedEnrolment() {
        let profile = sessionLock.withLock { self.profile }
        Task {
            var phase = journal.begin("resume.load")
            let saved: SavedEnrolment
            do {
                guard !profile.isEmpty, let found = try vault.load(profile: profile) else {
                    phase.end("nothing saved")
                    endResume(.notJoined, keyHandle: nil)
                    return
                }
                saved = found
                let parsedHostId = Self.extractHostId(from: saved.enrolment)
                sessionLock.withLock { self.cachedHostId = parsedHostId }
            } catch {
                phase.end("unreadable")
                endResume(.savedEnrolmentUnreadable, keyHandle: nil)
                return
            }
            phase = phase.next("resume.restore")
            let restored: Enrolled
            do {
                let join = try DeviceJoin.restore(
                    signer: DeviceIdentity(handle: saved.keyHandle),
                    record: saved.enrolment,
                    serverLeaf: saved.serverLeaf,
                    memory: SavedLeaf(vault: vault, keyHandle: saved.keyHandle)
                )
                restored = Enrolled(join: join, keyHandle: saved.keyHandle)
            } catch TunnelError.Join {
                // Expired, altered or issued to another key: it can never work again.
                phase.end("unusable, forgotten")
                forgetSavedJoin(keyHandle: saved.keyHandle)
                endResume(.savedEnrolmentUnusable, keyHandle: saved.keyHandle)
                return
            } catch {
                // The key or runtime failed this time. Keep the record; a new join
                // replaces it if the failure lasts.
                phase.end("failed: \(error)")
                endResume(.savedEnrolmentUnreadable, keyHandle: saved.keyHandle)
                return
            }
            phase = phase.next("resume.mesh")
            let wanted = sessionLock.withLock {
                guard !stopping, enrolled == nil else { return false }
                enrolled = restored
                return true
            }
            guard wanted else {
                phase.end("superseded")
                return
            }
            do {
                let mesh = try restored.join.meshSession(
                    directory: Self.meshDirectory(),
                    settings: PacketFlowSettings(provider: self)
                )
                guard installMesh(mesh, for: restored), startControl(mesh, connection: nil) else {
                    phase.end("superseded")
                    teardowns.begin(mesh)
                    return
                }
                // The control loop logs its own attempts from here.
                phase.end()
            } catch {
                phase.end("failed: \(error)")
                endResume(.savedEnrolmentUnreadable, keyHandle: saved.keyHandle)
            }
        }
    }

    /// Takes the tunnel down for a failed resume, unless it was stopped or a new
    /// join has taken over meanwhile.
    private func endResume(_ reason: TunnelEnd, keyHandle: Data?) {
        let current = sessionLock.withLock {
            !stopping && (enrolled == nil || enrolled?.keyHandle == keyHandle)
        }
        journal.note("resume ended: \(reason)\(current ? "" : " (ignored, superseded)")")
        if current { cancelTunnelWithError(reason) }
    }

    /// Closes the connection and interrupts both byte pumps on tunnel stop.
    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        journal.note("tunnel stop: system reason \(reason.rawValue)")
        // Stopping removes the settings, so no worker needs to wait for a clear.
        settingsClears.tunnelStopping()
        sessionLock.withLock { endSession() }?.close()
        // The system may end the process once this reports back, so wait until
        // every worker, including one that retired itself, has released its state.
        Task { [teardowns] in
            await teardowns.finished()
            completionHandler()
        }
    }

    /// Handles enrollment facts and a single URLSession-backed Rust join.
    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        guard let message = try? JSONDecoder().decode(ProviderCommand.self, from: messageData) else {
            completionHandler(nil)
            return
        }

        if message.command == ForgetMessage.everywhere || message.command == ForgetMessage.hereOnly {
            let everywhere = message.command == ForgetMessage.everywhere
            Task { [weak self] in
                let reply = await self?.forget(everywhere: everywhere)
                    ?? ForgetMessage.Reply(erased: false, server: .unreachable)
                completionHandler(try? JSONEncoder().encode(reply))
            }
            return
        }
        if message.command == "report" {
            answerReport(completionHandler)
            return
        }
        if message.command == DiagnosticsBundle.command {
            answerDiagnostics(completionHandler)
            return
        }
#if INFRATERNAL_RELAY_DIAGNOSTICS
        if message.command == "diagnostics" {
            completionHandler(try? JSONEncoder().encode(readDiagnostics()))
            return
        }
#endif
        if message.command == "enrolment" {
            // An installed node means the server accepted a join. Another key now
            // would add a second device and drop this one.
            let (installed, profile) = sessionLock.withLock { (meshSession != nil, self.profile) }
            if installed || holdsSavedJoin(profile) {
                completionHandler(try? JSONEncoder().encode(["error": MeshReport.alreadyJoined]))
                return
            }
            do {
                completionHandler(try beginEnrolment())
            } catch {
                completionHandler(errorReply())
            }
            return
        }
        if message.command == "memory" {
            let (connected, link) = sessionLock.withLock {
                (control?.isReady ?? false, enrolled?.join.status() ?? .notJoined)
            }
            let reply = JoinStatusReply(
                status: connected ? "Connected" : link.description,
                rttMilliseconds: nil,
                joinElapsedMilliseconds: nil,
                memorySamples: [MemorySample(phase: "idle", bytes: processFootprint())]
            )
            completionHandler(try? JSONEncoder().encode(reply))
            return
        }
        guard let invitation = message.invitation,
              let attempt = sessionLock.withLock({ enrolled }) else {
            completionHandler(errorReply())
            return
        }
        let join = attempt.join
        Task {
            let startedAt = ProcessInfo.processInfo.systemUptime
            var samples = [MemorySample(phase: "join_start", bytes: processFootprint())]
            var startedConnection: HTTPSDeviceControl?
            var startedMesh: DeviceMeshSession?
            var step = JoinStop.Step.request
            var phase = journal.begin("join.request")
            do {
                let request = try join.prepareJoin(invitationJson: invitation)
                samples.append(MemorySample(phase: "csr_ready", bytes: processFootprint()))
                guard let url = URL(string: request.url) else {
                    phase.end("no server address")
                    completionHandler(errorReply(JoinStop.failed(at: step, by: TunnelError.Join)))
                    return
                }
                var urlRequest = URLRequest(url: url)
                urlRequest.httpMethod = "POST"
                urlRequest.setValue(request.contentType, forHTTPHeaderField: "Content-Type")
                urlRequest.setValue("application/json", forHTTPHeaderField: "Accept")
                urlRequest.httpBody = request.body
                urlRequest.httpShouldHandleCookies = false
                step = .server
                phase = phase.next("join.server")
                let (body, response) = try await httpSession.data(for: urlRequest)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                    phase.end("refused with HTTP \(status)")
                    completionHandler(errorReply(JoinStop.refused(status: status)))
                    return
                }
                samples.append(MemorySample(phase: "http_reply", bytes: processFootprint()))
                step = .certificate
                phase = phase.next("join.certificate")
                try join.finishJoin(response: body)
                samples.append(MemorySample(phase: "certificate_verified", bytes: processFootprint()))
#if targetEnvironment(simulator)
                let carrier = try join.startHttpsCarrier()
#else
                step = .mesh
                phase = phase.next("join.mesh")
                let mesh = try join.meshSession(
                    directory: Self.meshDirectory(),
                    settings: PacketFlowSettings(provider: self)
                )
                startedMesh = mesh
                guard installMesh(mesh, for: attempt) else {
                    throw TunnelError.Network
                }
                let carrier = try mesh.startHttps()
#endif
                step = .link
                phase = phase.next("join.link", "waiting for the server's policy")
                let connection = try openControl(carrier)
                startedConnection = connection
                let replaced = sessionLock.withLock {
                    guard enrolled === attempt else { return false }
                    control?.close()
                    control = connection
                    return true
                }
                guard replaced else {
                    connection.close()
                    completionHandler(errorReply())
                    return
                }
#if targetEnvironment(simulator)
                let rtt: UInt64? = try await carrier.firstPingMillis()
#else
                try await carrier.waitForMesh()
                step = .packets
                phase = phase.next("join.packets")
                _ = try mesh.packetFlow()
                guard startControl(mesh, connection: connection) else {
                    throw TunnelError.Network
                }
                // The server has accepted this enrollment, so it is worth keeping.
                save(attempt)
                let rtt: UInt64? = nil
#endif
                guard sessionLock.withLock({ control === connection }) else {
                    phase.end("superseded")
                    completionHandler(errorReply())
                    return
                }
                phase.end()
                samples.append(MemorySample(phase: "control_connected", bytes: processFootprint()))
                let reply = JoinStatusReply(
                    status: "Connected",
                    rttMilliseconds: rtt,
                    joinElapsedMilliseconds: UInt64(max(0, (ProcessInfo.processInfo.systemUptime - startedAt) * 1000)),
                    memorySamples: samples
                )
                completionHandler(try JSONEncoder().encode(reply))
            } catch {
                if let connection = startedConnection {
                    sessionLock.withLock {
                        if control === connection { control = nil }
                    }
                    connection.close()
                }
                phase.end("failed: \(JoinStop.failed(at: step, by: error))")
                // Answer the app first: retiring a revoked enrolment takes the tunnel down.
                completionHandler(errorReply(JoinStop.failed(at: step, by: error)))
                if let mesh = startedMesh { retireMesh(mesh) }
            }
        }
    }

    /// Answer the app's question about the server link and the mesh peers. Asking
    /// the engine can wait for its worker, so it happens off the message queue.
    private func answerReport(_ completionHandler: @escaping (Data?) -> Void) {
        let (mesh, signedIn, hostId) = sessionLock.withLock {
            (meshSession, control?.isReady ?? false, self.cachedHostId)
        }
        Task.detached {
            let peers = mesh?.peerPaths()?.map { path in
                PeerLine(
                    address: path.address,
                    endpoint: path.endpoint,
                    handshakeAgeSeconds: path.handshakeAgeSecs,
                    receivedBytes: path.receivedBytes,
                    sentBytes: path.sentBytes,
                    name: path.name,
                    node: path.node
                )
            }
            completionHandler(try? JSONEncoder().encode(
                MeshReport(keepsJoin: mesh != nil, signedIn: signedIn, peers: peers, hostId: hostId)
            ))
        }
    }

    /// Answer "Share diagnostics" (#726): this extension's journal and system log, the
    /// Rust workers' record, and a snapshot of the tunnel's state, all redacted. Reading
    /// the system log takes a moment, so it runs off the message queue.
    private func answerDiagnostics(_ completionHandler: @escaping (Data?) -> Void) {
        let (mesh, controlReady, state, path) = sessionLock.withLock {
            (meshSession, control?.isReady ?? false,
             "profile set \(!profile.isEmpty), enrolled \(enrolled != nil), mesh installed \(meshSession != nil), "
                + "control \(control == nil ? "none" : (control?.isReady == true ? "ready" : "not ready")), "
                + "reconnect loop \(reconnect != nil), packets \(packetPump != nil), stopping \(stopping)",
             pathMonitor?.currentPath)
        }
        let journal = journal
        let footprint = processFootprint()
        Task.detached {
            var lines = ["provider: \(state)", "signed in: \(controlReady)"]
            if let path {
                let kinds = path.availableInterfaces.map { "\($0.name) (\($0.type))" }.joined(separator: ", ")
                lines.append("network: \(path.status), interfaces \(kinds), expensive \(path.isExpensive), "
                    + "constrained \(path.isConstrained), IPv4 \(path.supportsIPv4), IPv6 \(path.supportsIPv6)")
            } else {
                lines.append("network: not watched (no mesh installed)")
            }
            if let mesh {
                lines.append("mesh: \(mesh.diagnosticState())")
                for peer in mesh.peerPaths() ?? [] {
                    let handshake = peer.handshakeAgeSecs.map { "\($0) s ago" } ?? "never"
                    lines.append("peer \(peer.name ?? "unnamed") \(peer.address): path \(peer.endpoint ?? "none"), "
                        + "handshake \(handshake), received \(peer.receivedBytes) B, sent \(peer.sentBytes) B")
                }
            }
            lines.append("memory footprint: \(footprint.map { "\($0) B" } ?? "unknown")")
            let bundle = DiagnosticsBundle(files: [
                "tunnel-state.txt": Redaction.scrub(lines.joined(separator: "\n")) + "\n",
                "tunnel-journal.txt": journal.contents(),
                "tunnel-rust.txt": Redaction.scrub(tunnelDiagnosticLines().joined(separator: "\n")) + "\n",
                "tunnel-system-log.txt": LogExport.recent(),
            ])
            completionHandler(try? JSONEncoder().encode(bundle))
        }
    }

    /// Whether a join is saved for `profile`, or the store cannot say: either way
    /// another join would add a second device.
    private func holdsSavedJoin(_ profile: String) -> Bool {
        guard !profile.isEmpty else { return false }
        do {
            return try vault.load(profile: profile) != nil
        } catch {
            return true
        }
    }

    /// Drop the session and its enrollment, so nothing can publish, reconnect or
    /// save for them. Returns the connection to close. The caller holds the lock.
    private func endSession() -> HTTPSDeviceControl? {
        stopping = true
        enrolled = nil
        meshEnrolment = nil
        cachedHostId = nil
        reconnect?.cancel()
        reconnect = nil
        stopWatchingUnderlay()
        packetPump?.stop()
        packetPump = nil
        if let mesh = meshSession { teardowns.begin(mesh) }
        meshSession = nil
        let previous = control
        control = nil
        return previous
    }

    /// Forget this phone's join (#726). With `everywhere`, first ask the server to
    /// retire this device with a request signed by its own key, and erase only once
    /// the server has; without it, erase here only, as the person chose.
    private func forget(everywhere: Bool) async -> ForgetMessage.Reply {
        sessionLock.withLock { endSession() }?.close()
        await teardowns.finished()
        let server = everywhere ? await retireOnServer() : .skipped
        guard server.allowsErase else {
            logger.notice("J726_FORGET_KEPT server=\(server.rawValue, privacy: .public)")
            return ForgetMessage.Reply(erased: false, server: server)
        }
        let erased = eraseEverything()
        logger.notice("J726_FORGET server=\(server.rawValue, privacy: .public) erased=\(erased, privacy: .public)")
        return ForgetMessage.Reply(erased: erased, server: server)
    }

    /// Ask the server to retire the saved join with its own key. The request carries
    /// no token or secret: a signature the server checks against this device's
    /// certificate. No redirect is followed, so it reaches only the enrolled origin.
    private func retireOnServer() async -> ServerRetirement {
        let profile = sessionLock.withLock { self.profile }
        // `peek`, not `load`: `load` erases a record it cannot use, which would
        // turn an unreadable join into "nothing saved" and let the phone erase
        // itself while the server still lists it.
        let found = vault.peek(profile: profile)
        if let outcome = found.outcomeWithoutRequest { return outcome }
        guard case .matched(let saved) = found else { return .unreadable }
        let request: JoinHttpRequest
        do {
            request = try deviceRetirementRequest(
                signer: DeviceIdentity(handle: saved.keyHandle),
                record: saved.enrolment
            )
        } catch {
            return .unreadable
        }
        guard let url = URL(string: request.url) else { return .unreadable }
        var urlRequest = URLRequest(url: url, timeoutInterval: 15)
        urlRequest.httpMethod = "POST"
        urlRequest.setValue(request.contentType, forHTTPHeaderField: "Content-Type")
        urlRequest.httpBody = request.body
        urlRequest.httpShouldHandleCookies = false
        let status = try? await (httpSession.data(for: urlRequest).1 as? HTTPURLResponse)?.statusCode
        return ServerRetirement.of(status: status)
    }

    /// Erase the saved join and the node's directory, once every session has ended
    /// and released its files. Reports whether both are gone.
    private func eraseEverything() -> Bool {
        do {
            try eraseSavedJoin()
            return true
        } catch {
            logger.error("J580_FORGET_FAILED \(String(describing: type(of: error)), privacy: .public)")
            return false
        }
    }

    /// Open a platform-trusted WebSocket for the enrolled origin.
    private func openControl(_ carrier: DeviceHttpsCarrier) throws -> HTTPSDeviceControl {
        guard let address = URL(string: carrier.websocketUrl()) else {
            carrier.close()
            throw TunnelError.Network
        }
        return HTTPSDeviceControl(socket: httpSession.webSocketTask(with: address), carrier: carrier)
    }

    /// Start a join under a new identity key. The saved enrollment stays until this
    /// one has been accepted.
    private func beginEnrolment() throws -> Data {
        let identity = try DeviceIdentity()
        let join = try DeviceJoin(signer: identity)
        try join.rememberServerLeaves(memory: SavedLeaf(vault: vault, keyHandle: identity.handle))
        let request = try join.enrolmentRequest(hostname: hostname)
        sessionLock.withLock { enrolled = Enrolled(join: join, keyHandle: identity.handle) }
        return request
    }

    /// Keep an accepted enrollment for the next tunnel start. A failure leaves this
    /// tunnel working and only means a new approval later.
    private func save(_ attempt: Enrolled) {
        do {
            // Under the lock, so an erase that has ended this session cannot be
            // followed by a save of it.
            try sessionLock.withLock {
                guard !stopping, enrolled === attempt, !profile.isEmpty else { return }
                let enrolment = try attempt.join.storedEnrolment()
                try vault.save(SavedEnrolment(
                    profile: profile,
                    keyHandle: attempt.keyHandle,
                    enrolment: enrolment,
                    serverLeaf: attempt.join.serverLeaf()
                ))
                self.cachedHostId = Self.extractHostId(from: enrolment)
            }
        } catch {
            Logger(subsystem: "InfraternalTunnel", category: "enrolment")
                .error("The enrollment could not be saved: \(String(describing: error), privacy: .public)")
        }
    }

    /// Make the new enrollment the only one that can publish packets or reconnect.
    private func installMesh(_ mesh: DeviceMeshSession, for attempt: Enrolled) -> Bool {
        sessionLock.withLock {
            guard !stopping, enrolled === attempt else { return false }
            reconnect?.cancel()
            reconnect = nil
            stopWatchingUnderlay()
            packetPump?.stop()
            packetPump = nil
            if let previous = meshSession { teardowns.begin(previous) }
            control?.close()
            control = nil
            meshSession = mesh
            meshEnrolment = attempt
            return true
        }
    }

    /// Keep one control connection for the installed node, making the first one when
    /// given none. Packet delivery starts once a connection carries the policy, and
    /// the interface stays in place as connections change.
    private func startControl(_ mesh: DeviceMeshSession, connection: HTTPSDeviceControl?) -> Bool {
        sessionLock.withLock {
            guard meshSession === mesh, control === connection, reconnect == nil else { return false }
            let keeper = ControlKeeper(
                enrolment: mesh,
                current: connection,
                open: { [weak self] in
                    guard let self else { throw TunnelError.Network }
                    return try self.openControl(mesh.startHttps())
                },
                adopt: { [weak self] replacement in
                    self?.adopt(replacement, for: mesh) ?? false
                },
                connected: { [weak self] _ in
                    guard let self else { return }
                    self.sessionLock.withLock { self.startPackets(for: mesh) }
                },
                note: { [journal] in journal.note($0) }
            )
            watchUnderlay(for: keeper, mesh: mesh)
            reconnect = Task { [weak self] in
                if await keeper.run() { self?.retireMesh(mesh) }
            }
            if connection != nil { startPackets(for: mesh) }
            return true
        }
    }

    /// Start packet delivery once for the installed node. The caller holds the
    /// session lock.
    private func startPackets(for mesh: DeviceMeshSession) {
        guard meshSession === mesh, packetPump == nil, let endpoint = try? mesh.packetFlow() else {
            return
        }
        do {
            try mesh.startRelay(platform: PlatformRelayWebSocket(session: httpSession, note: { [journal] in
                journal.note($0)
            }))
            journal.note("relay worker started")
        } catch {
            logger.error("The relay worker could not start.")
            journal.note("relay worker could not start: \(error)")
        }
        packetPump = PacketPump(system: packetFlow, endpoint: endpoint, refused: { [weak self, weak mesh] in
            guard let mesh else { return }
            self?.retireMesh(mesh, because: .packetsRefused)
        })
    }

    /// Publish a replacement carrier only while its enrollment still owns the provider.
    private func adopt(_ replacement: HTTPSDeviceControl, for mesh: DeviceMeshSession) -> Bool {
        sessionLock.withLock {
            guard meshSession === mesh, !Task.isCancelled else { return false }
            control = replacement
            return true
        }
    }

    /// Start watching after the interface is installed. The caller holds the session lock.
    private func watchUnderlay(for keeper: ControlKeeper<HTTPSDeviceControl>, mesh: DeviceMeshSession) {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self, weak keeper, weak mesh] path in
            let underlay = Underlay(path)
            keeper?.pathChanged(to: underlay)
            guard let self, let mesh else { return }
            self.sessionLock.withLock {
                guard self.meshSession === mesh,
                      let available = self.relayUnderlay.observe(underlay) else { return }
                mesh.setRelayUnderlay(available: available)
            }
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "infraternal.tunnel.underlay"))
    }

    /// Cancel the observation before the provider installs a new mesh.
    private func stopWatchingUnderlay() {
        pathMonitor?.cancel()
        pathMonitor = nil
        relayUnderlay.reset()
    }

    /// End relay dials and sockets while the system suspends the provider.
    override func sleep(completionHandler: @escaping () -> Void) {
        journal.note("system sleep")
        sessionLock.withLock {
            relayUnderlay.suspend()
            meshSession?.setRelayUnderlay(available: false)
        }
        completionHandler()
    }

    /// Recheck the physical network after sleep even when the interface stayed the same.
    override func wake() {
        journal.note("system wake")
        sessionLock.withLock {
            let path = pathMonitor.map { Underlay($0.currentPath) }
            if let available = relayUnderlay.resume(on: path) {
                meshSession?.setRelayUnderlay(available: available)
            }
        }
    }

    /// Tear down only this enrollment so a stale attempt cannot clear a newer provider session.
    private func retireMesh(_ mesh: DeviceMeshSession, because failure: TunnelEnd? = nil) {
        let keyHandle = sessionLock.withLock {
            meshSession === mesh ? meshEnrolment?.keyHandle : nil
        }
        journal.note("mesh retired: access ended \(mesh.isRetired()), reason \(failure.map { "\($0)" } ?? "none")")
        retireEnrolment(mesh, because: failure, teardowns: teardowns, detach: {
            sessionLock.withLock {
                guard meshSession === mesh else { return false }
                reconnect?.cancel()
                reconnect = nil
                stopWatchingUnderlay()
                packetPump?.stop()
                packetPump = nil
                control?.close()
                control = nil
                meshSession = nil
                meshEnrolment = nil
                cachedHostId = nil
                return true
            }
        }, forget: { [weak self] in
            if let keyHandle { self?.forgetSavedJoin(keyHandle: keyHandle) }
        }, cancelTunnel: { [weak self] end in
            self?.cancelTunnelWithError(end)
        })
    }

    /// Where the mesh node keeps its `WireGuard` key, policy and peer state.
    private static var meshDirectoryURL: URL {
        URL.applicationSupportDirectory.appending(path: "MeshNode", directoryHint: .isDirectory)
    }

    /// Prepare extension-owned WireGuard state that remains readable after the first device unlock.
    private static func meshDirectory() throws -> String {
        var directory = meshDirectoryURL
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [
            .posixPermissions: 0o700,
            .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
        ])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        return directory.path(percentEncoded: false)
    }

    /// Encodes a failure without leaking response text or join bytes. `failure`
    /// comes from ``JoinStop``, and is also logged.
    private func errorReply(_ failure: String? = nil) -> Data? {
        if let failure { logger.error("J580_JOIN_STOPPED \(failure, privacy: .public)") }
        return try? JSONEncoder().encode(JoinStatusReply(
            status: "Join failed",
            rttMilliseconds: nil,
            joinElapsedMilliseconds: nil,
            memorySamples: [MemorySample(phase: "join_failed", bytes: processFootprint())],
            failure: failure
        ))
    }

    /// Reads the physical footprint the OS uses for its extension memory limit.
    private func processFootprint() -> UInt64? {
        processVMInfo()?.info.phys_footprint
    }

    /// Read the kernel's task counters and length so callers can check optional fields.
    private func processVMInfo() -> (info: task_vm_info_data_t, bytesRead: Int)? {
        var info = task_vm_info_data_t()
        let wordSize = MemoryLayout<integer_t>.size
        let capacity = MemoryLayout<task_vm_info_data_t>.size / wordSize
        var count = mach_msg_type_number_t(capacity)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return nil }
        return (info, Int(count) * wordSize)
    }

#if INFRATERNAL_RELAY_DIAGNOSTICS
    /// Read cumulative counters only when the app asks. The raw monotonic clock spans sleep.
    private func readDiagnostics() -> ExtensionDiagnostics {
        let memory = processVMInfo()
        let peak: UInt64?
        if let memory,
           let offset = MemoryLayout<task_vm_info_data_t>.offset(of: \.ledger_phys_footprint_peak),
           memory.bytesRead >= offset + MemoryLayout<Int64>.size,
           memory.info.ledger_phys_footprint_peak > 0 {
            peak = max(memory.info.phys_footprint, UInt64(memory.info.ledger_phys_footprint_peak))
        } else {
            peak = nil
        }
        var power = task_power_info_data_t()
        let capacity = MemoryLayout<task_power_info_data_t>.size / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(capacity)
        let result = withUnsafeMutablePointer(to: &power) {
            $0.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(mach_task_self_, task_flavor_t(TASK_POWER_INFO), $0, &count)
            }
        }
        return ExtensionDiagnostics(
            instance: diagnosticsInstance,
            clockNanoseconds: clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW),
            footprint: memory?.info.phys_footprint,
            peakFootprint: peak,
            interruptWakeups: result == KERN_SUCCESS ? power.task_interrupt_wakeups : nil,
            platformIdleWakeups: result == KERN_SUCCESS ? power.task_platform_idle_wakeups : nil
        )
    }
#endif
}

/// A Rust join and the identity key it was approved for.
private final class Enrolled {
    /// The enrollment's Rust state.
    let join: DeviceJoin
    /// The key's handle, which names the saved record.
    let keyHandle: Data

    /// Pairs `join` with the key it uses.
    init(join: DeviceJoin, keyHandle: Data) {
        self.join = join
        self.keyHandle = keyHandle
    }
}

/// Saves a rise of the server-certificate floor with the enrollment that saw it.
private final class SavedLeaf: ServerLeafMemory, @unchecked Sendable {
    /// Where the enrollment is kept.
    private let vault: EnrolmentVault
    /// The enrollment's key handle.
    private let keyHandle: Data

    /// Reports rises for the enrollment using `keyHandle`.
    init(vault: EnrolmentVault, keyHandle: Data) {
        self.vault = vault
        self.keyHandle = keyHandle
    }

    /// Records the newest accepted server certificate time.
    func rememberServerLeaf(notBefore: Int64) {
        vault.raiseServerLeaf(notBefore, for: keyHandle)
    }
}

/// Reads the facts the reconnect loop compares from a system path.
private extension Underlay {
    /// Capture only the parts relevant to replacing a TCP carrier.
    init(_ path: Network.NWPath) {
        let preferred = path.availableInterfaces.first { interface in
            switch interface.type {
            case .wifi, .cellular, .wiredEthernet:
                path.usesInterfaceType(interface.type)
            default:
                false
            }
        }
        self.init(
            isUsable: path.status == .satisfied,
            interface: preferred.map { "\($0.name)/\($0.index)" }
        )
    }
}

/// Adapts the provider's documented packet flow to the shared pump.
extension NEPacketTunnelFlow: PacketSystem {
    /// Reads one batch. The pump asks again after handing it on.
    func readBatch(_ deliver: @escaping ([Data]) -> Void) {
        readPackets { packets, _ in deliver(packets) }
    }

    /// Restore the platform's address-family metadata from validated IP bytes.
    func writeBatch(_ packets: [Data]) -> Bool {
        let families = packets.map { packet in
            NSNumber(value: (packet.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET)
        }
        return writePackets(packets, withProtocols: families)
    }
}

/// The Rust packet pair is the pump's mesh side.
extension DevicePacketFlow: PacketEndpoint {}

/// The Rust mesh session is the enrolment the reconnect loop authenticates as.
extension DeviceMeshSession: TunnelEnrolment {}

/// Installs one complete snapshot using the provider's documented settings API.
final class PacketFlowSettings: DevicePacketSettingsOwner, @unchecked Sendable {
    /// Settings are scoped to this provider instance, even after it stops.
    private weak var provider: PacketTunnelProvider?

    /// Bind the Rust worker's settings callback to its originating provider.
    init(provider: PacketTunnelProvider) { self.provider = provider }

    /// Reports the OS callback to Rust so the worker can commit or restore its snapshot.
    func installSettings(
        settings: DevicePacketSettings?,
        completion: DevicePacketSettingsCompletion
    ) {
        guard let provider else {
            // With the provider gone there are no settings left to clear.
            completion.finish(installed: settings == nil)
            return
        }
        guard let settings else {
            provider.settingsClears.clear(submit: { done in
                provider.setTunnelNetworkSettings(nil) { error in done(error == nil) }
            }, answer: { cleared in
                completion.finish(installed: cleared)
            })
            return
        }
        provider.setTunnelNetworkSettings(Self.makeSettings(settings)) { error in
            completion.finish(installed: error == nil)
        }
    }

    /// Applies exact routes to each mesh peer in its own address family.
    private static func makeSettings(_ plan: DevicePacketSettings) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let hostMask = "255.255.255.255"
        let hostPrefix = NSNumber(value: 128)
        let ipv4 = NEIPv4Settings(addresses: [plan.ipv4], subnetMasks: [hostMask])
        let ipv6 = NEIPv6Settings(addresses: [plan.ipv6], networkPrefixLengths: [hostPrefix])
        ipv4.includedRoutes = plan.ipv4Peers.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: hostMask)
        }
        ipv6.includedRoutes = plan.ipv6Peers.map {
            NEIPv6Route(destinationAddress: $0, networkPrefixLength: hostPrefix)
        }
        settings.ipv4Settings = ipv4
        settings.ipv6Settings = ipv6
        settings.mtu = NSNumber(value: plan.mtu)
        return settings
    }
}

/// One control connection: inner TLS ciphertext over the system-validated public WebSocket.
private final class HTTPSDeviceControl: ControlConnection {
    /// Rust's bounded inner TLS carrier.
    private let carrier: DeviceHttpsCarrier
    /// Moves ciphertext both ways.
    private let bridge: CiphertextBridge
    /// Whether the device has seen an authenticated Pong and the worker is still live.
    var isReady: Bool { carrier.isReady() }

    /// Start both directions. The platform WebSocket validates the invitation's HTTPS origin.
    init(socket: URLSessionWebSocketTask, carrier: DeviceHttpsCarrier) {
        self.carrier = carrier
        socket.maximumMessageSize = 64 * 1024
        socket.resume()
        bridge = CiphertextBridge(socket: socket, carrier: carrier)
    }

    /// Wait until the control worker has processed any final authenticated message.
    func waitForEnd() async { await carrier.waitForEnd() }

    /// Wait for an authenticated policy update on this connection.
    func waitForMesh() async throws { try await carrier.waitForMesh() }

    /// Cancel both ciphertext pumps and close their transports.
    func close() { bridge.close() }
}

/// Opens the enrolled relay route with the system's HTTPS trust.
private final class PlatformRelayWebSocket: DeviceRelayWebSocket, @unchecked Sendable {
    /// The provider's HTTPS session, with its existing trust and cookie policy.
    private let session: URLSession
    /// Adds a line to the extension's diagnostic journal.
    private let note: @Sendable (String) -> Void

    /// Use the same session as the device control carrier, and log each dial's outcome.
    init(session: URLSession, note: @escaping @Sendable (String) -> Void) {
        self.session = session
        self.note = note
    }

    /// Start a bounded byte pump for one dial. Rust owns the inner TLS session.
    ///
    /// When the dial ends, its outcome goes to both diagnostic records, read before
    /// this side closes the socket so our own cancel never hides the server's answer.
    func openRelaySocket(carrier: RelayHttpsCarrier) throws {
        guard let address = URL(string: carrier.websocketUrl()) else {
            throw TunnelError.Network
        }
        let socket = session.webSocketTask(with: address)
        socket.maximumMessageSize = 64 * 1024
        let started = ContinuousClock.now
        socket.resume()
        Task { [note] in
            let connection = RelaySocketKeeper(socket: socket, carrier: carrier)
            await carrier.waitForEnd()
            let outcome = Self.outcome(of: socket, after: started)
            carrier.noteOutcome(outcome: outcome)
            note("relay dial \(carrier.dialNumber()) \(outcome)")
            connection.close()
        }
    }

    /// Describes how far one relay WebSocket got: the HTTP status of the upgrade, the
    /// close code and the server's reason if it closed, and the network error if any.
    /// A status of 101 with no close and no error means the WebSocket was up and Rust
    /// ended the dial, so the failure is in the relay's own handshake.
    static func outcome(of socket: URLSessionWebSocketTask, after started: ContinuousClock.Instant) -> String {
        let elapsed = started.duration(to: .now).components
        let milliseconds = elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000
        var parts = ["after \(milliseconds) ms"]
        if let status = (socket.response as? HTTPURLResponse)?.statusCode {
            parts.append("HTTP \(status)")
        } else {
            parts.append("no HTTP response")
        }
        if socket.closeCode != .invalid {
            var close = "closed with code \(socket.closeCode.rawValue)"
            if let reason = socket.closeReason, let words = String(data: reason.prefix(120), encoding: .utf8),
               !words.isEmpty {
                close += " (\(Redaction.scrub(words)))"
            }
            parts.append(close)
        }
        if let error = socket.error {
            let failure = error as NSError
            parts.append("error \(failure.domain) \(failure.code)")
        } else {
            parts.append("no socket error")
        }
        return parts.joined(separator: ", ")
    }
}

/// The Rust relay TLS stream uses the same platform pump as the control stream.
extension RelayHttpsCarrier: CiphertextCarrier {}

/// The platform WebSocket is the bridge's transport.
extension URLSessionWebSocketTask: RelayPingSocket {
    /// Ask the current WebSocket for a Pong.
    func probe(_ completion: @escaping @Sendable (Bool) -> Void) {
        sendPing { error in completion(error == nil) }
    }


    /// The next binary message. The device route sends no other kind.
    func receiveData() async throws -> Data? {
        guard case .data(let bytes) = try await receive() else { return nil }
        return bytes
    }

    /// Sends one binary message.
    func sendData(_ data: Data) async throws { try await send(.data(data)) }

    /// Closes the WebSocket.
    func shut() { cancel(with: .goingAway, reason: nil) }
}

/// The Rust TLS worker is the bridge's other side.
extension DeviceHttpsCarrier: CiphertextCarrier {}

/// Gives the UniFFI link state a stable string for the app's status line.
private extension LinkStatus {
    /// Gives each Rust link state a stable label for the app's status line.
    var description: String {
        switch self {
        case .notJoined: "Not joined"
        case .joined: "Joined"
        case .connected: "Connected"
        }
    }
}

/// The app's one provider-message shape.
private struct ProviderCommand: Decodable {
    /// Optional control request, such as enrollment facts or an idle-memory sample.
    let command: String?
    /// Device invitation JSON to pass into the Rust join boundary.
    let invitation: String?
}

/// The provider's join result and Simulator memory measurement.
private struct JoinStatusReply: Encodable {
    /// Human-readable state for the app's status label.
    let status: String
    /// Control ping time after a successful Hello exchange.
    let rttMilliseconds: UInt64?
    /// Duration from join message receipt through the first link ping.
    let joinElapsedMilliseconds: UInt64?
    /// Extension physical-footprint samples taken across the join.
    let memorySamples: [MemorySample]
    /// Where a failed join stopped; absent otherwise.
    var failure: String?
}

/// One sample of the memory number used by iOS to enforce the extension limit.
private struct MemorySample: Codable {
    /// The stage at which the extension reported its physical footprint.
    let phase: String
    /// Bytes in the extension's physical footprint, if the kernel reported it.
    let bytes: UInt64?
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
