/// Packet Tunnel provider for the Simulator device-join spike (#580).

import Foundation
import Darwin
import Network
import NetworkExtension
import os

/// Owns the Rust join key and authenticated control connection.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    /// Records why a join stopped, in the words the app shows.
    private let logger = Logger(subsystem: "org.kayg.infraternal.ios", category: "join")
    /// Rejects redirects so the one-time invitation stays on its approved origin.
    private let redirectDelegate = NoHTTPRedirects()
    /// Uses temporary networking state without inheriting app or browser cookies.
    private lazy var httpSession = URLSession(
        configuration: .ephemeral,
        delegate: redirectDelegate,
        delegateQueue: nil
    )
    /// Rust identity and link state scoped to this extension process.
    private var join: DeviceJoin?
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
    /// The readable device label sent to the server for owner approval.
    private var hostname = "iPhone"

    /// Starts a route-free tunnel fixture and creates the Simulator identity.
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        hostname = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["hostname"] as? String ?? hostname
        settingsClears.tunnelStarting()
        do {
            let device = try DeviceJoin(signer: DeviceIdentity())
            sessionLock.withLock { join = device }
        } catch {
            completionHandler(error)
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.7.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = []
        settings.ipv4Settings = ipv4
        setTunnelNetworkSettings(settings) { error in
            completionHandler(error)
        }
    }

    /// Closes the connection and interrupts both byte pumps on tunnel stop.
    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        // Stopping removes the settings, so no worker needs to wait for a clear.
        settingsClears.tunnelStopping()
        let retired = sessionLock.withLock {
            join = nil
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
        retired?.close()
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
        guard let message = try? JSONDecoder().decode(ProviderCommand.self, from: messageData),
              let join = sessionLock.withLock({ self.join }) else {
            completionHandler(nil)
            return
        }

        if message.command == "enrolment" {
            do {
                completionHandler(try join.enrolmentRequest(hostname: hostname))
            } catch {
                completionHandler(errorReply())
            }
            return
        }
        if message.command == "memory" {
            let connected = sessionLock.withLock { control?.isReady ?? false }
            let reply = JoinStatusReply(
                status: connected ? "Connected" : join.status().description,
                rttMilliseconds: nil,
                joinElapsedMilliseconds: nil,
                memorySamples: [MemorySample(phase: "idle", bytes: processFootprint())]
            )
            completionHandler(try? JSONEncoder().encode(reply))
            return
        }
        guard let invitation = message.invitation else {
            completionHandler(errorReply())
            return
        }
        Task {
            let startedAt = ProcessInfo.processInfo.systemUptime
            var samples = [MemorySample(phase: "join_start", bytes: processFootprint())]
            var startedConnection: HTTPSDeviceControl?
            var startedMesh: DeviceMeshSession?
            var step = JoinStop.Step.request
            do {
                let request = try join.prepareJoin(invitationJson: invitation)
                samples.append(MemorySample(phase: "csr_ready", bytes: processFootprint()))
                guard let url = URL(string: request.url) else {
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
                let (body, response) = try await httpSession.data(for: urlRequest)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                    completionHandler(errorReply(JoinStop.refused(status: status)))
                    return
                }
                samples.append(MemorySample(phase: "http_reply", bytes: processFootprint()))
                step = .certificate
                try join.finishJoin(response: body)
                samples.append(MemorySample(phase: "certificate_verified", bytes: processFootprint()))
#if targetEnvironment(simulator)
                let carrier = try join.startHttpsCarrier()
#else
                step = .mesh
                let mesh = try join.meshSession(
                    directory: Self.meshDirectory(),
                    settings: PacketFlowSettings(provider: self)
                )
                startedMesh = mesh
                guard installMesh(mesh, for: join) else {
                    throw TunnelError.Network
                }
                let carrier = try mesh.startHttps()
#endif
                step = .link
                let connection = try openControl(carrier)
                startedConnection = connection
                let replaced = sessionLock.withLock {
                    guard self.join === join else { return false }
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
                let endpoint = try mesh.packetFlow()
                guard startPackets(endpoint, mesh: mesh, connection: connection) else {
                    throw TunnelError.Network
                }
                let rtt: UInt64? = nil
#endif
                guard sessionLock.withLock({ control === connection }) else {
                    completionHandler(errorReply())
                    return
                }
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
                // Answer the app first: retiring a revoked enrolment takes the tunnel down.
                completionHandler(errorReply(JoinStop.failed(at: step, by: error)))
                if let mesh = startedMesh { retireMesh(mesh) }
            }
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

    /// Make the new enrollment the only one that can publish packets or reconnect.
    private func installMesh(_ mesh: DeviceMeshSession, for join: DeviceJoin) -> Bool {
        sessionLock.withLock {
            guard self.join === join else { return false }
            reconnect?.cancel()
            reconnect = nil
            stopWatchingUnderlay()
            packetPump?.stop()
            packetPump = nil
            if let previous = meshSession { teardowns.begin(previous) }
            control?.close()
            control = nil
            meshSession = mesh
            return true
        }
    }

    /// Start packet delivery once and keep the interface in place as control connections change.
    private func startPackets(
        _ endpoint: DevicePacketFlow,
        mesh: DeviceMeshSession,
        connection: HTTPSDeviceControl
    ) -> Bool {
        sessionLock.withLock {
            guard meshSession === mesh, control === connection, packetPump == nil else { return false }
            packetPump = PacketPump(system: packetFlow, endpoint: endpoint, refused: { [weak self, weak mesh] in
                guard let mesh else { return }
                self?.retireMesh(mesh, because: .packetsRefused)
            })
            let keeper = ControlKeeper(
                enrolment: mesh,
                current: connection,
                open: { [weak self] in
                    guard let self else { throw TunnelError.Network }
                    return try self.openControl(mesh.startHttps())
                },
                adopt: { [weak self] replacement in
                    self?.adopt(replacement, for: mesh) ?? false
                }
            )
            watchUnderlay(for: keeper)
            reconnect = Task { [weak self] in
                if await keeper.run() { self?.retireMesh(mesh) }
            }
            return true
        }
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
    private func watchUnderlay(for keeper: ControlKeeper<HTTPSDeviceControl>) {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak keeper] path in
            keeper?.pathChanged(to: Underlay(path))
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "infraternal.tunnel.underlay"))
    }

    /// Cancel the observation before the provider installs a new mesh.
    private func stopWatchingUnderlay() {
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    /// Tear down only this enrollment so a stale attempt cannot clear a newer provider session.
    private func retireMesh(_ mesh: DeviceMeshSession, because failure: TunnelEnd? = nil) {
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
                return true
            }
        }, cancelTunnel: { [weak self] end in
            self?.cancelTunnelWithError(end)
        })
    }

    /// Prepare extension-owned WireGuard state that remains readable after the first device unlock.
    private static func meshDirectory() throws -> String {
        var directory = URL.applicationSupportDirectory.appending(path: "MeshNode", directoryHint: .isDirectory)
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
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : nil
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

/// The platform WebSocket is the bridge's transport.
extension URLSessionWebSocketTask: MessageSocket {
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
