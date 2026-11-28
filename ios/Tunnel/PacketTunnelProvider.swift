/// Packet Tunnel provider for the Simulator device-join spike (#580).

import Foundation
import Darwin
import Network
import NetworkExtension

/// Owns the Rust join key and authenticated control connection.
final class PacketTunnelProvider: NEPacketTunnelProvider {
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
    /// One packet pump for the lifetime of the mesh interface.
    private var packetPump: PacketFlowPump?
    /// Reconnects the device control stream after a transport loss.
    private var reconnect: Task<Void, Never>?
    /// Watches the default network so a usable replacement need not wait for a keepalive timeout.
    private var pathMonitor: NWPathMonitor?
    /// Records the previous path on the same lock that protects the current control carrier.
    private var previousPath: Underlay?
    /// The readable device label sent to the server for owner approval.
    private var hostname = "iphone-simulator"

    /// Starts a route-free tunnel fixture and creates the Simulator identity.
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        hostname = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["hostname"] as? String ?? hostname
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
        let retired = sessionLock.withLock {
            join = nil
            reconnect?.cancel()
            reconnect = nil
            stopWatchingUnderlay()
            packetPump?.stop()
            packetPump = nil
            meshSession?.close()
            meshSession = nil
            let previous = control
            control = nil
            return previous
        }
        retired?.close()
        completionHandler()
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
            do {
                let request = try join.prepareJoin(invitationJson: invitation)
                samples.append(MemorySample(phase: "csr_ready", bytes: processFootprint()))
                guard let url = URL(string: request.url) else {
                    completionHandler(errorReply())
                    return
                }
                var urlRequest = URLRequest(url: url)
                urlRequest.httpMethod = "POST"
                urlRequest.setValue(request.contentType, forHTTPHeaderField: "Content-Type")
                urlRequest.setValue("application/json", forHTTPHeaderField: "Accept")
                urlRequest.httpBody = request.body
                urlRequest.httpShouldHandleCookies = false
                let (body, response) = try await httpSession.data(for: urlRequest)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    completionHandler(errorReply())
                    return
                }
                samples.append(MemorySample(phase: "http_reply", bytes: processFootprint()))
                try join.finishJoin(response: body)
                samples.append(MemorySample(phase: "certificate_verified", bytes: processFootprint()))
#if targetEnvironment(simulator)
                let carrier = try join.startHttpsCarrier()
#else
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
                if let mesh = startedMesh { retireMesh(mesh) }
                completionHandler(errorReply())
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
            meshSession?.close()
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
            packetPump = PacketFlowPump(flow: packetFlow, endpoint: endpoint)
            watchUnderlay(for: mesh)
            reconnect = Task { [weak self] in
                await self?.keepControl(mesh, startingWith: connection)
            }
            return true
        }
    }

    /// Start watching after the interface is installed. The caller holds the session lock.
    private func watchUnderlay(for mesh: DeviceMeshSession) {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self, weak mesh] path in
            guard let self, let mesh else { return }
            self.underlayChanged(Underlay(path), for: mesh)
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "infraternal.tunnel.underlay"))
    }

    /// Ignore the first observation and changes that leave no usable path.
    private func underlayChanged(_ path: Underlay, for mesh: DeviceMeshSession) {
        let previous = sessionLock.withLock {
            guard meshSession === mesh else { return nil as HTTPSDeviceControl? }
            let old = previousPath
            previousPath = path
            guard path.isUsable, let old, old != path else { return nil }
            return control
        }
        previous?.close()
    }

    /// Cancel the observation and drop its baseline before the provider installs a new mesh.
    private func stopWatchingUnderlay() {
        pathMonitor?.cancel()
        pathMonitor = nil
        previousPath = nil
    }

    /// Reconnect after a dead WebSocket without reinstalling interface settings or restarting packets.
    private func keepControl(_ mesh: DeviceMeshSession, startingWith first: HTTPSDeviceControl) async {
        var connection = first
        var delay = 0
        while !Task.isCancelled {
            await connection.waitForEnd()
            connection.close()
            while !Task.isCancelled && !mesh.isRetired() {
                do {
                    if delay > 0 { try await Task.sleep(for: .seconds(delay)) }
                    let replacement = try openControl(mesh.startHttps())
                    let installed = sessionLock.withLock {
                        guard meshSession === mesh, !Task.isCancelled else { return false }
                        control = replacement
                        return true
                    }
                    guard installed else {
                        replacement.close()
                        return
                    }
                    do {
                        try await replacement.waitForMesh()
                    } catch {
                        replacement.close()
                        throw error
                    }
                    connection = replacement
                    delay = 0
                    break
                } catch {
                    delay = min(8, max(1, delay * 2))
                }
            }
            if mesh.isRetired() { break }
        }
        if !Task.isCancelled { retireMesh(mesh) }
    }

    /// Tear down only this enrollment so a stale attempt cannot clear a newer provider session.
    private func retireMesh(_ mesh: DeviceMeshSession) {
        sessionLock.withLock {
            guard meshSession === mesh else { return }
            reconnect?.cancel()
            reconnect = nil
            stopWatchingUnderlay()
            packetPump?.stop()
            packetPump = nil
            control?.close()
            control = nil
            meshSession = nil
        }
        mesh.close()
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

    /// Encodes a generic error without leaking response text or join bytes.
    private func errorReply() -> Data? {
        try? JSONEncoder().encode(JoinStatusReply(
            status: "Join failed",
            rttMilliseconds: nil,
            joinElapsedMilliseconds: nil,
            memorySamples: [MemorySample(phase: "join_failed", bytes: processFootprint())]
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

/// Network changes that can move the control stream to another physical interface.
private struct Underlay: Equatable {
    /// Whether the OS can make a new connection on this path.
    let isUsable: Bool
    /// The first physical interface eligible for the default path, in OS preference order.
    let interface: NWInterface?

    /// Capture only the parts relevant to replacing a TCP carrier.
    init(_ path: Network.NWPath) {
        isUsable = path.status == .satisfied
        interface = path.availableInterfaces.first { interface in
            switch interface.type {
            case .wifi, .cellular, .wiredEthernet:
                path.usesInterfaceType(interface.type)
            default:
                false
            }
        }
    }
}

/// Installs one complete snapshot using the provider's documented settings API.
final class PacketFlowSettings: DevicePacketSettingsOwner, @unchecked Sendable {
    /// Settings are scoped to this provider instance, even after it stops.
    private weak var provider: NEPacketTunnelProvider?

    /// Bind the Rust worker's settings callback to its originating provider.
    init(provider: NEPacketTunnelProvider) { self.provider = provider }

    /// Reports the OS callback to Rust so the worker can commit or restore its snapshot.
    func installSettings(
        settings: DevicePacketSettings?,
        completion: DevicePacketSettingsCompletion
    ) {
        guard let provider else {
            completion.finish(installed: false)
            return
        }
        let networkSettings = settings.map(Self.makeSettings)
        provider.setTunnelNetworkSettings(networkSettings) { error in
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

/// Pumps plaintext IP packets between Network Extension and the shared Rust packet pair.
final class PacketFlowPump: @unchecked Sendable {
    /// Maximum batch length passed through Swift's FFI lowering step.
    private static let maxBatch = 64
    /// OS tunnel flow scoped to the current provider.
    private let flow: NEPacketTunnelFlow
    /// Bounded Rust endpoint for this generation of the worker.
    private let endpoint: DevicePacketFlow
    /// Prevents a late callback from using the flow after stop.
    private let lock = NSLock()
    /// Protected by the pump lock, along with the writer's cancellation handle.
    private var running = true
    /// One waiting delivery task, independent of the OS read callback chain.
    private var writer: Task<Void, Never>?

    /// Start one OS read and one mesh write loop as soon as the packet pair is available.
    init(flow: NEPacketTunnelFlow, endpoint: DevicePacketFlow) {
        self.flow = flow
        self.endpoint = endpoint
        lock.withLock {
            writer = Task { [weak self, endpoint] in
                while !Task.isCancelled {
                    let batch = await endpoint.takePackets()
                    guard !batch.isEmpty, self?.write(batch) == true else { break }
                }
                self?.stop()
            }
        }
        read()
    }

    /// Stops both directions. Any pending OS read callback discards its delivery.
    func stop() {
        lock.withLock {
            running = false
            writer?.cancel()
            writer = nil
        }
    }

    /// Only read again after handing the previous batch to the bounded queue.
    private func read() {
        flow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let more = self.lock.withLock {
                guard self.running else { return false }
                do {
                    try self.endpoint.submitPackets(packets: Array(packets.prefix(Self.maxBatch)))
                    return true
                } catch {
                    return false
                }
            }
            if more { self.read() } else { self.stop() }
        }
    }

    /// Restore the platform's address-family metadata from validated IP bytes.
    private func write(_ batch: [Data]) -> Bool {
        let families = batch.map { packet in
            NSNumber(value: (packet.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET)
        }
        return lock.withLock { running && flow.writePackets(batch, withProtocols: families) }
    }

    /// Cancels the remaining write even if the provider released the pump during a read.
    deinit { stop() }
}

/// Pumps only inner TLS ciphertext across the system-validated public WebSocket.
private final class HTTPSDeviceControl {
    /// Rust's bounded inner TLS carrier.
    private let carrier: DeviceHttpsCarrier
    /// Platform WebSocket validates the invitation's HTTPS origin.
    private let socket: URLSessionWebSocketTask
    /// Reads WebSocket ciphertext without waiting on the outgoing pump.
    private let incoming: Task<Void, Never>
    /// Sends ciphertext emitted by the Rust TLS session.
    private let outgoing: Task<Void, Never>
    /// Whether the device has seen an authenticated Pong and the worker is still live.
    var isReady: Bool { carrier.isReady() }

    /// Start both directions and release the worker if either direction stops.
    init(socket: URLSessionWebSocketTask, carrier: DeviceHttpsCarrier) {
        self.socket = socket
        self.carrier = carrier
        socket.maximumMessageSize = 64 * 1024
        socket.resume()
        incoming = Task {
            do {
                while !Task.isCancelled {
                    guard case .data(let bytes) = try await socket.receive() else { break }
                    try await carrier.receiveCiphertext(bytes: bytes)
                }
            } catch {}
            await carrier.endInput()
        }
        outgoing = Task {
            defer {
                carrier.close()
                socket.cancel(with: .goingAway, reason: nil)
            }
            do {
                while !Task.isCancelled {
                    let bytes = try await carrier.takeCiphertext()
                    guard !bytes.isEmpty else { break }
                    try await socket.send(.data(bytes))
                }
            } catch {}
        }
    }

    /// Wait until the control worker has processed any final authenticated message.
    func waitForEnd() async { await carrier.waitForEnd() }

    /// Wait for an authenticated policy update on this connection.
    func waitForMesh() async throws { try await carrier.waitForMesh() }

    /// Cancel both ciphertext pumps and close their transports.
    func close() {
        carrier.close()
        socket.cancel(with: .goingAway, reason: nil)
        incoming.cancel()
        outgoing.cancel()
    }

    /// Retire the pumps with the owning tunnel.
    deinit { close() }
}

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
