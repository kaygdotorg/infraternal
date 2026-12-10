/// Reconnection, packet delivery and retirement for the Packet Tunnel (#580).
///
/// Nothing here imports NetworkExtension or the Rust bindings. The provider
/// adapts its system objects to these protocols, and `scripts/ios/test-tunnel`
/// drives the same code on a Mac with fixtures.

import Foundation

/// One authenticated control connection, as the reconnect loop sees it.
protocol ControlConnection: AnyObject {
    /// Returns after the connection and its last authenticated message have ended.
    func waitForEnd() async
    /// Returns once this connection has installed the server's mesh policy.
    func waitForMesh() async throws
    /// Releases the transport. Safe to call more than once.
    func close()
}

/// The provider-owned enrolment whose access the server can end.
protocol TunnelEnrolment: AnyObject {
    /// True once the server removed this device, its certificate expired, or it was closed.
    func isRetired() -> Bool
    /// Ends packet delivery and refuses further connections.
    func close()
    /// Closes, then returns once its worker has stopped, cleared its network
    /// settings and released its state.
    func shutdown() async
}

/// The sessions on their way down.
///
/// The provider forgets a session as soon as it retires it, but the session's
/// worker takes longer to stop. A tunnel stop waits here, so it never reports done
/// while a worker still holds the state directory.
final class Teardowns: @unchecked Sendable {
    /// Protects the list.
    private let lock = NSLock()
    /// One task for each teardown begun.
    private var begun: [Task<Void, Never>] = []

    /// Closes `enrolment` at once and tracks its shutdown.
    func begin(_ enrolment: TunnelEnrolment) {
        lock.withLock {
            enrolment.close()
            begun.append(Task { await enrolment.shutdown() })
        }
    }

    /// Returns once every teardown has finished, including any begun meanwhile.
    func finished() async {
        var waited = 0
        while true {
            let tasks = lock.withLock { begun }
            guard tasks.count > waited else { return }
            for task in tasks[waited...] { await task.value }
            waited = tasks.count
        }
    }
}

/// The network facts that decide whether the control connection should move.
struct Underlay: Equatable {
    /// Whether the OS can make a new connection on this path.
    let isUsable: Bool
    /// Identifies the preferred physical interface, if any.
    let interface: String?
}

/// Track which physical path the relay has already seen in this provider run.
struct RelayUnderlayState {
    /// The last report sent to the relay.
    private var current: Underlay?
    /// The relay stays paused while the system suspends this provider.
    private var sleeping = false

    /// Send changes while awake. A repeated report cannot restart the relay.
    mutating func observe(_ path: Underlay) -> Bool? {
        guard !sleeping, current != path else { return nil }
        current = path
        return path.isUsable
    }

    /// Forget a stopped run's path and sleep state before the provider starts again.
    mutating func reset() {
        self = Self()
    }

    /// Ignore physical path reports until the system wakes the provider.
    mutating func suspend() {
        current = nil
        sleeping = true
    }

    /// Report the current path on wake, even if the interface stayed the same.
    mutating func resume(on path: Underlay?) -> Bool? {
        reset()
        guard let path else { return nil }
        return observe(path)
    }
}

/// One binary message transport, as the ciphertext bridge sees it.
protocol MessageSocket: AnyObject {
    /// The next binary message, or nil for a message of any other kind.
    func receiveData() async throws -> Data?
    /// Sends one binary message.
    func sendData(_ data: Data) async throws
    /// Releases the transport. Safe to call more than once.
    func shut()
}

/// The inner TLS worker's byte stream.
protocol CiphertextCarrier: AnyObject {
    /// Hands received bytes to the worker.
    func receiveCiphertext(bytes: Data) async throws
    /// Waits for bytes to send. Empty means the worker has ended.
    func takeCiphertext() async throws -> Data
    /// Tells the worker that no more bytes will arrive.
    func endInput() async
    /// Stops the worker at once.
    func close()
}

/// Whether a bridge's input has ended, shared between its two pumps.
private final class InputEnd: @unchecked Sendable {
    /// Protects the flag.
    private let lock = NSLock()
    /// Set once.
    private var ended = false

    /// Records the end.
    func mark() { lock.withLock { ended = true } }

    /// Whether the end was recorded.
    var happened: Bool { lock.withLock { ended } }
}

/// Moves inner TLS ciphertext between the WebSocket and the worker until either ends.
///
/// The server's last message can say why it ended the link, for example that the
/// device was removed. So a refused send does not stop the worker. Once the input
/// has ended, the worker reads all of it and ends by itself, however long its
/// current call takes. Only an input that never ends is cut off.
final class CiphertextBridge: @unchecked Sendable {

    /// The system transport.
    private let socket: MessageSocket
    /// The Rust worker.
    private let carrier: CiphertextCarrier
    /// Reads WebSocket ciphertext without waiting on the outgoing pump.
    private let incoming: Task<Void, Never>
    /// Sends ciphertext emitted by the Rust TLS session.
    private let outgoing: Task<Void, Never>

    /// Starts both directions. After a refused send, an input still open after
    /// `halfOpenLimit` is cut off.
    init(socket: MessageSocket, carrier: CiphertextCarrier, halfOpenLimit: Duration = .seconds(30)) {
        self.socket = socket
        self.carrier = carrier
        let inputEnded = InputEnd()
        incoming = Task {
            do {
                while !Task.isCancelled {
                    guard let bytes = try await socket.receiveData() else { break }
                    try await carrier.receiveCiphertext(bytes: bytes)
                }
            } catch {}
            inputEnded.mark()
            await carrier.endInput()
        }
        outgoing = Task {
            var deadline: Task<Void, Never>?
            defer {
                deadline?.cancel()
                carrier.close()
                socket.shut()
            }
            do {
                while !Task.isCancelled {
                    let bytes = try await carrier.takeCiphertext()
                    guard !bytes.isEmpty else { break }
                    // After a refused send the worker's output is only drained.
                    if deadline != nil { continue }
                    do {
                        try await socket.sendData(bytes)
                    } catch {
                        guard halfOpenLimit > .zero else { return }
                        deadline = Task {
                            do { try await Task.sleep(for: halfOpenLimit) } catch { return }
                            guard !inputEnded.happened else { return }
                            carrier.close()
                            socket.shut()
                        }
                    }
                }
            } catch {}
        }
    }

    /// Stops the worker, releases the transport and cancels both pumps.
    func close() {
        carrier.close()
        socket.shut()
        incoming.cancel()
        outgoing.cancel()
    }

    /// Retires the pumps with their owner.
    deinit { close() }
}

/// A WebSocket that can ask the remote end to prove it is still present.
protocol RelayPingSocket: MessageSocket {
    /// Ask for a Pong, reporting whether it arrived.
    func probe(_ completion: @escaping @Sendable (Bool) -> Void)
}

/// A Pong received during one bounded probe window.
private final class RelayPong: @unchecked Sendable {
    /// Orders the URLSession callback against the deadline.
    private let lock = NSLock()
    /// Set only when the peer replies.
    private var received = false

    /// Record the reply.
    func mark() { lock.withLock { received = true } }

    /// Check the reply after the probe window ends.
    var answered: Bool { lock.withLock { received } }
}

/// Own a relay socket for exactly one Rust carrier.
final class RelaySocketKeeper: @unchecked Sendable {
    /// Moves bounded ciphertext and closes immediately on a failed send.
    private let bridge: CiphertextBridge
    /// Keep one Pong deadline so a silent TCP connection cannot hold the relay.
    private let liveness: Task<Void, Never>

    /// Start both pumps and test the live socket at a low rate.
    init(socket: RelayPingSocket, carrier: CiphertextCarrier,
         pingInterval: Duration = .seconds(15), pongDeadline: Duration = .seconds(5)) {
        bridge = CiphertextBridge(socket: socket, carrier: carrier, halfOpenLimit: .zero)
        liveness = Task {
            while !Task.isCancelled {
                // sleep: rate-limit probes on an otherwise idle relay.
                do { try await Task.sleep(for: pingInterval) } catch { return }
                let pong = RelayPong()
                socket.probe { answered in
                    if answered {
                        pong.mark()
                    } else {
                        carrier.close()
                        socket.shut()
                    }
                }
                // sleep: allow one bounded round trip for the Pong.
                do { try await Task.sleep(for: pongDeadline) } catch { return }
                guard pong.answered else {
                    carrier.close()
                    socket.shut()
                    return
                }
            }
        }
    }

    /// Cancel any pending probe and both byte pumps.
    func close() {
        liveness.cancel()
        bridge.close()
    }

    /// Close this socket if its owner goes away before the carrier does.
    deinit { close() }
}

/// The wait between reconnect attempts: none after a success, then 1, 2, 4 and 8 units.
///
/// A network change starts the sequence over and ends a wait in progress, because
/// failures on the previous path say nothing about the new one. While no path is
/// usable there is nothing to try, so the wait is long and only a change ends it
/// early.
final class ReconnectBackoff: @unchecked Sendable {
    /// Units between looks at the enrolment while offline.
    private static let offlineUnits = 30
    /// Length of one step. The provider uses a second.
    private let unit: Duration
    /// Protects everything below.
    private let lock = NSLock()
    /// How many units the next attempt waits.
    private var steps = 0
    /// Counts network changes, so an attempt knows whether its path is still current.
    private var path = 0
    /// The wait in progress, which a network change ends.
    private var sleeper: Task<Void, Never>?
    /// Whether the last observed path cannot carry a connection.
    private var offline = false

    /// Starts with no wait.
    init(unit: Duration) { self.unit = unit }

    /// Waits before the next attempt. Returns early on a network change or if the
    /// calling task is cancelled. Check `isOffline` before attempting.
    func pause() async {
        let wait: Task<Void, Never>? = lock.withLock {
            let units = offline ? Self.offlineUnits : steps
            guard units > 0 else { return nil }
            let length = unit * units
            let task = Task<Void, Never> { try? await Task.sleep(for: length) }
            sleeper = task
            return task
        }
        await withTaskCancellationHandler {
            await wait?.value
        } onCancel: {
            wait?.cancel()
        }
    }

    /// Whether an attempt now could not reach anything.
    var isOffline: Bool { lock.withLock { offline } }

    /// Holds attempts back until `reset` reports a usable path. An attempt already
    /// begun was made on the path that has gone.
    func suspend() {
        lock.withLock {
            offline = true
            path += 1
        }
    }

    /// Marks the start of an attempt. Pass the result to `failed` or `moved`.
    func begin() -> Int { lock.withLock { path } }

    /// Whether the network changed after the attempt began.
    func moved(since attempt: Int) -> Bool { lock.withLock { path != attempt } }

    /// Lengthens the next wait, unless the attempt ran on a path that has since changed.
    func failed(attempt: Int) {
        lock.withLock {
            if path == attempt { steps = min(8, max(1, steps * 2)) }
        }
    }

    /// Starts over for a new network path and ends any wait in progress.
    func reset() {
        lock.withLock {
            path += 1
            steps = 0
            offline = false
            sleeper?.cancel()
            sleeper = nil
        }
    }

    /// Lets the attempt after a working connection start at once.
    func succeeded() { lock.withLock { steps = 0 } }
}

/// Replaces one enrolment's control connection whenever it ends.
///
/// The packet interface is untouched while this runs: only the control stream moves.
final class ControlKeeper<Connection: ControlConnection>: @unchecked Sendable {
    /// The enrolment every replacement authenticates as.
    private let enrolment: TunnelEnrolment
    /// Opens a new connection for the same enrolment.
    private let open: () throws -> Connection
    /// Publishes a replacement to the owner, which refuses it after moving on.
    private let adopt: (Connection) -> Bool
    /// Told about each replacement once it carries the mesh policy.
    private let connected: (Connection) -> Void
    /// Receives one line per attempt, wait and path change, for the diagnostic journal.
    private let note: (String) -> Void
    /// Spaces out attempts while the server cannot be reached.
    private let backoff: ReconnectBackoff
    /// Protects the live connection and the last observed path.
    private let lock = NSLock()
    /// The connection a path change must close, if one has been opened.
    private var current: Connection?
    /// The previous path observation. The first one is only a baseline.
    private var previous: Underlay?

    /// Takes over a connection that is already carrying the mesh policy, or, with
    /// none, makes the first one itself, retrying like any replacement.
    init(
        enrolment: TunnelEnrolment,
        current: Connection?,
        retryUnit: Duration = .seconds(1),
        open: @escaping () throws -> Connection,
        adopt: @escaping (Connection) -> Bool,
        connected: @escaping (Connection) -> Void = { _ in },
        note: @escaping (String) -> Void = { _ in }
    ) {
        self.enrolment = enrolment
        self.current = current
        self.open = open
        self.adopt = adopt
        self.connected = connected
        self.note = note
        backoff = ReconnectBackoff(unit: retryUnit)
    }

    /// Reconnects until the task is cancelled or the owner moves on.
    ///
    /// Returns true when the enrolment itself ended and the owner must retire it.
    func run() async -> Bool {
        var connection = lock.withLock { current }
        var attempts = 0
        while !Task.isCancelled {
            if let live = connection {
                let since = ContinuousClock.now
                await live.waitForEnd()
                live.close()
                connection = nil
                note("control connection ended after \(Self.milliseconds(since: since)) ms")
            }
            while !Task.isCancelled && !enrolment.isRetired() {
                let waited = ContinuousClock.now
                await backoff.pause()
                let paused = Self.milliseconds(since: waited)
                if Task.isCancelled || enrolment.isRetired() { break }
                if backoff.isOffline {
                    note("control waiting: no usable network")
                    continue
                }
                attempts += 1
                let attempt = backoff.begin()
                let began = ContinuousClock.now
                note("control attempt \(attempts) after a \(paused) ms wait")
                do {
                    let replacement = try open()
                    guard adopt(replacement) else {
                        replacement.close()
                        note("control attempt \(attempts) not adopted: the tunnel moved on")
                        return false
                    }
                    // A change during `open` closed the connection before this one,
                    // so this one may be bound to the path that just went away.
                    let stale = lock.withLock {
                        current = replacement
                        return backoff.moved(since: attempt)
                    }
                    if stale {
                        replacement.close()
                        note("control attempt \(attempts) dropped: the network changed while it opened")
                        continue
                    }
                    do {
                        try await replacement.waitForMesh()
                    } catch {
                        replacement.close()
                        throw error
                    }
                    connection = replacement
                    backoff.succeeded()
                    note("control attempt \(attempts) connected after \(Self.milliseconds(since: began)) ms")
                    attempts = 0
                    connected(replacement)
                    break
                } catch {
                    backoff.failed(attempt: attempt)
                    note("control attempt \(attempts) failed after \(Self.milliseconds(since: began)) ms: \(error)")
                }
            }
            if enrolment.isRetired() {
                note("control stopped: the enrollment ended")
                break
            }
        }
        return !Task.isCancelled
    }

    /// Whole milliseconds since `start`, for the journal.
    private static func milliseconds(since start: ContinuousClock.Instant) -> Int64 {
        let elapsed = ContinuousClock.now - start
        return elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000
    }

    /// When the preferred interface changes or becomes usable again, closes the
    /// connection and lets its replacement start at once. When no path is usable,
    /// closes the connection, live or still opening, and replacements wait.
    func pathChanged(to path: Underlay) {
        note("network \(path.isUsable ? "usable" : "unusable") on \(path.interface ?? "no interface")")
        let stale: Connection? = lock.withLock {
            let old = previous
            previous = path
            guard path.isUsable else {
                backoff.suspend()
                return current
            }
            guard let old, old != path else { return nil }
            backoff.reset()
            return current
        }
        stale?.close()
    }
}

/// Holds each clear of the tunnel's settings until the system confirms it.
///
/// A replacement session starts as soon as the old one releases its state, which
/// happens only after the old one's clear is answered. So a late clear can never
/// wipe newer settings. A system that gives no answer in time must be reset by
/// stopping the tunnel, which removes the settings itself.
final class SettingsClears: @unchecked Sendable {
    /// How long an answer may take before the tunnel must be stopped.
    private let patience: Duration
    /// Asks the owner to stop the tunnel.
    private let unconfirmed: () -> Void
    /// Protects everything below.
    private let lock = NSLock()
    /// The answer of each clear still waiting.
    private var waiting: [Int: (Bool) -> Void] = [:]
    /// Numbers the clears.
    private var last = 0
    /// Whether the tunnel is going away.
    private var stopping = false

    /// Calls `unconfirmed` when a clear waits longer than `patience`.
    init(patience: Duration = .seconds(10), unconfirmed: @escaping () -> Void) {
        self.patience = patience
        self.unconfirmed = unconfirmed
    }

    /// Runs one clear through `submit` and calls `answer` exactly once: with the
    /// system's result, or as cleared when the tunnel stops.
    func clear(submit: (@escaping (Bool) -> Void) -> Void, answer: @escaping (Bool) -> Void) {
        let number: Int? = lock.withLock {
            guard !stopping else { return nil }
            last += 1
            waiting[last] = answer
            return last
        }
        guard let number else {
            answer(true)
            return
        }
        submit { [self] cleared in
            lock.withLock { waiting.removeValue(forKey: number) }?(cleared)
        }
        Task { [weak self, patience] in
            try? await Task.sleep(for: patience)
            guard let self, self.lock.withLock({ self.waiting[number] != nil }) else { return }
            self.unconfirmed()
        }
    }

    /// The system is removing the tunnel and its settings: answers every waiting
    /// clear, and those that follow.
    func tunnelStopping() {
        let answers = lock.withLock {
            stopping = true
            defer { waiting = [:] }
            return Array(waiting.values)
        }
        for answer in answers { answer(true) }
    }

    /// Waits for the system's answers again, for a new tunnel start.
    func tunnelStarting() { lock.withLock { stopping = false } }
}

/// Releases one enrolment's tunnel state, and takes the tunnel down when the server
/// ended its access, so the system stops showing a VPN that carries nothing. An
/// ended enrolment is also forgotten, so the next start does not try it again.
///
/// `detach` removes the provider's references and reports whether this enrolment
/// was still the current one, so a stale attempt cannot touch a newer session.
/// An enrolment that is still valid here failed for a local reason, such as an
/// unreachable server, and leaves the tunnel up for another attempt.
/// `failure` names a reason found outside the enrolment itself.
func retireEnrolment(
    _ enrolment: TunnelEnrolment,
    because failure: TunnelEnd? = nil,
    teardowns: Teardowns,
    detach: () -> Bool,
    forget: () -> Void = {},
    cancelTunnel: (TunnelEnd) -> Void
) {
    // Read this first: closing the enrolment below retires it too.
    let accessEnded = enrolment.isRetired()
    // Tracked before the provider forgets it, so a stop in between still waits.
    teardowns.begin(enrolment)
    let wasCurrent = detach()
    guard wasCurrent else { return }
    if accessEnded { forget() }
    guard let reason = failure ?? (accessEnded ? .accessEnded : nil) else { return }
    cancelTunnel(reason)
}

/// The operating system's side of the packet tunnel.
protocol PacketSystem: AnyObject {
    /// Delivers the next batch of outgoing IP packets once.
    func readBatch(_ deliver: @escaping ([Data]) -> Void)
    /// Hands incoming IP packets to the OS and reports whether it took them.
    func writeBatch(_ packets: [Data]) -> Bool
}

/// The mesh worker's side of the packet tunnel.
protocol PacketEndpoint: AnyObject {
    /// Queues every outgoing packet for the mesh, waiting for room, and throws once
    /// the worker has stopped.
    func submitPackets(packets: [Data]) async throws
    /// Waits for incoming packets. An empty batch means the worker stopped.
    func takePackets() async -> [Data]
}

/// Pumps plaintext IP packets between the operating system and the mesh worker.
///
/// A refused write is retried with a short pause. If the OS still refuses, the
/// pump stops both directions and tells its owner, which takes the tunnel down.
final class PacketPump: @unchecked Sendable {
    /// Pauses before each retry of a refused write. The batch is held meanwhile.
    private static let retryPauses: [Duration] = [.milliseconds(10), .milliseconds(50), .milliseconds(250)]
    /// The OS tunnel flow scoped to the current provider.
    private let system: PacketSystem
    /// The worker's bounded endpoint for this generation.
    private let endpoint: PacketEndpoint
    /// Tells the owner that the OS would not take packets.
    private let refused: () -> Void
    /// Prevents a late callback from using the flow after stop.
    private let lock = NSLock()
    /// Protected by the pump lock, along with the writer's cancellation handle.
    private var running = true
    /// One waiting delivery task, independent of the OS read callback chain.
    private var writer: Task<Void, Never>?

    /// Starts one OS read and one mesh write loop.
    init(system: PacketSystem, endpoint: PacketEndpoint, refused: @escaping () -> Void) {
        self.system = system
        self.endpoint = endpoint
        self.refused = refused
        lock.withLock {
            writer = Task { [weak self, endpoint] in
                while !Task.isCancelled {
                    let batch = await endpoint.takePackets()
                    guard !batch.isEmpty, await self?.deliver(batch) == true else { break }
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

    /// Whether either direction may still touch the flow.
    private var isRunning: Bool { lock.withLock { running } }

    /// Hands the whole batch to the worker, and reads again only once it is queued.
    private func read() {
        guard isRunning else { return }
        system.readBatch { [weak self] packets in
            guard let self, self.isRunning else { return }
            Task { [weak self, endpoint = self.endpoint] in
                do {
                    try await endpoint.submitPackets(packets: packets)
                    self?.read()
                } catch {
                    self?.stop()
                }
            }
        }
    }

    /// Writes one batch, retrying a refusal. False ends the pump, after reporting a
    /// refusal that outlasted every retry.
    private func deliver(_ batch: [Data]) async -> Bool {
        var pauses = Self.retryPauses.makeIterator()
        while true {
            switch write(batch) {
            case .written: return true
            case .stopped: return false
            case .refused: break
            }
            guard let pause = pauses.next() else { break }
            do { try await Task.sleep(for: pause) } catch { return false }
        }
        // A pump the owner already stopped has nothing left to report.
        let report = lock.withLock {
            defer { running = false }
            return running
        }
        if report { refused() }
        return false
    }

    /// What became of one write attempt.
    private enum WriteResult {
        /// The OS took the batch.
        case written
        /// The OS refused it this time.
        case refused
        /// The pump was stopped, so nothing was attempted.
        case stopped
    }

    /// Writes one batch while the pump is running.
    private func write(_ batch: [Data]) -> WriteResult {
        lock.withLock {
            guard running else { return .stopped }
            return system.writeBatch(batch) ? .written : .refused
        }
    }

    /// Cancels the remaining write even if the provider released the pump during a read.
    deinit { stop() }
}
