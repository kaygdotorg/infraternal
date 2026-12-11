/// Regression tests for the Packet Tunnel's recovery logic (#580).
///
/// Run them with `scripts/ios/test-tunnel`. The fixtures stand in for the OS
/// packet flow, the Rust mesh session and the control carrier.

import CoreImage
import Foundation
import Security

/// How long a test waits for something that should happen at once.
let patience = Duration.seconds(5)
/// A retry step far longer than `patience`, so only a skipped wait can pass in time.
let longRetry = Duration.seconds(30)

/// Collects failed expectations across all tests.
final class Report: @unchecked Sendable {
    /// Protects the failure list.
    private let lock = NSLock()
    /// One line for each failed expectation.
    private var failures: [String] = []

    /// Records `message` when `holds` is false.
    func expect(_ holds: Bool, _ message: String) {
        if !holds { lock.withLock { failures.append(message) } }
    }

    /// Takes the failures recorded since the last call.
    func drain() -> [String] {
        lock.withLock {
            defer { failures = [] }
            return failures
        }
    }
}

/// The failures of the test now running.
let report = Report()

/// Polls until `holds` is true or `patience` runs out.
func eventually(_ holds: () -> Bool) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: patience)
    while !holds() {
        if clock.now >= deadline { return false }
        // sleep: polling step for a condition set by another task.
        try? await Task.sleep(for: .milliseconds(2))
    }
    return true
}

/// A value shared between a fixture and the test that inspects it.
final class Shared<Value>: @unchecked Sendable {
    /// Protects the value.
    private let lock = NSLock()
    /// The current value.
    private var stored: Value

    /// Starts from `value`.
    init(_ value: Value) { stored = value }

    /// Reads the current value.
    var value: Value { lock.withLock { stored } }

    /// Changes the value in one step and returns what `change` returns.
    @discardableResult
    func update<Result>(_ change: (inout Value) -> Result) -> Result {
        lock.withLock { change(&stored) }
    }
}

/// A control carrier that stays open until closed.
final class FakeConnection: ControlConnection, @unchecked Sendable {
    /// Whether `close` has run.
    let closed = Shared(false)
    /// Whether the mesh policy arrives. Otherwise the wait lasts until close.
    private let ready: Bool

    /// A carrier that does, or does not, receive the mesh policy.
    init(ready: Bool = true) { self.ready = ready }

    /// Returns once closed.
    func waitForEnd() async { await untilClosed() }

    /// Succeeds at once when ready, and otherwise fails when closed.
    func waitForMesh() async throws {
        if ready { return }
        await untilClosed()
        throw URLError(.networkConnectionLost)
    }

    /// Marks the carrier ended.
    func close() { closed.update { $0 = true } }

    /// Waits for `close` or task cancellation.
    private func untilClosed() async {
        while !closed.value && !Task.isCancelled {
            // sleep: polling step for the fixture's close flag.
            try? await Task.sleep(for: .milliseconds(2))
        }
    }
}

/// An enrolment the test can retire as the server would.
final class FakeEnrolment: TunnelEnrolment, @unchecked Sendable {
    /// Whether access has ended.
    let retired = Shared(false)

    /// Reports the flag.
    func isRetired() -> Bool { retired.value }

    /// Closing ends access too, as the Rust session does.
    func close() { retired.update { $0 = true } }

    /// While true, the worker has not finished stopping.
    let stillStopping = Shared(false)

    /// Closes, then waits while the test holds the worker back.
    func shutdown() async {
        close()
        while stillStopping.value {
            // sleep: polling step for the test to finish the worker's stop.
            try? await Task.sleep(for: .milliseconds(2))
        }
    }
}

/// An OS packet flow whose reads and writes the test drives.
final class FakeSystem: PacketSystem, @unchecked Sendable {
    /// The callback of the read in progress.
    let pendingRead = Shared<(([Data]) -> Void)?>(nil)
    /// How many reads the pump has asked for.
    let reads = Shared(0)
    /// How many of the next writes the OS refuses.
    let refusals = Shared(0)
    /// How many writes were attempted.
    let attempts = Shared(0)
    /// Batches the OS accepted.
    let written = Shared<[[Data]]>([])

    /// Keeps the callback until `deliver`.
    func readBatch(_ deliver: @escaping ([Data]) -> Void) {
        pendingRead.update { $0 = deliver }
        reads.update { $0 += 1 }
    }

    /// Completes the pending read with `packets`.
    func deliver(_ packets: [Data]) {
        let callback = pendingRead.update { pending in
            defer { pending = nil }
            return pending
        }
        callback?(packets)
    }

    /// Refuses while `refusals` is positive.
    func writeBatch(_ packets: [Data]) -> Bool {
        attempts.update { $0 += 1 }
        let refused = refusals.update { remaining in
            guard remaining > 0 else { return false }
            remaining -= 1
            return true
        }
        if !refused { written.update { $0.append(packets) } }
        return !refused
    }
}

/// A mesh endpoint that records submissions and serves queued batches.
final class FakeEndpoint: PacketEndpoint, @unchecked Sendable {
    /// Every packet the pump handed over, in order.
    let submitted = Shared<[Data]>([])
    /// Batches waiting for the pump to take them.
    let outgoing = Shared<[[Data]]>([])
    /// While true, a submission does not finish.
    let holding = Shared(false)

    /// Records the packets, then waits while the test holds the queue full.
    func submitPackets(packets: [Data]) async throws {
        submitted.update { $0 += packets }
        while holding.value {
            // sleep: polling step for the test to release backpressure.
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    /// Returns the next queued batch, or an empty one when cancelled.
    func takePackets() async -> [Data] {
        while !Task.isCancelled {
            let next: [Data]? = outgoing.update { $0.isEmpty ? nil : $0.removeFirst() }
            if let next { return next }
            // sleep: polling step for the test to queue a batch.
            try? await Task.sleep(for: .milliseconds(2))
        }
        return []
    }
}

/// Distinct one-byte-tagged packets.
func packets(_ range: Range<Int>) -> [Data] {
    range.map { Data([0x45, UInt8($0 >> 8), UInt8($0 & 0xff)]) }
}

/// A keeper wired to fixtures: each open hands out the next connection of a script.
final class KeeperFixture: @unchecked Sendable {
    /// The enrolment under test.
    let enrolment = FakeEnrolment()
    /// The connection the keeper starts with.
    let first = FakeConnection()
    /// How many times the keeper asked for a connection.
    let opens = Shared(0)
    /// Connections handed out, in order.
    let opened = Shared<[FakeConnection]>([])
    /// Produces the connection for an attempt number, or throws.
    private let script: (Int, KeeperFixture) throws -> FakeConnection
    /// The retry step passed to the keeper.
    private let retryUnit: Duration
    /// The keeper under test.
    private(set) lazy var keeper = ControlKeeper<FakeConnection>(
        enrolment: enrolment,
        current: startsConnected ? first : nil,
        retryUnit: retryUnit,
        open: { [unowned self] in
            let attempt = opens.update { count in
                count += 1
                return count
            }
            let connection = try script(attempt, self)
            opened.update { $0.append(connection) }
            return connection
        },
        adopt: { _ in true },
        connected: { [unowned self] _ in connected.update { $0 += 1 } }
    )

    /// Connections the keeper reported as carrying the policy.
    let connected = Shared(0)
    /// Whether the keeper starts with `first`.
    private let startsConnected: Bool

    /// Builds the fixture around `script`.
    init(
        retryUnit: Duration = longRetry,
        startsConnected: Bool = true,
        script: @escaping (Int, KeeperFixture) throws -> FakeConnection
    ) {
        self.retryUnit = retryUnit
        self.startsConnected = startsConnected
        self.script = script
    }

    /// Runs the keeper until the test cancels it.
    func start() -> Task<Bool, Never> {
        let keeper = self.keeper
        return Task { await keeper.run() }
    }
}

/// An ended connection is replaced while the enrolment lasts.
func anEndedConnectionIsReplaced() async {
    let fixture = KeeperFixture { _, _ in FakeConnection() }
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opens.value == 1 }, "no replacement was opened")
    running.cancel()
    report.expect(await running.value == false, "a cancelled keeper asked for retirement")
}

/// Packets move in both directions.
func packetsMoveBothWays() async {
    let system = FakeSystem()
    let endpoint = FakeEndpoint()
    let pump = PacketPump(system: system, endpoint: endpoint, refused: {})
    system.deliver(packets(0..<3))
    report.expect(await eventually { endpoint.submitted.value == packets(0..<3) }, "outgoing packets lost")
    endpoint.outgoing.update { $0.append(packets(3..<5)) }
    report.expect(await eventually { system.written.value == [packets(3..<5)] }, "incoming packets lost")
    pump.stop()
}

/// A read batch longer than the worker's queue reaches it whole and in order, and
/// the next read waits until the worker has taken it.
func aLongReadBatchIsKeptWhole() async {
    let system = FakeSystem()
    let endpoint = FakeEndpoint()
    endpoint.holding.update { $0 = true }
    let pump = PacketPump(system: system, endpoint: endpoint, refused: {})
    system.deliver(packets(0..<200))
    report.expect(await eventually { !endpoint.submitted.value.isEmpty }, "nothing was submitted")
    report.expect(
        endpoint.submitted.value == packets(0..<200),
        "\(endpoint.submitted.value.count) of 200 packets reached the worker"
    )
    report.expect(system.reads.value == 1, "the next read started before the batch was queued")
    endpoint.holding.update { $0 = false }
    report.expect(await eventually { system.reads.value == 2 }, "reading did not resume")
    pump.stop()
}

/// Retires `enrolment` as the provider does and returns the reasons it cancelled with.
func retire(_ enrolment: FakeEnrolment, current: Bool = true) -> [TunnelEnd] {
    let cancelled = Shared<[TunnelEnd]>([])
    retireEnrolment(enrolment, teardowns: Teardowns(), detach: { current }, cancelTunnel: { end in
        cancelled.update { $0.append(end) }
    })
    return cancelled.value
}

/// Revocation or expiry while connected takes the tunnel down with a reason.
func anEndedEnrolmentCancelsTheTunnel() async {
    let fixture = KeeperFixture { _, _ in FakeConnection() }
    let running = fixture.start()
    fixture.enrolment.retired.update { $0 = true }
    fixture.first.close()
    report.expect(await running.value, "the keeper did not ask for retirement")
    report.expect(fixture.opens.value == 0, "a retired enrolment reconnected")
    let reasons = retire(fixture.enrolment)
    report.expect(reasons == [.accessEnded], "cancelled with \(reasons)")
}

/// A join that fails while its enrolment is still valid leaves the tunnel up.
func aLocalFailureLeavesTheTunnelUp() async {
    let enrolment = FakeEnrolment()
    report.expect(retire(enrolment) == [], "a local failure cancelled the tunnel")
    report.expect(enrolment.isRetired(), "the failed enrolment was not closed")
}

/// A superseded enrolment cannot take down the session that replaced it.
func aStaleEnrolmentCannotCancelTheTunnel() async {
    let enrolment = FakeEnrolment()
    enrolment.retired.update { $0 = true }
    report.expect(retire(enrolment, current: false) == [], "a stale enrolment cancelled the tunnel")
}

/// The app recognises the extension's reasons and no other error.
func theAppRecognisesTunnelReasons() async {
    for end in TunnelEnd.allCases {
        let crossed = NSError(domain: TunnelEnd.errorDomain, code: end.errorCode)
        report.expect(TunnelEnd(crossed) == end, "\(end) was not recognised")
        report.expect(!end.message.isEmpty, "\(end) has no words")
    }
    report.expect(TunnelEnd(URLError(.timedOut)) == nil, "another error was taken for a reason")
    report.expect(TunnelEnd(nil) == nil, "no error was taken for a reason")
}

/// The Simulator's `NEVPNErrorDomain Code=5 "IPC failed"` reads as an unsigned
/// build, and no VPN or network error shows its domain or number (#804).
func vpnErrorsReadAsWords() async {
    let ipc = NSError(domain: JoinFailure.vpnDomain, code: 5, userInfo: [NSLocalizedDescriptionKey: "IPC failed"])
    let simulator = JoinFailure.words(for: ipc, simulator: true)
    report.expect(simulator?.hasPrefix("This build can’t create a VPN setup (unsigned build)") == true,
                  "the Simulator's code 5 did not say unsigned build: \(simulator ?? "nil")")
    let phone = JoinFailure.words(for: ipc, simulator: false)
    report.expect(phone?.contains("Allow") == true, "an iPhone's code 5 did not say to tap Allow: \(phone ?? "nil")")
    for code in 0...7 {
        for simulator in [false, true] {
            let words = JoinFailure.vpn(code: code, simulator: simulator)
            report.expect(!words.contains("NEVPN") && !words.contains("Code") && !words.contains("IPC"),
                          "code \(code) showed system terms: \(words)")
            report.expect(words.hasSuffix("."), "code \(code) is not a sentence: \(words)")
        }
    }
    let offline = JoinFailure.words(for: URLError(.notConnectedToInternet), simulator: false)
    report.expect(offline?.contains("offline") == true, "offline was not named: \(offline ?? "nil")")
    report.expect(JoinFailure.words(for: CocoaError(.fileNoSuchFile), simulator: false) == nil,
                  "an unrelated error was given VPN words")
}

/// A fresh install, and an unsigned build that has no Keychain group, open on
/// the first-run screen; only a real read failure is an error (#804).
func aFreshInstallHasNoSavedSignInError() async {
    report.expect(SavedSignInRead(status: errSecItemNotFound) == .nothingSaved, "not found was an error")
    report.expect(SavedSignInRead(status: errSecMissingEntitlement) == .nothingSaved,
                  "an unsigned build's missing entitlement was an error")
    report.expect(SavedSignInRead(status: errSecInteractionNotAllowed) == .failed,
                  "a locked Keychain was taken for nothing saved")
    report.expect(SavedSignInRead.saveFailure(status: errSecMissingEntitlement).contains("unsigned build"),
                  "an unsigned build's save failure did not say why")
}

/// A reason that arrives during a new join, for another profile, or after the tunnel
/// came back must not replace the screen (J1400 P1-3).
func aStaleReasonIsNotShown() async {
    report.expect(
        TunnelEnd.mayShow(joining: false, isShownProfile: true, isDisconnected: true),
        "a current reason was hidden"
    )
    report.expect(
        !TunnelEnd.mayShow(joining: true, isShownProfile: true, isDisconnected: true),
        "a reason replaced a join in progress"
    )
    report.expect(
        !TunnelEnd.mayShow(joining: false, isShownProfile: false, isDisconnected: true),
        "a reason of another profile was shown"
    )
    report.expect(
        !TunnelEnd.mayShow(joining: false, isShownProfile: true, isDisconnected: false),
        "a reason was shown for a tunnel that is not down"
    )
}

/// A write the OS refuses for a moment is retried, and pumping goes on.
func aRefusedWriteIsRetried() async {
    let system = FakeSystem()
    let endpoint = FakeEndpoint()
    let refusals = Shared(0)
    system.refusals.update { $0 = 2 }
    let pump = PacketPump(system: system, endpoint: endpoint, refused: { refusals.update { $0 += 1 } })
    endpoint.outgoing.update { $0 = [packets(0..<2), packets(2..<4)] }
    report.expect(
        await eventually { system.written.value == [packets(0..<2), packets(2..<4)] },
        "the OS accepted \(system.written.value.count) of 2 batches"
    )
    system.deliver(packets(4..<5))
    report.expect(await eventually { endpoint.submitted.value == packets(4..<5) }, "reading stopped")
    report.expect(refusals.value == 0, "a passing refusal was reported")
    pump.stop()
}

/// A write the OS keeps refusing ends the pump and is reported once, after a bounded
/// number of attempts.
func aLastingRefusalIsReported() async {
    let system = FakeSystem()
    let endpoint = FakeEndpoint()
    let refusals = Shared(0)
    system.refusals.update { $0 = Int.max }
    let pump = PacketPump(system: system, endpoint: endpoint, refused: { refusals.update { $0 += 1 } })
    endpoint.outgoing.update { $0 = [packets(0..<2), packets(2..<4)] }
    report.expect(await eventually { refusals.value == 1 }, "the refusal was never reported")
    report.expect(system.attempts.value == 4, "\(system.attempts.value) attempts instead of 4")
    report.expect(system.written.value.isEmpty, "a refused batch counted as written")
    pump.stop()
}

/// A pump stopped between retries reports nothing.
func aStoppedPumpReportsNoRefusal() async {
    let system = FakeSystem()
    let endpoint = FakeEndpoint()
    let refusals = Shared(0)
    system.refusals.update { $0 = Int.max }
    let pump = PacketPump(system: system, endpoint: endpoint, refused: { refusals.update { $0 += 1 } })
    endpoint.outgoing.update { $0 = [packets(0..<1)] }
    report.expect(await eventually { system.attempts.value >= 1 }, "no write was attempted")
    pump.stop()
    // sleep: longer than every retry pause together, to see that no report follows.
    try? await Task.sleep(for: .milliseconds(600))
    report.expect(refusals.value == 0, "a stopped pump reported a refusal")
}

/// A refusal the owner reports takes the current tunnel down with that reason.
func aReportedRefusalCancelsTheTunnel() async {
    let enrolment = FakeEnrolment()
    let cancelled = Shared<[TunnelEnd]>([])
    retireEnrolment(enrolment, because: .packetsRefused, teardowns: Teardowns(), detach: { true }, cancelTunnel: { end in
        cancelled.update { $0.append(end) }
    })
    report.expect(cancelled.value == [.packetsRefused], "cancelled with \(cancelled.value)")
}

/// The interfaces the path tests move between.
let wifi = Underlay(isUsable: true, interface: "wifi")
/// The second interface of the path tests.
let cellular = Underlay(isUsable: true, interface: "cellular")

/// A path change during a long backoff reconnects at once, there and back.
func aPathChangeEndsTheBackoff() async {
    let fixture = KeeperFixture { _, _ in throw URLError(.cannotConnectToHost) }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opens.value == 1 }, "no first attempt")
    fixture.keeper.pathChanged(to: cellular)
    report.expect(await eventually { fixture.opens.value == 2 }, "cellular did not reconnect at once")
    fixture.keeper.pathChanged(to: wifi)
    report.expect(await eventually { fixture.opens.value == 3 }, "Wi-Fi did not reconnect at once")
    running.cancel()
    report.expect(await running.value == false, "a cancelled keeper asked for retirement")
}

/// Losing the network and regaining the same interface also reconnects at once.
func aRegainedPathEndsTheBackoff() async {
    let fixture = KeeperFixture { _, _ in throw URLError(.cannotConnectToHost) }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opens.value == 1 }, "no first attempt")
    fixture.keeper.pathChanged(to: Underlay(isUsable: false, interface: nil))
    fixture.keeper.pathChanged(to: wifi)
    report.expect(await eventually { fixture.opens.value == 2 }, "the regained path waited")
    running.cancel()
    _ = await running.value
}

/// Hearing the same path again leaves the backoff alone.
func anUnchangedPathKeepsTheBackoff() async {
    let fixture = KeeperFixture { _, _ in throw URLError(.cannotConnectToHost) }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opens.value == 1 }, "no first attempt")
    fixture.keeper.pathChanged(to: wifi)
    // sleep: an attempt that skipped the wait would start well within this.
    try? await Task.sleep(for: .milliseconds(200))
    report.expect(fixture.opens.value == 1, "an unchanged path skipped the backoff")
    running.cancel()
    _ = await running.value
}

/// A change while a connection is still coming up replaces it without a wait.
func aPathChangeRestartsAnAttemptInFlight() async {
    let fixture = KeeperFixture { attempt, _ in FakeConnection(ready: attempt > 1) }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opened.value.count == 1 }, "no first attempt")
    fixture.keeper.pathChanged(to: cellular)
    report.expect(await eventually { fixture.opens.value == 2 }, "the next attempt waited")
    running.cancel()
    _ = await running.value
}

/// A change that lands while a connection is being opened discards that connection.
func aPathChangeDuringOpenDiscardsTheConnection() async {
    let fixture = KeeperFixture { attempt, fixture in
        if attempt == 1 { fixture.keeper.pathChanged(to: cellular) }
        return FakeConnection(ready: attempt > 1)
    }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opens.value == 2 }, "the old path's connection was kept")
    report.expect(
        await eventually { fixture.opened.value.first?.closed.value == true },
        "the old path's connection stayed open"
    )
    running.cancel()
    _ = await running.value
}

/// A path that cannot carry a connection.
let offline = Underlay(isUsable: false, interface: nil)

/// While no path is usable the keeper opens nothing, and a usable one reconnects
/// at once (J1400 P2-3).
func anOfflineDeviceDoesNotReconnect() async {
    let fixture = KeeperFixture(retryUnit: .milliseconds(20)) { _, _ in
        throw URLError(.cannotConnectToHost)
    }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.keeper.pathChanged(to: offline)
    fixture.first.close()
    // sleep: several backoff steps long, so an offline attempt would show.
    try? await Task.sleep(for: .milliseconds(300))
    report.expect(fixture.opens.value == 0, "\(fixture.opens.value) attempts while offline")
    fixture.keeper.pathChanged(to: wifi)
    report.expect(await eventually { fixture.opens.value >= 1 }, "the usable path did not reconnect")
    running.cancel()
    _ = await running.value
}

/// Access that ends while the device is offline is still noticed.
func anOfflineDeviceStillNoticesThatItsAccessEnded() async {
    let fixture = KeeperFixture(retryUnit: .milliseconds(1)) { _, _ in
        throw URLError(.cannotConnectToHost)
    }
    fixture.keeper.pathChanged(to: offline)
    let running = fixture.start()
    fixture.first.close()
    fixture.enrolment.retired.update { $0 = true }
    report.expect(await running.value, "the keeper did not ask for retirement")
}

/// A WebSocket whose sends fail while a last message is still on its way in.
final class FailingSocket: MessageSocket, @unchecked Sendable {
    /// Whether `shut` has run.
    let isShut = Shared(false)
    /// The message still to be received.
    private let last = Shared<Data?>(Data([9]))

    /// Delivers the last message a little late, then fails.
    func receiveData() async throws -> Data? {
        // sleep: the final message arrives after the send has already failed.
        try await Task.sleep(for: .milliseconds(100))
        if isShut.value { throw URLError(.networkConnectionLost) }
        let message: Data? = last.update { pending in
            defer { pending = nil }
            return pending
        }
        guard let message else { throw URLError(.networkConnectionLost) }
        return message
    }

    /// Refuses every send.
    func sendData(_ data: Data) async throws { throw URLError(.networkConnectionLost) }

    /// Records the release.
    func shut() { isShut.update { $0 = true } }
}

/// A TLS worker that reads its input to the end and then stops.
final class FakeWorker: CiphertextCarrier, @unchecked Sendable {
    /// Bytes the worker read before it was stopped.
    let read = Shared<[Data]>([])
    /// Whether the worker ended by itself.
    let ended = Shared(false)
    /// Whether it was stopped.
    let stopped = Shared(false)
    /// The one message it wants to send.
    private let pending = Shared<Data?>(Data([1]))

    /// Records input unless already stopped.
    func receiveCiphertext(bytes: Data) async throws {
        if stopped.value { throw URLError(.networkConnectionLost) }
        read.update { $0.append(bytes) }
    }

    /// Hands out one message, then waits until the worker ends.
    func takeCiphertext() async throws -> Data {
        let next: Data? = pending.update { value in
            defer { value = nil }
            return value
        }
        if let next { return next }
        while !ended.value && !stopped.value && !Task.isCancelled {
            // sleep: polling step for the fixture worker to end.
            try? await Task.sleep(for: .milliseconds(2))
        }
        return Data()
    }

    /// How long the worker's current call still runs when the input ends.
    let callRemaining = Shared(Duration.zero)

    /// The input is complete, so the worker finishes after its current call.
    func endInput() async {
        let remaining = callRemaining.value
        let ended = self.ended
        let stopped = self.stopped
        Task {
            // sleep: the slow policy call is the condition under test.
            try? await Task.sleep(for: remaining)
            if !stopped.value { ended.update { $0 = true } }
        }
    }

    /// Stops the worker.
    func close() { stopped.update { $0 = true } }
}

/// A send that fails does not stop the worker before it has read the server's last
/// message (J1400 P2-4).
func aRefusedSendStillDeliversTheLastMessage() async {
    let socket = FailingSocket()
    let worker = FakeWorker()
    let bridge = CiphertextBridge(socket: socket, carrier: worker)
    report.expect(await eventually { worker.stopped.value }, "the bridge never released the worker")
    report.expect(worker.read.value == [Data([9])], "the last message was lost")
    report.expect(worker.ended.value, "the worker was stopped before it had ended")
    report.expect(socket.isShut.value, "the socket stayed open")
    bridge.close()
}

/// When a session retires itself, the provider forgets it before the system asks
/// the tunnel to stop. The stop still waits for that worker (J1409 P1).
func aStopWaitsForASessionThatRetiredItself() async {
    let teardowns = Teardowns()
    let enrolment = FakeEnrolment()
    enrolment.stillStopping.update { $0 = true }
    enrolment.retired.update { $0 = true }
    let reasons = Shared<[TunnelEnd]>([])
    retireEnrolment(enrolment, teardowns: teardowns, detach: { true }, cancelTunnel: { end in
        reasons.update { $0.append(end) }
    })
    report.expect(reasons.value == [.accessEnded], "cancelled with \(reasons.value)")
    // The system now stops the tunnel, which has no current session left.
    let stopped = Shared(false)
    let stop = Task {
        await teardowns.finished()
        stopped.update { $0 = true }
    }
    // sleep: a stop that did not wait would report done well within this.
    try? await Task.sleep(for: .milliseconds(100))
    report.expect(!stopped.value, "the stop reported done while the worker was stopping")
    enrolment.stillStopping.update { $0 = false }
    report.expect(await eventually { stopped.value }, "the stop never reported done")
    await stop.value
}

/// A clear the system has not answered is answered when the tunnel stops, and
/// later ones are not submitted.
func aStopAnswersWaitingClears() async {
    let clears = SettingsClears(unconfirmed: {})
    let answers = Shared<[Bool]>([])
    let submitted = Shared(0)
    clears.clear(submit: { _ in submitted.update { $0 += 1 } }, answer: { value in
        answers.update { $0.append(value) }
    })
    report.expect(answers.value.isEmpty, "an unconfirmed clear was answered")
    clears.tunnelStopping()
    report.expect(answers.value == [true], "the stop answered \(answers.value)")
    clears.clear(submit: { _ in submitted.update { $0 += 1 } }, answer: { value in
        answers.update { $0.append(value) }
    })
    report.expect(answers.value == [true, true] && submitted.value == 1, "a clear after the stop was submitted")
}

/// A clear without an answer asks for the tunnel to be stopped; an answered one
/// does not, and its answer is passed on once.
func anUnansweredClearAsksForAReset() async {
    let asked = Shared(0)
    let clears = SettingsClears(patience: .milliseconds(50), unconfirmed: { asked.update { $0 += 1 } })
    let answers = Shared<[Bool]>([])
    clears.clear(submit: { done in
        done(false)
        done(true)
    }, answer: { value in answers.update { $0.append(value) } })
    // sleep: past the patience, to see that an answered clear asks for nothing.
    try? await Task.sleep(for: .milliseconds(120))
    report.expect(answers.value == [false] && asked.value == 0, "answers \(answers.value), asked \(asked.value)")
    clears.clear(submit: { _ in }, answer: { _ in })
    report.expect(await eventually { asked.value == 1 }, "no reset was asked for")
}

/// Losing the network while a replacement waits for its policy closes it at once
/// (J1409 P2).
func losingTheNetworkClosesAnOpeningConnection() async {
    let fixture = KeeperFixture { _, _ in FakeConnection(ready: false) }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(await eventually { fixture.opened.value.count == 1 }, "no replacement was opened")
    fixture.keeper.pathChanged(to: offline)
    report.expect(
        await eventually { fixture.opened.value.first?.closed.value == true },
        "the connection on the lost path stayed open"
    )
    // sleep: another attempt would start well within this.
    try? await Task.sleep(for: .milliseconds(100))
    report.expect(fixture.opens.value == 1, "an attempt was made without a path")
    running.cancel()
    _ = await running.value
}

/// Losing the network while a connection is being opened discards that connection.
func losingTheNetworkDuringOpenDiscardsTheConnection() async {
    let fixture = KeeperFixture { _, fixture in
        fixture.keeper.pathChanged(to: offline)
        return FakeConnection(ready: false)
    }
    fixture.keeper.pathChanged(to: wifi)
    let running = fixture.start()
    fixture.first.close()
    report.expect(
        await eventually { fixture.opened.value.first?.closed.value == true },
        "the connection opened on the lost path stayed open"
    )
    running.cancel()
    _ = await running.value
}

/// A final message waiting behind a slow policy call is still read: the worker is
/// not stopped before it ends by itself (J1409 P2).
func aSlowCallDoesNotLoseTheFinalMessage() async {
    let socket = FailingSocket()
    let worker = FakeWorker()
    worker.callRemaining.update { $0 = .seconds(3) }
    let bridge = CiphertextBridge(socket: socket, carrier: worker)
    report.expect(await eventually { worker.stopped.value }, "the bridge never released the worker")
    report.expect(worker.ended.value, "the bridge stopped the worker before it handled the buffered message")
    bridge.close()
}

/// A socket that cannot send and never ends its input.
final class HalfOpenSocket: MessageSocket, @unchecked Sendable {
    /// Whether `shut` has run.
    let isShut = Shared(false)

    /// Waits until the socket is released.
    func receiveData() async throws -> Data? {
        while !isShut.value && !Task.isCancelled {
            // sleep: polling step for the bridge to release the socket.
            try? await Task.sleep(for: .milliseconds(2))
        }
        throw URLError(.networkConnectionLost)
    }

    /// Refuses every send.
    func sendData(_ data: Data) async throws { throw URLError(.networkConnectionLost) }

    /// Records the release.
    func shut() { isShut.update { $0 = true } }
}

/// An input that never ends after a refused send is cut off.
func aHalfOpenSocketIsCutOff() async {
    let socket = HalfOpenSocket()
    let worker = FakeWorker()
    let bridge = CiphertextBridge(socket: socket, carrier: worker, halfOpenLimit: .milliseconds(50))
    report.expect(await eventually { socket.isShut.value && worker.stopped.value }, "the half-open link stayed")
    bridge.close()
}

/// A silent relay that either takes sends or rejects them immediately.
final class SilentRelaySocket: RelayPingSocket, @unchecked Sendable {
    /// Whether the socket was canceled.
    let isShut = Shared(false)
    /// Count Pings the remote end deliberately leaves unanswered.
    let probes = Shared(0)
    /// Whether writes fail before the socket reports closure.
    let rejectWrites: Bool

    /// Create a socket that leaves its receive pending until closed.
    init(rejectWrites: Bool) { self.rejectWrites = rejectWrites }

    /// Await simulated input that never arrives.
    func receiveData() async throws -> Data? {
        while !isShut.value && !Task.isCancelled {
            // sleep: wait for cancellation of the fake socket.
            try await Task.sleep(for: .milliseconds(2))
        }
        return nil
    }

    /// Accept bytes without delivering them anywhere.
    func sendData(_ data: Data) async throws {
        if rejectWrites { throw URLError(.networkConnectionLost) }
    }

    /// Simulate a WebSocket that never returns a Pong.
    func probe(_ completion: @escaping @Sendable (Bool) -> Void) {
        probes.update { $0 += 1 }
    }

    /// Record cancellation for both byte pumps.
    func shut() { isShut.update { $0 = true } }
}

/// A relay can finish immediately on a failed send.
func aRelayWriteErrorClosesTheSocket() async {
    let socket = SilentRelaySocket(rejectWrites: true)
    let worker = FakeWorker()
    let relay = RelaySocketKeeper(socket: socket, carrier: worker)
    report.expect(await eventually { socket.isShut.value && worker.stopped.value }, "relay send error kept the socket open")
    relay.close()
}

/// A blackholed relay must close when no pong arrives.
func aRelayThatMissesAPongIsClosed() async {
    let socket = SilentRelaySocket(rejectWrites: false)
    let worker = FakeWorker()
    let relay = RelaySocketKeeper(socket: socket, carrier: worker,
        pingInterval: .milliseconds(20), pongDeadline: .milliseconds(30))
    report.expect(await eventually { socket.isShut.value && worker.stopped.value }, "a silent relay stayed open")
    report.expect(socket.probes.value == 1, "the silent relay did not get exactly one probe")
    relay.close()
}

/// The verdicts for a run of statuses.
func verdicts(_ statuses: [TunnelStart.Status]) -> [TunnelStart.Verdict] {
    var start = TunnelStart()
    return statuses.map { start.observe($0) }
}

/// The moment of "disconnected" just after a start is accepted is not a failure,
/// so the app keeps waiting for approval instead of reporting one.
func aStartNotYetBegunIsNotAFailure() async {
    let seen = verdicts([.disconnected, .invalid, .disconnected, .connecting, .connected])
    report.expect(seen == [.waiting, .waiting, .waiting, .waiting, .up], "verdicts \(seen)")
}

/// A start that began and fell back has failed.
func aStartThatFallsBackHasFailed() async {
    let seen = verdicts([.connecting, .disconnecting, .disconnected])
    report.expect(seen == [.waiting, .waiting, .failed], "verdicts \(seen)")
}

/// The suggested name is the device's own, in the characters the server accepts.
func theDeviceSuggestsItsOwnName() async {
    for (name, expected) in [
        ("Ada\u{2019}s iPhone", "Adas-iPhone"),
        ("Zo\u{00EB}'s  phone (work)", "Zoes-phone-work"),
        ("iPhone", "iPhone"),
        ("lab_phone-2.local", "lab_phone-2.local"),
        ("\u{1F4F1}", "iPhone"),
        ("", "iPhone"),
    ] {
        let suggested = DeviceName.suggested(from: name)
        report.expect(suggested == expected, "\(name) became \(suggested), not \(expected)")
    }
    report.expect(DeviceName.suggested(from: String(repeating: "a", count: 300)).count == 128, "too long")
}

/// One scripted poll: an answer or a failure.
enum ScriptedPoll {
    /// Not approved yet.
    case pending
    /// Approved.
    case approved
    /// The request failed with this error.
    case fails(Error)
}

/// Runs an approval wait against `script`, with a deadline far enough away that
/// only the script ends it. Returns the result and how many polls were made.
func waitForApproval(_ script: [ScriptedPoll]) async -> (Result<String?, Error>, Int) {
    let clock = ContinuousClock()
    var remaining = script[...]
    var polls = 0
    do {
        let value: String? = try await ApprovalWait.run(
            until: clock.now.advanced(by: .seconds(60)),
            clock: clock,
            pause: { _ in },
            poll: {
                polls += 1
                switch remaining.popFirst() {
                case .pending: return .pending(.seconds(2))
                case .approved: return .approved("invitation")
                case let .fails(error): throw error
                case nil: throw CancellationError()
                }
            }
        )
        return (.success(value), polls)
    } catch {
        return (.failure(error), polls)
    }
}

/// A poll the network cuts off, as when the person leaves the app to send the
/// link, keeps the request waiting.
func aLostPollKeepsTheRequestWaiting() async {
    let (result, polls) = await waitForApproval([
        .pending,
        .fails(URLError(.networkConnectionLost)),
        .fails(URLError(.timedOut)),
        .fails(URLError(.notConnectedToInternet)),
        .approved,
    ])
    report.expect((try? result.get()) == "invitation", "the wait ended without the approval: \(result)")
    report.expect(polls == 5, "\(polls) polls, not 5")
}

/// A refusal, an untrusted certificate or a stop ends the wait at once.
func aRealFailureEndsTheWait() async {
    for error in [URLError(.serverCertificateUntrusted), URLError(.cancelled)] as [Error] + [CancellationError()] {
        let (result, polls) = await waitForApproval([.fails(error), .approved])
        report.expect((try? result.get()) == nil && polls == 1, "\(error) did not end the wait")
    }
}

/// The wait ends with nothing once the request has expired, without another poll.
func anExpiredRequestEndsTheWait() async {
    let clock = ContinuousClock()
    var polls = 0
    let value: String?? = try? await ApprovalWait.run(
        until: clock.now,
        clock: clock,
        pause: { _ in },
        poll: { () -> ApprovalWait.Poll<String> in
            polls += 1
            return .approved("late")
        }
    )
    report.expect(value == .some(nil) && polls == 0, "an expired request was polled")
}

/// The drawn code reads back as the exact link, with white around it.
func theQRCodeReadsAsTheLink() async {
    let link = "https://mesh.example/#join=AbCdEfGhIjKlMnOp"
    guard let image = QRCode.image(for: link) else {
        report.expect(false, "no image")
        return
    }
    let reader = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: nil)
    let found = reader?.features(in: CIImage(cgImage: image)).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    report.expect(found == [link], "the code reads as \(String(describing: found))")
    report.expect(image.width == image.height && image.width % Int(QRCode.moduleSize) == 0, "odd size \(image.width)")
}

/// A waiting request draws its code when it is made, once.
func aWaitingRequestCarriesItsCode() async {
    guard let link = URL(string: "https://mesh.example/#join=AbCdEfGhIjKlMnOp") else { return }
    let waiting = WaitingApproval(link: link, words: ["unit", "shock", "unhappy"])
    report.expect(waiting.code != nil && waiting.code === waiting.code, "no stored code")
}

/// An error that carries text which must never be shown or logged.
enum TalkativeError: Error {
    /// A failure with a message of its own.
    case failed(String)
    /// A failure without one.
    case silent
}

/// A failed join names its step and status or error, and nothing an error carries.
func aStoppedJoinNamesItsStepOnly() async {
    report.expect(JoinStop.refused(status: 403) == "The server refused the join (HTTP 403).", "refusal words")
    let lost = JoinStop.failed(at: .server, by: URLError(.timedOut))
    report.expect(lost == "The join stopped while asking the server to enroll this device (network error -1001).", lost)
    let silent = JoinStop.failed(at: .mesh, by: TalkativeError.silent)
    report.expect(silent == "The join stopped while starting the mesh engine (TalkativeError.silent).", silent)
    let secret = JoinStop.failed(at: .certificate, by: TalkativeError.failed("secret-token"))
    report.expect(secret.contains("TalkativeError, code") && !secret.contains("secret"), secret)
}

/// A secret store in memory that can be made unreadable.
final class MemoryStore: SecretStore, @unchecked Sendable {
    /// The record.
    let record = Shared<Data?>(nil)
    /// Whether erasing fails.
    let keeps = Shared(false)
    /// Whether reads fail, as before the first unlock.
    let locked = Shared(false)

    /// Returns the record unless locked.
    func read() throws -> Data? {
        if locked.value { throw KeychainError(status: -25308) }
        return record.value
    }

    /// Replaces the record.
    func write(_ data: Data) throws { record.update { $0 = data } }

    /// Removes the record, unless erasing fails.
    func erase() throws {
        if keeps.value { throw KeychainError(status: -25244) }
        record.update { $0 = nil }
    }
}

/// A saved enrollment for profile "a" under key "k".
let savedA = SavedEnrolment(profile: "a", keyHandle: Data([1]), enrolment: Data([2]), serverLeaf: 10)

/// A saved enrollment comes back for its own profile.
func aSavedEnrolmentComesBack() async {
    let vault = EnrolmentVault(store: MemoryStore())
    report.expect((try? vault.load(profile: "a")) == .some(nil), "an empty store returned something")
    try? vault.save(savedA)
    report.expect((try? vault.load(profile: "a")) == savedA, "the saved enrollment was lost")
}

/// A removed profile, a reinstall or a damaged record leaves nothing to resume.
func anEnrolmentOfAnotherProfileIsErased() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    try? vault.save(savedA)
    report.expect((try? vault.load(profile: "b")) == .some(nil), "another profile resumed it")
    report.expect(store.record.value == nil, "the other profile's record stayed")
    try? store.write(Data([0xff]))
    report.expect((try? vault.load(profile: "a")) == .some(nil), "a damaged record was used")
    report.expect(store.record.value == nil, "the damaged record stayed")
}

/// A store that cannot be read yet keeps its record.
func anUnreadableStoreKeepsItsRecord() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    try? vault.save(savedA)
    store.locked.update { $0 = true }
    report.expect((try? vault.load(profile: "a")) == nil, "a locked store did not report it")
    report.expect(store.record.value != nil, "a locked store lost its record")
}

/// Forget reads a corrupt record without erasing it, and sends nothing (#726 P2).
func forgetKeepsACorruptRecord() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    store.record.update { $0 = Data("not json".utf8) }
    let found = vault.peek(profile: "a")
    report.expect(found == .unreadable, "a corrupt record was not unreadable: \(found)")
    report.expect(store.record.value == Data("not json".utf8), "peek erased a corrupt record")
    let outcome = found.outcomeWithoutRequest
    report.expect(outcome == .unreadable, "a corrupt record reported \(String(describing: outcome))")
    report.expect(outcome.map { !$0.allowsErase && $0.problem != nil } == true, "a corrupt record allowed the erase")
}

/// A record saved for another profile, or any record with no profile, is kept
/// and blocks the erase; only an empty store counts as nothing saved (#726 P2).
func forgetKeepsAnotherProfilesRecord() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    try? vault.save(savedA)
    for profile in ["b", ""] {
        let found = vault.peek(profile: profile)
        report.expect(found == .unreadable, "profile '\(profile)' saw \(found)")
        report.expect(found.outcomeWithoutRequest?.allowsErase == false, "profile '\(profile)' allowed the erase")
    }
    report.expect(store.record.value != nil, "peek erased another profile's record")
    report.expect(vault.peek(profile: "a") == .matched(savedA), "the matching profile did not find its record")
    report.expect(vault.peek(profile: "a").outcomeWithoutRequest == nil, "a usable record skipped the server")
    store.locked.update { $0 = true }
    report.expect(vault.peek(profile: "a") == .unreadable, "a locked store was not unreadable")
    store.locked.update { $0 = false }
    try? vault.forgetAll()
    for profile in ["a", ""] {
        let found = vault.peek(profile: profile)
        report.expect(found == .empty && found.outcomeWithoutRequest == .nothingSaved,
                      "an empty store with profile '\(profile)' saw \(found)")
    }
}

/// Only the enrollment that owns the record can erase or raise it.
func onlyTheSavedKeyChangesItsRecord() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    try? vault.save(savedA)
    vault.forget(keyHandle: Data([9]))
    vault.raiseServerLeaf(99, for: Data([9]))
    report.expect((try? vault.load(profile: "a")) == savedA, "another key changed the record")
    vault.raiseServerLeaf(5, for: Data([1]))
    report.expect((try? vault.load(profile: "a"))??.serverLeaf == 10, "the floor went down")
    vault.raiseServerLeaf(11, for: Data([1]))
    report.expect((try? vault.load(profile: "a"))??.serverLeaf == 11, "the floor did not rise")
    vault.forget(keyHandle: Data([1]))
    report.expect(store.record.value == nil, "the owner could not erase its record")
}

/// The keychain item stays on this device, is never synced, names no shared access
/// group and opens after the first unlock.
func theKeychainItemIsPrivateToThisDevice() async {
    let item = KeychainStore.selector.merging(KeychainStore.contents(Data([1]))) { _, new in new }
    report.expect(
        (item[kSecAttrAccessible as String] as? String)
            == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String),
        "wrong accessibility"
    )
    report.expect((item[kSecAttrSynchronizable as String] as? Bool) == false, "the item syncs")
    report.expect(item[kSecAttrAccessGroup as String] == nil, "a shared access group is named")
}

/// A restored enrollment keeps trying for its first connection, as after a boot
/// with no network yet, and reports it once.
func aRestoredEnrolmentMakesItsFirstConnection() async {
    let fixture = KeeperFixture(retryUnit: .milliseconds(1), startsConnected: false) { attempt, _ in
        if attempt < 3 { throw URLError(.notConnectedToInternet) }
        return FakeConnection()
    }
    let running = fixture.start()
    report.expect(await eventually { fixture.connected.value == 1 }, "never connected")
    report.expect(fixture.opens.value == 3, "\(fixture.opens.value) attempts instead of 3")
    report.expect(!fixture.enrolment.isRetired(), "a network failure ended the enrollment")
    running.cancel()
    report.expect(await running.value == false, "a cancelled keeper asked for retirement")
}

/// Access refused at the first connection forgets the saved enrollment and takes the
/// tunnel down.
func aRefusedRestoreForgetsTheEnrolment() async {
    let fixture = KeeperFixture(retryUnit: .milliseconds(1), startsConnected: false) { _, fixture in
        fixture.enrolment.retired.update { $0 = true }
        throw URLError(.userAuthenticationRequired)
    }
    report.expect(await fixture.start().value, "the keeper did not ask for retirement")
    let forgotten = Shared(0)
    let cancelled = Shared<[TunnelEnd]>([])
    retireEnrolment(
        fixture.enrolment,
        teardowns: Teardowns(),
        detach: { true },
        forget: { forgotten.update { $0 += 1 } },
        cancelTunnel: { end in cancelled.update { $0.append(end) } }
    )
    report.expect(forgotten.value == 1, "the ended enrollment was kept")
    report.expect(cancelled.value == [.accessEnded], "cancelled with \(cancelled.value)")
}

/// A packet refusal or a stale attempt keeps the saved enrollment.
func onlyEndedAccessForgetsTheEnrolment() async {
    let forgotten = Shared(0)
    retireEnrolment(FakeEnrolment(), because: .packetsRefused, teardowns: Teardowns(), detach: { true },
                    forget: { forgotten.update { $0 += 1 } }, cancelTunnel: { _ in })
    let ended = FakeEnrolment()
    ended.retired.update { $0 = true }
    retireEnrolment(ended, teardowns: Teardowns(), detach: { false },
                    forget: { forgotten.update { $0 += 1 } }, cancelTunnel: { _ in })
    report.expect(forgotten.value == 0, "a live or stale enrollment was forgotten")
}

/// A phone that keeps a join offers no new one, tunnel up or down, so one phone
/// stays one device on the server.
func aKeptJoinOffersNoNewJoin() async {
    for tunnelUp in [true, false] {
        let standing = DeviceStanding.of(keepsJoin: true, joining: false, tunnelUp: tunnelUp)
        report.expect(!standing.mayJoin, "a kept join offered a new one with tunnel up \(tunnelUp)")
        report.expect(standing == (tunnelUp ? .on : .off), "\(standing)")
    }
    report.expect(!DeviceStanding.of(keepsJoin: false, joining: true, tunnelUp: true).mayJoin, "a join in progress offered a second one")
    report.expect(DeviceStanding.of(keepsJoin: false, joining: false, tunnelUp: false).mayJoin, "a new phone could not join")
}

/// Only an end that erased the join makes a new one possible.
func onlyAnErasedJoinAllowsANewOne() async {
    let erased: Set<TunnelEnd> = [.accessEnded, .savedEnrolmentUnusable, .notJoined]
    for end in TunnelEnd.allCases {
        report.expect(DeviceStanding.keepsJoin(after: end) == !erased.contains(end), "\(end)")
    }
}

/// The kept join comes back for its own VPN profile only.
func theKeptJoinBelongsToItsProfile() async {
    let name = "infraternal-test-\(UUID().uuidString)"
    guard let defaults = UserDefaults(suiteName: name) else {
        report.expect(false, "no defaults")
        return
    }
    defer { defaults.removePersistentDomain(forName: name) }
    let join = KeptJoin(server: "https://mesh.example", deviceName: "iPhone", profile: "a")
    join.save(to: defaults)
    report.expect(KeptJoin.load(from: defaults, profile: "a") == join, "lost")
    report.expect(KeptJoin.load(from: defaults, profile: "b") == nil, "another profile took it")
    report.expect(KeptJoin.load(from: defaults, profile: nil) == nil, "no profile took it")
    KeptJoin.clear(from: defaults)
    report.expect(KeptJoin.load(from: defaults, profile: "a") == nil, "not cleared")
}

/// The "This iPhone" row, and the diagnostics line that quotes it, say what the screen
/// shows: while up, the report's headline and no line under it; the placeholder words set
/// when the tunnel came up never show once a report says connected (#726).
func theRowSaysWhatTheScreenShows() async {
    let placeholder = MeshReport.words(at: .connected)
    let up = MeshReport(keepsJoin: true, signedIn: true, peers: nil)
    let shown = MeshReport.shown(standing: .on, report: up, status: placeholder.title, detail: placeholder.detail)
    report.expect(shown.title == "Connected to your mesh" && shown.detail == nil, "up: \(shown)")
    let early = MeshReport.shown(standing: .on, report: nil, status: placeholder.title, detail: placeholder.detail)
    report.expect(early.title == placeholder.title && early.detail == nil, "before a report: \(early)")
    let off = MeshReport.shown(standing: .off, report: up, status: MeshReport.offWords.title, detail: MeshReport.offWords.detail)
    report.expect(off.title == MeshReport.offWords.title && off.detail == MeshReport.offWords.detail, "off: \(off)")
}

/// Prove that the report counts paths separately from the server connection.
func peerGroupsSeparateTheServerLink() async {
    let peers = (1...250).map { index in
        PeerLine(address: "10.254.0.\(index)", endpoint: "10.0.0.1:20254",
                 handshakeAgeSeconds: index == 250 ? 180 : nil,
                 receivedBytes: 0, sentBytes: 148, name: index == 1 ? nil : "machine-\(index)")
    }
    let up = MeshReport(keepsJoin: true, signedIn: true, peers: nil)
    report.expect(up.headline == "Connected to your mesh", "the server can answer before peers")
    let down = MeshReport(keepsJoin: true, signedIn: false, peers: peers)
    report.expect(down.headline == "Connecting to your mesh", "a peer list does not prove sign-in")
    let groups = MeshPeerGroups(peers: peers, query: "")
    report.expect(groups.summary == "1 of 250 reachable", "count all peers")
    report.expect(groups.reachable.map(\.label) == ["machine-250"], "the last reachable peer leads")
    report.expect(groups.unreachable.count == 249, "a configured endpoint is not a working path")
    let byName = MeshPeerGroups(peers: peers, query: " MACHINE-250 ")
    report.expect(byName.reachable.count == 1 && byName.unreachable.isEmpty, "filter on a host name")
    let byAddress = MeshPeerGroups(peers: peers, query: "10.254.0.2")
    report.expect(byAddress.reachable.count == 1, "a named peer also matches its address")
    report.expect(byName.summary == groups.summary, "retain the unfiltered total")
    report.expect(peers.first?.label == "10.254.0.1", "an unnamed peer uses the address")
}

/// A stored profile with the enable and reload actions visible to the test.
@MainActor
final class FakeSavedProfile: SavedTunnelProfile {
    /// The profile identifier from system settings.
    var savedProfileID: String?
    /// Whether the profile can start a tunnel.
    var isEnabled: Bool
    /// How many times the app saved and reloaded the profile.
    var reloads = 0
    /// An external edit to the profile observed during reload.
    var replaced = false

    /// Creates a candidate system profile.
    init(_ id: String, enabled: Bool) {
        savedProfileID = id
        isEnabled = enabled
    }

    /// Simulates saving and reading back the enabled profile.
    func enableAndReload() async throws {
        reloads += 1
        isEnabled = true
        if replaced { savedProfileID = "another-profile" }
    }
}

/// Connect looks up the right profile again and re-enables it if needed.
@MainActor
func connectLoadsTheSavedProfile() async {
    let unrelated = FakeSavedProfile("other", enabled: false)
    let saved = FakeSavedProfile("saved", enabled: false)
    do {
        let chosen = try await SavedTunnelStart.prepare(profileID: "saved") { [unrelated, saved] }
        report.expect(chosen === saved, "select the profile that holds the join")
        report.expect(saved.isEnabled && saved.reloads == 1, "enable and reload before starting")
        report.expect(unrelated.reloads == 0, "leave the other profile alone")
        _ = try await SavedTunnelStart.prepare(profileID: "saved") { [saved] }
        report.expect(saved.reloads == 1, "an enabled profile needs no settings write")
    } catch {
        report.expect(false, "resume the saved profile: \(error)")
    }
}

/// A removed profile cannot start an unrelated enrollment.
@MainActor
func connectRejectsAChangedProfile() async {
    let unrelated = FakeSavedProfile("other", enabled: false)
    let changed = FakeSavedProfile("saved", enabled: false)
    changed.replaced = true
    for candidate in [unrelated, changed] {
        do {
            _ = try await SavedTunnelStart.prepare(profileID: "saved") { [candidate] }
            report.expect(false, "a missing or changed identity must not be started")
        } catch is SavedTunnelStart.MissingProfile {
            // The app can now show a useful error without forgetting the join.
        } catch {
            report.expect(false, "unexpected resume error: \(error)")
        }
    }
}

/// A VPN profile and extension that record what forgetting did to them.
@MainActor
final class FakeForgettable: ForgettableTunnel {
    /// What the system reports.
    var status: TunnelStart.Status
    /// Whether the extension still holds the join.
    var holdsJoin = true
    /// Whether the extension can erase.
    let canErase: Bool
    /// Whether a start for forgetting ever comes up.
    let starts: Bool
    /// What the server answers to the retirement request.
    let server: ServerRetirement
    /// Each action, in order.
    var actions: [String] = []

    /// A tunnel in `status`.
    init(
        _ status: TunnelStart.Status,
        canErase: Bool = true,
        starts: Bool = true,
        server: ServerRetirement = .retired
    ) {
        self.status = status
        self.canErase = canErase
        self.starts = starts
        self.server = server
    }

    /// Records the stop; the tunnel is down at once.
    func stop() {
        actions.append("stop")
        status = .disconnected
    }

    /// Records the start; a failing one falls back to disconnected.
    func startToForget() async throws {
        actions.append("start to forget")
        status = starts ? .connected : .connecting
    }

    /// Asks the server first when `everywhere`, as the extension does, and erases
    /// while running only when that allows it.
    func erase(everywhere: Bool) async -> ForgetMessage.Reply? {
        actions.append("erase while \(status)")
        let server = everywhere ? self.server : .skipped
        if everywhere { actions.append("server \(server.rawValue)") }
        guard status == .connected, canErase, server.allowsErase else {
            return ForgetMessage.Reply(erased: false, server: server)
        }
        holdsJoin = false
        return ForgetMessage.Reply(erased: true, server: server)
    }

    /// Records the removal.
    func removeProfile() async throws { actions.append("remove profile") }
}

/// Whatever the VPN is doing, forgetting erases the join while the extension runs
/// and removes the profile only after it.
@MainActor
func forgettingErasesInEveryState() async {
    for status in [TunnelStart.Status.connected, .disconnected, .connecting, .reasserting, .disconnecting, .invalid] {
        let tunnel = FakeForgettable(status)
        do {
            try await ForgetDevice.run(tunnel, pause: { _ in })
        } catch {
            report.expect(false, "\(status): \(error)")
        }
        report.expect(!tunnel.holdsJoin, "\(status): the join stayed")
        report.expect(
            tunnel.actions == ["stop", "start to forget", "erase while connected", "server retired", "stop", "remove profile"],
            "\(status): \(tunnel.actions)"
        )
    }
}

/// #726: when the server does not retire this iPhone, nothing is erased and the
/// profile stays, and the person learns what stays on the server. Forgetting here
/// only then erases without asking the server.
@MainActor
func aServerThatKeepsTheDeviceKeepsTheJoin() async {
    for server in [ServerRetirement.unknown, .unreachable, .unreadable] {
        let tunnel = FakeForgettable(.connected, server: server)
        var kept: ServerRetirement?
        do {
            try await ForgetDevice.run(tunnel, pause: { _ in })
        } catch let error as ForgetDevice.NotRetired {
            kept = error.server
            report.expect(error.description == server.problem, "\(server): \(error.description)")
        } catch {
            report.expect(false, "\(server): \(error)")
        }
        report.expect(kept == server, "\(server) was not reported")
        report.expect(tunnel.holdsJoin, "\(server): the key was erased")
        report.expect(!tunnel.actions.contains("remove profile"), "\(server): \(tunnel.actions)")

        let here = try? await ForgetDevice.run(tunnel, everywhere: false, pause: { _ in })
        report.expect(here == .skipped, "\(server): here only gave \(String(describing: here))")
        report.expect(!tunnel.holdsJoin, "\(server): here only kept the key")
        report.expect(!tunnel.actions.contains("server skipped"), "here only asked the server")
        report.expect(tunnel.actions.last == "remove profile", "\(server): \(tunnel.actions)")
    }
}

/// #726: only the server's own answers allow an erase, and the HTTP status maps
/// to them: 204 retired, 403 unknown, anything else or no answer unreachable.
func serverAnswersDecideTheErase() {
    report.expect(ServerRetirement.of(status: 204) == .retired, "204")
    report.expect(ServerRetirement.of(status: 403) == .unknown, "403")
    for status in [nil, 200, 202, 408, 500, 503] {
        report.expect(ServerRetirement.of(status: status) == .unreachable, "\(String(describing: status))")
    }
    // Only a server answer may say the server removed this iPhone (#726 P3).
    report.expect(ServerRetirement.retired.doneDetail?.contains("removed from the server") == true, "retired wording")
    for server in [ServerRetirement.nothingSaved, .skipped] {
        report.expect(server.doneDetail?.contains("is removed from the server") == false, "\(server) claims the server removed it")
    }
    for server in [ServerRetirement.retired, .nothingSaved, .skipped] {
        report.expect(server.allowsErase && server.problem == nil, "\(server)")
        report.expect(server.doneDetail != nil, "\(server) has no done wording")
    }
    for server in [ServerRetirement.unknown, .unreachable, .unreadable] {
        report.expect(!server.allowsErase && server.problem != nil, "\(server)")
        report.expect(server.doneDetail == nil, "\(server) claims an erase")
    }
    let reply = ForgetMessage.Reply(erased: true, server: .retired)
    let decoded = try? JSONDecoder().decode(ForgetMessage.Reply.self, from: JSONEncoder().encode(reply))
    report.expect(decoded == reply, "the reply does not round-trip")
}

/// An extension that cannot erase, or never starts, keeps the profile, and the
/// person is told.
@MainActor
func aFailedEraseKeepsTheProfile() async {
    let stuck = FakeForgettable(.disconnected, starts: false)
    stuck.status = .disconnected
    for tunnel in [FakeForgettable(.disconnected, canErase: false), stuck] {
        var failed = false
        do {
            try await ForgetDevice.run(tunnel, pause: { _ in tunnel.status = tunnel.starts ? tunnel.status : .disconnected })
        } catch {
            failed = true
        }
        report.expect(failed, "a failed erase was reported as done")
        report.expect(!tunnel.actions.contains("remove profile"), "\(tunnel.actions)")
    }
}

/// A dead extension cannot leave Forget waiting, and later replies cannot
/// change the outcome. A new request can still complete.
@MainActor
func aMissingProviderReplyEnds() async {
    let savedReply = Shared<(@Sendable (Result<Data, Error>) -> Void)?>(nil)
    do {
        _ = try await ProviderReplyWait.receive(timeout: .milliseconds(10)) { reply in
            savedReply.update { $0 = reply }
        }
        report.expect(false, "a missing reply was accepted")
    } catch {
        report.expect(error is ProviderReplyWait.NoReply, "unexpected error: \(error)")
    }
    savedReply.value?(.success(Data([9])))

    do {
        let bytes = try await ProviderReplyWait.receive(timeout: .seconds(1)) { reply in
            reply(.success(Data([1])))
            reply(.success(Data([2])))
        }
        report.expect(bytes == Data([1]), "a duplicate reply replaced the first one")
    } catch {
        report.expect(false, "a retry with a reply failed: \(error)")
    }
}

/// Stop can cancel a join while the extension still owns its pending callback.
@MainActor
func aCancelledProviderWaitEnds() async {
    let started = Shared(false)
    let request = Task {
        try await ProviderReplyWait.receive { _ in started.update { $0 = true } }
    }
    let reachedProvider = await eventually { started.value }
    report.expect(reachedProvider, "the request did not reach the provider")
    request.cancel()
    if case .failure(let error) = await request.result {
        report.expect(error is CancellationError, "unexpected error: \(error)")
    } else {
        report.expect(false, "a cancelled request was accepted")
    }
}

/// Erasing a join removes the saved record and the mesh node's key and state, also
/// when there is nothing left.
func erasingRemovesTheRecordAndTheMeshFiles() async {
    let store = MemoryStore()
    let vault = EnrolmentVault(store: store)
    try? vault.save(savedA)
    let directory = FileManager.default.temporaryDirectory.appending(path: "mesh-\(UUID().uuidString)", directoryHint: .isDirectory)
    defer { try? FileManager.default.removeItem(at: directory) }
    try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    try? Data(repeating: 7, count: 32).write(to: directory.appending(path: "wireguard.key"))
    for _ in 0..<2 {
        do {
            try vault.eraseJoin(meshDirectory: directory)
        } catch {
            report.expect(false, "\(error)")
        }
    }
    report.expect(store.record.value == nil, "the saved record stayed")
    report.expect(!FileManager.default.fileExists(atPath: directory.path), "the mesh files stayed")

    // A record that cannot be erased is reported, and the mesh files still go.
    try? vault.save(savedA)
    try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    store.keeps.update { $0 = true }
    report.expect((try? vault.eraseJoin(meshDirectory: directory)) == nil, "a kept record was reported erased")
    report.expect(!FileManager.default.fileExists(atPath: directory.path), "the mesh files stayed after a failure")
}

/// A saved join is reused even when the app asks to join; a new join meets no old
/// mesh key; forgetting resumes nothing.
func aStartReusesASavedJoin() async {
    report.expect(StartPlan.of(join: true, forget: false, savedHere: true) == .resume, "a saved join was replaced")
    report.expect(StartPlan.of(join: true, forget: false, savedHere: false) == .joinFresh, "leftovers stayed")
    report.expect(StartPlan.of(join: false, forget: false, savedHere: false) == .resume, "a plain start")
    report.expect(StartPlan.of(join: false, forget: false, savedHere: true) == .resume, "a plain start")
    report.expect(StartPlan.of(join: true, forget: true, savedHere: true) == .forget, "forgetting resumed")
}

/// A running tunnel that keeps a join, or cannot say, keeps its profile.
func aKeptJoinKeepsItsProfile() async {
    report.expect(!DeviceStanding.mayRewriteProfile(tunnelRunning: true, extensionKeepsJoin: true), "kept")
    report.expect(!DeviceStanding.mayRewriteProfile(tunnelRunning: true, extensionKeepsJoin: nil), "unknown")
    report.expect(DeviceStanding.mayRewriteProfile(tunnelRunning: true, extensionKeepsJoin: false), "waiting join")
    report.expect(DeviceStanding.mayRewriteProfile(tunnelRunning: false, extensionKeepsJoin: nil), "off")
}

/// Only a connected tunnel shows a mesh report; reconnecting says so instead.
func aReconnectingTunnelShowsNoOldReport() async {
    let old = MeshReport(keepsJoin: true, signedIn: true, peers: [])
    for status in [TunnelStart.Status.connecting, .reasserting, .disconnecting, .disconnected, .invalid] {
        report.expect(MeshReport.current(old, at: status) == nil, "\(status) kept an old report")
    }
    report.expect(MeshReport.current(old, at: .connected) == old, "a current report was dropped")
    report.expect(MeshReport.words(at: .reasserting).title == "Reconnecting to your mesh", "no words")
    // iOS stops this tunnel without a reason when another VPN connects: the row must
    // stop claiming it is on (#726, 2026-12-10).
    for status in [TunnelStart.Status.disconnected, .disconnecting, .invalid] {
        report.expect(MeshReport.words(at: status) == MeshReport.offWords, "\(status) kept the old words")
    }
    for status in [TunnelStart.Status.connected, .connecting, .reasserting, .disconnected, .disconnecting, .invalid] {
        let words = MeshReport.words(at: status)
        report.expect(!words.title.contains("VPN") && !words.detail.contains("VPN"),
                      "\(status) says a bare VPN instead of whose connection it is")
    }
}

/// A report that arrives after the tunnel left "connected", for another profile,
/// or while the app is busy, is dropped.
func aLateReportIsDropped() async {
    report.expect(DeviceStanding.takesReport(busy: false, isShownProfile: true, status: .connected), "a current one")
    for status in [TunnelStart.Status.reasserting, .connecting, .disconnecting, .disconnected, .invalid] {
        report.expect(!DeviceStanding.takesReport(busy: false, isShownProfile: true, status: status), "\(status)")
    }
    report.expect(!DeviceStanding.takesReport(busy: true, isShownProfile: true, status: .connected), "busy")
    report.expect(!DeviceStanding.takesReport(busy: false, isShownProfile: false, status: .connected), "other profile")
}

/// A join refused because one is kept leaves the resumed tunnel running.
func aKeptJoinsTunnelStaysUp() async {
    report.expect(!DeviceStanding.stopsTunnelAfterFailedJoin(extensionKeepsJoin: true), "the kept join was stopped")
    report.expect(DeviceStanding.stopsTunnelAfterFailedJoin(extensionKeepsJoin: false), "a failed join stayed up")
}

/// While the join is erased the screen offers no join and no second erase.
func forgettingOwnsTheScreen() async {
    let standing = DeviceStanding.of(keepsJoin: true, joining: true, tunnelUp: true, forgetting: true)
    report.expect(standing == .forgetting && !standing.mayJoin, "\(standing)")
}

/// Count only the wakeups during a quiet window and copy no provider identifier.
func diagnosticsReportsTheIdleInterval() async {
    let id = UUID()
    let start = ExtensionDiagnostics(
        instance: id, clockNanoseconds: 10_000_000_000,
        footprint: 10_485_760, peakFootprint: 11_534_336,
        interruptWakeups: 90, platformIdleWakeups: 30
    )
    let end = ExtensionDiagnostics(
        instance: id, clockNanoseconds: 310_500_000_000,
        footprint: 12_582_912, peakFootprint: 14_680_064,
        interruptWakeups: 96, platformIdleWakeups: 30
    )
    let idle = end.idleSample(since: start)
    report.expect(idle == ExtensionIdleSample(seconds: 300, interruptWakeups: 6, platformIdleWakeups: 0),
                  "only count wakeups between the two readings")
    let text = end.copyableReport(idle: idle)
    report.expect(text.contains("Current memory: 12.00 MiB") && text.contains("Peak memory: 14.00 MiB")
                  && text.contains("Platform idle wakeups: 0") && !text.contains(id.uuidString),
                  "copy the measurements and units without the local instance id")
}

/// Never subtract counters from a restarted provider or report a missing counter as zero.
func diagnosticsRejectsStaleCounters() async {
    let start = ExtensionDiagnostics(
        instance: UUID(), clockNanoseconds: 20_000_000_000,
        footprint: nil, peakFootprint: nil, interruptWakeups: 98, platformIdleWakeups: nil
    )
    let replacement = ExtensionDiagnostics(
        instance: UUID(), clockNanoseconds: 30_000_000_000,
        footprint: nil, peakFootprint: nil, interruptWakeups: 1, platformIdleWakeups: 0
    )
    report.expect(replacement.idleSample(since: start) == nil, "a different provider must start a new interval")
    let end = ExtensionDiagnostics(
        instance: start.instance, clockNanoseconds: 30_000_000_000,
        footprint: nil, peakFootprint: nil, interruptWakeups: 1, platformIdleWakeups: 0
    )
    let idle = end.idleSample(since: start)
    report.expect(idle == ExtensionIdleSample(seconds: 10, interruptWakeups: nil, platformIdleWakeups: nil),
                  "a reset or unavailable kernel counter stays unavailable")
    report.expect(end.copyableReport(idle: idle).contains("Interrupt wakeups: Unavailable"),
                  "copy the unavailable state rather than zero")
}

/// Keep a peer's path separate and each packet count with its unit.
func peerFactsKeepTheirUnits() async {
    let relay = PeerLine(
        address: "10.254.0.9", endpoint: "Relay via test.ssh.kayg.org",
        handshakeAgeSeconds: 8, receivedBytes: 1_572_864, sentBytes: 1_024
    )
    report.expect(relay.path == .relay && relay.relay == "test.ssh.kayg.org", "keep path and relay separate")
    report.expect(relay.handshakeLabel == "8\u{00a0}s\u{00a0}ago", "keep the handshake age together")
    report.expect(relay.sentLabel == "1.0\u{00a0}KiB" && relay.receivedLabel == "1.5\u{00a0}MiB",
                  "keep the binary units together")
    let quiet = PeerLine(
        address: "10.254.0.9", endpoint: "10.0.0.1:20254",
        handshakeAgeSeconds: 181, receivedBytes: 0, sentBytes: 148
    )
    report.expect(quiet.path == .noPath, "a stale handshake is not a usable path")
    let waiting = PeerLine(
        address: "10.254.0.9", endpoint: "Waiting for relay via test.ssh.kayg.org",
        handshakeAgeSeconds: nil, receivedBytes: 0, sentBytes: 888
    )
    report.expect(waiting.path == .waiting && waiting.relay == "test.ssh.kayg.org",
                  "a relayed peer that has not joined waits on its relay")
    report.expect(MeshPeerGroups(peers: [waiting], query: "").unreachable.count == 1,
                  "a waiting peer is not reachable yet")
    report.expect(quiet.sentLabel == "148\u{00a0}B", "show small byte counts exactly")
    // The server's presence list (#726): an offline host explains a missing path, a
    // working path beats the server's view, and an unlisted node stays as the tunnel says.
    var asleep = waiting
    asleep.node = 9
    report.expect(asleep.state(presence: [9: false]) == .offline, "a waiting peer whose host is offline reads Offline")
    report.expect(asleep.state(presence: [9: true]) == .waiting, "an online host's waiting peer still waits")
    report.expect(asleep.state(presence: [:]) == .waiting, "an unlisted node is unknown, not offline")
    var linked = relay
    linked.node = 9
    report.expect(linked.state(presence: [9: false]) == .relay, "a working path wins over the server's view")
    report.expect(quiet.state(presence: [9: false]) == .noPath, "a report without node ids never reads Offline")
    report.expect(MeshPeerGroups(peers: [asleep, linked], query: "").unreachable.count == 1,
                  "an offline peer stays in the not reachable group")
    let legacy = #"{"address":"10.254.0.9","receivedBytes":0,"sentBytes":0}"#
    let decoded = try? JSONDecoder().decode(PeerLine.self, from: Data(legacy.utf8))
    report.expect(decoded?.label == "10.254.0.9", "older reports without names still decode")
}

/// A provider stopped in its sleep callback starts with a fresh relay path.
func aRestartedRelayAcceptsItsFirstPath() async {
    var relay = RelayUnderlayState()
    report.expect(relay.observe(wifi) == true, "send the first usable path")
    report.expect(relay.observe(wifi) == nil, "ignore repeated notifications")
    relay.suspend()
    report.expect(relay.observe(cellular) == nil, "keep the relay paused during sleep")
    relay.reset()
    report.expect(relay.observe(wifi) == true, "restart without waiting for an old wake callback")
    relay.suspend()
    report.expect(relay.resume(on: wifi) == true, "tell the relay to recheck the same path on wake")
    report.expect(relay.observe(offline) == false, "pause on loss of the physical path")
}

/// Every test, by the behaviour it protects.
/// The key row's keys send what a shell expects.
func terminalKeysSendShellBytes() async {
    report.expect(TerminalKey.escape.bytes == Data([0x1b]), "esc sends ESC")
    report.expect(TerminalKey.tab.bytes == Data([0x09]), "tab sends HT")
    report.expect(TerminalKey.up.bytes == Data("\u{1b}[A".utf8), "up is ESC [ A")
    report.expect(TerminalKey.left.bytes == Data("\u{1b}[D".utf8), "left is ESC [ D")
    report.expect(TerminalKey.control.bytes == nil && TerminalKey.paste.bytes == nil, "acting keys send nothing")
    for key in TerminalKey.allCases {
        report.expect((key.word == nil) != (key.symbol == nil), "\(key.label) shows a word or a symbol, not both")
    }
}

/// ctrl and opt show the control and option symbols, as the web tray does, and are still
/// spoken as words (kayg, 2026-12-11, #726: the iPhone showed "ctrl" and "opt").
func modifierKeysShowTheirSymbols() async {
    report.expect(TerminalKey.control.symbol == "control", "ctrl shows the control symbol, got \(String(describing: TerminalKey.control.symbol))")
    report.expect(TerminalKey.option.symbol == "option", "opt shows the option symbol, got \(String(describing: TerminalKey.option.symbol))")
    report.expect(TerminalKey.control.word == nil && TerminalKey.option.word == nil, "ctrl and opt show no word")
    report.expect(TerminalKey.control.label == "Control" && TerminalKey.option.label == "Option", "spoken as words")
}

/// ctrl and opt arm for one key, lock on a second tap and release on a third.
func terminalModifiersArmLockAndRelease() async {
    var held = TerminalModifiers()
    held.control = held.control.tapped
    report.expect(held.apply(Data("c".utf8)) == Data([0x03]), "ctrl c is ETX")
    report.expect(held.control == .off, "an armed ctrl releases after one key")
    report.expect(held.apply(Data("c".utf8)) == Data("c".utf8), "a released ctrl sends the letter")
    held.control = held.control.tapped.tapped
    report.expect(held.control == .locked, "a second tap locks ctrl")
    report.expect(held.apply(Data("D".utf8)) == Data([0x04]), "locked ctrl D is EOT, either case")
    report.expect(held.apply(Data("[".utf8)) == Data([0x1b]), "ctrl [ is ESC")
    report.expect(held.apply(Data(" ".utf8)) == Data([0x00]), "ctrl space is NUL")
    report.expect(held.apply(Data("1".utf8)) == Data("1".utf8), "ctrl leaves a digit as typed")
    report.expect(held.apply(Data("\u{1b}[A".utf8)) == Data("\u{1b}[A".utf8), "ctrl leaves a sequence whole")
    report.expect(held.control == .locked, "a locked ctrl stays locked")
    held.control = held.control.tapped
    report.expect(held.control == .off, "a third tap releases ctrl")
    held.option = held.option.tapped
    report.expect(held.apply(Data("b".utf8)) == Data([0x1b, 0x62]), "opt b is ESC b")
    report.expect(held.option == .off, "an armed opt releases after one key")
    held.control = .armed
    held.option = .armed
    report.expect(held.apply(Data("x".utf8)) == Data([0x1b, 0x18]), "ctrl+opt x is ESC then CAN")
}

/// The engine's colour codes become the theme's colours, the 256-colour palette and
/// direct colours, with inverse and faint applied.
func terminalColoursResolveTheEnginesCodes() async {
    let red = SIMD4<Float>(1, 0, 0, 1), page = SIMD4<Float>(0, 0, 0, 1), ink = SIMD4<Float>(1, 1, 1, 1)
    let colours = TerminalColours(ink: ink, page: page, ansi: [page, red] + Array(repeating: ink, count: 14))
    report.expect(TerminalColours.packed(red) == 0xff00_00ff, "red packs with red in the low byte")
    report.expect(colours.foreground(0) == TerminalColours.packed(ink), "a default foreground is the ink")
    report.expect(colours.background(0) == 0, "a default background stays clear")
    report.expect(colours.foreground(0x0100_0001) == TerminalColours.packed(red), "palette 1 is the theme's red")
    report.expect(colours.foreground(0x0100_0010) == 0xff00_0000, "palette 16 is the cube's black")
    report.expect(colours.foreground(0x0100_00e7) == 0xffff_ffff, "palette 231 is the cube's white")
    report.expect(colours.foreground(0x0100_00e8) == 0xff08_0808, "palette 232 starts the grey ramp at 8")
    report.expect(colours.foreground(0x0212_3456) == 0xff56_3412, "a direct colour keeps its RGB")
    report.expect(colours.background(0x0300_0000) == TerminalColours.packed(ink), "an inverse default fill is the ink")
    report.expect(colours.foreground(0x0300_0000) == TerminalColours.packed(page), "inverse default text is the page")
    report.expect(colours.foreground(0x1100_0001) == 0x8000_00ff, "faint red keeps its colour at half opacity")
    report.expect(TerminalColours.fallback.palette.count == 256, "the fallback has a full palette")
}

/// Diagnostics never carry a key, token, invitation or certificate, and keep the facts
/// that explain a stall: step names, times, addresses, host ids and relay names (#726).
func diagnosticsRedactSecrets() async {
    let wireGuardKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLWJ5dGVz"
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUX1\n-----END CERTIFICATE-----"
    let secrets = [
        "peer key \(wireGuardKey) installed",
        "Authorization: Bearer \(token)",
        "{\"invitation\":\"{\\\"code\\\":\\\"hunter2\\\"}\",\"status\":\"ok\"}",
        "open https://test.ssh.kayg.org/remote/approve?request=Zm9vYmFy&match=apple#later",
        "saved keyHandle=AQIDBAUGBwgJ",
        "server sent \(pem) then closed",
        "session_token: abc123 next",
        "fingerprint 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ]
    let leaked = ["hunter2", "Zm9vYmFy", "AQIDBAUGBwgJ", "MIIBszCCAVmgAwIBAgIUX1", "abc123", "9f86d081", "apple", "later",
                  String(wireGuardKey.prefix(12)), String(token.prefix(12))]
    for line in secrets {
        let clean = Redaction.scrub(line)
        for secret in leaked where clean.contains(secret) {
            report.expect(false, "a secret survived: \(clean)")
        }
        report.expect(clean.contains(Redaction.mark), "a secret is marked as removed: \(clean)")
    }
    let kept = [
        "end join.server 812 ms ok",
        "peer 7f1c2a9e-4b3d-4c2a-9d1e-0a1b2c3d4e5f endpoint 203.0.113.7:443 handshake 12 s",
        "relay chosen relay-ssh-kayg-org over infraternal-device-relay",
        "control open failed after 30012 ms: Network",
        "https://test.ssh.kayg.org/remote/device",
    ]
    for line in kept {
        report.expect(Redaction.scrub(line) == line, "a plain fact is kept whole: \(Redaction.scrub(line))")
    }
}

/// The journal stores redacted, timestamped lines, times each step once and keeps its
/// newest half when it grows past its limit (#726).
func diagnosticJournalKeepsTimedRedactedLines() async {
    let directory = FileManager.default.temporaryDirectory.appending(path: "journal-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    var echoed: [String] = []
    let journal = DiagnosticJournal(file: directory.appending(path: "tunnel.log"), limit: 4096) { echoed.append($0) }
    let phase = journal.begin("join.server", "attempt 1")
    phase.end("refused 403")
    phase.end("again")
    journal.note("token=s3cr3t-value")
    let text = journal.contents()
    report.expect(text.contains("begin join.server attempt 1"), "a step's start is logged")
    report.expect(text.contains("end join.server ") && text.contains(" ms refused 403"), "a step's end has its time and outcome")
    report.expect(!text.contains("again"), "a step ends once")
    report.expect(!text.contains("s3cr3t") && !echoed.joined().contains("s3cr3t"), "a secret never reaches the file or the system log")
    report.expect(text.split(separator: "\n").allSatisfy { $0.first?.isNumber == true }, "every line starts with its time")
    for index in 0..<200 { journal.note("line \(index) of filler to pass the limit") }
    let size = (try? FileManager.default.attributesOfItem(atPath: journal.file.path)[.size] as? Int) ?? 0
    report.expect(size <= 4096, "the journal stays under its limit, at \(size) bytes")
    let after = journal.contents()
    report.expect(after.contains("line 199 "), "the newest lines are kept")
    report.expect(!after.contains("begin join.server"), "the oldest lines are dropped")
    report.expect(after.first?.isNumber == true, "the cut falls on a line boundary")
}

/// The web's accent repair results for the five swatches and five extremes on six themes,
/// from `packages/ui/src/theme-audit.ts` `repair(colour, theme.bg, 4.5)` (bun, 2026-12-10):
/// accent, page, repaired accent, text colour on it.
let webAccentRepairs: [(String, String, String, String)] = [
    ("#527cda", "#0d0e10", "#527cda", "#000000"), // ink
    ("#008686", "#0d0e10", "#0a8989", "#000000"), // ink
    ("#46813b", "#0d0e10", "#4d8842", "#000000"), // ink
    ("#a36a18", "#0d0e10", "#a86e1f", "#000000"), // ink
    ("#ac5278", "#0d0e10", "#b85d83", "#000000"), // ink
    ("#ff8800", "#0d0e10", "#ff8800", "#000000"), // ink
    ("#ffff00", "#0d0e10", "#ffff00", "#000000"), // ink
    ("#000080", "#0d0e10", "#4174eb", "#000000"), // ink
    ("#ffffff", "#0d0e10", "#ffffff", "#000000"), // ink
    ("#000000", "#0d0e10", "#000000", "#ffffff"), // ink
    ("#527cda", "#f6f6f4", "#456dca", "#ffffff"), // paper
    ("#008686", "#f6f6f4", "#007e7f", "#ffffff"), // paper
    ("#46813b", "#f6f6f4", "#437e38", "#ffffff"), // paper
    ("#a36a18", "#f6f6f4", "#9d640d", "#ffffff"), // paper
    ("#ac5278", "#f6f6f4", "#ac5278", "#ffffff"), // paper
    ("#ff8800", "#f6f6f4", "#bf4d00", "#ffffff"), // paper
    ("#ffff00", "#f6f6f4", "#797300", "#ffffff"), // paper
    ("#000080", "#f6f6f4", "#000080", "#ffffff"), // paper
    ("#ffffff", "#f6f6f4", "#ffffff", "#000000"), // paper
    ("#000000", "#f6f6f4", "#000000", "#ffffff"), // paper
    ("#527cda", "#2e3440", "#6d9afb", "#000000"), // nord
    ("#008686", "#2e3440", "#41abab", "#000000"), // nord
    ("#46813b", "#2e3440", "#6eab63", "#000000"), // nord
    ("#a36a18", "#2e3440", "#cb9046", "#000000"), // nord
    ("#ac5278", "#2e3440", "#de7ea4", "#000000"), // nord
    ("#ff8800", "#2e3440", "#ff8800", "#000000"), // nord
    ("#ffff00", "#2e3440", "#ffff00", "#000000"), // nord
    ("#000080", "#2e3440", "#09002b", "#ffffff"), // nord
    ("#ffffff", "#2e3440", "#ffffff", "#000000"), // nord
    ("#000000", "#2e3440", "#000000", "#ffffff"), // nord
    ("#527cda", "#fdf6e3", "#456dca", "#ffffff"), // solarized-light
    ("#008686", "#fdf6e3", "#007e7f", "#ffffff"), // solarized-light
    ("#46813b", "#fdf6e3", "#437e38", "#ffffff"), // solarized-light
    ("#a36a18", "#fdf6e3", "#9d650f", "#ffffff"), // solarized-light
    ("#ac5278", "#fdf6e3", "#ac5278", "#ffffff"), // solarized-light
    ("#ff8800", "#fdf6e3", "#bf4d00", "#ffffff"), // solarized-light
    ("#ffff00", "#fdf6e3", "#797300", "#ffffff"), // solarized-light
    ("#000080", "#fdf6e3", "#000080", "#ffffff"), // solarized-light
    ("#ffffff", "#fdf6e3", "#ffffff", "#000000"), // solarized-light
    ("#000000", "#fdf6e3", "#000000", "#ffffff"), // solarized-light
    ("#527cda", "#011627", "#527cda", "#000000"), // owl-night
    ("#008686", "#011627", "#148d8d", "#000000"), // owl-night
    ("#46813b", "#011627", "#508c45", "#000000"), // owl-night
    ("#a36a18", "#011627", "#ac7224", "#000000"), // owl-night
    ("#ac5278", "#011627", "#bd6187", "#000000"), // owl-night
    ("#ff8800", "#011627", "#ff8800", "#000000"), // owl-night
    ("#ffff00", "#011627", "#ffff00", "#000000"), // owl-night
    ("#000080", "#011627", "#4578ef", "#000000"), // owl-night
    ("#ffffff", "#011627", "#ffffff", "#000000"), // owl-night
    ("#000000", "#011627", "#000000", "#ffffff"), // owl-night
    ("#527cda", "#f2ecbc", "#3d65c1", "#ffffff"), // kanagawa-lotus
    ("#008686", "#f2ecbc", "#007676", "#ffffff"), // kanagawa-lotus
    ("#46813b", "#f2ecbc", "#3b7630", "#ffffff"), // kanagawa-lotus
    ("#a36a18", "#f2ecbc", "#955d00", "#ffffff"), // kanagawa-lotus
    ("#ac5278", "#f2ecbc", "#a54b71", "#ffffff"), // kanagawa-lotus
    ("#ff8800", "#f2ecbc", "#b64500", "#ffffff"), // kanagawa-lotus
    ("#ffff00", "#f2ecbc", "#ffff2a", "#000000"), // kanagawa-lotus
    ("#000080", "#f2ecbc", "#000080", "#ffffff"), // kanagawa-lotus
    ("#ffffff", "#f2ecbc", "#ffffff", "#000000"), // kanagawa-lotus
    ("#000000", "#f2ecbc", "#000000", "#ffffff"), // kanagawa-lotus
]

/// The phone repairs the person's accent exactly as the web does, colour for colour, and
/// picks the same text colour for an accent fill.
func theAccentIsRepairedAsOnTheWeb() async {
    for (accent, page, repaired, ink) in webAccentRepairs {
        let mine = AccentRepair.repair(accent, on: page)
        report.expect(mine == repaired, "\(accent) on \(page): web \(repaired), phone \(mine)")
        report.expect(AccentRepair.ink(on: mine) == ink, "text on \(mine): web \(ink)")
    }
    // Lightness alone cannot always reach the ratio, on the web too: black on a dark page,
    // white on a light one, navy on Nord (stops at #09002b) and yellow on Kanagawa Lotus
    // (#ffff2a). The web's picker warns about these; every other pick clears 4.5:1.
    let short = webAccentRepairs.filter { AccentRepair.contrast($0.2, $0.1) < 4.5 }.map { "\($0.0) on \($0.1)" }
    report.expect(short == ["#000000 on #0d0e10", "#ffffff on #f6f6f4", "#000080 on #2e3440", "#000000 on #2e3440",
                            "#ffffff on #fdf6e3", "#000000 on #011627", "#ffff00 on #f2ecbc", "#ffffff on #f2ecbc"],
                  "only the known unreachable picks stay under 4.5:1, got \(short)")
    report.expect(AccentRepair.repair("#527cda", on: "#0d0e10") == "#527cda", "a passing accent is unchanged")
    report.expect(AccentRepair.repair("red", on: "#0d0e10") == "red", "a non-hex value is left for the caller")
}

/// A prominent button's text follows the fill actually drawn: accent-ink on the accent
/// while enabled, the theme's text colour on plain glass while disabled. Yellow and orange
/// on Ink (dark) and Paper (light), after the web's repair.
func aProminentButtonsTextFollowsItsFill() async {
    // theme, page, text colour, picked accent, repaired accent, ink on it
    let cases = [("Ink", "#0d0e10", "#ececee", "#ffff00", "#ffff00", "#000000"),
                 ("Ink", "#0d0e10", "#ececee", "#ff8800", "#ff8800", "#000000"),
                 ("Paper", "#f6f6f4", "#1d1d1f", "#ffff00", "#797300", "#ffffff"),
                 ("Paper", "#f6f6f4", "#1d1d1f", "#ff8800", "#bf4d00", "#ffffff")]
    for (theme, page, text, picked, repaired, ink) in cases {
        let accent = AccentRepair.repair(picked, on: page)
        report.expect(accent == repaired, "\(picked) on \(theme) repairs to \(repaired), got \(accent)")
        let enabled = AccentRepair.prominentText(accent: accent, enabled: true, glassText: text)
        let disabled = AccentRepair.prominentText(accent: accent, enabled: false, glassText: text)
        report.expect(enabled == ink, "enabled \(picked) on \(theme): \(ink) on the accent, got \(enabled)")
        report.expect(AccentRepair.contrast(enabled, accent) >= 4.5, "enabled text reads on \(accent)")
        report.expect(disabled == text, "disabled \(picked) on \(theme): the glass text \(text), got \(disabled)")
    }
}

/// The web's `uiSizeAdjust` for every font, in percent, from `packages/ui/src/ui-fonts.ts`
/// (bun, 2026-12-10). The phone must size each family as the web does.
let webSizeAdjust: [(String, Double)] = [
    ("maple-mono-nf", 100), ("geist-mono", 105.7), ("jetbrains-mono", 101.8), ("commit-mono", 103.7),
    ("monaspace-neon", 107.7), ("ibm-plex-mono", 107.7), ("cascadia-code", 107.7), ("fira-code", 103.7),
    ("source-code-pro", 114.3), ("iosevka", 107.7), ("victor-mono", 98.2), ("departure-mono", 101.8),
    ("openmono", 107.7), ("recursive-mono", 100), ("martian-mono", 93.3), ("intel-one-mono", 119.1),
    ("fantasque-sans-mono", 105.7), ("hack", 101.8), ("inconsolata", 121.7), ("0xproto", 101.8),
    ("lilex", 107.7), ("paper-mono", 100), ("monaspace-argon", 107.7), ("monaspace-xenon", 107.7),
    ("monaspace-radon", 103.7), ("monaspace-krypton", 109.8),
]

/// Every web font is bundled, and each is sized so its lowercase has Maple's height,
/// to the web's tenth of a percent.
func everyWebFontIsSizedAsOnTheWeb() async {
    report.expect(webFonts.map(\.id) == webSizeAdjust.map(\.0), "the bundled fonts are the web's, in order")
    for (id, percent) in webSizeAdjust {
        guard let font = WebFont.named(id) else { report.expect(false, "\(id) is not bundled"); continue }
        report.expect(abs(font.sizeAdjust * 100 - percent) < 0.0001, "\(id): web \(percent)%, phone \(font.sizeAdjust * 100)%")
        report.expect(!font.faces.isEmpty, "\(id) has a face")
    }
}

/// A family of static faces draws the face a browser would pick (CSS Fonts 4), and a
/// variable one draws the exact weight.
func aRoleDrawsTheFaceTheWebPicks() async {
    // wanted weight, available static weights, the browser's pick
    let cases = [(450, [400, 600], 400), (500, [400, 600], 400), (550, [400, 600], 600), (650, [400, 600], 600),
                 (600, [400, 700], 700), (450, [400], 400), (300, [400, 700], 400), (450, [300, 500, 700], 500),
                 (450, [300, 700], 300), (700, [400, 700], 700)]
    for (wanted, available, pick) in cases {
        let got = WebFont.match(wanted, in: available)
        report.expect(got == pick, "\(wanted) from \(available): \(pick), got \(got)")
    }
    let maple = WebFont.named("maple-mono-nf")!
    report.expect(maple.face(for: maple.weights.body).face.postScript == "MapleMono-NF-Regular", "Maple body stays Regular")
    report.expect(maple.face(for: maple.weights.label).face.postScript == "MapleMono-NF-SemiBold", "Maple labels stay SemiBold")
    let victor = WebFont.named("victor-mono")!
    report.expect(victor.face(for: 600).face.postScript == "VictorMono-Bold", "a Victor Mono title draws Bold")
    let geist = WebFont.named("geist-mono")!
    let drawn = geist.face(for: 450)
    report.expect(drawn.face.variable && drawn.axis == 450, "Geist Mono draws 450 on its axis, got \(drawn)")
}

/// The Numbers font goes only to wholly numeric values, as the web's `NUMERIC_VALUE`.
func onlyNumericValuesTakeTheNumbersFont() async {
    for text in ["12 ms", "3.2 MiB", "Today 12:08", "100%", "4 days", "10.0.0.1", " 42 "] {
        report.expect(WebFont.isNumericValue(text), "\(text) is numeric")
    }
    for text in ["jios3-01", "—", "Direct", "12 apples", "v1.2", ""] {
        report.expect(!WebFont.isNumericValue(text), "\(text) is not numeric")
    }
}

/// Each theme's tokens from the generated `WebAppearance.swift`: its id, text colours,
/// row overlay and every colour each of its backgrounds can put behind a row.
func webThemesForContrast() -> [(id: String, fg: String, fg2: String, overlay: String, backgrounds: [(String, [String])])] {
    guard let root = try? JSONSerialization.jsonObject(with: Data(webAppearanceJSON.utf8)) as? [String: Any],
          let themes = root["themes"] as? [[String: Any]] else { return [] }
    return themes.compactMap { theme in
        guard let id = theme["id"] as? String, let fg = theme["fg"] as? String, let fg2 = theme["fg2"] as? String,
              let bg = theme["bg"] as? String, let card = theme["card"] as? [String: Any],
              let overlay = card["overlay"] as? String else { return nil }
        var backgrounds: [(String, [String])] = [("solid", [bg])]
        for background in theme["backgrounds"] as? [[String: Any]] ?? [] {
            guard let name = background["id"] as? String, let packed = background["colours"] as? String else { continue }
            let digits = Array(packed)
            let colours = stride(from: 0, to: digits.count - digits.count % 6, by: 6).map { "#" + String(digits[$0..<$0 + 6]) }
            backgrounds.append((name, colours + [bg]))
        }
        for solid in theme["solids"] as? [[String: Any]] ?? [] {
            if let name = solid["id"] as? String, let colour = solid["colour"] as? String { backgrounds.append((name, [colour, bg])) }
        }
        return (id, fg, fg2, overlay, backgrounds)
    }
}

/// Secondary lines read at 4.5:1 or more on the rows in every theme and over every one of
/// its backgrounds (Neon review of 585e52984f, P2). The theme's text at 70 %, which they
/// used, does not: about 2.5:1 on Solarized Light.
func secondaryTextReadsOnEveryThemeAndBackground() async {
    let themes = webThemesForContrast()
    report.expect(themes.count >= 28, "every web theme decodes, got \(themes.count)")
    var short: [String] = []
    var oldShort: Set<String> = []
    for theme in themes {
        for (background, colours) in theme.backgrounds {
            let colour = SecondaryText.colour(fg2: theme.fg2, fg: theme.fg, overlay: theme.overlay, over: colours)
            let worst = SecondaryText.worst(colour, overlay: theme.overlay, over: colours)
            if worst < SecondaryText.need { short.append("\(theme.id)/\(background) \(colour) \(worst)") }
            // The old rule for the record: the theme's text at 70 % over each row surface.
            let old = SecondaryText.surfaces(overlay: theme.overlay, over: colours).map { row in
                AccentRepair.contrast(SecondaryText.faded(theme.fg, 0.7, over: row), row)
            }.min() ?? 21
            if old < SecondaryText.need { oldShort.insert(theme.id) }
        }
    }
    report.expect(short.isEmpty, "secondary text under 4.5:1: \(short.prefix(8))")
    report.expect(oldShort.contains("solarized-light"),
                  "the old 70 % text should fail on Solarized Light; it failed on \(oldShort.sorted())")
    // A theme whose own secondary text already clears every row keeps it unchanged.
    report.expect(SecondaryText.colour(fg2: "#000000", fg: "#000000", overlay: "rgb(255 255 255 / 0.78)",
                                       over: ["#ffffff", "#f0f0f0"]) == "#000000", "a passing colour is kept")
}

/// The web's glass solver answers, printed by its own `solveGlass` with `glassSeen`'s
/// options for every theme over the Aurora and the solid backgrounds (each range padded
/// by 20 per channel, nominal opacity 0). One line per theme and background: id,
/// background, opacity, solid (1) or glass (0), then the fg, fg2, fg3, secondary, accent,
/// ok, danger and warn colours. Generated 2026-12-10 from packages/ui/src at dev
/// 21dae73e80 with bun (#726, Q-GLASS-DARK); regenerate when the web solver changes.
let webGlassAnswers = """
paper aurora 0.74 0 #1d1d1f #49494e #49494e #48484a #1f3cb3 #00560f #990000 #6d3f00
paper solid 0.00 0 #1d1d1f #4c4c51 #4c4c51 #48484a #2140b7 #005a14 #9e0405 #704200
ink aurora 0.75 0 #ececee #c9c9cf #c9c9cf #c8c9cb #a6ccff #54e28f #ffb8ac #f2cc60
ink solid 0.24 0 #ececee #b3b3b9 #b3b3b9 #bfc0c2 #8eb3ff #3ccf7e #ff968b #f2cc60
latte aurora 0.75 0 #454862 #47485e #464957 #46485e #6600c3 #005600 #990006 #7c3400
latte solid 0.00 0 #474a64 #494a5f #484b59 #484a60 #6900c7 #005900 #9c000a #7f3600
mocha aurora 0.70 0 #d7e1ff #d8e1fc #dbe1f9 #d8e1fc #fbd5ff #b3f1ae #ffd5f2 #f9e2af
mocha solid 0.29 0 #cdd6f4 #c1c9e4 #c3c8e0 #c1c9e4 #e0bbff #a6e3a1 #ffb4d1 #f9e2af
dawn aurora 0.70 0 #4d476e #4c4865 #4e4a5b #4e4866 #7f3333 #10545f #7e324b #7d3800
dawn solid 0.00 0 #4f4a71 #504c6a #514d5e #514c69 #843736 #155762 #82364e #813c00
rosepine aurora 0.67 0 #e0def4 #ddd9f8 #ddd9f9 #dcdaee #ffd2cf #b1e5ee #ffcef0 #ffd78c
rosepine solid 0.31 0 #e0def4 #c7c3e2 #c7c3e3 #c7c5d9 #ebbcba #9ccfd8 #ffb0d2 #f6c177
nord aurora 0.69 0 #f3f6fb #eff6ff #e8f8ff #f0f6fc #cbffff #e2ffca #fff2f9 #fff8b7
nord solid 0.21 0 #eceff4 #dee5f0 #d6e6ff #e0e5eb #b4eeff #d1eeb9 #ffdce3 #ffe2a1
tokyo aurora 0.68 0 #cad5ff #ccd5fb #cad5ff #cbd5fb #b0dcff #b4e580 #ffc7dd #ffcf87
tokyo solid 0.31 0 #c0caf5 #b5bde2 #b2bdec #b4bee3 #96c1ff #9ece6a #ffa5bb #e8b66f
gruvbox aurora 0.65 0 #ffefc5 #feeed1 #fbeee0 #fdefcd #fff471 #f3f76e #ffedd7 #fff388
gruvbox solid 0.26 0 #ebdbb2 #e5d6b9 #e2d5c7 #e4d6b4 #ffd24b #dadf54 #ffcdb6 #ffd266
dracula aurora 0.74 0 #f8f8f2 #e5e5f6 #d5e8ff #e5e6e3 #ffdbff #80ffa2 #ffdfd6 #f1fa8c
dracula solid 0.26 0 #f8f8f2 #d5d5e6 #c4d6ff #d5d6d3 #f2c7ff #50fa7b #ffcac1 #f1fa8c
solarized-light aurora 0.77 0 #3c5057 #3c5058 #444f4f #414f50 #004d90 #435200 #9f0000 #6d4400
solarized-light solid 0.00 0 #3d5259 #3f525a #465152 #445253 #005093 #465500 #a40000 #704600
solarized-dark aurora 0.67 0 #d1e0df #cee1e3 #c9e2e9 #cce1e3 #8cebff #d0e86c #ffd4c4 #ffda70
solarized-dark solid 0.20 0 #bac9c8 #b6c9cb #b1cad1 #b4c9cb #71d0ff #b9d053 #ffb3a3 #edbf54
everforest-light aurora 0.75 0 #414f56 #435142 #484f43 #464f50 #455300 #455300 #a00000 #773f00
everforest-light solid 0.00 0 #45535a #465445 #4c5347 #495253 #485700 #485700 #a60007 #7b4200
everforest-dark aurora 0.66 0 #fff3d6 #eaf8ed #ebf8e9 #fdf3dd #e3feba #e3feba #fff1f1 #fff6b7
everforest-dark solid 0.21 0 #ede0c2 #d7e4da #d8e4d6 #e9e0c9 #cfeaa7 #cfeaa7 #ffd7d8 #fcdd9e
kanagawa-lotus aurora 0.75 0 #484858 #43436c #4a4943 #4a494c #2f4979 #395015 #97002d #504a17
kanagawa-lotus solid 0.00 0 #484858 #43436c #4a4943 #4a494c #2f4979 #395015 #97002d #504a17
kanagawa-wave aurora 0.69 0 #e0dbbd #e3dbad #dbdad2 #dfdbc4 #bddeff #c1e695 #ffcdd8 #f9d596
kanagawa-wave solid 0.29 0 #dcd7ba #ccc496 #c4c3bb #c7c3ac #a4c3ff #aace7e #ffacb7 #e6c384
ayu-light aurora 0.75 0 #494e53 #4c4e53 #494e56 #4c4e52 #7b3d00 #325700 #a10016 #7b3d00
ayu-light solid 0.00 0 #4e5358 #505358 #4d535b #505357 #804200 #365c00 #a9031d #804200
ayu-dark aurora 0.76 0 #cccac3 #c2cbd3 #c3cad6 #cbcac5 #f5c25f #aad94c #ffb8b2 #f5c25f
ayu-dark solid 0.24 0 #bfbdb6 #adb5bd #adb5c0 #b5b4b0 #e6b450 #aad94c #ff9792 #e6b450
github-light aurora 0.75 0 #1f2328 #444d58 #434d59 #494c50 #0043b2 #005910 #9d0000 #704100
github-light solid 0.00 0 #1f2328 #49525d #49525e #4c4f53 #0049b9 #005f18 #a70007 #764600
github-dark aurora 0.74 0 #e6edf3 #c1c9d2 #c0c9d4 #c3c9cf #81d2ff #6ae175 #ffb7ab #f9bf52
github-dark solid 0.28 0 #e6edf3 #aab3bc #a9b3be #bbc1c7 #68b8ff #51c95f #ff958a #e2a838
flexoki-light aurora 0.77 0 #100f0f #4a4945 #4b4942 #403e3c #02488e #3a5000 #941010 #674100
flexoki-light solid 0.00 0 #100f0f #4e4d49 #4f4d47 #403e3c #0a4d93 #3e5500 #991815 #6c4500
flexoki-dark aurora 0.77 0 #cecdc3 #c0beb7 #bfbeba #bfbeb5 #80c4ff #b2c767 #ffa897 #e6b839
flexoki-dark solid 0.26 0 #cecdc3 #acaaa4 #abaaa7 #abaaa2 #6cb0eb #9eb353 #ff8777 #d2a319
gruvbox-light aurora 0.75 0 #3c3836 #524941 #54483e #4f4a40 #753b00 #514c00 #9a0003 #753b00
gruvbox-light solid 0.00 0 #3c3836 #544a42 #564a3f #504b42 #773c00 #534d00 #9d0006 #773c00
tokyo-day aurora 0.70 0 #1b3f9b #35427d #3e4368 #284189 #003da5 #324d0f #910018 #5f4010
tokyo-day solid 0.12 0 #1a3e9a #34417c #3d4368 #284188 #003ca4 #324d0e #900018 #5e3f0f
frappe aurora 0.66 0 #e9f3ff #e9f3ff #eaf3ff #e9f3ff #ffedff #d3ffb5 #ffefee #fff3b9
frappe solid 0.21 0 #d4dfff #d5dfff #d6dffc #d4dfff #ffd1ff #c0eda3 #ffd6d5 #f9dca3
macchiato aurora 0.66 0 #e0eaff #e0eaff #e3e9ff #e1eaff #ffe0ff #c2f8b1 #ffe2f1 #ffe8b2
macchiato solid 0.26 0 #cad3f5 #c8d1ef #cad0ed #c8d0f1 #eac3ff #abdf9a #ffc1d0 #eed49f
owl-light aurora 0.75 0 #403f53 #4b4c64 #484e5d #4d4c5c #1f48a4 #005a38 #a10000 #704400
owl-light solid 0.00 0 #403f53 #4f5068 #4d5262 #515161 #234da9 #005f3c #a90007 #744800
owl-night aurora 0.74 0 #d6deeb #c3d3e6 #b4d5f1 #c7d2e1 #abd6ff #b1e06b #ffc3b8 #f3cb93
owl-night solid 0.26 0 #d6deeb #adbccf #9dbfda #b1bcca #92bcff #addb67 #ffa297 #ecc48d
"""

/// The ported glass solver gives the web's answer, to the colour, for every theme over
/// Aurora and Solid (parity: the web is the reference).
func glassSolverMatchesTheWeb() async {
    guard let root = try? JSONSerialization.jsonObject(with: Data(webAppearanceJSON.utf8)) as? [String: Any],
          let themes = root["themes"] as? [[String: Any]] else {
        report.expect(false, "the theme tokens decode")
        return
    }
    let lines = webGlassAnswers.split(separator: "\n").map { $0.split(separator: " ").map(String.init) }
    report.expect(lines.count == themes.count * 2, "one web answer per theme and background, got \(lines.count)")
    var differ: [String] = []
    for line in lines where line.count == 12 {
        guard let theme = themes.first(where: { $0["id"] as? String == line[0] }),
              let tint = theme["glassTint"] as? String, let dark = theme["dark"] as? Bool,
              let fg = theme["fg"] as? String, let fg2 = theme["fg2"] as? String, let fg3 = theme["fg3"] as? String,
              let bg = theme["bg"] as? String, let accent = theme["accent"] as? String, let ok = theme["ok"] as? String,
              let ansi = theme["ansi"] as? [String] else { differ.append("\(line[0]) missing tokens"); continue }
        var colours = [bg]
        if line[1] != "solid", let packed = (theme["backgrounds"] as? [[String: Any]])?
            .first(where: { $0["id"] as? String == line[1] })?["colours"] as? String {
            let digits = Array(packed)
            colours = stride(from: 0, to: digits.count - digits.count % 6, by: 6).map { "#" + String(digits[$0..<$0 + 6]) }
        }
        guard let range = GlassSolver.range(of: colours) else { differ.append("\(line[0]) no range"); continue }
        let answer = GlassSolver.solve(tint: tint, nominal: 0, lighter: dark,
                                       roles: GlassSolver.roles(fg: fg, fg2: fg2, fg3: fg3, bg: bg, accent: accent, ok: ok, ansi: ansi),
                                       range: range, fills: GlassSolver.fills(fg: fg, accent: accent))
        let roles = ["fg", "fg2", "fg3", "secondary", "accent", "ok", "danger", "warn"]
        let mine = [String(format: "%.2f", answer.alpha), answer.solid ? "1" : "0"] + roles.map { answer.colours[$0] ?? "-" }
        if mine != Array(line[2...]) {
            differ.append("\(line[0])/\(line[1]) web \(line[2...].joined(separator: " ")) phone \(mine.joined(separator: " "))")
        }
    }
    report.expect(differ.isEmpty, "glass answers differ from the web: \(differ.prefix(4))")
}

/// A shipped build shows its stamped number and commit; a local one, or a value that
/// is not a commit, never shows a commit (#726).
func eachBuildSaysWhichItIs() async {
    let shipped = AppBuild(info: ["CFBundleShortVersionString": "0.1", "CFBundleVersion": "20261210.1003",
                                  "InfraternalCommit": "3D2ADCBD47"])
    report.expect(shipped.versionText == "0.1 (20261210.1003)", "version text: \(shipped.versionText)")
    report.expect(shipped.commit == "3d2adcbd47", "commit: \(String(describing: shipped.commit))")
    report.expect(shipped.summary == "0.1 build 20261210.1003, commit 3d2adcbd47", "summary: \(shipped.summary)")
    let local = AppBuild(info: ["CFBundleShortVersionString": "0.1", "CFBundleVersion": "1", "InfraternalCommit": ""])
    report.expect(local.commit == nil && local.summary == "0.1 build 1, local build", "local: \(local.summary)")
    for odd in ["$(INFRATERNAL_COMMIT)", "3d2a", "3d2adcbd4g", String(repeating: "a", count: 41)] {
        report.expect(AppBuild(info: ["InfraternalCommit": odd]).commit == nil, "\(odd) read as a commit")
    }
    report.expect(AppBuild(info: [:]).versionText == "? (?)", "an empty Info.plist")
}

/// Every test, by the name it prints.
let tests: [(String, () async -> Void)] = [
    ("diagnostics redact secrets", diagnosticsRedactSecrets),
    ("the diagnostic journal keeps timed, redacted lines", diagnosticJournalKeepsTimedRedactedLines),
    ("terminal keys send shell bytes", terminalKeysSendShellBytes),
    ("terminal colours resolve the engine's codes", terminalColoursResolveTheEnginesCodes),
    ("modifier keys show their symbols", modifierKeysShowTheirSymbols),
    ("terminal modifiers arm, lock and release", terminalModifiersArmLockAndRelease),
    ("a restarted relay accepts its first path", aRestartedRelayAcceptsItsFirstPath),
    ("peer facts keep their units", peerFactsKeepTheirUnits),
    ("diagnostics reports the idle interval", diagnosticsReportsTheIdleInterval),
    ("diagnostics rejects stale counters", diagnosticsRejectsStaleCounters),
    ("an ended connection is replaced", anEndedConnectionIsReplaced),
    ("packets move both ways", packetsMoveBothWays),
    ("a long read batch is kept whole", aLongReadBatchIsKeptWhole),
    ("an ended enrolment cancels the tunnel", anEndedEnrolmentCancelsTheTunnel),
    ("a local failure leaves the tunnel up", aLocalFailureLeavesTheTunnelUp),
    ("a stale enrolment cannot cancel the tunnel", aStaleEnrolmentCannotCancelTheTunnel),
    ("the app recognises tunnel reasons", theAppRecognisesTunnelReasons),
    ("VPN errors read as words", vpnErrorsReadAsWords),
    ("secondary text reads on every theme and background", secondaryTextReadsOnEveryThemeAndBackground),
    ("the glass solver gives the web answer", glassSolverMatchesTheWeb),
    ("a fresh install has no saved sign-in error", aFreshInstallHasNoSavedSignInError),
    ("a stale reason is not shown", aStaleReasonIsNotShown),
    ("a stop waits for a session that retired itself", aStopWaitsForASessionThatRetiredItself),
    ("a stop answers waiting clears", aStopAnswersWaitingClears),
    ("losing the network closes an opening connection", losingTheNetworkClosesAnOpeningConnection),
    ("losing the network during open discards the connection", losingTheNetworkDuringOpenDiscardsTheConnection),
    ("a slow call does not lose the final message", aSlowCallDoesNotLoseTheFinalMessage),
    ("a half-open socket is cut off", aHalfOpenSocketIsCutOff),
    ("a relay write error closes its socket", aRelayWriteErrorClosesTheSocket),
    ("a relay that misses a pong is closed", aRelayThatMissesAPongIsClosed),
    ("a start not yet begun is not a failure", aStartNotYetBegunIsNotAFailure),
    ("a start that falls back has failed", aStartThatFallsBackHasFailed),
    ("the device suggests its own name", theDeviceSuggestsItsOwnName),
    ("a lost poll keeps the request waiting", aLostPollKeepsTheRequestWaiting),
    ("a real failure ends the wait", aRealFailureEndsTheWait),
    ("an expired request ends the wait", anExpiredRequestEndsTheWait),
    ("the QR code reads as the link", theQRCodeReadsAsTheLink),
    ("a waiting request carries its code", aWaitingRequestCarriesItsCode),
    ("a stopped join names its step only", aStoppedJoinNamesItsStepOnly),
    ("a kept join offers no new join", aKeptJoinOffersNoNewJoin),
    ("only an erased join allows a new one", onlyAnErasedJoinAllowsANewOne),
    ("the kept join belongs to its profile", theKeptJoinBelongsToItsProfile),
    ("peer groups separate the server link", peerGroupsSeparateTheServerLink),
    ("Connect loads the saved profile", connectLoadsTheSavedProfile),
    ("Connect rejects a changed profile", connectRejectsAChangedProfile),
    ("forgetting erases in every state", forgettingErasesInEveryState),
    ("a missing provider reply ends", aMissingProviderReplyEnds),
    ("a cancelled provider wait ends", aCancelledProviderWaitEnds),
    ("a failed erase keeps the profile", aFailedEraseKeepsTheProfile),
    ("a server that keeps the device keeps the join", aServerThatKeepsTheDeviceKeepsTheJoin),
    ("server answers decide the erase", serverAnswersDecideTheErase),
    ("erasing removes the record and the mesh files", erasingRemovesTheRecordAndTheMeshFiles),
    ("a start reuses a saved join", aStartReusesASavedJoin),
    ("a kept join keeps its profile", aKeptJoinKeepsItsProfile),
    ("a reconnecting tunnel shows no old report", aReconnectingTunnelShowsNoOldReport),
    ("a late report is dropped", aLateReportIsDropped),
    ("a kept join's tunnel stays up", aKeptJoinsTunnelStaysUp),
    ("forgetting owns the screen", forgettingOwnsTheScreen),
    ("an unanswered clear asks for a reset", anUnansweredClearAsksForAReset),
    ("an offline device does not reconnect", anOfflineDeviceDoesNotReconnect),
    ("an offline device still notices ended access", anOfflineDeviceStillNoticesThatItsAccessEnded),
    ("a refused send still delivers the last message", aRefusedSendStillDeliversTheLastMessage),
    ("a saved enrollment comes back", aSavedEnrolmentComesBack),
    ("an enrollment of another profile is erased", anEnrolmentOfAnotherProfileIsErased),
    ("an unreadable store keeps its record", anUnreadableStoreKeepsItsRecord),
    ("forget keeps a corrupt record", forgetKeepsACorruptRecord),
    ("forget keeps another profile's record", forgetKeepsAnotherProfilesRecord),
    ("only the saved key changes its record", onlyTheSavedKeyChangesItsRecord),
    ("the keychain item is private to this device", theKeychainItemIsPrivateToThisDevice),
    ("a restored enrollment makes its first connection", aRestoredEnrolmentMakesItsFirstConnection),
    ("a refused restore forgets the enrollment", aRefusedRestoreForgetsTheEnrolment),
    ("only ended access forgets the enrollment", onlyEndedAccessForgetsTheEnrolment),
    ("a refused write is retried", aRefusedWriteIsRetried),
    ("a lasting refusal is reported", aLastingRefusalIsReported),
    ("a stopped pump reports no refusal", aStoppedPumpReportsNoRefusal),
    ("a reported refusal cancels the tunnel", aReportedRefusalCancelsTheTunnel),
    ("a path change ends the backoff", aPathChangeEndsTheBackoff),
    ("a regained path ends the backoff", aRegainedPathEndsTheBackoff),
    ("an unchanged path keeps the backoff", anUnchangedPathKeepsTheBackoff),
    ("a path change restarts an attempt in flight", aPathChangeRestartsAnAttemptInFlight),
    ("a path change during open discards the connection", aPathChangeDuringOpenDiscardsTheConnection),
    ("the accent is repaired as on the web", theAccentIsRepairedAsOnTheWeb),
    ("a prominent button's text follows its fill", aProminentButtonsTextFollowsItsFill),
    ("every web font is sized as on the web", everyWebFontIsSizedAsOnTheWeb),
    ("a role draws the face the web picks", aRoleDrawsTheFaceTheWebPicks),
    ("only numeric values take the numbers font", onlyNumericValuesTakeTheNumbersFont),
    ("each build says which it is", eachBuildSaysWhichItIs),
    ("the row says what the screen shows", theRowSaysWhatTheScreenShows),
]

/// How many tests failed.
var failed = 0
for (name, test) in tests {
    await test()
    let failures = report.drain()
    print("\(failures.isEmpty ? "PASS" : "FAIL") \(name)")
    for failure in failures { print("    \(failure)") }
    if !failures.isEmpty { failed += 1 }
}
print("TUNNEL_TESTS passed=\(tests.count - failed) failed=\(failed)")
exit(failed == 0 ? 0 : 1)
