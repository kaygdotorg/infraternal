/// A small iOS app for approving a device join and showing its live link status (#580).

import AuthenticationServices
import Foundation
import NetworkExtension
import SwiftUI
import UIKit
import os

@main
/// The application entry point and root scene for Console, Mesh and Settings.
struct InfraternalApp: App {
    /// Owns the join flow while SwiftUI redraws its status.
    @StateObject private var model = JoinModel()

    /// Give the native tab labels the face used by the rest of the canvas.
    init() {
        let font = UIFont(name: "MapleMono-NF-SemiBold", size: 11) ?? .systemFont(ofSize: 11)
        let scaled = UIFontMetrics(forTextStyle: .caption2).scaledFont(for: font)
        let bar = UITabBarAppearance()
        for layout in [bar.stackedLayoutAppearance, bar.inlineLayoutAppearance, bar.compactInlineLayoutAppearance] {
            layout.normal.titleTextAttributes = [.font: scaled]
            layout.selected.titleTextAttributes = [.font: scaled]
        }
        UITabBar.appearance().standardAppearance = bar
    }

    /// Opens the app's one tab bar: Console, Mesh and Settings (D487).
    var body: some Scene {
        WindowGroup {
            #if DEBUG
            // Debug builds can open the renderer's colour sample instead (TerminalSample.swift).
            if TerminalSample.requested {
                TerminalSampleRoot()
            } else {
                ContentView(model: model)
            }
            #else
            ContentView(model: model)
            #endif
        }
    }
}

/// Holds the URLSession approval flow and the extension's current link status.
@MainActor
final class JoinModel: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    /// Records join timings and measured extension memory values. They are for the
    /// log only and never appear on the screen.
    private let logger = Logger(subsystem: "org.kayg.infraternal.ios", category: "memory")
    /// The app's side of the diagnostic record: each join and connect step with its
    /// time, VPN status changes and the server link going up or down (#726). Kept in a
    /// file so "Share diagnostics" still has the run that went wrong after a restart.
    let journal = DiagnosticJournal(
        file: URL.applicationSupportDirectory.appending(path: "Diagnostics/app.log"),
        echo: { Logger(subsystem: "org.kayg.infraternal.ios", category: "app").notice("\($0, privacy: .public)") }
    )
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
    @Published var detail = "Join to reach your devices from this iPhone."
    /// Whether an approval and join operation is in progress.
    @Published var busy = false
    /// The request the server is holding for approval, while there is one.
    @Published var waiting: WaitingApproval?
    /// The join the extension keeps for this phone, if any.
    @Published var kept: KeptJoin?
    /// Whether the system reports the tunnel up or coming up.
    @Published var tunnelUp = false
    /// Whether another VPN looks connected while this iPhone's mesh connection is off, so
    /// the Connect row can say that connecting turns it off (#726, Q-V1). An inference
    /// from the network (`NetworkReading.anotherTunnelUp`); iOS names no other VPN.
    @Published private(set) var otherVPN = false
    /// The extension's latest word on its server link and mesh peers.
    @Published var report: MeshReport?
    /// Whether the join is being erased.
    @Published var forgetting = false
    /// Keeps the result of a failed Forget visible after the VPN changes status.
    @Published private(set) var forgetFailure: String?
    /// Set when the server did not retire this iPhone, so the phone kept its join
    /// and the person may choose to forget it here only (#726).
    @Published private(set) var serverKeptDevice = false
    /// Whether Connect is reading or saving the VPN settings.
    @Published private(set) var preparingConnect = false
    /// Whether the initial VPN profile read has completed (J1722 P2-D).
    @Published private(set) var profileLoaded = false
#if INFRATERNAL_RELAY_DIAGNOSTICS
    /// The last reading from the extension, refreshed by a diagnostics action.
    @Published private(set) var diagnostics: ExtensionDiagnostics?
    /// The first reading of a quiet interval, while the tester leaves the phone alone.
    @Published private(set) var idleStart: ExtensionDiagnostics?
    /// Wakeup counts from the last finished quiet interval.
    @Published private(set) var idleSample: ExtensionIdleSample?
    /// Brief feedback for a failed reading or a copied report.
    @Published private(set) var diagnosticsFeedback: String?
    /// Only one provider request may update the diagnostics at a time.
    @Published private(set) var diagnosticsBusy = false
#endif

    /// Where this phone stands, which decides what the screen offers.
    var standing: DeviceStanding {
        DeviceStanding.of(keepsJoin: kept != nil, joining: busy, tunnelUp: tunnelUp, forgetting: forgetting)
    }

    /// Enrollment state for the Console tab: unknown until the VPN profile has been loaded (J1722 P2-D).
    var consoleEnrollment: ConsoleEnrollment {
        guard profileLoaded else { return .unknown }
        if kept != nil || report?.keepsJoin == true {
            return .enrolled(hostId: kept?.hostId ?? report?.hostId)
        }
        return .notEnrolled
    }

    /// Read the server connection separately from the peer list. Until the extension
    /// reports, the title is the status words for where the tunnel is ("Connecting to
    /// your mesh", "Reconnecting to your mesh"), not one fixed line for all of them.
    var linkTitle: String { shownLink.title }

    /// The row's title and the line under it, exactly as the screen shows them.
    var shownLink: (title: String, detail: String?) {
        MeshReport.shown(standing: standing, report: report, status: status, detail: detail)
    }

    /// The app-owned VPN profile currently loaded from Network Extension.
    private var manager: NETunnelProviderManager?
    /// The server's approval sheet while an owner reviews the device request.
    private var authSession: ASWebAuthenticationSession?
    /// The current approval and join task, cancelled when the user stops the tunnel.
    private var joinTask: Task<Void, Never>?

    /// Starts the extension, obtains its device facts and asks the server for approval.
    func beginJoin() {
        // A kept join is reused. A second join would add a second device.
        guard standing.mayJoin else { return }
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

    /// Starts the tunnel again for the kept join; no approval is needed.
    func connect() async {
        guard standing == .off, !preparingConnect, let saved = kept else { return }
        preparingConnect = true
        defer { preparingConnect = false }
        // A Forget that failed earlier is over once the person connects again:
        // its message and the "Clear this iPhone's VPN setup" offer would
        // otherwise stay under a working connection.
        forgetFailure = nil
        serverKeptDevice = false
        (status, detail) = MeshReport.words(at: .connecting)
        let phase = journal.begin("connect.start")
        // Diagnostics only (#726 Q-V1): what the network looked like as Connect was
        // pressed, to learn how another VPN shows. Off the Connect path, so it adds no wait.
        let notes = self.journal
        let ours = manager.map { "\(TunnelStart.Status($0.connection.status))" } ?? "no profile"
        Task.detached(priority: .utility) {
            let reading = await NetworkReading.report(context: "at Connect, our VPN \(ours)")
            notes.note(reading.replacingOccurrences(of: "\n", with: "; "))
        }
        do {
            let profile = try await SavedTunnelStart.prepare(profileID: saved.profile) {
                try await NETunnelProviderManager.loadAllFromPreferences()
            }
            guard let session = profile.connection as? NETunnelProviderSession else {
                throw SavedTunnelStart.MissingProfile()
            }
            manager = profile
            if !Self.isUp(session.status) {
                try session.startVPNTunnel(options: nil)
            }
            tunnelUp = Self.isUp(session.status)
            phase.end("VPN \(TunnelStart.Status(session.status))")
        } catch is SavedTunnelStart.MissingProfile {
            phase.end("the VPN profile is missing")
            status = MeshReport.offWords.title
            detail = "Infraternal is missing from this iPhone’s VPN settings. Check Settings → VPN."
        } catch {
            let failure = error as NSError
            if failure.domain == NEVPNErrorDomain {
                logger.notice("J687_CONNECT_FAILED vpn_code=\(failure.code, privacy: .public)")
            }
            phase.end("failed: \(failure.domain) \(failure.code)")
            status = MeshReport.offWords.title
            let reason = JoinFailure.words(for: error, simulator: Self.isSimulator)
                ?? "This iPhone couldn’t connect to your mesh. Try Connect again."
            detail = "\(reason) Your approval is saved."
        }
    }

    /// Turns the tunnel off and keeps the join for the next connection.
    func disconnect() {
        guard let manager else { return }
        journal.note("disconnect asked")
        manager.connection.stopVPNTunnel()
        report = nil
        (status, detail) = MeshReport.offWords
    }

    /// Asks the extension about its link and peers while the tunnel is up.
    func watchMesh() async {
        while !Task.isCancelled {
            if mayPollMesh,
               let session = manager?.connection as? NETunnelProviderSession, session.status == .connected,
               let bytes = try? await sendProviderMessage(session, command: "report"),
               let latest = try? JSONDecoder().decode(MeshReport.self, from: bytes),
               DeviceStanding.takesReport(
                   busy: busy,
                   isShownProfile: session === manager?.connection,
                   status: TunnelStart.Status(session.status)
               ) {
                if latest.signedIn != report?.signedIn {
                    journal.note("server link \(latest.signedIn ? "up" : "down"), \(latest.peers?.count ?? 0) peers listed")
                }
                // A busy engine cannot list its peers; keep the last list.
                report = MeshReport(
                    keepsJoin: latest.keepsJoin,
                    signedIn: latest.signedIn,
                    peers: latest.peers ?? report?.peers,
                    hostId: latest.hostId ?? report?.hostId
                )
                // A join the app lost track of, as after an update, is still kept.
                if latest.keepsJoin && (kept == nil || (kept?.hostId == nil && latest.hostId != nil)) {
                    rememberJoin(hostId: latest.hostId)
                }
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    /// The normal status polls pause during an explicit idle sample.
    private var mayPollMesh: Bool {
#if INFRATERNAL_RELAY_DIAGNOSTICS
        !busy && idleStart == nil
#else
        !busy
#endif
    }

#if INFRATERNAL_RELAY_DIAGNOSTICS
    /// The actions that read the same measurements from the extension.
    enum DiagnosticsAction {
        /// Read the current memory and peak.
        case refresh
        /// Mark the beginning or end of an idle interval.
        case sample
        /// Copy the current memory and last finished idle sample.
        case copy
    }

    /// Read or copy the current measurements, or take one end of the idle interval.
    func measure(_ action: DiagnosticsAction) async {
        guard !diagnosticsBusy else { return }
        diagnosticsBusy = true
        diagnosticsFeedback = nil
        defer { diagnosticsBusy = false }
        guard let session = manager?.connection as? NETunnelProviderSession,
              session.status == .connected,
              let data = try? await sendProviderMessage(session, command: "diagnostics"),
              let latest = try? JSONDecoder().decode(ExtensionDiagnostics.self, from: data),
              session === manager?.connection, session.status == .connected else {
            diagnosticsFeedback = "This iPhone's mesh connection could not send measurements. Check the connection and try again."
            return
        }
        if diagnostics?.instance != latest.instance { idleSample = nil }
        diagnostics = latest
        switch action {
        case .refresh:
            break
        case .sample:
            if let start = idleStart {
                idleSample = latest.idleSample(since: start)
                idleStart = nil
                if idleSample == nil {
                    diagnosticsFeedback = "This iPhone's mesh connection restarted. Start a new idle sample."
                }
            } else {
                idleSample = nil
                idleStart = latest
            }
        case .copy:
            UIPasteboard.general.string = latest.copyableReport(idle: idleSample)
            diagnosticsFeedback = "Report copied"
        }
    }
#endif

    /// Builds the "Share diagnostics" zip (#726): a summary of what the screen shows,
    /// the app's journal and system log, the network reading, and the VPN extension's journal, system log,
    /// Rust record and state when it is running. Everything is redacted again as it is
    /// written. Nil when the zip could not be made.
    func diagnosticsArchive() async -> URL? {
        journal.note("diagnostics shared")
        let format = DateFormatter()
        format.dateFormat = "yyyyMMdd-HHmmss"
        format.locale = Locale(identifier: "en_US_POSIX")
        let folder = FileManager.default.temporaryDirectory
            .appending(path: "infraternal-diagnostics-\(format.string(from: Date()))", directoryHint: .isDirectory)
        var files = [
            "summary.txt": diagnosticsSummary(),
            "app-journal.txt": journal.contents(),
            "app-system-log.txt": await Task.detached { LogExport.recent() }.value,
            "network.txt": await NetworkReading.report(
                context: "at share, our VPN " + (manager.map { "\(TunnelStart.Status($0.connection.status))" } ?? "no profile")),
        ]
        if let session = manager?.connection as? NETunnelProviderSession, Self.isUp(session.status),
           let bytes = try? await sendProviderMessage(session, command: DiagnosticsBundle.command, timeout: .seconds(30)),
           let bundle = try? JSONDecoder().decode(DiagnosticsBundle.self, from: bytes) {
            files.merge(bundle.files) { mine, _ in mine }
        } else {
            files["tunnel-not-included.txt"] = "This iPhone's mesh connection was not running or did not answer, so its own record is not "
                + "here. Its journal is kept: connect, then share again to include it.\n"
        }
        do {
            try? FileManager.default.removeItem(at: folder)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            for (name, text) in files {
                try Data(Redaction.scrub(text).utf8).write(to: folder.appending(path: name))
            }
            let archive = try await Task.detached { try JoinModel.zip(folder) }.value
            try? FileManager.default.removeItem(at: folder)
            return archive
        } catch {
            journal.note("diagnostics zip failed: \(error)")
            return nil
        }
    }

    /// What the screen shows and the facts around it, for the top of the zip.
    private func diagnosticsSummary() -> String {
        let device = UIDevice.current
        let vpn = manager.map { "\(TunnelStart.Status($0.connection.status))" } ?? "no profile"
        return [
            "time: \(Date().formatted(.iso8601)) (time zone \(TimeZone.current.identifier))",
            "app: \(AppBuild.current.summary)",
            "system: \(device.systemName) \(device.systemVersion) on \(device.model)",
            "screen: \(shownLink.title)" + (shownLink.detail.map { ". \($0)" } ?? ""),
            "standing: \(standing), VPN \(vpn), joining \(busy)",
            "server: \(kept?.server ?? server), device name \(kept?.deviceName ?? deviceName)",
            "link: \(report.map { $0.headline } ?? "no report"), \(report?.peers?.count ?? 0) peers listed",
            "console: \(consoleEnrollment)",
        ].joined(separator: "\n") + "\n"
    }

    /// Zips `folder` with the system's own archiver and returns the zip beside it.
    private nonisolated static func zip(_ folder: URL) throws -> URL {
        let destination = folder.deletingLastPathComponent().appending(path: folder.lastPathComponent + ".zip")
        var coordination: NSError?
        var copy: Error?
        // Reading a folder "for uploading" hands over a zip of it, valid inside the block.
        NSFileCoordinator().coordinate(readingItemAt: folder, options: .forUploading, error: &coordination) { zipped in
            do {
                try? FileManager.default.removeItem(at: destination)
                try FileManager.default.copyItem(at: zipped, to: destination)
            } catch {
                copy = error
            }
        }
        if let failure = coordination ?? copy { throw failure }
        return destination
    }

    /// Records that the extension keeps a join under the current VPN profile.
    private func rememberJoin(hostId: String? = nil) {
        guard let profile = Self.profileID(of: manager),
              let configuration = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        else { return }
        let join = KeptJoin(
            server: configuration["server"] as? String ?? server,
            deviceName: configuration["hostname"] as? String ?? deviceName,
            profile: profile,
            hostId: hostId ?? kept?.hostId
        )
        join.save(to: .standard)
        kept = join
    }

    /// Forgets the record of a kept join.
    private func dropJoin() {
        KeptJoin.clear(from: .standard)
        kept = nil
        report = nil
#if INFRATERNAL_RELAY_DIAGNOSTICS
        diagnostics = nil
        idleStart = nil
        idleSample = nil
        diagnosticsFeedback = nil
#endif
    }

    /// The id the extension ties its saved join to.
    private static func profileID(of manager: NETunnelProviderManager?) -> String? {
        manager?.savedProfileID
    }

    /// Whether this is a Simulator build, which can never save a VPN setup.
    private static var isSimulator: Bool {
#if targetEnvironment(simulator)
        true
#else
        false
#endif
    }

    /// Whether a status means the tunnel is up or on its way up.
    private static func isUp(_ status: NEVPNStatus) -> Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    /// Forgets the kept join: the server retires this iPhone, then the tunnel
    /// stops, the key is erased and the VPN profile removed. Also stops a join in
    /// progress.
    func stop() { forget(everywhere: true) }

    /// Forgets the join on this iPhone only, after the server could not retire it.
    /// The device stays listed on the server until someone removes it on the web.
    func forgetHereOnly() { forget(everywhere: false) }

    /// Forgets the kept join, asking the server to retire it first when `everywhere`.
    private func forget(everywhere: Bool) {
        // One erase at a time: it stops and starts the tunnel itself.
        guard !forgetting, !preparingConnect else { return }
        forgetting = true
        forgetFailure = nil
        serverKeptDevice = false
        waiting = nil
        let joining = joinTask
        joining?.cancel()
        joinTask = nil
        authSession?.cancel()
        authSession = nil
        Task {
            // A cancelled join may still be saving the profile. Let it finish
            // that step before deciding which profile to erase.
            await joining?.value
            await forgetAndRemoveProfile(everywhere: everywhere)
        }
    }

    /// Reads again whether another VPN looks connected. Only while ours is off: our own
    /// tunnel would look the same.
    func refreshOtherVPN() {
        let seen = standing == .off && NetworkReading.anotherTunnelUp()
        guard seen != otherVPN else { return }
        journal.note(seen ? "another VPN looks connected" : "no other VPN seen")
        otherVPN = seen
    }

    /// Reads it again on every network change, for as long as the app runs.
    func watchNetwork() async {
        for await _ in NetworkReading.pathChanges() { refreshOtherVPN() }
    }

    /// Shows why the tunnel ended whenever the extension takes it down itself.
    func watchTunnel() async {
        for await change in NotificationCenter.default.notifications(named: .NEVPNStatusDidChange) {
            guard let connection = change.object as? NEVPNConnection,
                  connection === manager?.connection else { continue }
            tunnelUp = Self.isUp(connection.status)
            let status = TunnelStart.Status(connection.status)
            journal.note("VPN status \(status)")
            report = MeshReport.current(report, at: status)
            if kept != nil, !busy {
                let words = MeshReport.words(at: status)
                self.status = words.title
                detail = words.detail
            }
            refreshOtherVPN()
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
                self?.journal.note("VPN ended by the extension: \(end)")
                guard let self, let shown = self.manager?.connection,
                      TunnelEnd.mayShow(
                          joining: self.joinTask != nil || self.busy,
                          isShownProfile: ObjectIdentifier(shown) == asked,
                          isDisconnected: shown.status == .disconnected
                      ) else { return }
                if !DeviceStanding.keepsJoin(after: end) {
                    self.dropJoin()
                } else if end == .savedEnrolmentUnreadable, self.kept == nil {
                    // The extension holds a join this app lost track of. Show it,
                    // so the person can connect or forget it.
                    self.rememberJoin(hostId: self.report?.hostId)
                }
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
            kept = KeptJoin.load(from: .standard, profile: Self.profileID(of: manager))
            profileLoaded = true
            guard let connection = manager?.connection else { return }
            tunnelUp = Self.isUp(connection.status)
            if kept != nil || tunnelUp {
                (status, detail) = MeshReport.words(at: TunnelStart.Status(connection.status))
            }
            refreshOtherVPN()
            showTunnelEnd(of: connection)
        } catch {
            detail = "This iPhone’s mesh setup couldn’t be read. Open the app again."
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
        // The running extension, so a failed join can still ask it what it keeps.
        var extensionSession: NETunnelProviderSession?
        var phase = journal.begin("join.extension")
        do {
            let origin = try serverOrigin(input: server)
            let (tunnel, wasRunning) = try await startExtension(deviceName: deviceName)
            phase = phase.next("join.facts")
            extensionSession = tunnel
            if !wasRunning { startedHere = tunnel }
            let facts = try await sendProviderMessage(tunnel, command: "enrolment")
            let enrolledHostId = (try? JSONDecoder().decode([String: String].self, from: facts))?["host_id"]
            if let bytes = try? await sendProviderMessage(tunnel, command: "memory"),
               let reading = try? JSONDecoder().decode(JoinResult.self, from: bytes),
               !reading.memorySamples.isEmpty {
                updateMemory(reading.memorySamples)
            }
            let join = try MachineJoin(server: origin, deviceName: deviceName, request: facts)

            phase = phase.next("join.ask")
            let started = try await send(join.startRequest())
            let approval = try join.onStart(reply: started)
            guard let link = URL(string: approval.approvalUrl) else { throw JoinFlowError.badURL }
            status = "Waiting for approval"
            detail = "This iPhone connects to your mesh after the approval."
            waiting = WaitingApproval(link: link, words: approval.matchWords)
            phase = phase.next("join.approval", "expires in \(approval.expiresInSeconds) s")

            var polls = 0
            let clock = ContinuousClock()
            let invitation = try await ApprovalWait.run(
                until: clock.now.advanced(by: .seconds(Int64(clamping: approval.expiresInSeconds))),
                clock: clock,
                pause: { try await Task.sleep(for: $0) },
                poll: { () async throws -> ApprovalWait.Poll<String> in
                    polls += 1
                    let request = try join.redeemRequest()
                    let response = try await self.send(request)
                    switch try join.onRedeem(reply: response) {
                    case .pending: return .pending(.seconds(2))
                    case let .retryAfter(seconds):
                        self.journal.note("approval poll \(polls): server asked to wait \(seconds ?? 2) s")
                        return .pending(.seconds(max(1, seconds ?? 2)))
                    case let .invitation(json): return .approved(json)
                    }
                }
            )
            guard let invitation else { throw JoinFlowError.approvalExpired }
            phase = phase.next("join.connect", "approved after \(polls) polls")
            waiting = nil
            authSession?.cancel()
            authSession = nil
            status = "Joining"
            detail = "Approved. Connecting to your mesh."
            let result = try await sendProviderMessage(tunnel, invitation: invitation)
            let payload = try JSONDecoder().decode(JoinResult.self, from: result)
            // Forgetting may have begun while the extension finished this join.
            if Task.isCancelled { return }
            updateMemory(payload.memorySamples)
            guard payload.status == "Connected" else {
                throw JoinFlowError.provider(payload.failure ?? "The server connection did not open.")
            }
            phase.end("connected, extension took \(payload.joinElapsedMilliseconds ?? 0) ms")
            rememberJoin(hostId: enrolledHostId)
            tunnelUp = true
            status = "Signed in, no peer path yet"
            detail = "The server accepted this device."
            logger.notice("J1312_JOIN elapsed_ms=\(payload.joinElapsedMilliseconds ?? 0, privacy: .public)")
            busy = false
        } catch {
            // A stopped attempt leaves the screen and the tunnel to what stopped it:
            // forgetting stops the tunnel and starts it again itself.
            if Task.isCancelled {
                phase.end("stopped")
                return
            }
            phase.end("failed: \(error)")
            waiting = nil
            authSession?.cancel()
            authSession = nil
            var keptByExtension = false
            if case JoinFlowError.provider(MeshReport.alreadyJoined) = error { keptByExtension = true }
            if DeviceStanding.stopsTunnelAfterFailedJoin(extensionKeepsJoin: keptByExtension) {
                startedHere?.stopVPNTunnel()
            }
            if keptByExtension {
                // The extension already holds a join: show it instead of replacing it.
                var existingReport: Data?
                if let extensionSession {
                    existingReport = try? await sendProviderMessage(extensionSession, command: "report")
                }
                let existingHostId = existingReport
                    .flatMap { try? JSONDecoder().decode(MeshReport.self, from: $0) }?.hostId
                rememberJoin(hostId: existingHostId ?? report?.hostId)
                tunnelUp = true
                status = MeshReport.words(at: .connected).title
                detail = "This iPhone is already joined."
            } else {
                status = "Join failed"
                // System errors arrive as a domain and a number; say them in words (#804).
                detail = JoinFailure.words(for: error, simulator: Self.isSimulator) ?? String(describing: error)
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

    /// Erases this phone's join and removes its VPN profile, after the server has
    /// retired this iPhone when `everywhere`. Both stay, and the screen says so, when
    /// the server or the extension cannot confirm its part.
    private func forgetAndRemoveProfile(everywhere: Bool) async {
        defer { forgetting = false }
        guard let manager else {
            dropJoin()
            status = "Not joined"
            busy = false
            return
        }
        busy = true
        status = everywhere ? "Removing" : "Clearing"
        detail = everywhere ? "Removing this iPhone from the server." : "Erasing this device's key."
        do {
            let server = try await ForgetDevice.run(
                SystemTunnel(manager: manager, model: self),
                everywhere: everywhere,
                pause: { try await Task.sleep(for: $0) }
            )
            self.manager = nil
            dropJoin()
            tunnelUp = false
            status = "Not joined"
            detail = server.doneDetail ?? "This iPhone's key is erased."
        } catch let error as ForgetDevice.NotRetired {
            status = "Not forgotten"
            detail = error.description
            forgetFailure = error.description
            serverKeptDevice = true
        } catch {
            status = "Not forgotten"
            let message = String(describing: ForgetDevice.NotErased())
            detail = message
            forgetFailure = message
        }
        busy = false
    }

    /// Asks a running extension to forget its join, after the server has retired
    /// this iPhone when `everywhere`. Nil when the extension did not answer. The
    /// server request has its own 15 s limit, so the wait here is longer.
    fileprivate func askToErase(
        _ session: NETunnelProviderSession,
        everywhere: Bool
    ) async -> ForgetMessage.Reply? {
        let command = everywhere ? ForgetMessage.everywhere : ForgetMessage.hereOnly
        guard let bytes = try? await sendProviderMessage(session, command: command, timeout: .seconds(25)) else {
            return nil
        }
        return try? JSONDecoder().decode(ForgetMessage.Reply.self, from: bytes)
    }

    /// Asks a running extension whether it keeps a join; nil when it cannot say.
    private func extensionKeepsJoin(_ session: NETunnelProviderSession) async -> Bool? {
        guard let bytes = try? await sendProviderMessage(session, command: "report") else { return nil }
        return (try? JSONDecoder().decode(MeshReport.self, from: bytes))?.keepsJoin
    }

    /// Creates and starts the Packet Tunnel provider with no included routes.
    private func startExtension(
        deviceName: String
    ) async throws -> (session: NETunnelProviderSession, wasRunning: Bool) {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        try Task.checkCancellation()
        let manager = managers.first ?? NETunnelProviderManager()
        // A tunnel that already keeps a join is shown, never rewritten.
        if let running = manager.connection as? NETunnelProviderSession, running.status == .connected,
           !DeviceStanding.mayRewriteProfile(
               tunnelRunning: true,
               extensionKeepsJoin: await extensionKeepsJoin(running)
           ) {
            self.manager = manager
            throw JoinFlowError.provider(MeshReport.alreadyJoined)
        }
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
            "server": server,
            "profile": saved ?? UUID().uuidString,
        ]
        manager.protocolConfiguration = tunnelProtocol
        manager.localizedDescription = "Infraternal"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        self.manager = manager
        try await manager.loadFromPreferences()
        try Task.checkCancellation()
        guard let session = manager.connection as? NETunnelProviderSession else {
            throw JoinFlowError.extensionUnavailable
        }
        let wasRunning = session.status == .connected
        // Tell the extension this start is for a new join, not a resume.
        try session.startVPNTunnel(options: ["join": NSNumber(value: true)])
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
        invitation: String? = nil,
        timeout: Duration? = nil
    ) async throws -> Data {
        let message = ProviderMessage(command: command, invitation: invitation)
        let encoded = try JSONEncoder().encode(message)
        return try await ProviderReplyWait.receive(timeout: timeout) { reply in
            try session.sendProviderMessage(encoded) { response in
                guard let response else {
                    reply(.failure(JoinFlowError.badResponse))
                    return
                }
                let envelope = try? JSONDecoder().decode(ProviderReply.self, from: response)
                if let error = envelope?.error {
                    reply(.failure(JoinFlowError.provider(error)))
                } else {
                    reply(.success(envelope?.data ?? envelope?.result ?? response))
                }
            }
        }
    }
}

/// Use the saved join's identity and the shared settings update for explicit VPN starts.
extension NETunnelProviderManager: SavedTunnelProfile {
    /// The profile identity stored alongside the extension's enrollment.
    var savedProfileID: String? {
        (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["profile"] as? String
    }

    /// Save the enabled state and obtain the connection the system now owns.
    func enableAndReload() async throws {
        isEnabled = true
        try await saveToPreferences()
        try await loadFromPreferences()
    }
}

/// The system's VPN profile, as forgetting uses it.
private struct SystemTunnel: ForgettableTunnel {
    /// The app's VPN profile.
    let manager: NETunnelProviderManager
    /// Sends the erase message.
    let model: JoinModel

    /// The system's status in the app's own terms.
    var status: TunnelStart.Status { TunnelStart.Status(manager.connection.status) }

    /// Asks the system to stop the tunnel.
    func stop() { manager.connection.stopVPNTunnel() }

    /// Enables the profile, which another VPN app may have switched off, and
    /// starts the extension to erase.
    func startToForget() async throws {
        try await manager.enableAndReload()
        guard let session = manager.connection as? NETunnelProviderSession else {
            throw ForgetDevice.NotErased()
        }
        try session.startVPNTunnel(options: ["forget": NSNumber(value: true)])
    }

    /// Asks the running extension to forget, on the server too when `everywhere`.
    func erase(everywhere: Bool) async -> ForgetMessage.Reply? {
        guard let session = manager.connection as? NETunnelProviderSession else { return nil }
        return await model.askToErase(session, everywhere: everywhere)
    }

    /// Removes the profile.
    func removeProfile() async throws { try await manager.removeFromPreferences() }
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

/// Keeps the tunnel observers alive when the user changes tabs.
private struct ContentView: View {
    /// Shared join and tunnel state for both tabs.
    @ObservedObject var model: JoinModel
    /// Stops mesh polling while the app is in the background.
    @Environment(\.scenePhase) private var scenePhase
    /// Gives the full-page screenshot the same appearance as Mesh.
    @Environment(\.colorScheme) private var colorScheme
    /// Retains the user's text size in the screenshot.
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// The selected destination and the screen the screenshot service can export.
    @State private var tab: AppSection = .console
    /// The user's filter stays in place across live reports.
    @State private var peerQuery = ""
    /// A detail uses the same peer address as the engine's live report.
    @State private var meshPath: [String] = []
    /// The Settings pages pushed over its root, so the sidebar swipe knows a back swipe owns the drag.
    @State private var settingsPath: [SettingsRoute] = []
    /// The account's look: the one saved by the last launch until the Console reads the
    /// current one (A1, #726).
    @State private var accountLook = AccountAppearance.saved()
    /// Preserves whether the review build's diagnostics rows are open.
    @State private var diagnosticsExpanded = false
    /// The Console's session and terminal, kept across sections.
    @StateObject private var console: NativeConsoleModel
    /// Which host each terminal from this app was opened on.
    @StateObject private var places = ConsolePlaces()
    /// The Console's navigation, so a terminal stays open across sections.
    @State private var consolePath: [ConsoleRoute] = []
    /// The terminal's key row and keyboard, shared with the section bar.
    @StateObject private var keys: TerminalKeys
    /// Whether Search is open, from the bar's round button (D487).
    @State private var searching = false

    /// One journal line for what the Console heard of the account's look, so a Share
    /// diagnostics zip shows whether the look arrived and which accent it carried (#726:
    /// an accent that didn't follow while signed in). Only ids and colours, nothing that
    /// identifies the account.
    static func lookNote(_ state: AccountLookState) -> String {
        switch state {
        case .unheard: "look unheard"
        case .signedOut: "look dropped: signed out"
        case .account(nil): "look heard: none this version can read, defaults shown"
        case let .account(look?):
            "look heard: theme \(look.colors) chosen=\(look.themeChosen) background \(look.background) "
                + "accent \(look.accent.isEmpty ? "theme's" : look.accent) fonts \(look.interfaceFont)/\(look.headingsFont)/\(look.numbersFont)"
        }
    }

    /// Starts the Console with the joined server's address and this iPhone's enrollment.
    init(model: JoinModel) {
        _model = ObservedObject(wrappedValue: model)
        let console = NativeConsoleModel(origin: model.kept?.server ?? model.server,
                                         enrollment: model.consoleEnrollment)
        #if DEBUG
        // Debug builds can open on a terminal waiting for a private path, for screenshots
        // of that state (#893, NativeConsoleModel.showNoPrivatePathSample). Back shows the
        // Console list with the same note.
        if NativeConsoleModel.noPrivatePathSampleRequested {
            console.showNoPrivatePathSample()
            _consolePath = State(initialValue: [.terminal(nil)])
        }
        #endif
        _console = StateObject(wrappedValue: console)
        _keys = StateObject(wrappedValue: TerminalKeys(send: { [weak console] bytes in console?.input(bytes) }))
    }

    /// Shows the one page shell (D487) and runs the observers once for the whole app.
    /// The sections follow the web's order (Console, Mesh, …, Settings), so a person
    /// who knows one finds the same place in the other; the web's other sections are
    /// not in the app yet.
    var body: some View {
        AppShell(section: $tab, canGoBack: canGoBack, pill: pill, search: { searching = true }) {
            switch tab {
            // Console uses a person session that ends when this enrolled device is removed (D427).
            case .console:
                PhoneConsole(model: console, places: places, path: $consolePath, keys: keys)
            case .mesh:
                NavigationStack(path: $meshPath) {
                    // Row modifiers on the sections reach every row: the account's card material.
                    Form { meshSections(exporting: false).appRow() }
                        .appListLook()
                        .canvasTitle("Mesh")
                        .toolbar {
                            if model.standing == .joining {
                                ToolbarItem(placement: .topBarTrailing) {
                                    // The approval form scrolls below the navigation
                                    // bar. Keep its cancel action in reach throughout.
                                    Button("Stop", role: .destructive, action: model.stop)
                                        .canvasFont()
                                }
                            }
                        }
                        .navigationDestination(for: String.self) { address in
                            if let peer = model.report?.peers?.first(where: { $0.address == address }) {
                                PeerDetails(peer: peer, state: peer.state(presence: console.hostPresence))
                            } else {
                                ContentUnavailableView("Peer unavailable", systemImage: "network")
                                    .canvasTitle(address)
                            }
                        }
                }
            case .settings:
                DeviceSettings(model: model, path: $settingsPath)
            }
        }
        .canvasFont()
        .background {
            MeshScreenshot { width in
                guard tab == .mesh, meshPath.isEmpty else { return nil }
                return FullMeshPage.render(width: width, colorScheme: colorScheme,
                                           dynamicTypeSize: dynamicTypeSize) {
                    meshSections(exporting: true)
                }
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
        .sheet(isPresented: $searching) {
            AppSearchSheet(items: searchItems)
                .appLook(for: colorScheme, account: accountLook)
        }
        .consoleLifecycle(console, enrollment: model.consoleEnrollment, joinedServer: model.kept?.server,
                          phase: scenePhase)
        .appLook(for: colorScheme, account: accountLook)
        .onChange(of: console.accountLook) { _, state in
            model.journal.note(Self.lookNote(state))
            switch state {
            case .unheard:
                return
            case let .account(look?):
                let kept = AccountAppearance(look)
                accountLook = kept
                kept.save()
            case .account(nil), .signedOut:
                // The next account must never start in the last one's look.
                accountLook = nil
                AccountAppearance.forget()
            }
        }
        .task { await model.loadExistingProfile() }
        .task { await model.watchTunnel() }
        .task { await model.watchNetwork() }
        .task(id: scenePhase) {
            if scenePhase == .active { await model.watchMesh() }
        }
    }

    /// Whether the page in front has somewhere to go back to.
    private var canGoBack: Bool {
        switch tab {
        case .console: !consolePath.isEmpty
        case .mesh: !meshPath.isEmpty
        case .settings: !settingsPath.isEmpty
        }
    }

    /// Everything Search can go to now: the sections, the hosts that can start a terminal,
    /// the server's open terminals, the mesh peers and the Settings pages. Built when the
    /// sheet opens, so it lists what is true at that moment.
    private var searchItems: [SearchItem] {
        var items: [SearchItem] = []
        func add(_ title: String, _ detail: String?, _ symbol: String, _ group: SearchGroup,
                 _ keywords: String, enabled: Bool = true, _ go: @escaping () -> Void) {
            items.append(SearchItem(id: UInt32(items.count), title: title, detail: detail, symbol: symbol,
                                    group: group, keywords: keywords, enabled: enabled, go: go))
        }
        for section in AppSection.allCases {
            add(section.title, nil, section.symbol, .sections, "section page") { tab = section }
        }
        let server = consoleServerName(console.origin)
        if console.hasCredential {
            // Offline hosts stay listed but cannot be chosen, as on the Console page.
            add(server, console.connected ? "New terminal on the server" : "Offline", "server.rack", .hosts,
                "host terminal shell new", enabled: console.connected) {
                places.opening(on: server)
                console.open(host: nil)
                tab = .console
                consolePath = [.terminal(nil)]
            }
            for host in console.hosts {
                let online = console.connected && host.online
                add(host.name, online ? "New terminal" : "Offline", "desktopcomputer", .hosts,
                    "host terminal shell new", enabled: online) {
                    places.opening(on: host.name)
                    console.open(host: host.id)
                    tab = .console
                    consolePath = [.terminal(nil)]
                }
            }
            for id in console.sessions {
                add(consoleSessionName(id), places.host(of: id, server: server), "apple.terminal", .terminals,
                    "terminal session window open") {
                    tab = .console
                    consolePath = [.terminal(id)]
                }
            }
        }
        for peer in model.report?.peers ?? [] {
            add(peer.label, peer.state(presence: console.hostPresence).rawValue, "network", .peers,
                "peer host mesh \(peer.address)") {
                tab = .mesh
                meshPath = [peer.address]
            }
        }
        add("Font licences", "Settings", "doc.text", .settings, "fonts notices licence license") {
            tab = .settings
            settingsPath = [.fontLicence]
        }
        return items
    }

    /// The bar's middle: the terminal in front with its host, window buttons and actions,
    /// else the Console's server, else the section's name. Its menu lists the open
    /// terminals.
    private var pill: ShellPill {
        guard tab == .console else { return ShellPill(title: tab.title, symbol: tab.symbol) }
        let server = consoleServerName(console.origin)
        let ids = console.sessions
        let windows = ids.map { (id: $0, title: consoleSessionName($0)) }
        let show: (String) -> Void = { id in
            consolePath = [.terminal(id)]
        }
        guard !consolePath.isEmpty, let current = console.selected else {
            return ShellPill(title: server, symbol: "server.rack", windows: windows, current: console.selected, show: show)
        }
        // Previous and next are one step through the server's list, with no wrap, as the
        // web steps through its windows (Q-PILL-TERM); nil at either end.
        let step: (Bool) -> (() -> Void)? = { forward in
            console.neighbour(of: current, forward: forward).map { target in { consolePath = [.terminal(target)] } }
        }
        // What the terminal page's top bar used to hold (its More menu), now that the pill
        // is the page's only bar (`terminalPage`).
        let actions = [
            ShellPillAction(title: "New terminal", symbol: "plus", enabled: console.connected) {
                places.opening(on: server)
                console.open(host: nil)
            },
            ShellPillAction(title: "Paste", symbol: "doc.on.clipboard", enabled: console.ready) {
                if let text = UIPasteboard.general.string { console.input(Data(text.utf8)) }
            },
            ShellPillAction(title: "Back to Console", symbol: "chevron.backward") { consolePath = [] },
        ]
        return ShellPill(title: consoleSessionName(current), detail: places.host(of: current, server: server),
                         windows: windows,
                         current: current, show: show, windowControls: true,
                         keyboard: keys.showKeyboard, hideKeyboard: keys.hideKeyboard,
                         previous: step(false), next: step(true), actions: actions)
    }

    /// Use the same row content for the live form and the expanded screenshot.
    @ViewBuilder
    private func meshSections(exporting: Bool) -> some View {
        // The address is asked only while a join can start. Later the
        // kept join, or the request that waits, takes the top of the screen.
        if model.standing.mayJoin {
            Section(heading: "Server") {
                if exporting {
                    Text(model.server.isEmpty ? "https://server.example" : model.server)
                    Text(model.deviceName.isEmpty ? "Device name" : model.deviceName)
                } else {
                    TextField("https://server.example", text: $model.server)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                    TextField("Device name", text: $model.deviceName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
        }
        Section(heading: "This iPhone") {
            Label(
                model.linkTitle,
                systemImage: model.report?.signedIn == true ? "checkmark.circle.fill" : "network"
            )
            if let line = model.shownLink.detail {
                SecondaryLine(text: line)
            }
        }
#if INFRATERNAL_RELAY_DIAGNOSTICS
        if model.standing == .on {
            Section {
                DisclosureGroup("Diagnostics", isExpanded: $diagnosticsExpanded) {
                    diagnosticsRows
                }
            }
        }
#endif
        if let waiting = model.waiting {
            ApprovalSections(waiting: waiting, approveHere: model.approveHere)
        }
        if model.standing == .on, let peers = model.report?.peers {
            peerSections(peers, exporting: exporting)
        }
        if model.standing != .joining {
            Section {
                switch model.standing {
                case .notJoined:
                    if model.forgetFailure == nil {
                        Button("Join device", action: model.beginJoin)
                    } else {
                        Button("Retry removal", role: .destructive, action: model.stop)
                    }
                case .joining:
                    EmptyView()
                case .off:
                    Button { Task { await model.connect() } } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Connect")
                            // kayg chose this place, inside the Connect row (Q-V1), and
                            // these words as the base (2026-12-10).
                            if model.otherVPN {
                                // The status detail's colour, not a tint of the button: it
                                // is a note, not part of the label.
                                SecondaryLine(text: "Another VPN is currently connected. Pressing Connect will turn it off and connect this iPhone to your mesh.")
                            }
                        }
                    }
                    .disabled(model.preparingConnect)
                case .forgetting:
                    Button("Forgetting") {}.disabled(true)
                case .on:
                    Button("Disconnect", action: model.disconnect)
                }
            }
        }
    }

    /// Present an instant filter and keep the reachable group ahead of the rest.
    @ViewBuilder
    private func peerSections(_ peers: [PeerLine], exporting: Bool) -> some View {
        let groups = MeshPeerGroups(peers: peers, query: peerQuery)
        Section {
            Text(groups.summary).canvasFont(.footnote, semibold: true)
            if !peers.isEmpty {
                if exporting {
                    if !peerQuery.isEmpty { Text(peerQuery) }
                } else {
                    Label {
                        TextField("Filter peers", text: $peerQuery)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } icon: {
                        Image(systemName: "magnifyingglass").secondaryText()
                    }
                }
            }
        }
        if !groups.reachable.isEmpty {
            peerGroup("Reachable", peers: groups.reachable, exporting: exporting)
        }
        if !groups.unreachable.isEmpty {
            // Its rows say why (Offline, Waiting, No path), so the heading names only the
            // group and repeats none of them (COPY.md §2 rule 8).
            peerGroup("Not reachable", peers: groups.unreachable, exporting: exporting)
        }
        if !peers.isEmpty && groups.reachable.isEmpty && groups.unreachable.isEmpty {
            Section { Text("No matching peers").secondaryText() }
        }
    }

    /// Use the same one-line rows in the native form and its expanded PDF.
    private func peerGroup(_ title: String, peers: [PeerLine], exporting: Bool) -> some View {
        Section {
            ForEach(peers, id: \.address) { peer in
                let state = peer.state(presence: console.hostPresence)
                if exporting {
                    PeerRow(peer: peer, state: state)
                } else {
                    Button { meshPath.append(peer.address) } label: {
                        PeerRow(peer: peer, state: state)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("peer-\(peer.address)")
                }
            }
        } header: {
            SectionHeading("\(title) (\(peers.count))").textCase(nil)
        }
    }

#if INFRATERNAL_RELAY_DIAGNOSTICS
    /// Reuse the VPN form's native rows for the temporary measurements.
    private var diagnosticsRows: some View {
        Group {
            if let reading = model.diagnostics {
                LabeledContent("Current memory") { ValueText(ExtensionDiagnostics.memoryLabel(reading.footprint)) }
                LabeledContent("Peak memory") { ValueText(ExtensionDiagnostics.memoryLabel(reading.peakFootprint)) }
            }
            if let sample = model.idleSample {
                LabeledContent("Idle sample") { ValueText("\(sample.seconds) s") }
                LabeledContent("Interrupt wakeups") { ValueText(ExtensionIdleSample.countLabel(sample.interruptWakeups)) }
                LabeledContent("Platform idle wakeups") { ValueText(ExtensionIdleSample.countLabel(sample.platformIdleWakeups)) }
            }
            if model.idleStart == nil {
                Button("Read measurements") { Task { await model.measure(.refresh) } }
            } else {
                Text("Leave this iPhone's mesh connection on and the phone idle. Return here to finish the sample.")
                    .canvasFont(.footnote).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button(model.idleStart == nil ? "Start idle sample" : "Finish idle sample") {
                Task { await model.measure(.sample) }
            }
            if model.idleStart == nil {
                Button {
                    Task { await model.measure(.copy) }
                } label: {
                    Label(model.diagnosticsFeedback == "Report copied" ? "Report copied" : "Copy report",
                          systemImage: model.diagnosticsFeedback == "Report copied" ? "checkmark" : "doc.on.doc")
                }
            }
            if let feedback = model.diagnosticsFeedback, feedback != "Report copied" {
                Text(feedback).canvasFont(.footnote).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .disabled(model.diagnosticsBusy)
    }
#endif
}

/// A footnote line under a row's title, in the theme's contrast-checked secondary colour
/// (`Theme.secondaryText`). Measured on the glass rows (#726, 2026-12-10, WCAG on glyph
/// cores): the system's secondary label gave 3.2:1 to 3.9:1 on light rows, and the
/// theme's `fg2` 4.15:1 on dark ones; the theme's text at 70 % then measured about 2.5:1
/// on Solarized Light (Neon review). The rows are translucent over the account's
/// background, so the colour is worked out against that background (`SecondaryText`).
private struct SecondaryLine: View {
    /// The words.
    let text: String
    /// The account's theme, for its secondary text colour.
    @Environment(\.appTheme) private var theme

    /// The line, wrapping as needed.
    var body: some View {
        Text(text)
            .canvasFont(.footnote)
            .foregroundStyle(Color(web: theme.secondaryText))
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A peer's name and one marked state in a row that fits the phone.
private struct PeerRow: View {
    /// Latest facts for this peer.
    let peer: PeerLine
    /// The peer's state with the server's presence applied.
    let state: PeerPathState
    /// The account's theme, for the contrast-checked secondary colour.
    @Environment(\.appTheme) private var theme

    /// Reserve enough space for the state before shortening a long machine name.
    var body: some View {
        HStack(spacing: 8) {
            Text(peer.label)
                .lineLimit(1)
            Spacer(minLength: 0)
            HStack(spacing: 5) {
                Image(systemName: state.reachable ? "circle.fill" : "circle")
                    .font(.system(size: 7))
                    .foregroundStyle(mark)
                    .accessibilityHidden(true)
                Text(state.rawValue)
                    .canvasFont(.footnote)
                    .secondaryText()
            }
            .fixedSize(horizontal: true, vertical: false)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    /// The text still identifies the state when the marks have the same colour.
    private var mark: Color {
        switch state {
        case .direct: .green
        case .relay: .blue
        case .waiting, .offline, .noPath: Color(web: theme.secondaryText)
        }
    }
}

/// The peer facts collected by the tunnel, with a row for each value.
private struct PeerDetails: View {
    /// The selected peer from the latest report.
    let peer: PeerLine
    /// The peer's state with the server's presence applied.
    let state: PeerPathState

    /// Keep counters out of the list and put right-aligned values here.
    var body: some View {
        Form {
            Section {
                LabeledContent("Path") { ValueText(state.rawValue) }
                LabeledContent("Relay") { ValueText(peer.relay ?? "—") }
                LabeledContent("Handshake") { ValueText(peer.handshakeLabel) }
                LabeledContent("Sent") { ValueText(peer.sentLabel) }
                LabeledContent("Received") { ValueText(peer.receivedLabel) }
                LabeledContent("Address") { ValueText(peer.address) }
            }
            .appRow()
        }
        // A pushed page keeps its parent's background and card rows (#726).
        .appListLook()
        .canvasTitle(peer.label)
    }
}

/// A page pushed over Settings.
enum SettingsRoute: Hashable {
    /// The bundled font notices.
    case fontLicence
}

/// Device details and actions that change this phone's enrollment.
private struct DeviceSettings: View {
    /// The enrollment shown in Settings and the actions it supports.
    @ObservedObject var model: JoinModel
    /// The pages pushed over Settings, owned by the shell for its swipe.
    @Binding var path: [SettingsRoute]
    /// The last row asks before it erases the enrollment.
    @State private var confirmingForget = false
    /// Asks before forgetting on this iPhone only, which leaves the server's record.
    @State private var confirmingHereOnly = false
    /// The diagnostics zip waiting in the share sheet.
    @State private var sharedDiagnostics: SharedFile?
    /// Whether the zip is being gathered.
    @State private var preparingDiagnostics = false
    /// Whether the last attempt to make the zip failed.
    @State private var diagnosticsFailed = false

    /// Shows device details, the font licence and a final destructive action.
    var body: some View {
        NavigationStack(path: $path) {
            Form {
                Group {
                Section(heading: "This device") {
                    LabeledContent("Name") { ValueText(model.kept?.deviceName ?? model.deviceName) }
                    if let kept = model.kept {
                        LabeledContent("Server") { ValueText(kept.server) }
                    }
                }
                // Which build this is, so two builds on the phone or in a shared zip are
                // never mistaken for each other (#726).
                Section(heading: "This app") {
                    LabeledContent("Version") { ValueText(AppBuild.current.versionText) }
                    if let commit = AppBuild.current.commit {
                        LabeledContent("Commit") { ValueText(commit) }
                    }
                }
                Section {
                    NavigationLink("Font licence", value: SettingsRoute.fontLicence)
                }
                Section {
                    Button {
                        Task {
                            preparingDiagnostics = true
                            defer { preparingDiagnostics = false }
                            sharedDiagnostics = await model.diagnosticsArchive().map(SharedFile.init)
                            diagnosticsFailed = sharedDiagnostics == nil
                        }
                    } label: {
                        LabeledContent {
                            if preparingDiagnostics { ProgressView() }
                        } label: {
                            Label("Share diagnostics", systemImage: "square.and.arrow.up")
                        }
                    }
                    .disabled(preparingDiagnostics)
                } footer: {
                    Text(diagnosticsFailed
                         ? "The diagnostics file couldn't be made. Try again."
                         : "Logs from the last day, as one file to send. Keys and sign-in details are left out.")
                        .canvasFont(.footnote)
                }
                if model.standing == .off || model.standing == .on {
                    Section {
                        Button(role: .destructive) { confirmingForget = true } label: {
                            Text("Remove this iPhone")
                                .frame(maxWidth: .infinity)
                                .contentShape(Rectangle())
                        }
                        .disabled(model.preparingConnect)
                        if let failure = model.forgetFailure {
                            Text(failure).canvasFont(.footnote).secondaryText()
                        }
                    }
                    if model.serverKeptDevice {
                        Section {
                            Button(role: .destructive) { confirmingHereOnly = true } label: {
                                Text("Clear this iPhone's VPN setup")
                                    .frame(maxWidth: .infinity)
                                    .contentShape(Rectangle())
                            }
                            .disabled(model.preparingConnect)
                        } footer: {
                            Text("The server keeps listing this iPhone until you remove it on the web.")
                                .canvasFont(.footnote)
                        }
                    }
                } else if model.standing == .forgetting {
                    Section { Text("Removing this iPhone…") }
                }
                }
                // Row modifiers on the group reach every row: the account's card material.
                .appRow()
            }
            .appListLook()
            .canvasTitle("Settings")
            .navigationDestination(for: SettingsRoute.self) { route in
                switch route {
                case .fontLicence: FontLicence()
                }
            }
            .sheet(item: $sharedDiagnostics) { file in
                ShareSheet(items: [file.url])
            }
            // The system keeps both choices visible above the tab bar.
            .alert("Remove this iPhone?", isPresented: $confirmingForget) {
                Button("Keep", role: .cancel) {}
                Button("Remove", role: .destructive, action: model.stop)
            } message: {
                Text("The server stops listing this iPhone, then its VPN profile and key are deleted. Joining again needs a new approval.")
            }
            .alert("Clear this iPhone's VPN setup?", isPresented: $confirmingHereOnly) {
                Button("Keep", role: .cancel) {}
                Button("Clear", role: .destructive, action: model.forgetHereOnly)
            } message: {
                Text("This deletes the VPN profile and key from this iPhone only. The server keeps listing it until you remove it on the web.")
            }
        }
    }
}

/// A file handed to the share sheet.
private struct SharedFile: Identifiable {
    /// Where it is.
    let url: URL
    /// One sheet per file.
    var id: URL { url }
}

/// The system share sheet for `items`.
private struct ShareSheet: UIViewControllerRepresentable {
    /// What to share.
    let items: [Any]

    /// The system share sheet for the given items.
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    /// Nothing to update: the items are fixed for the sheet's life.
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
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
            .canvasFont(.title3, semibold: true)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Match words: \(waiting.words.joined(separator: ", "))")
        } header: {
            SectionHeading("Match words")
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
            if let code = waiting.code {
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
            SectionHeading("Approve")
        } footer: {
            Text("A server owner or admin can approve with a passkey. The link ends after 10 minutes.")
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
