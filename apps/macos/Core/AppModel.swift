/// The app's one source of truth: which step is on screen and what this Mac reports (#580).

import Combine
import Foundation

/// Drives setup, status, repair, the command link and uninstall through the
/// command bundled in the app. The app keeps no host record of its own: the
/// command's install on disk is the only one, shared with Terminal.
@MainActor
final class AppModel: ObservableObject {
    /// What fills the window.
    enum Screen: Equatable {
        /// Reading this Mac's install.
        case loading
        /// Asking for the server address.
        case server
        /// Naming this Mac before the administrator and passkey approvals.
        case setup
        /// Waiting for the passkey approval on the server's page.
        case approving
        /// Approved; enrolling and starting.
        case joining
        /// The main window.
        case main
    }

    /// A section of the main window.
    enum Section: Hashable {
        /// Terminals and app windows.
        case console
        /// This Mac's status and actions.
        case thisMac
    }

    /// The current screen.
    @Published private(set) var screen: Screen = .loading
    /// The selected main-window section.
    @Published var section: Section = .console
    /// The address as typed.
    @Published var serverField = ""
    /// The checked server origin, or the joined one.
    @Published private(set) var server = ""
    /// The name this Mac joins with.
    @Published var name = ""
    /// The latest status read.
    @Published private(set) var status: MacStatus?
    /// What went wrong, shown above the primary button.
    @Published var message: String? {
        didSet { statusFailed = false }
    }
    /// Set while `message` reports a status read that failed, which the next good
    /// read answers. Any other message clears it.
    private var statusFailed = false
    /// A calm note about a step that goes on elsewhere, such as a join Terminal
    /// finishes (#876); `nil` otherwise. Unlike `message`, nothing went wrong.
    @Published private(set) var notice: String?
    /// Words for the work in progress; `nil` when idle.
    @Published private(set) var progress: String?
    /// The approval being waited for.
    @Published private(set) var approval: MachineApproval?
    /// Facts that stay true after an uninstall.
    @Published private(set) var afterUninstall: [String] = []
    /// What is at the command link's path.
    @Published private(set) var linkState: CommandLink.State = .absent
    /// Whether the person's shell would find the link.
    @Published private(set) var linkReach: CommandLink.Reach?
    /// The line that would put the link's folder on the login shell's PATH; `nil`
    /// until the shell was asked, or for a shell the app does not edit.
    @Published private(set) var pathEdit: PathEdit?
    /// The startup file the app added its PATH line to.
    @Published private(set) var addedPathFile: URL?
    /// What the capture app may do; `nil` without app windows on this Mac.
    @Published private(set) var permissions: Permissions?
    /// Set when the capture app did not answer the last question about permissions.
    @Published private(set) var permissionsUnanswered = false
    /// The permission the app is waiting to see granted.
    @Published private(set) var waitingFor: Permission?
    /// The permission just confirmed.
    @Published private(set) var granted: Permission?
    /// How often a waited-for grant is checked.
    var pollEvery: Duration = .seconds(2)
    /// The pause before a failed permission check is tried again.
    var retryPause: Duration = .seconds(1)
    /// The shortest time between two reads made because the app came forward.
    var focusCooldown: Duration = .seconds(2)
    /// When the app last read because it came forward.
    private var lastFocusRead: ContinuousClock.Instant?
    /// How many permission reads are running.
    private var permissionReads = 0
    /// The running wait for a grant.
    private var wait: Task<Void, Never>?
    /// Set once the running wait opened its System Settings pane.
    private var openedPane = false

    /// The command inside this app, the one binary the app and Terminal share.
    let command: URL

    /// The Mac the app runs on.
    private let platform: MacPlatform

    /// Remembers the address, whether setup was skipped, and names given here.
    private let defaults: UserDefaults
    /// The join in progress.
    private var join: BridgeRun?
    /// Set once this run of the app installed the mesh helper.
    private var installedHelper = false
    /// Set while a join, repair or uninstall changes this Mac. A quit waits for it.
    private var changing = false
    /// Preference keys.
    private enum Key {
        /// The last checked server origin.
        static let server = "server"
        /// Whether the person chose Not now.
        static let skipped = "setupSkipped"
        /// The startup file the app added its PATH line to.
        static let pathFile = "pathEditFile"
        /// The line the app added.
        static let pathLine = "pathEditLine"
        /// Whether the person has asked for a desktop permission here.
        static let askedPermissions = "askedDesktopPermissions"
        /// The name this app gave the host.
        static func name(_ host: String) -> String { "name." + host }
    }

    /// A model that drives `command` on `platform` and keeps its few preferences
    /// in `defaults`.
    init(platform: MacPlatform, command: URL, defaults: UserDefaults) {
        self.platform = platform
        self.command = command
        self.defaults = defaults
        addedPathFile = defaults.string(forKey: Key.pathFile).map { URL(fileURLWithPath: $0) }
    }

    /// The command link for this account.
    private var link: CommandLink {
        CommandLink(home: platform.home, bundled: command)
    }

    /// The name this app joined with, if this app did the current join. It is
    /// kept per host, so a later join from Terminal never shows an old name.
    var joinedName: String? { status?.host.flatMap { defaults.string(forKey: Key.name($0)) } }

    /// Reads this Mac once and picks the first screen.
    func start() async {
        guard screen == .loading else { return }
        await refresh()
        let remembered = defaults.string(forKey: Key.server) ?? ""
        serverField = remembered
        if let status, status.install != "none" {
            server = status.server ?? remembered
            section = .thisMac
            screen = .main
        } else if defaults.bool(forKey: Key.skipped), !remembered.isEmpty {
            server = remembered
            screen = .main
        } else {
            screen = .server
        }
    }

    /// Reads the install, agent and mesh again.
    func refresh() async {
        var read: MacStatus?
        var failure: String?
        await events(["status"]) { event in
            switch event {
            case let .status(status): read = status
            case let .failed(code, detail): failure = Words.failure(code: code, detail: detail, server: server)
            default: break
            }
        }
        // A read nobody waits for any more reports nothing.
        guard !Task.isCancelled else { return }
        if let read {
            status = read
            if granted == .localNetwork && read.localNetwork != "allowed" { granted = nil }
            if let joined = read.server { server = joined }
            if statusFailed { message = nil }
        } else if message == nil || statusFailed {
            // An action's own error is not replaced by a failed read.
            message = failure ?? Words.failure(code: "bundle", detail: nil, server: server)
            statusFailed = true
        }
        linkState = link.state()
    }

    /// Checks the typed address and moves on to setup, or straight to the main
    /// window when this Mac already joined that server.
    func continueFromServer() async {
        guard progress == nil else { return }
        message = nil
        afterUninstall = []
        let address = Words.serverAddress(serverField)
        guard !address.isEmpty else {
            message = Words.failure(code: "invalid_server", detail: nil, server: "")
            return
        }
        progress = "Checking the server…"
        defer { progress = nil }
        var origin: String?
        await events(["check", address]) { event in
            switch event {
            case let .done(_, checked): origin = checked
            case let .failed(code, detail): message = Words.failure(code: code, detail: detail, server: address)
            default: break
            }
        }
        guard let origin else { return }
        await refresh()
        if let status, status.isJoined {
            guard status.server == origin else {
                message = Words.failure(code: "joined_elsewhere", detail: status.server, server: origin)
                return
            }
            finishSetup(server: origin)
            return
        }
        server = origin
        serverField = origin
        defaults.set(origin, forKey: Key.server)
        if name.isEmpty {
            name = DeviceName.suggested(from: platform.computerName, fallback: "Mac")
        }
        screen = .setup
    }

    /// Returns to the address step.
    func back() {
        guard progress == nil else { return }
        message = nil
        notice = nil
        screen = .server
    }

    /// The one continuous setup: administrator approval for the mesh helper, then
    /// the passkey approval on the server's page, then the join.
    func setUp() async {
        guard progress == nil else { return }
        message = nil
        notice = nil
        guard (1...DeviceName.longest).contains(name.count), name.allSatisfy(DeviceName.allowed.contains) else {
            message = Words.failure(code: "invalid_name", detail: nil, server: server)
            return
        }
        progress = "Preparing this Mac…"
        changing = true
        defer {
            progress = nil
            join = nil
            approval = nil
            changing = false
        }
        let run = BridgeRun.app(command: command, ["join", server, name])
        join = run
        var finished = false
        var joinedNow = false
        await events(of: run) { event in
            switch event {
            case .helperNeeded:
                await answerHelperRequest(of: run)
                progress = "Asking the server for an approval…"
            case let .approval(approval):
                self.approval = approval
                screen = .approving
                openApproval()
            case .step("joining"):
                platform.closeApprovalPage()
                screen = .joining
                progress = "Joining…"
            case let .done(result, _):
                finished = true
                joinedNow = result == "joined"
            case .failed("terminal_join", _):
                joinInTerminal()
            case let .failed(code, detail):
                report(code, detail)
            default:
                break
            }
        }
        platform.closeApprovalPage()
        if finished {
            // The helper now serves an install, so a quit has nothing to remove.
            installedHelper = false
            await refresh()
            if joinedNow, let host = status?.host { defaults.set(name, forKey: Key.name(host)) }
            finishSetup(server: server)
        } else {
            if message == nil && notice == nil {
                message = Words.failure(code: "failed", detail: nil, server: server)
            }
            screen = .setup
        }
    }

    /// Continues a join the command sent to Terminal (#876, D532): opens Terminal
    /// running `infraternal up <server>`, which shows the join link there. When
    /// Terminal can't be opened, the message names the command to run instead.
    private func joinInTerminal() {
        let script = TerminalJoin.script(TerminalJoin.arguments(command: command, server: server))
        if platform.runInTerminal(script) {
            notice = Words.joinInTerminal(server: server)
        } else {
            report("terminal_join", nil)
        }
    }

    /// Opens, or reopens, the server's approval page.
    func openApproval() {
        guard let approval else { return }
        if !platform.openApprovalPage(approval.link) {
            // Without the sheet, the default browser reaches the same page.
            platform.open(approval.link)
        }
    }

    /// Puts the approval link on the pasteboard, to approve from another device.
    func copyApprovalLink() {
        guard let approval else { return }
        platform.copy(approval.link.absoluteString, secret: true)
    }

    /// Stops a join; it rolls back before it ends.
    func cancelSetup() {
        platform.closeApprovalPage()
        join?.cancel()
    }

    /// Leaves this Mac unjoined and opens the main window. A mesh helper that no
    /// install uses is removed, without a prompt.
    func notNow() async {
        guard progress == nil else { return }
        message = nil
        progress = "Opening…"
        defer { progress = nil }
        await events(["cleanup"]) { _ in }
        defaults.set(true, forKey: Key.skipped)
        section = .console
        screen = .main
        await refresh()
    }

    /// Starts setup from the main window of an unjoined Mac.
    func startSetup() {
        guard progress == nil else { return }
        message = nil
        serverField = server
        screen = .server
    }

    /// Whether a quit has something to finish or undo first.
    var hasQuitWork: Bool { changing || installedHelper }

    /// How long the app waits for a grant before it names the next step.
    private static let patience: Duration = .seconds(300)
    /// A check that took longer than this ran into its time limit.
    private static let slowCheck: Duration = .seconds(5)

    /// The longest a quit waits for a change to finish.
    private static let quitLimit: Duration = .seconds(120)

    /// Gets ready to quit. A join in progress is cancelled and rolls back. A repair
    /// or an uninstall is left to finish, so the install is never left half done.
    /// Then a mesh helper this run installed for a setup that never finished is
    /// removed; the command refuses to remove one that an install or another
    /// running setup uses.
    func prepareToQuit() async {
        platform.closeApprovalPage()
        join?.cancel()
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: Self.quitLimit)
        while changing && clock.now < deadline {
            // sleep: the change ends when its process does.
            try? await Task.sleep(for: .milliseconds(50))
        }
        guard installedHelper else { return }
        await events(["cleanup"]) { _ in }
        installedHelper = false
    }

    /// Opens the server's web app, where terminals and app windows live today.
    func openInBrowser() {
        guard let url = URL(string: server), url.scheme == "https" else { return }
        platform.open(url)
        // App windows in the browser need the desktop permissions, which the
        // person may have turned off since the last read.
        Task { await readPermissionsIfAsked() }
    }

    /// Returns once a window of the app can be seen.
    func waitUntilVisible() async { await platform.waitUntilVisible() }

    /// Brings the install to this app's build and restarts the agent.
    func repair() async {
        guard progress == nil else { return }
        message = nil
        progress = "Repairing…"
        changing = true
        defer {
            progress = nil
            changing = false
        }
        let run = BridgeRun.app(command: command, ["repair"])
        await events(of: run) { event in
            switch event {
            case .helperNeeded:
                await answerHelperRequest(of: run)
                progress = "Repairing…"
            case let .failed(code, detail):
                report(code, detail)
            case .done:
                // The helper now belongs to the install: a quit has nothing to undo.
                installedHelper = false
            default:
                break
            }
        }
        await refresh()
    }

    /// Removes infraternal from this Mac through the ordinary uninstall command,
    /// which also asks the server to retire this host.
    func uninstall() async {
        guard progress == nil else { return }
        message = nil
        progress = "Removing infraternal…"
        changing = true
        defer {
            progress = nil
            changing = false
        }
        let host = status?.host
        let answer: CommandAnswer?
        do {
            let run = try await BridgeRun.capture(command: command, arguments: ["uninstall", "--agent", "--yes", "--json"])
            answer = try? JSONDecoder().decode(CommandAnswer.self, from: run.output)
        } catch {
            answer = nil
        }
        guard let answer, answer.ok else {
            message = answer?.message ?? "Couldn't remove infraternal. Try again."
            await refresh()
            return
        }
        try? link.removeIfOurs()
        let removedLine = removeAddedPathLine()
        if let host { defaults.removeObject(forKey: Key.name(host)) }
        defaults.set(false, forKey: Key.skipped)
        // Every follow-up and note is shown as the command wrote it, so a command
        // to run or a line to remove is never lost.
        afterUninstall = ["infraternal was removed from this Mac."]
            + (removedLine.map { [$0] } ?? [])
            + (answer.next ?? [])
            + (answer.data?.remaining ?? [])
            + (answer.data?.notes ?? [])
        await refresh()
        screen = .server
    }

    /// Creates the `infraternal` command link.
    func addCommandLink() async {
        message = nil
        do {
            try link.create()
        } catch {
            message = error.localizedDescription
        }
        linkState = link.state()
        await readLinkReach()
    }

    /// Removes the app's own command link.
    func removeCommandLink() {
        message = nil
        do {
            try link.removeIfOurs()
        } catch {
            message = error.localizedDescription
        }
        _ = removeAddedPathLine()
        linkState = link.state()
        linkReach = nil
    }

    /// Puts the link's folder on the login shell's PATH, and remembers the line.
    func addToPath() {
        guard let edit = pathEdit else { return }
        message = nil
        do {
            if try edit.add() {
                defaults.set(edit.file.path, forKey: Key.pathFile)
                defaults.set(edit.line, forKey: Key.pathLine)
                addedPathFile = edit.file
            }
        } catch {
            message = "Couldn't change \(edit.file.path). Add the line to it yourself."
        }
        objectWillChange.send()
    }

    /// Takes out the PATH line the app added, if it added one. Returns the sentence
    /// that says what happened.
    private func removeAddedPathLine() -> String? {
        guard let file = addedPathFile, let line = defaults.string(forKey: Key.pathLine) else { return nil }
        do {
            try PathEdit.remove(line: line, from: file)
        } catch {
            return "Couldn't change \(file.path). Remove this line yourself: \(line)"
        }
        defaults.removeObject(forKey: Key.pathFile)
        defaults.removeObject(forKey: Key.pathLine)
        addedPathFile = nil
        return "Removed the PATH line this app added to \(file.path)."
    }

    /// What a visit to This Mac asks: nothing until the person has asked for a
    /// permission here. Asking the capture app about Accessibility makes macOS start
    /// its prompt, which must follow the person's own action (D208).
    func readPermissionsIfAsked() async {
        // A grant being waited for is checked already, and one read at a time is
        // enough: each one starts the capture app.
        guard defaults.bool(forKey: Key.askedPermissions), waitingFor == nil, permissionReads == 0 else { return }
        await readPermissions()
    }

    /// Asks the capture app what it may do. macOS now and then fails one launch
    /// while it opens something else, so a quick failure is tried twice more. A
    /// check that ran into its time limit is not.
    func readPermissions() async {
        permissionReads += 1
        defer { permissionReads -= 1 }
        let read = await firstAnswer(pause: retryPause, slow: Self.slowCheck) { () -> Permissions? in
            var answer: Permissions?
            await events(["permissions"]) { event in
                if case let .permissions(permissions) = event { answer = permissions }
            }
            return answer
        }
        guard !Task.isCancelled else { return }
        permissions = read
        permissionsUnanswered = read == nil
        if let granted, read?.has(granted) == false { self.granted = nil }
    }

    /// Guides one missing grant: ask macOS where it can, open the pane, wait, and
    /// confirm only when the process that uses the grant reports it.
    func allow(_ permission: Permission) async {
        guard waitingFor == nil else { return }
        message = nil
        granted = nil
        openedPane = false
        waitingFor = permission
        let guided = Task { await guide(permission) }
        wait = guided
        await withTaskCancellationHandler { await guided.value } onCancel: { guided.cancel() }
        // A wait that was stopped has already given up its place, maybe to the next.
        if wait == guided {
            wait = nil
            waitingFor = nil
        }
    }

    /// The steps of one wait. Cancelling its task ends it after the step it is in,
    /// and stops a check that is running.
    private func guide(_ permission: Permission) async {
        if permission.request != nil {
            defaults.set(true, forKey: Key.askedPermissions)
        }
        // Already granted: say so, and open nothing.
        let already = await isGranted(permission)
        if Task.isCancelled { return }
        if already {
            granted = permission
            return
        }
        // A capture app that does not answer is shown on the row; there is nothing
        // to wait for.
        if unanswered(permission) { return }
        if let request = permission.request {
            // macOS shows its prompt where it can. A failed request changes
            // nothing: the pane still opens, and the checks below decide.
            await events(["request", request]) { event in
                if case let .permissions(permissions) = event { self.permissions = permissions }
            }
        }
        if Task.isCancelled { return }
        platform.openSettingsPane(permission.pane)
        openedPane = true
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: Self.patience)
        while clock.now < deadline {
            let on = await isGranted(permission)
            if Task.isCancelled { return }
            if on {
                granted = permission
                return
            }
            if unanswered(permission) { return }
            // sleep: macOS announces no grant to another app.
            try? await Task.sleep(for: pollEvery)
            if Task.isCancelled { return }
        }
        message = stillOff(permission)
    }

    /// Stops waiting for a grant, at once.
    func stopWaiting() {
        guard let permission = waitingFor else { return }
        wait?.cancel()
        wait = nil
        waitingFor = nil
        // The person has the pane in front of them: say what is left to do there.
        if openedPane { message = stillOff(permission) }
    }

    /// The next step for a grant that did not arrive.
    private func stillOff(_ permission: Permission) -> String {
        "\(permission.name) is still off. In System Settings > \(permission.paneName()), "
            + "turn on \(permission.entry), then choose Allow again."
    }

    /// What the row of one permission shows.
    func row(for permission: Permission) -> PermissionRow {
        if waitingFor == permission { return .waiting }
        if unanswered(permission) { return .unanswered }
        // What the process that uses it says now comes before what was confirmed.
        let on = permission == .localNetwork
            ? status?.localNetwork == "allowed"
            : permissions?.has(permission) == true
        guard on else { return .off }
        return granted == permission ? .justGranted : .allowed
    }

    /// Whether the process that holds this permission failed to answer. The
    /// infraternal agent answers for Local Network, with the status.
    private func unanswered(_ permission: Permission) -> Bool {
        permission != .localNetwork && permissionsUnanswered
    }

    /// The person came back to the app, often from System Settings: read again
    /// what they may have changed there. Switching back and forth quickly reads
    /// once, and a wait for a grant already does its own reading.
    func cameForward() async {
        guard screen == .main, waitingFor == nil else { return }
        let now = ContinuousClock.now
        if let last = lastFocusRead, last.duration(to: now) < focusCooldown { return }
        lastFocusRead = now
        await refresh()
        await readPermissionsIfAsked()
    }

    /// Asks the process that uses the permission whether it has it now.
    private func isGranted(_ permission: Permission) async -> Bool {
        if permission == .localNetwork {
            await refresh()
            return status?.localNetwork == "allowed"
        }
        await readPermissions()
        return permissions?.has(permission) == true
    }

    /// What This Mac offers about the PATH under the command link, if anything.
    var pathOffer: PathOffer? {
        guard case .ours = linkState else { return nil }
        // A shell the app doesn't know can't be asked for its PATH either, so the
        // line is always there to copy. No file of such a shell is edited.
        guard ShellPath.knows(platform.loginShell) else {
            return .copy("export PATH=\"$HOME/.local/bin:$PATH\"")
        }
        guard linkReach == .notOnPath, let edit = pathEdit else { return nil }
        return edit.isPresent ? .added : .add(edit)
    }

    /// Asks the person's login shell for its PATH and checks it reaches the link.
    func readLinkReach() async {
        guard case .ours = linkState else { return }
        let facts = await platform.loginShellFacts()
        if let facts { linkReach = link.reach(path: facts.path) }
        pathEdit = PathEdit(
            shell: platform.loginShell, facts: facts ?? ShellFacts(path: ""), home: platform.home,
            directory: link.directory.path
        )
    }

    /// Runs the administrator step the command asked for, then lets it go on. A
    /// refused step stops the run, which changes nothing further.
    private func answerHelperRequest(of run: BridgeRun) async {
        progress = "Waiting for administrator approval…"
        // The system dialog blocks this thread, so give the window a few frames to
        // drop the last error and draw the progress line first.
        try? await Task.sleep(for: .milliseconds(100))
        do {
            try platform.installHelper(command: command)
            installedHelper = true
            run.send("ready")
        } catch {
            message = error.localizedDescription
            run.cancel()
        }
    }

    /// Shows why a run stopped. A cancellation the app caused keeps the message
    /// that explains it.
    private func report(_ code: String, _ detail: String?) {
        if code == "cancelled" && message != nil { return }
        message = Words.failure(code: code, detail: detail, server: server)
    }

    /// Records a finished setup and shows this Mac.
    private func finishSetup(server: String) {
        self.server = server
        serverField = server
        defaults.set(server, forKey: Key.server)
        defaults.set(false, forKey: Key.skipped)
        message = nil
        section = .thisMac
        screen = .main
    }

    /// Runs one app verb and hands each event to `handle`.
    private func events(_ arguments: [String], _ handle: (BridgeEvent) -> Void) async {
        await events(of: BridgeRun.app(command: command, arguments), handle)
    }

    /// Hands each event of a prepared run to `handle`, one at a time.
    private func events(of run: BridgeRun, _ handle: (BridgeEvent) async -> Void) async {
        do {
            for await line in try run.lines() {
                if let event = BridgeEvent(line: line) { await handle(event) }
            }
        } catch {
            await handle(.failed(code: "bundle", detail: error.localizedDescription))
        }
    }
}
