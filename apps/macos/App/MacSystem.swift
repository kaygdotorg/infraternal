/// The app's conversations with macOS: administrator approval, the passkey window,
/// the shell's PATH and window visibility, behind `MacPlatform` (#580).

import AppKit
import AuthenticationServices
import Security

/// Why the administrator step did not happen.
enum AdministratorError: LocalizedError {
    /// The person cancelled the dialog.
    case cancelled
    /// This build carries no team signature, so root has nothing to check against.
    case unsigned
    /// The root step failed.
    case failed(String)

    /// What the person reads above the button.
    var errorDescription: String? {
        switch self {
        case .cancelled:
            "Administrator approval was cancelled. Nothing changed."
        case .unsigned:
            "This copy of the app isn't signed. Download it again."
        case let .failed(reason):
            "The mesh helper couldn't be installed. \(reason)"
        }
    }
}

/// Asks macOS for administrator approval and installs the mesh helper.
@MainActor
enum Administrator {
    /// The team that signed this running app. It is only compared, never shown
    /// or logged.
    private static func ownTeam() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information
        ) == errSecSuccess else { return nil }
        return (information as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// Shows the system's administrator dialog, then runs the checked helper
    /// install. The password goes to macOS only.
    static func installHelper(command: URL) throws {
        guard let team = ownTeam(), let requirement = HelperInstall.requirement(team: team) else {
            throw AdministratorError.unsigned
        }
        let shell = HelperInstall.shell(command: command.path, uid: getuid(), requirement: requirement)
        guard let script = NSAppleScript(source: HelperInstall.appleScript(shell: shell)) else {
            throw AdministratorError.failed("The request couldn't be prepared.")
        }
        var failure: NSDictionary?
        script.executeAndReturnError(&failure)
        guard let failure else { return }
        if (failure[NSAppleScript.errorNumber] as? Int) == -128 { throw AdministratorError.cancelled }
        throw AdministratorError.failed(failure[NSAppleScript.errorMessage] as? String ?? "")
    }
}

/// The server's approval page in the system's sign-in window, where passkeys work.
@MainActor
final class ApprovalWindow: NSObject, ASWebAuthenticationPresentationContextProviding {
    /// The open sign-in session.
    private var session: ASWebAuthenticationSession?

    /// Shows `url`. The page never redirects back: the app closes the window once
    /// the join sees the approval. Returns whether the window could be shown.
    func open(_ url: URL) -> Bool {
        close()
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: "infraternal") { _, _ in }
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = false
        self.session = session
        return session.start()
    }

    /// Closes the window if it is open.
    func close() {
        session?.cancel()
        session = nil
    }

    /// Attaches the sign-in window to the app's window.
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        NSApp.keyWindow ?? NSApp.windows.first ?? ASPresentationAnchor()
    }
}

/// Waits without waking while no window of the app can be seen.
@MainActor
enum Visibility {
    /// Returns at once when visible, otherwise when the system says it is.
    static func waitUntilVisible() async {
        guard !NSApp.occlusionState.contains(.visible) else { return }
        for await _ in NotificationCenter.default.notifications(
            named: NSApplication.didChangeOcclusionStateNotification
        ) where NSApp.occlusionState.contains(.visible) {
            return
        }
    }
}

/// The running Mac, as the app model sees it.
@MainActor
final class MacSystem: MacPlatform {
    /// The server's approval page.
    private let approvalWindow = ApprovalWindow()

    /// The account's home folder.
    let home = FileManager.default.homeDirectoryForCurrentUser

    /// The name this Mac shows other devices.
    var computerName: String { Host.current().localizedName ?? "" }

    /// Asks for administrator approval and installs the mesh helper.
    func installHelper(command: URL) throws { try Administrator.installHelper(command: command) }

    /// Opens a web page or a System Settings pane.
    func open(_ url: URL) { NSWorkspace.shared.open(url) }

    /// Shows the server's approval page in the system sign-in window.
    func openApprovalPage(_ url: URL) -> Bool { approvalWindow.open(url) }

    /// Closes the sign-in window.
    func closeApprovalPage() { approvalWindow.close() }

    /// Writes `script` to a new folder only this account can read, in the account's
    /// own temporary folder, and asks Terminal to open it as a document. Terminal
    /// runs an executable `.command` document in a new window, so no Apple Events
    /// are sent. The script removes itself when it starts; when Terminal can't open
    /// it, the app removes it at once.
    func runInTerminal(_ script: String) -> Bool {
        let files = FileManager.default
        guard let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else {
            return false
        }
        let folder = files.temporaryDirectory.appendingPathComponent("infraternal-join-" + UUID().uuidString)
        let file = folder.appendingPathComponent("join.command")
        do {
            try files.createDirectory(at: folder, withIntermediateDirectories: false,
                                      attributes: [.posixPermissions: 0o700])
            try Data(script.utf8).write(to: file, options: .withoutOverwriting)
            try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        } catch {
            try? files.removeItem(at: folder)
            return false
        }
        NSWorkspace.shared.open([file], withApplicationAt: terminal, configuration: NSWorkspace.OpenConfiguration()) { _, error in
            if error != nil { try? FileManager.default.removeItem(at: folder) }
        }
        return true
    }

    /// Copies text for the person.
    func copy(_ text: String, secret: Bool) { Platform.copy(text, secret: secret) }

    /// The login shell: `SHELL` as `infraternal up` reads it, else the account's record.
    var loginShell: String {
        if let shell = ProcessInfo.processInfo.environment["SHELL"], !shell.isEmpty { return shell }
        return getpwuid(getuid()).flatMap { String(validatingUTF8: $0.pointee.pw_shell) } ?? ""
    }

    /// What a new terminal window would have, when the login shell can be asked.
    func loginShellFacts() async -> ShellFacts? { await ShellPath.read(shell: loginShell) }

    /// Waits until a window of the app can be seen.
    func waitUntilVisible() async { await Visibility.waitUntilVisible() }
}

#if DEBUG
/// Other apps on this Mac, as Debug-only screens show them.
enum OtherApps {
    /// The name and icon of the app that opens `url` by default, such as the default
    /// browser for a web address, or nil when nothing opens it. The auto-type card
    /// mock uses it to show a real app's icon without naming any app in code.
    static func defaultApp(for url: URL) -> (name: String, icon: NSImage)? {
        guard let app = NSWorkspace.shared.urlForApplication(toOpen: url) else { return nil }
        let bundle = Bundle(url: app)
        let name = bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
            ?? bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String
            ?? app.deletingPathExtension().lastPathComponent
        return (name, NSWorkspace.shared.icon(forFile: app.path))
    }
}
#endif

/// Tells an auto-type session when the Mac locks its screen, sleeps or switches
/// to another user, so an open card closes and a run's value is wiped at once
/// (#888, plan slice S4). Each event ends the session's card and run; nothing
/// about the event is logged. Keep one for the app's whole life.
@MainActor
final class MacAutoTypeLifecycle {
    /// The session told about each event.
    private let session: AutoTypeSession
    /// The observers; removed when this lifecycle goes away.
    private let observers = MacObserverTokens()

    /// Starts listening for `session`.
    init(session: AutoTypeSession) {
        self.session = session
        let workspace = NSWorkspace.shared.notificationCenter
        listen(workspace, NSWorkspace.willSleepNotification, .sleep)
        listen(workspace, NSWorkspace.screensDidSleepNotification, .screenLocked)
        listen(workspace, NSWorkspace.sessionDidResignActiveNotification, .sessionSwitched)
        // The screen lock has no public notification of its own; this
        // distributed one is the one the system posts when the screen locks.
        listen(DistributedNotificationCenter.default(), Notification.Name("com.apple.screenIsLocked"), .screenLocked)
    }

    /// Ends `session`'s card and run on `name` in `center`.
    private func listen(_ center: NotificationCenter, _ name: Notification.Name, _ reason: AutoTypeEndReason) {
        // No queue: the system posts these on the main thread, and ending at
        // once, not on a later turn, wipes the value before anything else runs.
        let token = center.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in
            guard Thread.isMainThread else {
                DispatchQueue.main.async { MainActor.assumeIsolated { self?.session.end(reason) } }
                return
            }
            MainActor.assumeIsolated { self?.session.end(reason) }
        }
        observers.add(token, in: center)
    }
}

/// Notification observers that remove themselves when this box goes away. A
/// separate class with no actor, so its deinit can reach the tokens.
final class MacObserverTokens {
    /// Each token with the center it was added to.
    private var tokens: [(center: NotificationCenter, token: NSObjectProtocol)] = []

    /// Keeps `token`, added to `center`, until this box goes away.
    func add(_ token: NSObjectProtocol, in center: NotificationCenter) {
        tokens.append((center, token))
    }

    /// Removes every observer.
    deinit {
        for entry in tokens { entry.center.removeObserver(entry.token) }
    }
}

#if DEBUG
/// The clipboard watcher the Debug auto-type probes run (#888, plan security
/// point 6): auto-type never uses the clipboard, so its change count must be
/// the same before and after every run. Only the count is read, never the
/// contents.
enum MacClipboardWatch {
    /// The general clipboard's change count now.
    static func changeCount() -> Int { NSPasteboard.general.changeCount }
}
#endif
