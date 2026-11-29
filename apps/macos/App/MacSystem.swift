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

/// The PATH a new terminal window would have.
enum ShellPath {
    /// How long the shell may take to start.
    private static let limit: Duration = .seconds(5)

    /// Asks the person's own login shell. `nil` when it is not zsh or bash, or
    /// does not answer in time.
    static func read() async -> String? {
        let shell = ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
        guard shell.hasSuffix("/zsh") || shell.hasSuffix("/bash") else { return nil }
        return await Task.detached { () -> String? in
            let process = Process()
            let output = Pipe()
            process.executableURL = URL(fileURLWithPath: shell)
            // The marker separates PATH from anything the startup files print.
            process.arguments = ["-lic", "printf '\\n__path__%s\\n' \"$PATH\""]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            guard (try? process.run()) != nil else { return nil }
            // An interactive shell ignores the ordinary termination signal.
            let identifier = process.processIdentifier
            let watchdog = Task.detached {
                try await Task.sleep(for: limit)
                kill(identifier, SIGKILL)
            }
            let data = (try? output.fileHandleForReading.readToEnd()) ?? nil
            process.waitUntilExit()
            watchdog.cancel()
            guard let data, let text = String(data: data, encoding: .utf8) else { return nil }
            return text.split(separator: "\n").last { $0.hasPrefix("__path__") }
                .map { String($0.dropFirst("__path__".count)) }
        }.value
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

    /// Copies text for the person.
    func copy(_ text: String, secret: Bool) { Platform.copy(text, secret: secret) }

    /// The PATH of a new terminal window, when the login shell can be asked.
    func loginShellPath() async -> String? { await ShellPath.read() }

    /// Waits until a window of the app can be seen.
    func waitUntilVisible() async { await Visibility.waitUntilVisible() }
}
