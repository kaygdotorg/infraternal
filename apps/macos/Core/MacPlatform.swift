/// What the app model asks of the Mac it runs on (#580). Tests answer with a fake.

import Foundation

/// The platform calls behind the app model.
@MainActor
protocol MacPlatform: AnyObject {
    /// The account's home folder.
    var home: URL { get }
    /// The Mac's own name, for the suggested host name.
    var computerName: String { get }

    /// Asks for administrator approval and installs the mesh helper from `command`.
    func installHelper(command: URL) throws
    /// Opens a web page or a System Settings pane.
    func open(_ url: URL)
    /// Shows the server's approval page. Returns whether it could be shown.
    func openApprovalPage(_ url: URL) -> Bool
    /// Closes the approval page.
    func closeApprovalPage()
    /// Opens a new Terminal window that runs `script`, a shell script such as
    /// [`TerminalJoin.script`] writes. Returns whether Terminal was asked to open it.
    func runInTerminal(_ script: String) -> Bool
    /// Copies text; `secret` asks clipboard histories not to keep it.
    func copy(_ text: String, secret: Bool)
    /// The person's login shell, as the account says.
    var loginShell: String { get }
    /// What a new terminal window would have, or `nil` when the shell can't be asked.
    func loginShellFacts() async -> ShellFacts?
    /// Returns once a window of the app can be seen.
    func waitUntilVisible() async
}

/// Behaviour every platform shares.
extension MacPlatform {
    /// Opens a System Settings pane.
    func openSettingsPane(_ pane: SettingsPane) {
        if let url = pane.url { open(url) }
    }
}

/// The System Settings panes the app sends people to.
enum SettingsPane: String {
    /// Access to devices on the local network.
    case localNetwork = "Privacy_LocalNetwork"
    /// Reading the screen.
    case screenRecording = "Privacy_ScreenCapture"
    /// Controlling other apps.
    case accessibility = "Privacy_Accessibility"

    /// The address that opens this pane.
    var url: URL? { URL(string: "x-apple.systempreferences:com.apple.preference.security?" + rawValue) }
}
