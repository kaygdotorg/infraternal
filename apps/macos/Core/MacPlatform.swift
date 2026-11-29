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
    /// Copies text; `secret` asks clipboard histories not to keep it.
    func copy(_ text: String, secret: Bool)
    /// The PATH a new terminal window would have, or `nil` when it can't be read.
    func loginShellPath() async -> String?
    /// Returns once a window of the app can be seen.
    func waitUntilVisible() async
}

/// The System Settings panes the app sends people to.
enum SettingsPane: String {
    /// Access to devices on the local network.
    case localNetwork = "Privacy_LocalNetwork"

    /// The address that opens this pane.
    var url: URL? { URL(string: "x-apple.systempreferences:com.apple.preference.security?" + rawValue) }
}
