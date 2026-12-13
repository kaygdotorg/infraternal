/// The sentences shown for a stopped step: what happened and what to do (#580).

import Foundation

/// Turns the bundled command's stable codes into words for a person.
enum Words {
    /// What happens after Continue on the setup card. While the app can't show a
    /// join link itself, the join goes on in Terminal (#876, D532); change this line
    /// with `APP_SHOWS_JOIN_LINKS` in `up_macos_app.rs`.
    static let setupNext = "Joining opens Terminal, which shows a link to approve from your browser."

    /// The message once Terminal opened to finish a join with `server` (#876, D532).
    static func joinInTerminal(server: String) -> String {
        "Terminal opened with infraternal up \(server). Finish joining there; it shows the join link."
    }

    /// The message above the primary button after `code` stopped a step.
    /// `detail` names a local fact; `server` is the address being used.
    static func failure(code: String, detail: String?, server: String) -> String {
        let detail = detail.flatMap { $0.isEmpty ? nil : $0 }
        switch code {
        case "invalid_server":
            return "Enter the server's HTTPS address, such as https://workspace.example."
        case "unreachable":
            return "Couldn't reach \(server). Check the address and your connection."
        case "not_infraternal":
            return "\(server) answered, but not like an infraternal server. Check the address."
        case "invalid_name":
            return "Use 1–128 letters (A–Z), digits, periods, underscores or hyphens in the name."
        case "refused":
            return "The server refused this Mac. Ask a server administrator."
        case "expired":
            return "The approval expired. Try again to get a new one."
        case "terminal_join":
            // Shown only when Terminal could not be opened; `joinInTerminal` is the usual words.
            return "Join this Mac from Terminal: run infraternal up \(server). It shows the join link there."
        case "unsupported":
            return "This server can't join Macs yet. Update the server, then try again."
        case "throttled":
            return "The server is limiting join requests. Wait a minute, then try again."
        case "helper_required":
            return "The mesh helper needs administrator approval. Try again."
        case "permissions":
            return "Couldn't ask the capture app about its permissions." + suffix(detail)
        case "newer_installed":
            return "A newer infraternal is on this Mac. Download the newest app."
        case "conflict":
            return detail ?? "Something on this Mac is in the way of the setup."
        case "joined_elsewhere":
            let other = detail ?? "another server"
            return "This Mac is joined to \(other). Uninstall it first to join \(server)."
        case "busy":
            return "Another infraternal setup is running on this Mac. Wait for it to finish."
        case "partial":
            return "The server accepted this Mac, but its service didn't start here. Try again. "
                + "Remove an extra entry for this Mac on the server if one appears."
        case "cancelled":
            // An approved mesh helper stays for a retry, so say only what is true.
            return "Setup was cancelled. This Mac didn't join."
        case "local_state":
            return "Couldn't read or write infraternal's files." + suffix(detail)
        case "bundle":
            return "This copy of the app is incomplete. Download it again." + suffix(detail)
        case "agent":
            return "The infraternal agent didn't start. Its log is in ~/Library/Logs/infraternal." + suffix(detail)
        case "not_installed":
            return "This Mac isn't set up yet."
        case "root":
            return "Open the app from your own account, not as root."
        default:
            return "That didn't finish. Check your connection, then try again." + suffix(detail)
        }
    }

    /// A local detail as its own sentence.
    private static func suffix(_ detail: String?) -> String {
        detail.map { " (\($0))" } ?? ""
    }

    /// Completes a typed server address: a bare host name means HTTPS. Anything
    /// with its own scheme is left for the command to judge.
    static func serverAddress(_ typed: String) -> String {
        var address = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        while address.hasSuffix("/") { address.removeLast() }
        if address.isEmpty || address.contains("://") { return address }
        return "https://" + address
    }
}
