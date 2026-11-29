/// Builds the one command the app runs as an administrator: install the mesh helper (#580).

import Foundation

/// The root step of setup.
///
/// The app's bundle can be changed by the person who owns it, so root never runs
/// the bundled file in place. It copies the file into a new folder only root can
/// write, checks that the copy is signed as infraternal by the same team that
/// signed this app, and runs only that checked copy. The copy is removed on exit.
/// The command carries no secret.
enum HelperInstall {
    /// The code-signing identifier of the bundled command.
    static let commandIdentifier = "kayg.infraternal"
    /// The words macOS shows in the administrator dialog.
    static let prompt = "Infraternal installs its mesh helper, which creates this Mac's mesh network "
        + "interface, routes and private DNS names."

    /// The signing requirement the copy must meet, or `nil` for a team identifier
    /// that is not a plain Apple team identifier.
    static func requirement(team: String) -> String? {
        guard !team.isEmpty, team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        return "identifier \"\(commandIdentifier)\" and anchor apple generic "
            + "and certificate leaf[subject.OU] = \"\(team)\""
    }

    /// The POSIX shell text root runs for account `uid`.
    static func shell(command: String, uid: UInt32, requirement: String) -> String {
        [
            "set -e",
            "d=$(/usr/bin/mktemp -d /private/var/tmp/infraternal-app.XXXXXX)",
            "trap '/bin/rm -rf -- \"$d\"' EXIT",
            // Only an ordinary file is copied: root never follows a link to
            // something that never ends, such as a device.
            "[ -f \(quoted(command)) ]",
            "[ ! -L \(quoted(command)) ]",
            "/bin/cp \(quoted(command)) \"$d/infraternal\"",
            "/usr/bin/codesign --verify --strict -R \(quoted("=" + requirement)) \"$d/infraternal\"",
            "\"$d/infraternal\" __mesh-helper-install \(uid)",
        ].joined(separator: "; ")
    }

    /// The AppleScript that asks macOS for administrator approval and runs `shell`.
    static func appleScript(shell: String) -> String {
        "do shell script \(literal(shell)) with prompt \(literal(prompt)) with administrator privileges"
    }

    /// One shell word that expands to exactly `text`.
    static func quoted(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// An AppleScript string literal holding exactly `text`.
    static func literal(_ text: String) -> String {
        let escaped = text
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
        return "\"" + escaped + "\""
    }
}
