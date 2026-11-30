/// Builds the one command the app runs as an administrator: install the mesh helper (#580).

import Foundation

/// The root step of setup.
///
/// The app's bundle can be changed by the person who owns it, so root never runs
/// the bundled file in place, and never opens it either: the file is read with the
/// person's own rights and at most `largest` bytes of it are written into a new
/// folder only root can write. So a link swapped in at any level of the path can
/// neither show root a private file nor fill the disk. Root then checks that the
/// copy is signed as infraternal by the same team that signed this app, and runs
/// only that checked copy. The copy is removed on exit. The command carries no
/// secret.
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

    /// Where the root step works and what it trusts. Tests replace these to run it
    /// without privilege; the app always uses the defaults.
    struct Tools {
        /// The folder the root-only copy is made in.
        var workRoot = "/private/var/tmp"
        /// The command line that checks the copy; the requirement follows as `-R`.
        var verify = "/usr/bin/codesign --verify --strict"
        /// The words before the reading command that make it run as the person.
        /// `nil` means `sudo` to the account.
        var asPerson: String?
        /// The largest command ever copied. The real one is a few tens of megabytes.
        var largest = 256 * 1024 * 1024
    }

    /// The POSIX shell text root runs for account `uid`.
    static func shell(command: String, uid: UInt32, requirement: String, tools: Tools = Tools()) -> String {
        let asPerson = tools.asPerson ?? "/usr/bin/sudo -n -u '#\(uid)'"
        let source = quoted(command)
        return [
            "set -e",
            "d=$(/usr/bin/mktemp -d \(quoted(tools.workRoot + "/infraternal-app.XXXXXX")))",
            "trap '/bin/rm -rf -- \"$d\"' EXIT",
            // An early, plain refusal; the bounded read below holds even if the
            // path changes after it.
            "[ -f \(source) ]",
            "[ ! -L \(source) ]",
            "\(asPerson) /usr/bin/head -c \(tools.largest + 1) \(source) > \"$d/infraternal\"",
            "[ \"$(/usr/bin/stat -f %z \"$d/infraternal\")\" -le \(tools.largest) ]",
            "/bin/chmod 0700 \"$d/infraternal\"",
            "\(tools.verify) -R \(quoted("=" + requirement)) \"$d/infraternal\"",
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
