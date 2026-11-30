/// The one PATH line the app may add to the login shell's startup file, and take out again (#580).

import Foundation

/// What the login shell said about itself.
struct ShellFacts: Equatable {
    /// The PATH of a new terminal window.
    var path: String
    /// zsh's startup folder, when the person set one.
    var zdotdir: String?
    /// fish's configuration root, when the person set one.
    var xdgConfigHome: String?
}

/// A PATH line for one shell: which file, and exactly which text.
///
/// The files and lines are the ones `infraternal up` uses, so Terminal and the app
/// agree. No marker comment is written; the app remembers the line it added and
/// removes only that.
struct PathEdit: Equatable {
    /// The startup file of the shell.
    let file: URL
    /// The line that puts the folder first on the PATH.
    let line: String

    /// The edit that puts `directory` on the PATH of `shell`, the person's login
    /// shell. `nil` for a shell the app does not know: it is never edited.
    init?(shell: String, facts: ShellFacts, home: URL, directory: String) {
        /// A folder the shell reported, only when it is a full path.
        func folder(_ reported: String?) -> URL? {
            reported.flatMap { $0.hasPrefix("/") ? URL(fileURLWithPath: $0, isDirectory: true) : nil }
        }
        let posix = "export PATH='\(directory.replacingOccurrences(of: "'", with: "'\\''"))':\"$PATH\""
        switch URL(fileURLWithPath: shell).lastPathComponent {
        case "zsh":
            file = (folder(facts.zdotdir) ?? home).appendingPathComponent(".zshrc")
            line = posix
        case "bash":
            // The login shell reads the first of these that exists.
            let files = [".bash_profile", ".bash_login", ".profile"].map(home.appendingPathComponent)
            file = files.first { FileManager.default.fileExists(atPath: $0.path) } ?? files[0]
            line = posix
        case "fish":
            let root = folder(facts.xdgConfigHome) ?? home.appendingPathComponent(".config", isDirectory: true)
            file = root.appendingPathComponent("fish/config.fish")
            let quoted = directory
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "'", with: "\\'")
            line = "set -gx PATH '\(quoted)' $PATH"
        default:
            return nil
        }
    }

    /// Whether the file already holds exactly this line.
    var isPresent: Bool {
        Self.lines(of: (try? Data(contentsOf: file)) ?? Data()).contains(Data(line.utf8)[...])
    }

    /// Appends the line, unless it is already there. Returns whether it was added.
    /// A file that is a link is written through the link.
    func add() throws -> Bool {
        guard !isPresent else { return false }
        let manager = FileManager.default
        if !manager.fileExists(atPath: file.path) {
            try manager.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data((line + "\n").utf8).write(to: file, options: .withoutOverwriting)
            return true
        }
        let handle = try FileHandle(forUpdating: file)
        defer { try? handle.close() }
        let end = try handle.seekToEnd()
        var text = line + "\n"
        if end > 0 {
            try handle.seek(toOffset: end - 1)
            if try handle.read(upToCount: 1) != Data([0x0A]) { text = "\n" + text }
            try handle.seekToEnd()
        }
        try handle.write(contentsOf: Data(text.utf8))
        return true
    }

    /// Removes the last line that is exactly `line`. Everything else, the file's
    /// permissions and a link pointing at it stay as they are.
    static func remove(line: String, from file: URL) throws {
        let manager = FileManager.default
        guard manager.fileExists(atPath: file.path) else { return }
        let real = file.resolvingSymlinksInPath()
        var parts = lines(of: try Data(contentsOf: real))
        guard let at = parts.lastIndex(of: Data(line.utf8)[...]) else { return }
        parts.remove(at: at)
        let permissions = try manager.attributesOfItem(atPath: real.path)[.posixPermissions]
        try Data(parts.joined(separator: [0x0A])).write(to: real, options: .atomic)
        if let permissions { try manager.setAttributes([.posixPermissions: permissions], ofItemAtPath: real.path) }
    }

    /// The bytes between newlines; a final newline gives a final empty part.
    private static func lines(of data: Data) -> [Data.SubSequence] {
        data.split(separator: 0x0A, omittingEmptySubsequences: false)
    }
}

/// What This Mac offers about the PATH, under the command link.
enum PathOffer: Equatable {
    /// Add this line to the shell's startup file.
    case add(PathEdit)
    /// The line is in the file; a new terminal window will see it.
    case added
    /// A shell the app does not edit: a line for the person to copy.
    case copy(String)
}
