/// The optional `infraternal` link on the person's PATH (#580).

import Foundation

/// `~/.local/bin/infraternal`, pointing at the same command the app uses.
///
/// The app creates, replaces and removes only a link it recognises as its own. A
/// file or a link someone else put there is reported and left alone.
struct CommandLink {
    /// The account home folder.
    let home: URL
    /// The command inside this app.
    let bundled: URL

    /// The command a user-mode install runs; preferred so the link keeps working
    /// when the app moves.
    var installed: URL {
        home.appendingPathComponent("Library/Application Support/infraternal/bin/infraternal")
    }
    /// The folder the link lives in.
    var directory: URL { home.appendingPathComponent(".local/bin", isDirectory: true) }
    /// The link itself.
    var link: URL { directory.appendingPathComponent("infraternal") }

    /// What is at the link's path.
    enum State: Equatable {
        /// Nothing is there.
        case absent
        /// The app's own link, pointing at this target.
        case ours(String)
        /// Something else, which the app never touches.
        case foreign
    }

    /// The files the app's link may point at: the installed command, this app's
    /// command, or the command of a copy of the app that has since moved.
    private func isOurTarget(_ target: String) -> Bool {
        target == installed.path || target == bundled.path
            || target.hasSuffix("/Infraternal.app/Contents/Helpers/infraternal")
    }

    /// Reads the link without following it.
    func state() -> State {
        let manager = FileManager.default
        if let target = try? manager.destinationOfSymbolicLink(atPath: link.path) {
            return isOurTarget(target) ? .ours(target) : .foreign
        }
        return (try? manager.attributesOfItem(atPath: link.path)) == nil ? .absent : .foreign
    }

    /// Creates the link, or repoints the app's own link.
    func create() throws {
        let manager = FileManager.default
        let target = manager.isExecutableFile(atPath: installed.path) ? installed : bundled
        switch state() {
        case .foreign:
            throw CommandLinkError.taken(link.path)
        case .absent:
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
            // Fails, and replaces nothing, if something appeared meanwhile.
            try manager.createSymbolicLink(atPath: link.path, withDestinationPath: target.path)
        case .ours:
            // Made beside the old link and renamed over it, so a failure at any
            // point leaves a link that works.
            let next = directory.appendingPathComponent(".infraternal-\(UUID().uuidString)")
            try manager.createSymbolicLink(atPath: next.path, withDestinationPath: target.path)
            guard rename(next.path, link.path) == 0 else {
                let reason = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                try? manager.removeItem(at: next)
                throw reason
            }
        }
    }

    /// Removes the link if it is the app's own.
    func removeIfOurs() throws {
        if case .ours = state() { try FileManager.default.removeItem(at: link) }
    }

    /// What a shell with this `PATH` does with the name `infraternal`.
    enum Reach: Equatable {
        /// The shell finds the link.
        case found
        /// The link's folder is not on the PATH.
        case notOnPath
        /// Another command of the same name comes first.
        case shadowed(String)
    }

    /// Walks `path` in order, as the shell does.
    func reach(path: String) -> Reach {
        for entry in path.split(separator: ":").map(String.init) {
            if URL(fileURLWithPath: entry).standardizedFileURL.path == directory.standardizedFileURL.path {
                return .found
            }
            let other = URL(fileURLWithPath: entry).appendingPathComponent("infraternal").path
            if FileManager.default.isExecutableFile(atPath: other) {
                // The same command by another name, such as the install folder that
                // `infraternal up` adds, is what the link runs anyway.
                let same = [installed, bundled].contains { $0.standardizedFileURL.path == other }
                return same ? .found : .shadowed(other)
            }
        }
        return .notOnPath
    }
}

/// Why the link could not be made.
enum CommandLinkError: LocalizedError, Equatable {
    /// Something the app did not create is at the link's path.
    case taken(String)

    /// The sentence shown to the person.
    var errorDescription: String? {
        switch self {
        case let .taken(path): "\(path) already exists and isn't from this app. It was left as it is."
        }
    }
}
