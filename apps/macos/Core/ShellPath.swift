/// What a new terminal window would have, asked of the login shell (#580).

import Foundation

/// Asks the person's login shell for its PATH and where its startup files live.
///
/// The probe starts the shell itself and is the only one that reaps it. So the
/// process identifier it stops at the time limit is still that shell's, never a
/// later process that reused the number. It stops waiting as soon as the answer
/// arrived, even if a startup file left a child holding the output open.
enum ShellPath {
    /// Marks the answer among whatever the startup files print.
    private static let marker = "__path__"
    /// The most output read from a shell.
    private static let longest = 256 * 1024

    /// Whether the app can ask this shell and edit its startup file: zsh, bash
    /// or fish.
    static func knows(_ shell: String) -> Bool {
        ["zsh", "bash", "fish"].contains(URL(fileURLWithPath: shell).lastPathComponent)
    }

    /// Asks `shell`, the person's own login shell. `nil` when the app doesn't know
    /// it, or it does not answer within `limit`.
    static func read(shell: String, limit: Duration = .seconds(5)) async -> ShellFacts? {
        guard knows(shell) else { return nil }
        let seconds = Double(limit.components.seconds) + Double(limit.components.attoseconds) / 1e18
        let question = question(for: shell)
        return await Task.detached {
            ask(shell, ["-lic", question], within: seconds).map(facts)
        }.value
    }

    /// The command `shell` runs to print its answer line: PATH, ZDOTDIR and
    /// XDG_CONFIG_HOME, separated by the unit separator, which no path holds.
    static func question(for shell: String) -> String {
        let print = "printf '\\n\(marker)%s\\037%s\\037%s\\n'"
        let folders = "\"$ZDOTDIR\" \"$XDG_CONFIG_HOME\""
        guard URL(fileURLWithPath: shell).lastPathComponent == "fish" else {
            return "\(print) \"$PATH\" \(folders)"
        }
        // fish holds PATH as a list. In quotes it is joined with colons only while
        // the variable is marked as a path, so join it ourselves. The variable
        // keeps an empty PATH from shifting the other values.
        return "set -l entries (string join : -- $PATH); \(print) \"$entries\" \(folders)"
    }

    /// Splits the answer line into the three values.
    private static func facts(_ answer: String) -> ShellFacts {
        let parts = answer.split(separator: "\u{1f}", omittingEmptySubsequences: false).map(String.init)
        let part = { (index: Int) in parts.indices.contains(index) && !parts[index].isEmpty ? parts[index] : nil }
        return ShellFacts(path: parts.first ?? "", zdotdir: part(1), xdgConfigHome: part(2))
    }

    /// Runs the shell once and returns the marked line, if it arrives in time.
    private static func ask(_ shell: String, _ arguments: [String], within seconds: Double) -> String? {
        var ends: [Int32] = [-1, -1]
        guard pipe(&ends) == 0 else { return nil }
        defer { close(ends[0]) }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, ends[1], 1)
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        // The shell gets only the three streams above, nothing else the app holds.
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))

        let words = ([shell] + arguments).map { strdup($0) }
        defer { words.forEach { free($0) } }
        let environment = ProcessInfo.processInfo.environment.map { strdup("\($0.key)=\($0.value)") }
        defer { environment.forEach { free($0) } }
        var child: pid_t = 0
        let spawned = posix_spawn(&child, shell, &actions, &attributes, words + [nil], environment + [nil])
        close(ends[1])
        guard spawned == 0 else { return nil }

        let answer = firstAnswer(from: ends[0], until: Date().addingTimeInterval(seconds))
        stopAndReap(child)
        return answer
    }

    /// Reads until the marked line is complete, the output ends or `deadline`.
    private static func firstAnswer(from descriptor: Int32, until deadline: Date) -> String? {
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while output.count < longest {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { return nil }
            var wanted = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&wanted, 1, Int32(min(left * 1000, 60_000).rounded(.up)))
            if ready < 0 && errno == EINTR { continue }
            guard ready > 0 else { return nil }
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { return nil }
            output.append(buffer, count: count)
            // Only a line that ended counts: a partial PATH is not an answer.
            let lines = String(decoding: output, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
            if let line = lines.dropLast().last(where: { $0.hasPrefix(marker) }) {
                return String(line.dropFirst(marker.count))
            }
        }
        return nil
    }

    /// Gives the shell a moment to leave, stops it if it has not, then reaps it.
    private static func stopAndReap(_ child: pid_t) {
        var status: Int32 = 0
        for _ in 0..<50 {
            if waitpid(child, &status, WNOHANG) != 0 { return }
            usleep(10_000)
        }
        // Still unreaped, so the number is still this shell's.
        kill(child, SIGKILL)
        while waitpid(child, &status, 0) < 0 && errno == EINTR {}
    }
}
