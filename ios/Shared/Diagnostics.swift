/// The iPhone's diagnostics record (#726): a small journal of what the app and the VPN
/// did and how long each step took, and the redaction every exported line goes through.
///
/// Why a journal of its own: the system log keeps a process's entries only while the
/// system wants to, and the app can read only its own process's entries. Asking someone
/// to stop and rejoin wipes the very run that went wrong. So each process (the app and
/// the VPN extension) appends short lines to a file in its own container, which outlives
/// restarts, and "Share diagnostics" collects both.
///
/// Every line is redacted when it is written and again when it is exported, so a key,
/// token, invitation or certificate never reaches the file or the zip. The rules are
/// deliberately broad: an over-redacted line costs a little detail, a leaked token costs
/// the account. `scripts/ios/test-tunnel` checks them.
///
/// Foundation only, so the Mac test runner compiles it with no system frameworks.

import Foundation

/// Removes secrets from diagnostic text.
enum Redaction {
    /// What replaces anything removed.
    static let mark = "[redacted]"

    /// Field names whose values are always removed, matched anywhere in the name and in
    /// any case: `keyHandle`, `"invitation":`, `Authorization:`, `session_token=`.
    private static let secretWords =
        "token|secret|password|passphrase|passkey|invitation|invite|cookie|authorization|csr|private|signature|nonce|credential|key|seed|cert|leaf|chain|psk"

    /// The rules, in order. Each is a pattern and its replacement template.
    private static let rules: [(NSRegularExpression, String)] = {
        func rule(_ pattern: String, _ template: String) -> (NSRegularExpression, String) {
            // The patterns are constants; a failure here is a programming mistake the
            // first test run catches.
            (try! NSRegularExpression(pattern: pattern, options: [.dotMatchesLineSeparators]), template)
        }
        return [
            // PEM blocks: certificates and keys, whole.
            rule("-----BEGIN [A-Z0-9 ]+-----.*?(-----END [A-Z0-9 ]+-----|$)", mark),
            // Bearer and Basic credentials.
            rule("(?i)\\b(bearer|basic)\\s+[^\\s\"',;]+", "$1 " + mark),
            // A URL's query and fragment carry capabilities (approval and invitation links).
            rule("(?i)\\b((?:https?|wss?)://[^\\s\"'?#<>]*)[?#][^\\s\"'<>]*", "$1?" + mark),
            // "secretish": "value" and secretish=value, in JSON, headers and log text.
            rule("(?i)(\"?[A-Za-z0-9_.\\-]*(?:" + secretWords + ")[A-Za-z0-9_.\\-]*\"?\\s*[:=]\\s*)(\"(?:[^\"\\\\]|\\\\.)*\"|[^\\s,;&}\\])]+)",
                 "$1" + mark),
        ]
    }()

    /// Long opaque runs: base64, base64url and hex of 24 characters or more. Keys, tokens
    /// and fingerprints all look like this. `keeps(_:)` spares UUIDs and joined words.
    private static let opaque = try! NSRegularExpression(pattern: "[A-Za-z0-9+/_\\-]{24,}={0,2}")

    /// A UUID, which names a host or a session and is not a secret.
    private static let uuid = try! NSRegularExpression(
        pattern: "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")

    /// `text` with every secret removed.
    static func scrub(_ text: String) -> String {
        var result = text
        for (expression, template) in rules {
            let range = NSRange(result.startIndex..., in: result)
            result = expression.stringByReplacingMatches(in: result, range: range, withTemplate: template)
        }
        return replaceOpaqueRuns(in: result)
    }

    /// Replaces each long opaque run unless it is exactly a UUID or a path of words such
    /// as `infraternal-device-relay`, which has letters only between its hyphens.
    private static func replaceOpaqueRuns(in text: String) -> String {
        let source = text as NSString
        var output = ""
        var cursor = 0
        for match in opaque.matches(in: text, range: NSRange(location: 0, length: source.length)) {
            output += source.substring(with: NSRange(location: cursor, length: match.range.location - cursor))
            let run = source.substring(with: match.range)
            output += keeps(run) ? run : mark
            cursor = match.range.location + match.range.length
        }
        output += source.substring(from: cursor)
        return output
    }

    /// Whether an opaque-looking run is harmless: a UUID, or lowercase words joined by
    /// hyphens or underscores (names, never random).
    private static func keeps(_ run: String) -> Bool {
        if uuid.firstMatch(in: run, range: NSRange(run.startIndex..., in: run)) != nil { return true }
        let words = run.split(whereSeparator: { $0 == "-" || $0 == "_" || $0 == "." || $0 == "/" })
        return words.count > 1 && words.allSatisfy { word in
            word.count <= 16 && word.allSatisfy { $0.isLowercase || $0.isNumber } && word.contains(where: \.isLetter)
        }
    }
}

/// A file of timestamped diagnostic lines that keeps only its newest part.
///
/// Each process owns one. Writes are serialised by a lock, append to the file and never
/// throw: diagnostics must never take the app or the VPN down. When the file passes
/// `limit` bytes it is cut to its newest half, at a line boundary.
final class DiagnosticJournal: @unchecked Sendable {
    /// Where the lines go.
    let file: URL
    /// The size at which the oldest half is dropped.
    private let limit: Int
    /// Also hands each written line on, for the system log.
    private let echo: ((String) -> Void)?
    /// Serialises writers.
    private let lock = NSLock()
    /// Formats the timestamps in UTC with milliseconds, so lines from both processes sort.
    private let stamp: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    /// A journal at `file`, created on the first line. `echo` receives each redacted line.
    init(file: URL, limit: Int = 512 * 1024, echo: ((String) -> Void)? = nil) {
        self.file = file
        self.limit = limit
        self.echo = echo
    }

    /// Appends one redacted line: the time, then `message`.
    func note(_ message: String) {
        let clean = Redaction.scrub(message).replacingOccurrences(of: "\n", with: " ")
        echo?(clean)
        lock.withLock {
            let line = Data("\(stamp.string(from: Date())) \(clean)\n".utf8)
            let manager = FileManager.default
            if !manager.fileExists(atPath: file.path) {
                try? manager.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
                manager.createFile(atPath: file.path, contents: nil)
            }
            guard let handle = try? FileHandle(forWritingTo: file) else { return }
            defer { try? handle.close() }
            guard let end = try? handle.seekToEnd() else { return }
            try? handle.write(contentsOf: line)
            if Int(end) + line.count > limit { trim() }
        }
    }

    /// Starts timing one step. End it with `Phase.end(_:)`.
    func begin(_ name: String, _ detail: String = "") -> Phase {
        note("begin \(name)" + (detail.isEmpty ? "" : " \(detail)"))
        return Phase(name: name, journal: self)
    }

    /// The whole journal, redacted again on the way out.
    func contents() -> String {
        lock.withLock {
            guard let data = try? Data(contentsOf: file) else { return "" }
            return Redaction.scrub(String(decoding: data, as: UTF8.self))
        }
    }

    /// Keeps the newest half of the file, from its first whole line. The caller holds the lock.
    private func trim() {
        guard let data = try? Data(contentsOf: file) else { return }
        let half = data.suffix(limit / 2)
        let start = half.firstIndex(of: UInt8(ascii: "\n")).map { half.index(after: $0) } ?? half.startIndex
        try? Data(half[start...]).write(to: file, options: .atomic)
    }
}

/// One timed step in a journal: logs its start when made and its end, with the time it
/// took and how it ended, once.
final class Phase: @unchecked Sendable {
    /// The step's name, such as `join.server`.
    let name: String
    /// Where the lines go.
    private let journal: DiagnosticJournal
    /// When the step began.
    private let started = ContinuousClock.now
    /// Guards `ended`.
    private let lock = NSLock()
    /// Set by the first `end`.
    private var ended = false

    /// A step that began now. Use `DiagnosticJournal.begin`.
    fileprivate init(name: String, journal: DiagnosticJournal) {
        self.name = name
        self.journal = journal
    }

    /// How long the step has run, in whole milliseconds.
    var elapsedMilliseconds: Int64 {
        let elapsed = ContinuousClock.now - started
        return elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000
    }

    /// Logs the end once: `outcome` is "ok" or the reason it stopped.
    func end(_ outcome: String = "ok") {
        let first = lock.withLock {
            defer { ended = true }
            return !ended
        }
        guard first else { return }
        journal.note("end \(name) \(elapsedMilliseconds) ms \(outcome)")
    }

    /// Ends this step as "ok" and begins the next one.
    func next(_ name: String, _ detail: String = "") -> Phase {
        end()
        return journal.begin(name, detail)
    }
}

/// The files the VPN extension adds to a shared diagnostics zip, by file name. The app
/// asks for them with `command` and writes each one next to its own.
struct DiagnosticsBundle: Codable {
    /// The provider message that asks for the bundle.
    static let command = "diagnostics-bundle"
    /// File name to redacted text.
    var files: [String: String]
}
