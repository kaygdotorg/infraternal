/// Reads this process's own system log entries for "Share diagnostics" (#726).
///
/// iOS lets a process read only the entries it wrote itself, and only while the system
/// still holds them, so the app and the VPN extension each read their own and the app
/// puts both in the zip. The diagnostic journal (`Diagnostics.swift`) covers what the
/// system log forgets across restarts.
///
/// Only infraternal's own subsystems and the system's VPN and network subsystems are
/// read, and every line is redacted. Messages logged without `privacy: .public` stay
/// `<private>`, as the system stores them.

import Foundation
import OSLog

/// The newest entries of this process's system log as text, one per line.
enum LogExport {
    /// The subsystems worth reading: infraternal's own, and the system's VPN and
    /// connection logging for this process.
    private static let subsystems = [
        "org.kayg.infraternal.ios", "org.infraternal", "InfraternalTunnel",
        "com.apple.networkextension", "com.apple.network",
    ]

    /// Entries from the last `window`, at most `limit` of them (the newest), redacted.
    /// Says why when the store cannot be read rather than throwing: a diagnostics zip
    /// with a reason is still useful.
    static func recent(window: TimeInterval = 24 * 60 * 60, limit: Int = 4000) -> String {
        do {
            let store = try OSLogStore(scope: .currentProcessIdentifier)
            let since = store.position(date: Date().addingTimeInterval(-window))
            let matching = NSPredicate(format: "subsystem IN %@", subsystems)
            let stamp = ISO8601DateFormatter()
            stamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            // Kept as a ring so a busy day costs `limit` lines of memory, not all of them.
            var lines: [String] = []
            lines.reserveCapacity(limit)
            var next = 0
            for case let entry as OSLogEntryLog in try store.getEntries(at: since, matching: matching) {
                let line = "\(stamp.string(from: entry.date)) \(entry.subsystem)/\(entry.category) "
                    + "\(level(entry.level)) \(entry.composedMessage)"
                if lines.count < limit {
                    lines.append(line)
                } else {
                    lines[next] = line
                    next = (next + 1) % limit
                }
            }
            let ordered = Array(lines[next...] + lines[..<next])
            return Redaction.scrub(ordered.joined(separator: "\n")) + "\n"
        } catch {
            return "The system log could not be read: \(error.localizedDescription)\n"
        }
    }

    /// A short name for an entry's level.
    private static func level(_ level: OSLogEntryLog.Level) -> String {
        switch level {
        case .debug: "debug"
        case .info: "info"
        case .notice: "notice"
        case .error: "error"
        case .fault: "fault"
        default: "other"
        }
    }
}
