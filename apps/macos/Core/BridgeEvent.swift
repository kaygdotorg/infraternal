/// The lines the bundled `infraternal __app` prints, one JSON event each (#580).

import Foundation

/// The server's approval for one join. The link is a live capability for a few
/// minutes: show it only to the person at this Mac and never log it.
struct MachineApproval: Equatable {
    /// The server's page that approves this Mac after a passkey.
    let link: URL
    /// The first characters of this Mac's key, which the page shows too.
    let machineKey: String
    /// How long the server keeps the approval.
    let expiresInSeconds: Int
}

/// One event from the bundled command.
enum BridgeEvent: Equatable {
    /// Progress through a join: `requesting` or `joining`.
    case step(String)
    /// The person must approve this Mac on the server's page.
    case approval(MachineApproval)
    /// Every check passed; the command waits for the administrator step.
    case helperNeeded
    /// The command finished; `result` says how. `check` also names the server's
    /// canonical origin.
    case done(result: String, server: String?)
    /// The command stopped; `code` is stable and `detail` names a local fact.
    case failed(code: String, detail: String?)
    /// This Mac's install, agent and mesh.
    case status(MacStatus)
    /// What the capture app may do.
    case permissions(Permissions)

    /// The wire shape shared by every event except `status`.
    private struct Line: Decodable {
        /// The event's kind.
        let event: String
        /// The `step` event's step.
        let step: String?
        /// The approval page.
        let link: String?
        /// The key the page shows.
        let machine_key: String?
        /// The approval's lifetime in seconds.
        let expires_in: Int?
        /// How a finished command ended.
        let result: String?
        /// The checked or joined origin.
        let server: String?
        /// Why the command stopped.
        let code: String?
        /// A local fact about the stop.
        let detail: String?
        /// Whether the capture app may read the screen.
        let screen_recording: Bool?
        /// Whether the capture app may post input.
        let accessibility: Bool?
    }

    /// Reads one output line. Lines that are not a known event are `nil`, so
    /// other output can never be taken for a result.
    init?(line: Data) {
        let decoder = JSONDecoder()
        guard let wire = try? decoder.decode(Line.self, from: line) else { return nil }
        switch wire.event {
        case "step":
            guard let step = wire.step else { return nil }
            self = .step(step)
        case "permissions":
            guard let screen = wire.screen_recording, let input = wire.accessibility else { return nil }
            self = .permissions(Permissions(screenRecording: screen, accessibility: input))
        case "helper_needed":
            self = .helperNeeded
        case "approval":
            // Only an HTTPS page may be opened for a passkey.
            guard let text = wire.link, let link = URL(string: text), link.scheme == "https",
                  link.host != nil, let key = wire.machine_key else { return nil }
            self = .approval(MachineApproval(link: link, machineKey: key, expiresInSeconds: wire.expires_in ?? 600))
        case "done":
            guard let result = wire.result else { return nil }
            self = .done(result: result, server: wire.server)
        case "failed":
            guard let code = wire.code else { return nil }
            self = .failed(code: code, detail: wire.detail)
        case "status":
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            guard let status = try? decoder.decode(MacStatus.self, from: line) else { return nil }
            self = .status(status)
        default:
            return nil
        }
    }
}

/// Splits a byte stream into complete lines, keeping the unfinished tail.
struct LineSplitter {
    /// The longest line kept; the bridge's lines are far shorter.
    static let longest = 64 * 1024
    /// Bytes after the last newline seen.
    private var pending = Data()
    /// Set while an overlong line is being thrown away.
    private var discarding = false

    /// Takes the next bytes and returns the lines they completed.
    mutating func add(_ bytes: Data) -> [Data] {
        var lines: [Data] = []
        for byte in bytes {
            if byte == 0x0a {
                if !discarding && !pending.isEmpty { lines.append(pending) }
                pending = Data()
                discarding = false
            } else if !discarding {
                pending.append(byte)
                if pending.count > Self.longest {
                    pending = Data()
                    discarding = true
                }
            }
        }
        return lines
    }
}
