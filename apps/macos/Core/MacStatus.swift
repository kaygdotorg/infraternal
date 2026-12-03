/// What `infraternal __app status` reports, and the honest words for it (#580).

import Foundation

/// This Mac's install, agent and mesh, as the bundled command reads them.
struct MacStatus: Decodable, Equatable {
    /// The launchd job of a user-mode install.
    struct Agent: Decodable, Equatable {
        /// launchd has the job loaded.
        let loaded: Bool
        /// The job has a running process.
        let running: Bool
    }

    /// The running agent's mesh facts.
    struct Mesh: Decodable, Equatable {
        /// `On`, `Waiting`, `Off` or `Stopping`.
        let state: String?
        /// This Mac's mesh address.
        let address: String?
        /// Whether the link to the server is up.
        let signedIn: Bool
        /// Peers in the installed configuration.
        let peers: Int
        /// Peers with a recent handshake.
        let answering: Int
        /// Peers reached through a relay.
        let relayed: Int
        /// How long the first peer took to answer; absent until the agent measured it.
        let recovery: Recovery?
    }

    /// The agent's own recovery measurements.
    struct Recovery: Decodable, Equatable {
        /// One measurement.
        struct Measured: Decodable, Equatable {
            /// Milliseconds to the first answering peer; `nil` while none has answered.
            let firstPeerMs: Int?
            /// Milliseconds since the last network change before that answer.
            let afterChangeMs: Int?
        }

        /// The start of the agent.
        let start: Measured?
        /// The latest wake from sleep.
        let wake: Measured?

        /// The row a person reads: the latest wake, else the start.
        var row: (label: String, value: String)? {
            guard let (label, measured) = wake.map({ ("Last wake", $0) }) ?? start.map({ ("Last start", $0) })
            else { return nil }
            guard let first = measured.firstPeerMs else { return (label, "No peer has answered yet") }
            let after = measured.afterChangeMs.flatMap { $0 < first ? $0 : nil }
            let network = after.map { " (\($0) ms after the network)" } ?? ""
            return (label, "First peer in \(first) ms\(network)")
        }
    }

    /// The bundled command's version.
    let version: String
    /// `none`, `user`, `system`, `removing`, `unfinished` or `unreadable`.
    let install: String
    /// The root mesh helper: `none`, `current`, `stale`, `other_account` or `unreadable`.
    let helper: String
    /// The joined server's origin.
    let server: String?
    /// The server's identifier for this Mac.
    let host: String?
    /// The user-mode launchd job.
    let agent: Agent?
    /// Whether the installed files are the build inside this app.
    let current: Bool?
    /// `none`, `update` (this app replaces them) or `newer_installed`.
    let pending: String?
    /// Whether the capture app for app windows is installed.
    let appWindows: Bool?
    /// Where the installed command lives.
    let command: String?
    /// Mesh facts from the running agent.
    let mesh: Mesh?

    /// Whether this status represents an enrolled Mac whose Console sign-ins must bind to `host` (D427).
    static func isEnrolled(_ status: MacStatus?) -> Bool {
        status.map { $0.install != "none" } ?? false
    }

    /// Relink an active Console session only when a new non-empty `hostId` differs from the
    /// session's linked host; a `nil` status or agent restart keeps the sign-in (J1722 P2-A).
    static func shouldRelinkConsole(enrolled: Bool, activeHostId: String?, currentHostId: String?) -> Bool {
        guard enrolled, let next = currentHostId, !next.isEmpty else { return false }
        return activeHostId != next
    }
    /// The Local Network answer: `allowed`, `denied`, `none` or `unknown`.
    let localNetwork: String?
    /// A local fact that explains an unreadable state.
    let detail: String?

    /// Whether this account has a complete user-mode install the app manages.
    var isJoined: Bool { install == "user" }
}

/// How serious a standing is, for its colour and icon.
enum Tone: Equatable {
    /// Working.
    case good
    /// Working on it, or nothing to report yet.
    case waiting
    /// A person has to act.
    case attention
    /// Nothing installed.
    case idle
}

/// The state in a few words, and what it means.
struct Standing: Equatable {
    /// The state in a few words.
    let headline: String
    /// What the state means or what to do.
    let explanation: String
    /// How serious it is.
    let tone: Tone

    /// Judges a status. Only a recent peer handshake counts as connected: a server
    /// link alone moves no mesh packet. The iPhone app words it the same way.
    init(_ status: MacStatus) {
        switch status.install {
        case "none":
            self.init("Not set up", "This Mac hasn't joined a server.", .idle)
        case "system":
            self.init(
                "Managed from the command line",
                "This Mac runs infraternal as a system service. Use the infraternal command to manage it.",
                .idle
            )
        case "removing":
            self.init("Uninstall unfinished", "Choose Uninstall again to finish removing infraternal.", .attention)
        case "unfinished":
            self.init(
                "Setup unfinished",
                "Files from an unfinished setup are in ~/Library/Application Support/infraternal.",
                .attention
            )
        case "user":
            self.init(user: status)
        default:
            self.init(
                "Couldn't read this Mac's setup",
                status.detail ?? "Check the permissions of ~/Library/Application Support/infraternal.",
                .attention
            )
        }
    }

    /// The standing of a complete user-mode install.
    private init(user status: MacStatus) {
        guard status.agent?.running == true else {
            self.init("Not running", "The infraternal agent isn't running. Repair starts it.", .attention)
            return
        }
        guard let mesh = status.mesh else {
            self.init("Starting", "Waiting for the infraternal agent to answer.", .waiting)
            return
        }
        let now = Standing(mesh: mesh)
        switch status.pending {
        case "update":
            self.init(
                "Update pending",
                "The installed infraternal differs from this app. Choose Repair to update this Mac. "
                    + "Mesh now: \(now.headline).",
                .attention
            )
        case "newer_installed":
            self.init(
                "This app is older",
                "The infraternal on this Mac is newer than this app. Download the newest app. "
                    + "Repair keeps the newer install. Mesh now: \(now.headline).",
                .attention
            )
        default:
            self = now
        }
    }

    /// The standing of a running agent's mesh.
    private init(mesh: MacStatus.Mesh) {
        if mesh.state == "Off" {
            self.init("Mesh is off", "The mesh was turned off on this Mac.", .attention)
        } else if !mesh.signedIn {
            self.init(
                "Connecting to the server",
                "This Mac reaches the server again as soon as the network allows.",
                .waiting
            )
        } else if mesh.answering == 0 {
            self.init(
                "Signed in · no peer path yet",
                "The server accepted this Mac. No other machine has answered yet.",
                .waiting
            )
        } else {
            let relayed = mesh.relayed == 0 ? "" : " \(mesh.relayed) through a relay."
            self.init(
                "Connected · \(mesh.answering) of \(mesh.peers) peers",
                "Mesh packets reach these peers." + relayed,
                .good
            )
        }
    }

    /// A standing from its parts.
    private init(_ headline: String, _ explanation: String, _ tone: Tone) {
        self.headline = headline
        self.explanation = explanation
        self.tone = tone
    }
}
