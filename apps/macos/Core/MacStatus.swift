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
    /// Whether the installed command is the build inside this app.
    let current: Bool?
    /// Where the installed command lives.
    let command: String?
    /// Mesh facts from the running agent.
    let mesh: Mesh?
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
