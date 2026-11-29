/// What the extension says about its server link and its mesh, and the honest
/// words for it (#580).

import Foundation

/// One peer as the mesh engine sees it.
struct PeerLine: Codable, Equatable {
    /// The peer's mesh address.
    let address: String
    /// Where packets are sent; nil while this phone waits to hear from the peer.
    let endpoint: String?
    /// Seconds since the last handshake; nil before the first one.
    let handshakeAgeSeconds: UInt64?
    /// Bytes received from the peer.
    let receivedBytes: UInt64
    /// Bytes sent to the peer.
    let sentBytes: UInt64

    /// A handshake this recent means packets get through now. The protocol renews
    /// a working session's handshake within about two minutes and gives up on one
    /// after three.
    static let freshHandshakeSeconds: UInt64 = 180

    /// Whether this peer answered recently.
    var answers: Bool {
        handshakeAgeSeconds.map { $0 <= Self.freshHandshakeSeconds } ?? false
    }

    /// The path in words, for the person looking for a missing one.
    var summary: String {
        let heard = handshakeAgeSeconds.map { "handshake \($0) s ago" } ?? "no handshake yet"
        return "\(endpoint ?? "no address yet") · \(heard) · sent \(sentBytes) B, received \(receivedBytes) B"
    }
}

/// The extension's answer to a "report" message.
struct MeshReport: Codable, Equatable {
    /// What the extension answers when asked to join while it keeps a join.
    static let alreadyJoined = "already-joined"

    /// Whether the extension holds a join the server accepted.
    let keepsJoin: Bool
    /// Whether the server link is up and signed in.
    let signedIn: Bool
    /// The peers, or nil while the engine is busy and cannot say.
    let peers: [PeerLine]?

    /// The state in a few words. Only a recent handshake counts as connected: a
    /// server link alone moves no mesh packet.
    var headline: String {
        guard signedIn else { return "Connecting to the server" }
        let answering = peers?.filter(\.answers).count ?? 0
        guard answering > 0 else { return "Signed in · no peer path yet" }
        return "Connected · \(answering) of \(peers?.count ?? answering) peers"
    }

    /// What the headline means.
    var explanation: String {
        if !signedIn { return "The VPN is on. It reaches the server again as soon as the network allows." }
        if (peers?.contains(where: \.answers)) ?? false { return "Mesh packets reach these peers." }
        return "The server accepted this device. No other device has answered yet."
    }
}
