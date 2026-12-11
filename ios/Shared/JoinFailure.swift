/// Plain words for system errors that stop a join or a Connect (#804).
///
/// The VPN and network frameworks report failures as an error domain and a
/// number, such as `NEVPNErrorDomain Code=5 "IPC failed"`. People should never
/// read that. This file turns the ones a join can meet into a sentence that
/// says what happened and what to do next. It names the domains by their
/// string values, so it builds and tests without the NetworkExtension
/// framework.

import Foundation

/// The words shown when the system stops a join or a Connect.
enum JoinFailure {
    /// The error domain of the system VPN settings (`NEVPNErrorDomain`).
    static let vpnDomain = "NEVPNErrorDomain"

    /// Says what went wrong in `error`, or nil when it is not a system VPN or
    /// network error and the caller's own words apply.
    ///
    /// `simulator` is true in a Simulator build. Those builds are never signed
    /// with the VPN entitlement, so the system cannot save a VPN setup there.
    static func words(for error: Error, simulator: Bool) -> String? {
        let failure = error as NSError
        switch failure.domain {
        case vpnDomain: return vpn(code: failure.code, simulator: simulator)
        case NSURLErrorDomain: return network(code: failure.code)
        default: return nil
        }
    }

    /// Words for each `NEVPNError` code. The numbers are Apple's and stable:
    /// 1 invalid, 2 disabled, 3 connection failed, 4 stale, 5 read/write
    /// failed, 6 unknown.
    static func vpn(code: Int, simulator: Bool) -> String {
        switch code {
        case 1:
            return "The VPN setup on this iPhone is incomplete. Remove Infraternal in Settings → VPN, then join again."
        case 2:
            return "The Infraternal VPN is turned off. Turn it on in Settings → VPN, then try again."
        case 3:
            return "This iPhone couldn’t connect to your mesh. Check its network, then try again."
        case 4:
            return "This iPhone’s VPN settings changed while Infraternal was saving them. Try again."
        case 5 where simulator:
            // The Simulator answers "IPC failed": it has no VPN entitlement to save with.
            return "This build can’t create a VPN setup (unsigned build). Join from a signed build on an iPhone."
        case 5:
            // On an iPhone this is most often the person tapping Don't Allow.
            return "The VPN setup wasn’t saved. Join again and tap Allow when iPhone asks to add a VPN configuration."
        case 6:
            return "iPhone doesn’t recognise the Infraternal VPN setup. Remove it in Settings → VPN, then join again."
        default:
            return "Infraternal couldn’t start. Try again; if it keeps failing, restart this iPhone."
        }
    }

    /// Words for the network errors a join request can meet, or nil to keep the
    /// caller's words.
    static func network(code: Int) -> String? {
        switch code {
        case NSURLErrorNotConnectedToInternet, NSURLErrorNetworkConnectionLost, NSURLErrorDataNotAllowed:
            return "This iPhone is offline. Connect to a network, then try again."
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
            return "Couldn’t find that server. Check the server address, then try again."
        case NSURLErrorCannotConnectToHost, NSURLErrorTimedOut:
            return "Couldn’t reach the server. Check the address and that the server is running, then try again."
        case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted,
             NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateNotYetValid,
             NSURLErrorServerCertificateHasUnknownRoot, NSURLErrorClientCertificateRejected:
            return "The server’s HTTPS certificate isn’t trusted by this iPhone. Check the server address."
        case NSURLErrorCancelled:
            return "The join was cancelled. Join again when you’re ready."
        default:
            return nil
        }
    }
}
