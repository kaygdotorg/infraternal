/// Role: the companion's check of who is on the other end of its command socket (#615).
///
/// This app holds the person's Screen Recording and Accessibility grants, so whoever can send it
/// commands can watch the screen and type into it. In socket mode (`--socket PATH`) it therefore
/// talks only to the desktop helper that launched it, checked before any packet is read:
///
/// - the peer is named by its **audit token** (`LOCAL_PEERTOKEN`), the kernel's record of the
///   process that made the connection, never by a path or a pid file;
/// - its pid must be the `--peer-pid` the helper passed (the helper's own pid), so a second
///   process, even another copy of the helper, is refused;
/// - its running code must satisfy `identifier "infraternal-desktop-helper"` signed by **this
///   app's own signer**: the Team ID for a Developer ID release, or the leaf certificate's SHA-1
///   for a development signature. The form matches the infraternal agent's own check of the
///   helper (`infraternal-shim` `code_identity`).
///
/// An app with no signing certificate (ad hoc or unsigned) has no signer to compare with and
/// refuses socket mode altogether. Standard input mode needs no check: its pipe comes from the
/// process that started it.
import CryptoKit
import Darwin
import Foundation
import Security

/// The helper's fixed code-signing identifier.
private let helperIdentifier = "infraternal-desktop-helper"

/// `<sys/un.h>` `SOL_LOCAL`: the socket option level for local (Unix domain) sockets.
private let solLocal: Int32 = 0
/// `<sys/un.h>` `LOCAL_PEERTOKEN`: the option that reads the peer's audit token.
private let localPeerToken: Int32 = 6

/// Returns the pid named by the single `--peer-pid N` argument. Throws `HelperFailure.invalid`
/// when it is missing, repeated or not a usable pid.
func expectedPeerPID() throws -> pid_t {
    let arguments = CommandLine.arguments
    let matches = arguments.indices.filter { arguments[$0] == "--peer-pid" }
    guard matches.count == 1, let index = matches.first, arguments.count > index + 1,
          let pid = pid_t(arguments[index + 1]), pid > 1 else { throw HelperFailure.invalid }
    return pid
}

/// Checks the process connected on `descriptor` as described above. Throws
/// `HelperFailure.permission("peer")` when it is not the launching helper and
/// `HelperFailure.invalid` when the check cannot be made.
func verifyCommandPeer(_ descriptor: Int32, expectedPID: pid_t) throws {
    var token = audit_token_t()
    var length = socklen_t(MemoryLayout<audit_token_t>.size)
    guard getsockopt(descriptor, solLocal, localPeerToken, &token, &length) == 0,
          Int(length) == MemoryLayout<audit_token_t>.size else { throw HelperFailure.invalid }
    // `audit_token_to_pid`: the pid is the token's sixth word.
    guard pid_t(bitPattern: token.val.5) == expectedPID else {
        throw HelperFailure.permission("peer")
    }
    let tokenData = withUnsafeBytes(of: &token) { Data($0) }
    var guest: SecCode?
    let attributes = [kSecGuestAttributeAudit: tokenData] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
          let guest else { throw HelperFailure.permission("peer") }
    let text = "identifier \"\(helperIdentifier)\" and \(try ownSignerClause())"
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
          let requirement else { throw HelperFailure.invalid }
    guard SecCodeCheckValidity(guest, [], requirement) == errSecSuccess else {
        throw HelperFailure.permission("peer")
    }
}

/// The code requirement clause naming this app's signer. Throws `HelperFailure.permission("peer")`
/// when this app has no signing certificate.
private func ownSignerClause() throws -> String {
    var own: SecCode?
    var staticCode: SecStaticCode?
    var information: CFDictionary?
    guard SecCodeCopySelf([], &own) == errSecSuccess, let own,
          SecCodeCopyStaticCode(own, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
          let details = information as? [String: Any] else { throw HelperFailure.invalid }
    if let team = details[kSecCodeInfoTeamIdentifier as String] as? String {
        // A Team ID is ten upper-case letters and digits; anything else would change the requirement.
        guard team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) else {
            throw HelperFailure.invalid
        }
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
    }
    guard let certificates = details[kSecCodeInfoCertificates as String] as? [SecCertificate],
          let leaf = certificates.first else { throw HelperFailure.permission("peer") }
    let digest = Insecure.SHA1.hash(data: SecCertificateCopyData(leaf) as Data)
    return "certificate leaf = H\"" + digest.map { String(format: "%02X", $0) }.joined() + "\""
}
