/// The Security framework side of reading another app's identity from its code
/// signature (#888, D491). `Core/CodeIdentity.swift` makes every decision; this
/// file only asks macOS and reports what it said.
///
/// Every check is dynamic: it validates the running code, not a file on disk, so
/// replacing the app's files after launch does not change the answer. The
/// claimed bundle id in `Info.plist` is never read.

import Foundation
import Security

/// The real code-signing calls behind `CodeIdentityResolver`.
struct MacCodeSigning: CodeSigningService {
    /// The running code macOS hands back for a target.
    typealias Code = SecCode

    /// Code signed by Apple itself: the system's own apps.
    static let appleRequirement = "anchor apple"
    /// A Developer ID application or a Mac App Store app, on Apple's anchor.
    ///
    /// `1.2.840.113635.100.6.1.9` marks a Mac App Store leaf certificate.
    /// `1.2.840.113635.100.6.2.6` marks the Developer ID intermediate and
    /// `1.2.840.113635.100.6.1.13` a Developer ID application leaf. Each marker is
    /// tested with an explicit `exists`, as `scripts/release/install.sh` writes its
    /// own requirement. Development and enterprise certificates meet neither
    /// branch, so they fail closed.
    static let developerIDOrAppStoreRequirement = """
    anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or \
    (certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
    certificate leaf[field.1.2.840.113635.100.6.1.13] exists))
    """

    /// Compiles a requirement's text, or `nil` when macOS refuses it.
    static func compile(_ text: String) -> SecRequirement? {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement) == errSecSuccess
        else { return nil }
        return requirement
    }

    /// The two requirements, compiled once. An anchor whose text fails to compile
    /// is missing here, which makes its check fail rather than pass at run time;
    /// the tests check `compiledAnchors` so that never ships unnoticed.
    private static let compiled: [SigningAnchor: SecRequirement] = {
        var out: [SigningAnchor: SecRequirement] = [:]
        for (anchor, text) in [(SigningAnchor.apple, MacCodeSigning.appleRequirement),
                               (.developerIDOrAppStore, MacCodeSigning.developerIDOrAppStoreRequirement)] {
            if let requirement = compile(text) { out[anchor] = requirement }
        }
        return out
    }()

    /// The anchors whose requirement compiled. Both, or a check fails closed.
    static var compiledAnchors: Set<SigningAnchor> { Set(compiled.keys) }

    /// Asks the kernel for the running code, by audit token or by PID.
    /// A malformed target is refused here as well as in the resolver, so no
    /// other caller can hand the kernel a short token or a PID of 0 or below.
    func guest(for target: CodeTarget) -> SecCode? {
        guard target.isWellFormed else { return nil }
        let attributes: [CFString: Any]
        switch target {
        case let .auditToken(token): attributes = [kSecGuestAttributeAudit: token as CFData]
        case let .pid(pid): attributes = [kSecGuestAttributePid: NSNumber(value: pid)]
        }
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &code)
        return status == errSecSuccess ? code : nil
    }

    /// Validates the running code's signature, against the anchor when given.
    func check(_ code: SecCode, anchor: SigningAnchor?) -> SignatureCheck {
        var requirement: SecRequirement?
        if let anchor {
            guard let compiled = Self.compiled[anchor] else { return .requirementNotMet }
            requirement = compiled
        }
        let status = SecCodeCheckValidity(code, SecCSFlags(), requirement)
        switch Int(status) {
        case Int(errSecSuccess): return .valid
        case Int(errSecCSUnsigned): return .unsigned
        case Int(errSecCSReqFailed): return .requirementNotMet
        default: return .invalid
        }
    }

    /// Reads the signing identifier, Team ID, flags, bundle shape and executable
    /// name from the signature, which `check` has already validated.
    func signingFacts(_ code: SecCode) -> SigningFacts? {
        guard let staticCode = staticCode(code),
              let info = information(staticCode, flags: SecCSFlags(rawValue: kSecCSSigningInformation)) else {
            return nil
        }
        var path: CFURL?
        var isDirectory: ObjCBool = false
        let isBundle = SecCodeCopyPath(staticCode, SecCSFlags(), &path) == errSecSuccess
            && path.map { FileManager.default.fileExists(atPath: ($0 as URL).path, isDirectory: &isDirectory) } == true
            && isDirectory.boolValue
        let executable = info[kSecCodeInfoMainExecutable as String] as? URL
        return SigningFacts(
            signingID: info[kSecCodeInfoIdentifier as String] as? String,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            isAdHoc: Self.flags(info).contains(.adhoc),
            isBundle: isBundle,
            executableName: executable?.lastPathComponent
        )
    }

    /// The static code behind running code, as the signing-information calls take.
    private func staticCode(_ code: SecCode) -> SecStaticCode? {
        var staticCode: SecStaticCode?
        return SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess ? staticCode : nil
    }

    /// The signing-information dictionary of the code on disk behind running code.
    private func information(_ staticCode: SecStaticCode, flags: SecCSFlags) -> [String: Any]? {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess,
              let info = info as? [String: Any] else { return nil }
        return info
    }

    /// The code directory flags in a signing-information dictionary.
    private static func flags(_ info: [String: Any]) -> SecCodeSignatureFlags {
        let raw = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        return SecCodeSignatureFlags(rawValue: raw)
    }
}

/// The resolver the app uses on this device.
extension CodeIdentityResolver where Service == MacCodeSigning {
    /// A resolver backed by the real Security framework.
    static var system: CodeIdentityResolver<MacCodeSigning> { .init(service: MacCodeSigning()) }
}
