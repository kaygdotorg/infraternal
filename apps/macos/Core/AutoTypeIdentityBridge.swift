/// Turns the code-signing identity the app resolves for a process into the one
/// the auto-type card uses (#888, plan slice S4, "Identity bridge").
///
/// `Core/CodeIdentity.swift` decides who a running program is from its dynamic
/// code signature, with eight reasons for having no identity. The card speaks a
/// smaller language, `AutoTypeAppIdentity`, with five reasons it can put into a
/// sentence. This file is the one place the two meet, so the rule the paper
/// cares about is checked here once:
///
/// - `apple` and `team` keep their ids exactly;
/// - **every** reason for no identity, and an identity with an empty id, maps
///   to `.none`: the card then verifies nothing, preselects nothing and trusts
///   no rule (fail closed).
///
/// The bundle id is never read: it is an unsigned string any program can claim.

import Foundation

/// The card's identity, made from the resolver's.
extension AutoTypeAppIdentity {
    /// The card's identity for a resolved `identity`. An id that came back empty
    /// counts as no identity, so a resolver that read nothing never looks checked.
    init(_ identity: CodeIdentity) {
        switch identity {
        case let .apple(signingID):
            self = signingID.isEmpty ? .none(.invalidSignature) : .apple(signingId: signingID)
        case let .team(teamID, signingID):
            self = teamID.isEmpty || signingID.isEmpty
                ? .none(.invalidSignature) : .team(teamId: teamID, signingId: signingID)
        case let .none(reason):
            self = .none(AutoTypeNoIdentityReason(reason))
        }
    }
}

/// The card's reason, made from the resolver's.
extension AutoTypeNoIdentityReason {
    /// The card's reason for a resolver's `reason`, chosen for the sentence the
    /// card shows. Ad hoc and development signatures (`adHoc`, `untrustedSigner`)
    /// both read "isn't signed by a developer"; a program that could not be found,
    /// failed its check or named no signer reads "signature doesn't check out".
    init(_ reason: NoIdentityReason) {
        switch reason {
        case .unsigned: self = .unsigned
        case .adHoc, .untrustedSigner: self = .adHocSigned
        case .noBundle: self = .noBundle
        case .interpreter: self = .interpreter
        case .notFound, .failedValidity, .missingSigningInfo: self = .invalidSignature
        }
    }
}

/// The card's identity resolver over the app's code-signing resolver. It looks
/// a process up by pid, the only handle the press has; the resolver refuses a
/// pid of 0 or below as not found.
///
/// A pid can in principle be reused between the press and this lookup. The
/// press reads the front window through accessibility, which gives a pid and no
/// audit token, so ``CodeTarget/preferred(auditToken:pid:)`` has nothing better
/// to use here. Plan slice S5, which reads the focus for the run, is where an
/// audit token would come from if the system offers one for the window's owner.
struct AutoTypeCodeIdentityResolver<Service: CodeSigningService>: AutoTypeIdentityResolving {
    /// The code-signing resolver, over the Security framework or a fake.
    let resolver: CodeIdentityResolver<Service>

    /// See ``AutoTypeIdentityResolving/identity(ofProcess:)``.
    func identity(ofProcess pid: Int32) -> AutoTypeAppIdentity {
        AutoTypeAppIdentity(resolver.identity(of: .pid(pid)))
    }
}
