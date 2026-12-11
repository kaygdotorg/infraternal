/// Who another app on this device really is, read from its code signature, for
/// auto-type's per-app rules (#888, D491; design paper `secrets-auto-type.md` §2).
///
/// The bundle id an app shows in its `Info.plist` is an unsigned string that any
/// program can claim, so nothing here ever reads it. An app's identity is the
/// signing identifier sealed in its code directory, together with the team that
/// signed it, and it is read only after macOS has checked the running code's
/// signature against Apple's own anchor or a Developer ID or Mac App Store
/// certificate. Anything else has no usable identity, and callers treat that as
/// "unverified": never preselected, never eligible for a trusted rule or an
/// app-scoped opt-out.
///
/// This file holds only the decision. The Security framework calls sit behind
/// `CodeSigningService`, which `App/MacCodeIdentity.swift` implements for the
/// real system and the tests answer with a fake.

import Foundation

/// The process whose identity is asked for.
enum CodeTarget: Hashable {
    /// A process found by its audit token. This is the one to use when there is
    /// one: it names a single process for life, so a PID reused by another
    /// program in between cannot be mistaken for it.
    case auditToken(Data)
    /// A process found only by its PID. A PID can be reused after the process
    /// ends, so a caller pins it (for example re-checks it after its reads).
    case pid(Int32)

    /// The size in bytes of a kernel audit token, the only size accepted.
    static let auditTokenSize = MemoryLayout<audit_token_t>.size

    /// The target to ask about: the audit token when the caller has a whole one,
    /// since it cannot be reused, and the PID otherwise.
    static func preferred(auditToken: Data?, pid: Int32) -> CodeTarget {
        if let auditToken, auditToken.count == auditTokenSize { return .auditToken(auditToken) }
        return .pid(pid)
    }

    /// Whether the target can name a real process at all: a PID above zero (0 is
    /// the kernel, and negative values mean a process group or an error), or an
    /// audit token of exactly the kernel's size. Anything else is never looked up.
    var isWellFormed: Bool {
        switch self {
        case let .auditToken(token): token.count == Self.auditTokenSize
        case let .pid(pid): pid > 0
        }
    }
}

/// Why an app has no usable identity. Each one fails closed in the same way; the
/// reason is only for logs and tests.
enum NoIdentityReason: Equatable {
    /// No running code answered for the target: it ended, or the lookup failed.
    case notFound
    /// The program carries no signature at all.
    case unsigned
    /// The anchored check passed yet the signature reports itself ad hoc (signed
    /// with the "-" pseudo-identity). Ad hoc code fails both anchors, so this is
    /// a defence in depth; ad hoc programs normally end as `untrustedSigner`.
    case adHoc
    /// macOS rejected the running code's signature (modified, revoked or broken).
    case failedValidity
    /// The signature is valid but chains neither to Apple's own code nor to a
    /// Developer ID or Mac App Store certificate. Ad hoc and development
    /// signatures land here: nothing about them is read to tell them apart.
    case untrustedSigner
    /// The signature passed but named no signing identifier or no team.
    case missingSigningInfo
    /// The program is a bare executable with no app bundle around it.
    case noBundle
    /// The program is a shared runtime that runs whatever script it is given, so
    /// its signature says nothing about the code it is running.
    case interpreter
}

/// An app's identity on macOS, from its code signature and never from `Info.plist`.
enum CodeIdentity: Equatable {
    /// Apple's own platform code, by its signing identifier.
    case apple(signingID: String)
    /// A Developer ID or Mac App Store app, by its Team ID and signing identifier.
    case team(teamID: String, signingID: String)
    /// No usable identity. Every such target fails closed.
    case none(NoIdentityReason)

    /// The stable key a rule stores: `apple:<signing id>` or
    /// `team:<Team ID>:<signing id>`, and `nil` when there is no usable identity.
    var key: String? {
        switch self {
        case let .apple(signingID): "apple:\(signingID)"
        case let .team(teamID, signingID): "team:\(teamID):\(signingID)"
        case .none: nil
        }
    }

    /// Whether a rule may be trusted or an opt-out scoped to this app.
    var isUsable: Bool { key != nil }
}

/// The signer a running program's signature is checked against. It keys the
/// table of compiled requirements, so it is `Hashable` by declaration rather
/// than by the conformance Swift gives a plain enum without being asked.
enum SigningAnchor: Hashable {
    /// Code signed by Apple itself, as the system's own apps are.
    case apple
    /// Code signed with a Developer ID application certificate or by the Mac App
    /// Store, both of which carry the developer's Team ID.
    case developerIDOrAppStore
}

/// What macOS said about a running program's signature.
enum SignatureCheck: Equatable {
    /// The signature is valid and, when an anchor was asked for, meets it.
    case valid
    /// The program carries no signature.
    case unsigned
    /// The signature is valid but does not meet the anchor asked for.
    case requirementNotMet
    /// The signature is broken or the code changed since it was signed.
    case invalid
}

/// What the signature says, read only after a check passed. It has no bundle id
/// field on purpose: the claimed one in `Info.plist` must never reach a decision.
struct SigningFacts: Equatable {
    /// The signing identifier sealed in the code directory.
    var signingID: String?
    /// The Team ID of the signing certificate, absent for Apple's platform code.
    var teamID: String?
    /// Whether the signature is ad hoc.
    var isAdHoc: Bool
    /// Whether the code on disk is an app bundle rather than a single file.
    var isBundle: Bool
    /// The file name of the main executable, for the interpreter rule.
    var executableName: String?
}

/// The Security framework calls the resolver needs. The real system implements
/// it in `App/MacCodeIdentity.swift`; the tests use a fake.
///
/// The resolver calls these in a fixed order and relies on it: `signingFacts` is
/// asked only after `check` passed with an anchor. Nothing is read from a
/// signature that failed both anchors.
protocol CodeSigningService {
    /// The handle the service gives for a running program.
    associatedtype Code

    /// Finds the running code for a target, or `nil` when none answers.
    func guest(for target: CodeTarget) -> Code?
    /// Checks the running code's dynamic signature, against `anchor` when given.
    func check(_ code: Code, anchor: SigningAnchor?) -> SignatureCheck
    /// Reads what the signature says. Called only after an anchored check passed.
    func signingFacts(_ code: Code) -> SigningFacts?
}

/// Shared interpreter runtimes, which have no usable identity of their own.
///
/// One signed runtime runs any script it is handed, so its signature vouches for
/// the runtime and says nothing about the code in the window. There is no
/// property of the signature that marks a program as a runtime, so this is a
/// list. It fails closed in one direction only: a match always means no usable
/// identity, and it matches by both the signing identifier and the executable's
/// file name, so a renamed copy is still caught by its identifier. Both are
/// compared lowercased, because a signing identifier's case is the signer's
/// choice. A runtime the list misses keeps its own identity, which still names
/// the runtime and never the script; add it here when it is found.
///
/// Apple signs some runtimes too (the Tcl/Tk `Wish.app`, `osascript`, the
/// shells), so the list applies to `apple:` code as well. Terminal apps are not
/// on it on purpose: they are apps a person types into, and the design paper
/// handles their titles as unverified hints instead (section 3).
enum InterpreterRule {
    /// Signing identifiers of runtimes, lowercased, matched exactly.
    static let signingIDs: Set<String> = [
        "org.python.python", "com.apple.python3", "node", "java", "ruby", "perl",
        "com.github.electron", "com.tcltk.wish", "com.apple.osascript", "bash", "zsh",
        "sh", "io.nwjs.nwjs",
    ]
    /// Signing identifier prefixes of runtime families, lowercased, such as one
    /// per version or vendor build.
    static let signingIDPrefixes = [
        "org.python.", "com.apple.python", "com.oracle.java.", "net.java.openjdk.",
        "org.nodejs.", "com.github.electron.", "com.tcltk.", "io.nwjs.", "net.adoptium.",
        "net.adoptopenjdk.", "com.amazon.corretto.", "com.azul.zulu.",
    ]
    /// Executable file names of runtimes, lowercased, with any version suffix
    /// ("python3.12") cut off before matching.
    static let executableNames: Set<String> = [
        "python", "pythonw", "node", "java", "electron", "ruby", "perl", "wish", "nwjs",
        "osascript", "bash", "zsh", "sh", "deno", "bun", "pwsh", "pypy", "jruby", "luajit",
    ]

    /// Whether these facts describe a shared runtime.
    static func matches(_ facts: SigningFacts) -> Bool {
        if let id = facts.signingID?.lowercased() {
            if signingIDs.contains(id) { return true }
            if signingIDPrefixes.contains(where: { id.hasPrefix($0) }) { return true }
        }
        if let name = facts.executableName?.lowercased() {
            let stem = String(name.prefix { $0.isLetter })
            if executableNames.contains(stem) { return true }
        }
        return false
    }
}

/// Decides another app's identity from its code signature.
struct CodeIdentityResolver<Service: CodeSigningService> {
    /// The Security framework calls, or a fake.
    let service: Service

    /// The identity of the program behind `target`; anything doubtful is `.none`.
    func identity(of target: CodeTarget) -> CodeIdentity {
        guard target.isWellFormed, let code = service.guest(for: target) else { return .none(.notFound) }
        // An anchored check validates the signature before it tests the
        // requirement, so unsigned and broken code is told apart by the first
        // anchored check itself and needs no separate unanchored one. Apple's own
        // apps, the most common target, then cost one check.
        let anchor: SigningAnchor
        switch service.check(code, anchor: .apple) {
        case .valid: anchor = .apple
        case .unsigned: return .none(.unsigned)
        case .invalid: return .none(.failedValidity)
        case .requirementNotMet:
            switch service.check(code, anchor: .developerIDOrAppStore) {
            case .valid: anchor = .developerIDOrAppStore
            case .unsigned: return .none(.unsigned)
            case .invalid: return .none(.failedValidity)
            case .requirementNotMet: return .none(.untrustedSigner)
            }
        }
        guard let facts = service.signingFacts(code) else { return .none(.missingSigningInfo) }
        if facts.isAdHoc { return .none(.adHoc) }
        guard let signingID = facts.signingID, !signingID.isEmpty else {
            return .none(.missingSigningInfo)
        }
        if !facts.isBundle { return .none(.noBundle) }
        if InterpreterRule.matches(facts) { return .none(.interpreter) }
        switch anchor {
        case .apple:
            return .apple(signingID: signingID)
        case .developerIDOrAppStore:
            guard let teamID = facts.teamID, !teamID.isEmpty else {
                return .none(.missingSigningInfo)
            }
            return .team(teamID: teamID, signingID: signingID)
        }
    }
}
