/// A fake code-signing service for the identity resolver's tests (#888, D491).
///
/// Each fake program carries the bundle id its `Info.plist` claims, so a test
/// can show that the claim never reaches the answer, and the fake records any
/// read of signing facts that comes before an anchored check passed.

import Foundation

/// How a fake program is signed.
enum FakeSignature {
    /// No signature at all.
    case unsigned
    /// A signature that macOS rejects.
    case broken
    /// Signed with the "-" pseudo-identity.
    case adHoc
    /// Signed by Apple.
    case apple
    /// Signed with a Developer ID or by the Mac App Store.
    case developerIDOrAppStore
    /// Signed with a certificate that meets neither anchor, such as a development one.
    case otherCertificate
}

/// A running program as the fake service sees it.
struct FakeProgram {
    /// The bundle id its `Info.plist` claims. The resolver must never see it.
    var claimedBundleID: String?
    /// How it is signed.
    var signature: FakeSignature
    /// What its signature says once read.
    var facts: SigningFacts
}

/// A code-signing service answering from a table of fake programs.
final class FakeCodeSigning: CodeSigningService {
    /// The fake's handle is the target itself.
    typealias Code = CodeTarget

    /// The programs that are running, by target.
    var programs: [CodeTarget: FakeProgram]
    /// Targets whose anchored check passed since their lookup, the only ones
    /// whose facts may be read. Each lookup starts the target afresh.
    private(set) var anchoredPass: Set<CodeTarget> = []
    /// Reads of signing facts made before an anchored check passed.
    private(set) var earlyReads: [CodeTarget] = []
    /// Every read of signing facts.
    private(set) var factReads = 0
    /// Every signature check, anchored or not.
    private(set) var checkCalls = 0

    /// A fake with the given running programs.
    init(_ programs: [CodeTarget: FakeProgram]) {
        self.programs = programs
    }

    /// The target, when a program runs behind it.
    func guest(for target: CodeTarget) -> CodeTarget? {
        anchoredPass.remove(target)
        return programs[target] == nil ? nil : target
    }

    /// Answers as macOS would for the program's kind of signature.
    func check(_ code: CodeTarget, anchor: SigningAnchor?) -> SignatureCheck {
        checkCalls += 1
        guard let program = programs[code] else { return .invalid }
        let result: SignatureCheck
        switch (program.signature, anchor) {
        case (.unsigned, _): result = .unsigned
        case (.broken, _): result = .invalid
        case (_, nil): result = .valid
        case (.apple, .apple?), (.developerIDOrAppStore, .developerIDOrAppStore?): result = .valid
        default: result = .requirementNotMet
        }
        if anchor != nil, result == .valid { anchoredPass.insert(code) }
        return result
    }

    /// The program's facts, noting a read that came too early.
    func signingFacts(_ code: CodeTarget) -> SigningFacts? {
        factReads += 1
        if !anchoredPass.contains(code) { earlyReads.append(code) }
        return programs[code]?.facts
    }
}

/// Facts of a bundled app with the given identifiers.
func appFacts(_ signingID: String?, team: String? = nil, executable: String = "App",
              bundle: Bool = true, adHoc: Bool = false) -> SigningFacts {
    SigningFacts(signingID: signingID, teamID: team, isAdHoc: adHoc, isBundle: bundle,
                 executableName: executable)
}
