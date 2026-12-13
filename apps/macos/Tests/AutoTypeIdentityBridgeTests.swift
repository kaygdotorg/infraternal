/// Tests of the bridge from the code-signing identity to the card's identity
/// (`Core/AutoTypeIdentityBridge.swift`, #888, plan slice S4).

import Foundation

/// Runs every identity-bridge test; called from `main.swift`.
@MainActor
func identityBridgeTests() {
    checks.test("apple and team identities keep their ids exactly") {
        checks.equal(AutoTypeAppIdentity(CodeIdentity.apple(signingID: "com.apple.Terminal")),
                     .apple(signingId: "com.apple.Terminal"))
        checks.equal(AutoTypeAppIdentity(CodeIdentity.team(teamID: "ABCDE12345", signingID: "org.example.App")),
                     .team(teamId: "ABCDE12345", signingId: "org.example.App"))
    }

    checks.test("every reason for no identity maps to none, which verifies nothing") {
        let table: [(NoIdentityReason, AutoTypeNoIdentityReason)] = [
            (.notFound, .invalidSignature), (.unsigned, .unsigned), (.adHoc, .adHocSigned),
            (.failedValidity, .invalidSignature), (.untrustedSigner, .adHocSigned),
            (.missingSigningInfo, .invalidSignature), (.noBundle, .noBundle), (.interpreter, .interpreter),
        ]
        checks.equal(table.count, 8)
        for (reason, card) in table {
            let identity = AutoTypeAppIdentity(CodeIdentity.none(reason))
            checks.equal(identity, .none(card))
            checks.expect(!identity.isVerified, "\(reason) is never verified")
            checks.expect(identity.unverifiedReason != nil, "\(reason) has a sentence")
        }
    }

    checks.test("an empty id counts as no identity") {
        for identity in [CodeIdentity.apple(signingID: ""), .team(teamID: "", signingID: "s"),
                         .team(teamID: "T", signingID: "")] {
            checks.equal(AutoTypeAppIdentity(identity), .none(.invalidSignature))
        }
    }

    checks.test("the card's resolver reads the signature by pid, never the claimed bundle id") {
        let terminal = FakeProgram(claimedBundleID: "com.apple.Terminal", signature: .otherCertificate,
                                   facts: appFacts("com.apple.Terminal", team: "EVIL"))
        let service = FakeCodeSigning([.pid(42): terminal])
        let resolver = AutoTypeCodeIdentityResolver(resolver: CodeIdentityResolver(service: service))
        checks.equal(resolver.identity(ofProcess: 42), .none(.adHocSigned))
        checks.equal(resolver.identity(ofProcess: 7), .none(.invalidSignature))
        checks.equal(resolver.identity(ofProcess: 0), .none(.invalidSignature))
        let signed = FakeCodeSigning([.pid(42): FakeProgram(claimedBundleID: "anything", signature: .developerIDOrAppStore,
                                                            facts: appFacts("org.example.App", team: "ABCDE12345"))])
        checks.equal(AutoTypeCodeIdentityResolver(resolver: CodeIdentityResolver(service: signed)).identity(ofProcess: 42),
                     .team(teamId: "ABCDE12345", signingId: "org.example.App"))
    }
}
