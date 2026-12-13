/// The Mac's real run guards for auto-type (#888, plan slice S7): Secure
/// Event Input, the permission and the code identity, read in process.
///
/// Secure Event Input is checked with `IsSecureEventInputEnabled()`, which says
/// whether any process holds it, not which. The run fails closed whenever it is
/// on, before the first key and before each guarded group, until the S7 probe
/// measures whether posted keys arrive in a secure field that holds it (plan
/// S7). This app never turns secure input on itself; a test greps for it.

import Carbon

/// Builds ``AutoTypeRunGuards`` from the system's answers.
enum MacAutoTypeSecureInput {
    /// Whether any process on this device holds Secure Event Input now.
    static func isOn() -> Bool { IsSecureEventInputEnabled() }

    /// The guards for one run. `live` is the session's stop hook for this run
    /// (``AutoTypeSession/runIsLive(_:)`` with its lender).
    @MainActor
    static func guards(live: @escaping () -> Bool) -> AutoTypeRunGuards {
        let identities = AutoTypeCodeIdentityResolver(resolver: CodeIdentityResolver<MacCodeSigning>.system)
        return AutoTypeRunGuards(
            secureInputOn: { isOn() },
            live: live,
            permitted: { MacAutoTypePermission.current().granted },
            identity: { pid in identities.identity(ofProcess: pid) }
        )
    }
}
