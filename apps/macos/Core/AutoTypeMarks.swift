/// The local marks that say a rule or a sequence was looked at on this device
/// (#888, plan slice S4, "Review and trust").
///
/// The rules are the design paper's section 4 ("How a review is keyed", "Undo,
/// Delete and revoking purge the local marks", "The rule schema"):
/// - a mark is **local device state only**, never in the vault, never synced or
///   shared, because a vault can arrive with anything pre-set. A rule record from
///   a vault never carries a mark, so a mark that arrives inside a vault cannot
///   even be expressed here;
/// - there are four separate domains (sequence review, app-binding review, rule
///   trusted, secure-field opt-out), each over its own length-prefixed fields, so
///   reviewing a binding never trusts it and two rules that differ in any field,
///   the pattern kind, the namespaced field key or `assoc_hash` included, never
///   share a mark;
/// - a sequence or rule from an imported or shared vault is off until reviewed;
///   one from a vault the person made and has not shared is not gated, though
///   trust always needs its own mark;
/// - Undo, Delete, Untrust, clearing a custom sequence and revoking an opt-out
///   delete their marks, so a rolled-back vault or a re-added rule comes back
///   unreviewed.
///
/// The store sees each mark as its domain and fields in canonical bytes
/// (``AutoTypeMarkMessage``). The real store (plan slice S9) keeps only an
/// HMAC-SHA256 of them under `MarkKey`, computed in Rust, which exists only while
/// the app is unlocked; this slice uses a fake.

import Foundation

/// One of the paper's four mark domains.
enum AutoTypeMarkDomain: String, CaseIterable, Sendable {
    /// A sequence was reviewed.
    case sequenceReview = "infraternal/autotype-seq-review/v1"
    /// A rule's app binding was reviewed.
    case appBindingReview = "infraternal/autotype-app-binding-review/v1"
    /// A rule is trusted, so its matches may be preselected.
    case ruleTrusted = "infraternal/autotype-rule-trusted/v1"
    /// A password may type into an opaque target for this app.
    case secureFieldOptOut = "infraternal/autotype-secure-field-optout/v1"
}

/// A mark's domain and fields as the canonical bytes a digest is taken over:
/// the domain, then each field, each as a 4-byte big-endian length and its UTF-8
/// bytes. No two different field lists give the same bytes.
struct AutoTypeMarkMessage: Hashable, Sendable {
    /// The canonical bytes.
    let bytes: [UInt8]

    /// The message for `fields` in `domain`.
    init(_ domain: AutoTypeMarkDomain, _ fields: [String]) {
        var bytes: [UInt8] = []
        for part in [domain.rawValue] + fields {
            let utf8 = Array(part.utf8)
            let length = UInt32(utf8.count)
            bytes += [UInt8(length >> 24 & 0xFF), UInt8(length >> 16 & 0xFF), UInt8(length >> 8 & 0xFF), UInt8(length & 0xFF)]
            bytes += utf8
        }
        self.bytes = bytes
    }
}

/// Keeps marks. The real store keeps keyed digests only and works only while
/// the app is unlocked; a locked store answers false and keeps nothing.
@MainActor
protocol AutoTypeMarkStore: AnyObject {
    /// Whether the mark is kept.
    func contains(_ mark: AutoTypeMarkMessage) -> Bool
    /// Keeps the mark.
    func insert(_ mark: AutoTypeMarkMessage)
    /// Deletes the mark.
    func remove(_ mark: AutoTypeMarkMessage)
}

/// Where a rule's pattern is matched.
enum AutoTypePatternKind: String, Hashable, Sendable {
    /// The window title.
    case windowTitle = "window_title"
    /// A browser tab's origin, verified by the extension.
    case tabOrigin = "tab_origin"
}

/// Which record a rule came from.
enum AutoTypeRuleSource: Hashable, Sendable {
    /// `infraternal.autotype.rules.v1`, the record this app writes.
    case rulesV1
    /// `infraternal.autotype.apps.v1`, read for import only, never written.
    case appsV1
}

/// One rule as the vault stores it: no mark, only what the rule says.
struct AutoTypeRule: Hashable, Sendable {
    /// The app's identity key (`apple:…` or `team:…:…`).
    let app: String
    /// What the pattern is matched against.
    let patternKind: AutoTypePatternKind
    /// The pattern.
    let pattern: String
    /// The namespaced field key (`std:password`, `custom:PIN`), or empty for a
    /// sequence.
    let fieldKey: String
    /// The canonical hash of the association's (window pattern, sequence), or
    /// empty when the rule uses the entry's or group's default sequence.
    let assocHash: String
    /// The record it came from.
    let source: AutoTypeRuleSource

    /// Whether picking this rule types only one field and ignores every sequence.
    var typesOneField: Bool { !fieldKey.isEmpty }

    /// The rule's fields in a review or trust mark.
    func markFields(vault: AutoTypeVaultID, entry: AutoTypeEntryID) -> [String] {
        [vault.raw, entry.raw, app, patternKind.rawValue, pattern, fieldKey, assocHash]
    }

    /// Whether two rules are the same association, for the precedence of
    /// rules.v1 over apps.v1.
    func sameAssociation(as other: AutoTypeRule) -> Bool {
        app == other.app && patternKind == other.patternKind && pattern == other.pattern
    }
}

/// What defines a sequence, for its review mark.
struct AutoTypeSequenceSource: Hashable, Sendable {
    /// Where the sequence is defined.
    enum Scope: String, Hashable, Sendable {
        /// The entry's own sequence.
        case entry
        /// An association's sequence.
        case association
        /// A group's default sequence the entry inherits.
        case group
    }

    /// The vault.
    let vault: AutoTypeVaultID
    /// Where it is defined.
    let scope: Scope
    /// The entry that would type it.
    let entry: AutoTypeEntryID
    /// The ancestor group that carries a default sequence, or empty.
    let definingGroup: String
    /// The association's window pattern, or empty.
    let windowPattern: String
    /// The exact sequence text.
    let text: String

    /// The review mark's fields.
    var markFields: [String] { [vault.raw, scope.rawValue, entry.raw, definingGroup, windowPattern, text] }
}

/// The scope of a secure-field opt-out: an app, or an entry in an app. Never a
/// bare entry, and never without an app.
struct AutoTypeOptOutScope: Hashable, Sendable {
    /// The vault, or nil for the app alone.
    let vault: AutoTypeVaultID?
    /// The entry, or nil for the app alone.
    let entry: AutoTypeEntryID?
    /// The app's identity key.
    let app: String

    /// A scope, or nil when it breaks the paper's invariants: the app must be
    /// set, and an entry needs its vault.
    init?(vault: AutoTypeVaultID?, entry: AutoTypeEntryID?, app: String) {
        guard !app.isEmpty, entry == nil || !(vault?.raw.isEmpty ?? true) else { return nil }
        self.vault = vault
        self.entry = entry
        self.app = app
    }

    /// The opt-out mark's fields.
    var markFields: [String] { [vault?.raw ?? "", entry?.raw ?? "", app] }
}

/// The review and trust rules over a mark store.
@MainActor
struct AutoTypeMarks {
    /// The store.
    let store: AutoTypeMarkStore

    /// The rules that count for one entry: every rules.v1 record, and an apps.v1
    /// record only where no rules.v1 record is the same association (rules.v1
    /// wins on any overlap).
    static func effectiveRules(_ rules: [AutoTypeRule]) -> [AutoTypeRule] {
        let written = rules.filter { $0.source == .rulesV1 }
        let imported = rules.filter { rule in
            rule.source == .appsV1 && !written.contains { $0.sameAssociation(as: rule) }
        }
        return written + imported
    }

    /// Whether a sequence may type: always for a vault that is not gated (made
    /// here and not shared), otherwise only once reviewed on this device.
    func sequenceUsable(_ sequence: AutoTypeSequenceSource, gated: Bool) -> Bool {
        !gated || store.contains(AutoTypeMarkMessage(.sequenceReview, sequence.markFields))
    }

    /// Whether a rule's app binding counts as reviewed.
    func ruleReviewed(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID, gated: Bool) -> Bool {
        !gated || store.contains(AutoTypeMarkMessage(.appBindingReview, rule.markFields(vault: vault, entry: entry)))
    }

    /// Whether a rule is trusted. Trust always needs its own mark, in every vault.
    func ruleTrusted(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID) -> Bool {
        store.contains(AutoTypeMarkMessage(.ruleTrusted, rule.markFields(vault: vault, entry: entry)))
    }

    /// How a rule that matched the window counts for the card: unreviewed rules
    /// are listed low and never preselected; a reviewed and trusted one may be.
    /// The card's plan further drops a trusted rule when the app has no checked
    /// identity or no readable title.
    func matchKind(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID, gated: Bool) -> AutoTypeMatchKind {
        guard ruleReviewed(rule, vault: vault, entry: entry, gated: gated) else { return .unreviewed }
        return ruleTrusted(rule, vault: vault, entry: entry) ? .trustedRule : .rule
    }

    /// Records a rule the person just made on this card: reviewed here, and
    /// trusted only when asked. It never marks any sequence reviewed.
    func associated(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID, trusted: Bool) {
        let fields = rule.markFields(vault: vault, entry: entry)
        store.insert(AutoTypeMarkMessage(.appBindingReview, fields))
        if trusted { store.insert(AutoTypeMarkMessage(.ruleTrusted, fields)) }
    }

    /// Marks a sequence reviewed, after the person looked at its text.
    func reviewed(_ sequence: AutoTypeSequenceSource) {
        store.insert(AutoTypeMarkMessage(.sequenceReview, sequence.markFields))
    }

    /// Undo or Delete on a rule: its review and trust marks go.
    func ruleDeleted(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID) {
        let fields = rule.markFields(vault: vault, entry: entry)
        store.remove(AutoTypeMarkMessage(.appBindingReview, fields))
        store.remove(AutoTypeMarkMessage(.ruleTrusted, fields))
    }

    /// Untrust: only the trust mark goes.
    func untrusted(_ rule: AutoTypeRule, vault: AutoTypeVaultID, entry: AutoTypeEntryID) {
        store.remove(AutoTypeMarkMessage(.ruleTrusted, rule.markFields(vault: vault, entry: entry)))
    }

    /// A custom sequence was cleared or deleted: the review of each listed
    /// source goes (for a group default, the caller lists every entry under it).
    func sequenceCleared(_ sources: [AutoTypeSequenceSource]) {
        for source in sources { store.remove(AutoTypeMarkMessage(.sequenceReview, source.markFields)) }
    }

    /// Whether the secure-field opt-out is set for `scope`.
    func optedOut(_ scope: AutoTypeOptOutScope) -> Bool {
        store.contains(AutoTypeMarkMessage(.secureFieldOptOut, scope.markFields))
    }

    /// Sets the secure-field opt-out for `scope`.
    func optOut(_ scope: AutoTypeOptOutScope) {
        store.insert(AutoTypeMarkMessage(.secureFieldOptOut, scope.markFields))
    }

    /// Revokes the secure-field opt-out for `scope`.
    func revokeOptOut(_ scope: AutoTypeOptOutScope) {
        store.remove(AutoTypeMarkMessage(.secureFieldOptOut, scope.markFields))
    }
}
