/// The real auto-type card source: it builds the card from a vault, the device's
/// preset and the local marks, instead of the Debug mock's stand-ins (#888, plan
/// slice S4).
///
/// ``LiveAutoTypeSource`` is one press. It knows the window the press was made
/// over (``AutoTypePressTarget``: the pid, its code-signing identity and the
/// title), asks ``AutoTypeGate`` what must come first, and only once the gate is
/// open lists entries and matches. While the gate is closed, `entries` and
/// `matches` are empty, so a locked app shows no title, URL or rule (paper
/// section 1, step 3).
///
/// It reaches the vault only through ``AutoTypeVault``. The vault hands over
/// names, masks and rules, never a value; a value is read only when the person
/// picks a row, straight into a locked buffer (``AutoTypeSecretValues``), and the
/// run is started by whoever listens to ``LiveAutoTypeSource/onType``. In this
/// slice the vault is a fake; the real one is plan slice S9.
///
/// Matching is the paper's section 3 and 4: a rule counts only for the exact app
/// identity it names and, for a title rule, a title that matches its pattern;
/// imported rules and sequences are off until reviewed on this device
/// (``AutoTypeMarks``); a rule with a field key types only that field.

import Combine
import Foundation

/// What a vault says about itself.
struct AutoTypeVaultInfo: Hashable, Sendable {
    /// The vault's id.
    let id: AutoTypeVaultID
    /// Whether it came from an import or is shared, so its rules and custom
    /// sequences are off until reviewed here.
    let gated: Bool
    /// Whether it has a second password.
    let hasSecondPassword: Bool
}

/// One entry as the vault lists it for auto-type: the card's summary, the rules
/// that may match it, and where its sequence comes from. Never a value.
struct AutoTypeVaultEntry: Hashable, Sendable {
    /// The vault it lives in.
    let vault: AutoTypeVaultID
    /// What the card shows. A value row's id is the namespaced field key a rule
    /// names (`std:password`, `custom:PIN`), so a field rule finds its row; a rule
    /// naming a key with no such row never matches.
    let summary: AutoTypeEntrySummary
    /// Its rules, from rules.v1 and apps.v1.
    let rules: [AutoTypeRule]
    /// Its custom sequence and where it is defined, or nil for the default.
    let sequence: AutoTypeSequenceSource?
    /// The names of its custom fields marked protected.
    let protectedFields: Set<String>
    /// Its associations' sequences, by the canonical association hash a rule
    /// names in `assocHash`. Each has scope `.association`.
    var associations: [String: AutoTypeSequenceSource] = [:]
}

/// The open vaults, as auto-type sees them. The real one is the Secrets code
/// (plan slice S9); tests and the Debug mock use fakes.
@MainActor
protocol AutoTypeVault: AnyObject {
    /// Whether the app's vaults are open now.
    var isOpen: Bool { get }
    /// The vaults.
    var vaults: [AutoTypeVaultInfo] { get }
    /// Every entry auto-type may offer, from the open vaults; empty while closed.
    var entries: [AutoTypeVaultEntry] { get }
    /// Opens the vaults after the unlock the gate asked for passed. Returns
    /// whether they are open.
    func open() -> Bool
    /// Writes `field` of `entry` into `units` and returns its length in UTF-16
    /// units, or nil when there is none. A value longer than `units` writes
    /// nothing and returns its full length.
    func read(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID,
              into units: UnsafeMutableBufferPointer<UInt16>) -> Int?
    /// Saves `rule` for `entry` in rules.v1. Returns whether it was saved.
    func save(_ rule: AutoTypeRule, for entry: AutoTypeEntryID) -> Bool
    /// Whether the vault holds `field` of `entry` as protected, by its own lookup
    /// of the name. The run treats such a value as a secret whatever the press
    /// listed, so the two lookups never need to agree for a secret to be safe.
    func isProtected(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID) -> Bool
}

/// The window a press was made over.
struct AutoTypePressTarget: Hashable, Sendable {
    /// The app's display name, only ever shown.
    let app: String
    /// The process.
    let pid: Int32
    /// The app's checked identity.
    let identity: AutoTypeAppIdentity
    /// The window title, a claim, or nil when unreadable.
    let title: String?

    /// The identity key a rule names, or nil when the app has none.
    var identityKey: String? {
        switch identity {
        case let .apple(signingId): signingId.isEmpty ? nil : "apple:\(signingId)"
        case let .team(teamId, signingId): teamId.isEmpty || signingId.isEmpty ? nil : "team:\(teamId):\(signingId)"
        case .none: nil
        }
    }
}

/// What a pick asks to type, for the run to start.
struct AutoTypeTypeRequest {
    /// The entry.
    let entry: AutoTypeEntryID
    /// The parsed sequence: the entry's default or custom sequence, or one field.
    let sequence: AutoTypeSequence
    /// The entry's protected custom fields.
    let protectedFields: Set<String>
    /// The lender the run reads values from; one per run.
    let values: AutoTypeSecretValues
}

/// Why a pick typed nothing. Shown in one line; never names a value.
enum AutoTypeRefusal: Hashable, Sendable {
    /// The gate is not open.
    case gateClosed
    /// The entry or field is gone.
    case notFound
    /// The sequence is from an imported or shared vault and was not reviewed.
    case sequenceNotReviewed
    /// The sequence does not parse.
    case badSequence
}

/// The live card source over a vault.
@MainActor
final class LiveAutoTypeSource: AutoTypeCardSource {
    /// The card's view of the window.
    let target: AutoTypeTarget
    /// The shortcut that opened the card.
    let action: AutoTypeCardAction
    /// The entries, while the gate is open; empty otherwise.
    @Published private(set) var entries: [AutoTypeEntrySummary] = []
    /// The matches, while the gate is open; empty otherwise.
    @Published private(set) var matches: [AutoTypeMatch] = []
    /// What the card must ask first.
    @Published private(set) var gate: AutoTypeCardGate = .open
    /// Why the last pick typed nothing, or nil.
    @Published private(set) var refusal: AutoTypeRefusal?
    /// Whether an open list leaves out a vault that waits for its second password.
    @Published private(set) var secondPasswordWaiting = false

    /// Starts the run for a pick.
    var onType: (AutoTypeTypeRequest) -> Void = { _ in }
    /// Closes the card.
    var onClose: () -> Void = {}
    /// Opens the Secrets app at an entry, or at its start.
    var onOpenInSecrets: (AutoTypeEntryID?) -> Void = { _ in }
    /// Opens the Shortcuts settings.
    var onOpenShortcuts: () -> Void = {}

    /// The press.
    private let press: AutoTypePressTarget
    /// The vaults.
    private let vault: AutoTypeVault
    /// The device's preset record.
    private let presets: AutoTypePresetStore
    /// The local marks.
    private let marks: AutoTypeMarks
    /// How this Mac can ask.
    private let route: AutoTypeUnlockRoute
    /// The clocks, kept by the app.
    private var holds: AutoTypeHolds
    /// Now, injected for tests.
    private let now: () -> Date
    /// Whether this press has passed its ask (Touch ID, the passkey). It answers
    /// Careful and "Ask every time" for this press; a locked app asks again.
    private var asked = false
    /// The vaults whose second password was typed during this press. Counts for
    /// this press only, so Careful still asks on the next one.
    private var typedThisPress: Set<AutoTypeVaultID> = []
    /// The vaults this press may list and type from, as of the last decision.
    private var openVaults: Set<AutoTypeVaultID> = []

    /// A source for one press over `press`, opened by `action`.
    init(press: AutoTypePressTarget, action: AutoTypeCardAction, vault: AutoTypeVault,
         presets: AutoTypePresetStore, marks: AutoTypeMarks, route: AutoTypeUnlockRoute,
         holds: AutoTypeHolds, now: @escaping () -> Date = Date.init) {
        self.press = press
        self.action = action
        self.vault = vault
        self.presets = presets
        self.marks = marks
        self.route = route
        self.holds = holds
        self.now = now
        target = AutoTypeTarget(app: press.app, title: press.title, identity: press.identity)
        refresh()
    }

    /// The clocks after this press, for the app to keep.
    var currentHolds: AutoTypeHolds { holds }

    /// The gate for this press, deciding each vault on its own.
    ///
    /// An ask (a locked app, Careful, "Ask every time") comes first for the whole
    /// card. After it passed, every vault whose own answer is open, or an ask other
    /// than a locked app, is open. A vault whose second password is still needed,
    /// or that is refused, stays closed while the others list (paper section 1:
    /// the clock "closes that vault at once" and ordinary vaults stay open). With
    /// no vault open the card shows the second password, or the refusal.
    private func decide() -> AutoTypeGateDecision {
        let settings = presets.read().settings
        let at = now()
        let infos = vault.vaults.isEmpty
            ? [AutoTypeVaultInfo(id: AutoTypeVaultID(raw: ""), gated: true, hasSecondPassword: false)]
            : vault.vaults
        var open: Set<AutoTypeVaultID> = []
        var pendingAsk: AutoTypeGateDecision?
        var needsSecondPassword = false
        var waitingWithEntries = false
        for info in infos {
            let decision = AutoTypeGate.decide(
                vault: info.id, hasSecondPassword: info.hasSecondPassword, settings: settings, holds: holds,
                route: route, now: at, typedThisPress: typedThisPress.contains(info.id))
            switch decision {
            case .open:
                open.insert(info.id)
            case .ask(_, .locked):
                // A passed ask never stands in for a locked app: unlock() restarts
                // the app's clock, so this comes back only once it ran out again.
                if pendingAsk == nil { pendingAsk = decision }
            case .ask:
                if asked { open.insert(info.id) } else if pendingAsk == nil { pendingAsk = decision }
            case .secondPassword:
                needsSecondPassword = true
                // The card's "waiting" row counts only a vault with entries:
                // typing an empty vault's second password lists nothing new.
                if vault.entries.contains(where: { $0.vault == info.id }) { waitingWithEntries = true }
            case .refused:
                break
            }
        }
        openVaults = pendingAsk == nil ? open : []
        secondPasswordWaiting = pendingAsk == nil && !open.isEmpty && waitingWithEntries
        if let pendingAsk { return pendingAsk }
        if !open.isEmpty { return .open }
        return needsSecondPassword ? .secondPassword : .refused
    }

    /// Recomputes the gate and, only when it is open, the listing.
    private func refresh() {
        let decision = decide()
        gate = AutoTypeCardGate(decision)
        guard gate == .open, vault.isOpen else {
            entries = []
            matches = []
            if gate == .open { gate = AutoTypeCardGate(route == .none ? .refused : .ask(route, .locked)) }
            return
        }
        let listed = vault.entries.filter { openVaults.contains($0.vault) }
        entries = listed.map(\.summary)
        matches = listed.flatMap { match($0) }
    }

    /// The matches of one entry for this press.
    ///
    /// Only title rules match for now. A tab rule (`tab_origin`) is dropped, not
    /// shown as an unverified title hint as the paper allows: that waits for the
    /// extension channel, and dropping it fails closed. A rule that names an
    /// association the entry no longer has, or a field the entry does not list as
    /// a value row, is dropped too; the paper's weak title-only hint for those is
    /// not shown yet.
    private func match(_ entry: AutoTypeVaultEntry) -> [AutoTypeMatch] {
        let gated = vault.vaults.first { $0.id == entry.vault }?.gated ?? true
        return matchingRules(entry).compactMap { rule in
            let kind = marks.matchKind(rule, vault: entry.vault, entry: entry.summary.id, gated: gated)
            return AutoTypeMatch(entry: entry.summary.id, kind: kind,
                                 field: rule.typesOneField ? AutoTypeFieldID(raw: rule.fieldKey) : nil)
        }
    }

    /// The effective rules of `entry` that match this press: the exact app
    /// identity, a title that matches, and only what the entry can type.
    private func matchingRules(_ entry: AutoTypeVaultEntry) -> [AutoTypeRule] {
        guard let key = press.identityKey, let title = press.title else { return [] }
        return AutoTypeMarks.effectiveRules(entry.rules).filter { rule in
            guard rule.app == key, rule.patternKind == .windowTitle,
                  AutoTypeTitlePattern.matches(rule.pattern, title) else { return false }
            if rule.typesOneField {
                return entry.summary.fields.contains { $0.id.raw == rule.fieldKey && !$0.role.isSequence }
            }
            return rule.assocHash.isEmpty || entry.associations[rule.assocHash]?.scope == .association
        }
    }

    /// The fake unlock in this slice: the ask passed, the vaults open, the app's
    /// clock starts again from now. The real Touch ID and passkey come in plan
    /// slice S9. Restarting the clock matters: a passed ask must never leave an
    /// expired clock behind, or a later decision would read "locked, already
    /// asked" and skip a vault's second password.
    func unlock() {
        guard gate == .touchID || gate == .passkey else { return }
        guard vault.open() else { return }
        asked = true
        holds.lastUse = now()
        refresh()
    }

    /// The fake second password in this slice: `vault`'s second password was
    /// typed now. It starts the vault's clock and counts for this press even
    /// under Careful. The real prompt comes in plan slice S9.
    func secondPasswordTyped(_ vault: AutoTypeVaultID) {
        holds.secondPasswordTyped[vault] = now()
        typedThisPress.insert(vault)
        refresh()
    }

    /// Types `field` of `entry`, or its sequence when `field` is nil.
    ///
    /// The gate is decided again first, so a card left open past a clock types
    /// nothing. A nil field, or a sequence row, types a sequence, and every
    /// sequence that is not the built-in default needs its review in an imported
    /// or shared vault: the association's sequence when a matching rule names
    /// one, else the entry's own or inherited one. A value row types that one
    /// field and no sequence.
    func type(entry: AutoTypeEntryID, field: AutoTypeFieldID?) {
        refusal = nil
        refresh()
        guard gate == .open, vault.isOpen else { return refuse(.gateClosed) }
        guard let found = vault.entries.first(where: { $0.summary.id == entry }) else { return refuse(.notFound) }
        guard openVaults.contains(found.vault) else { return refuse(.gateClosed) }
        let gated = vault.vaults.first { $0.id == found.vault }?.gated ?? true
        let row = field.flatMap { id in found.summary.fields.first { $0.id == id } }
        if field != nil, row == nil { return refuse(.notFound) }
        let sequence: AutoTypeSequence
        // Another named sequence is not defined yet (plan slice S9): refuse it
        // rather than type the entry's own sequence in its place.
        if row?.role == .sequence { return refuse(.notFound) }
        if let row, !row.role.isSequence {
            guard let one = Self.oneField(row) else { return refuse(.notFound) }
            sequence = one
        } else {
            let source = field == nil ? associationSequence(found) ?? found.sequence : found.sequence
            let text: String
            if let source {
                guard marks.sequenceUsable(source, gated: gated) else { return refuse(.sequenceNotReviewed) }
                text = source.text
            } else {
                text = AutoTypeSequence.defaultText
            }
            guard case let .success(parsed) = AutoTypeSequence.parse(text) else { return refuse(.badSequence) }
            sequence = parsed
        }
        holds = AutoTypeGate.afterPress(holds, now: now())
        let vault = self.vault
        let values = AutoTypeSecretValues(read: { field, units in vault.read(field, of: entry, into: units) },
                                          protected: { field in vault.isProtected(field, of: entry) })
        onType(AutoTypeTypeRequest(entry: entry, sequence: sequence, protectedFields: found.protectedFields,
                                   values: values))
    }

    /// The sequence of the association a rule matching this press names, or nil.
    private func associationSequence(_ entry: AutoTypeVaultEntry) -> AutoTypeSequenceSource? {
        for rule in matchingRules(entry) where !rule.typesOneField && !rule.assocHash.isEmpty {
            if let source = entry.associations[rule.assocHash] { return source }
        }
        return nil
    }

    /// The one-step sequence that types the value row `row`, or nil when it has no
    /// value to type. Built as a step, never as text: a custom field's name comes
    /// from vault data, and spliced into text a name such as `PIN}{ENTER` would
    /// press keys the rule never named.
    private static func oneField(_ row: AutoTypeFieldSummary) -> AutoTypeSequence? {
        let field: AutoTypeSequenceField
        switch row.role {
        case .userName: field = .userName
        case .password: field = .password
        case .code: field = .code
        case .defaultSequence, .sequence: return nil
        case .other:
            guard row.id.raw.hasPrefix("custom:") else { return nil }
            let name = String(row.id.raw.dropFirst("custom:".count))
            guard !name.isEmpty, name.count <= AutoTypeSequenceLimits.maxFieldNameLength else { return nil }
            field = .custom(name)
        }
        return AutoTypeSequence(steps: [.field(field)])
    }

    /// Saves a rule the person made on the card: reviewed here, trusted only
    /// when asked and allowed. Returns whether it was saved. Nothing is saved for
    /// an app with no identity, a closed gate or vault, or a pattern with no fixed
    /// text: a rule for the whole app is never saved.
    @discardableResult
    func associate(entry: AutoTypeEntryID, field: AutoTypeFieldID?, pattern: String?, trusted: Bool) -> Bool {
        refresh()
        guard gate == .open, let key = press.identityKey,
              let found = vault.entries.first(where: { $0.summary.id == entry }),
              openVaults.contains(found.vault) else { return false }
        // A rule names a value row or the whole entry; another named sequence
        // is not defined yet (plan slice S9), so a rule for it is never saved.
        if let field, found.summary.fields.first(where: { $0.id == field })?.role.isSequence ?? true { return false }
        let rule = AutoTypeRule(app: key, patternKind: .windowTitle, pattern: pattern ?? "", fieldKey: field?.raw ?? "",
                                assocHash: "", source: .rulesV1)
        // The rule must pick the window it was made in, not only have fixed text.
        guard AutoTypeTitlePattern.hasFixedText(rule.pattern), let title = press.title,
              AutoTypeTitlePattern.matches(rule.pattern, title), vault.save(rule, for: entry) else { return false }
        let canTrust = trusted && AutoTypeCardPlan.trustOffReason(target) == nil
        marks.associated(rule, vault: found.vault, entry: entry, trusted: canTrust)
        refresh()
        return true
    }

    /// Opens `entry` in the Secrets app and closes the card.
    func openInSecrets(entry: AutoTypeEntryID?) {
        onOpenInSecrets(entry)
        close()
    }

    /// Opens the Shortcuts settings and closes the card.
    func openShortcuts() {
        onOpenShortcuts()
        close()
    }

    /// Closes the card without typing.
    func close() {
        entries = []
        matches = []
        onClose()
    }

    /// Records why nothing was typed.
    private func refuse(_ reason: AutoTypeRefusal) {
        refusal = reason
    }
}

/// The card's gate for a decision.
extension AutoTypeCardGate {
    /// The gate that shows `decision`. The passkey route, the second password and
    /// a refusal each have their own gate, so the card never lists entries
    /// behind any of them.
    init(_ decision: AutoTypeGateDecision) {
        switch decision {
        case .open: self = .open
        case .ask(.passkey, _): self = .passkey
        case .ask: self = .touchID
        case .secondPassword: self = .secondPassword
        case .refused: self = .unavailable
        }
    }
}

/// Which rows type a sequence rather than one value.
extension AutoTypeFieldRole {
    /// Whether picking a row with this role types a sequence.
    var isSequence: Bool { self == .defaultSequence || self == .sequence }
}
