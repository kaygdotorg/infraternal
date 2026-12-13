/// A fake vault for the live card source's tests (#888, plan slice S4): entries
/// with rules and values held in plain test strings, an open switch, and a
/// record of what was saved.

import Foundation

/// The fake vault.
@MainActor
final class FakeVault: AutoTypeVault {
    /// Whether the vaults are open.
    var isOpen: Bool
    /// The vaults.
    var vaults: [AutoTypeVaultInfo]
    /// Every entry, listed only while open.
    var stored: [AutoTypeVaultEntry]
    /// Values by entry and field.
    var values: [AutoTypeEntryID: [AutoTypeSequenceField: String]]
    /// Whether `open()` succeeds.
    var opens = true
    /// Rules saved, in order.
    private(set) var saved: [(AutoTypeRule, AutoTypeEntryID)] = []

    /// A vault with `entries` and `values`.
    init(open: Bool = true, vaults: [AutoTypeVaultInfo], entries: [AutoTypeVaultEntry],
         values: [AutoTypeEntryID: [AutoTypeSequenceField: String]] = [:]) {
        isOpen = open
        self.vaults = vaults
        stored = entries
        self.values = values
    }

    /// See ``AutoTypeVault/entries``.
    var entries: [AutoTypeVaultEntry] { isOpen ? stored : [] }

    /// See ``AutoTypeVault/open()``.
    func open() -> Bool {
        if opens { isOpen = true }
        return isOpen
    }

    /// See ``AutoTypeVault/read(_:of:into:)``.
    func read(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID,
              into units: UnsafeMutableBufferPointer<UInt16>) -> Int? {
        guard isOpen, let value = values[entry]?[field] else { return nil }
        let wanted = Array(value.utf16)
        guard wanted.count <= units.count else { return wanted.count }
        for (index, unit) in wanted.enumerated() { units[index] = unit }
        return wanted.count
    }

    /// Custom fields held as protected by this vault's own lookup, by entry.
    var vaultProtected: [AutoTypeEntryID: Set<String>] = [:]

    /// See ``AutoTypeVault/isProtected(_:of:)``: an entry's protected names, plus
    /// anything set in `vaultProtected`.
    func isProtected(_ field: AutoTypeSequenceField, of entry: AutoTypeEntryID) -> Bool {
        guard case let .custom(name) = field else { return false }
        let listed = stored.first { $0.summary.id == entry }?.protectedFields ?? []
        return listed.contains(name) || (vaultProtected[entry]?.contains(name) ?? false)
    }

    /// See ``AutoTypeVault/save(_:for:)``.
    func save(_ rule: AutoTypeRule, for entry: AutoTypeEntryID) -> Bool {
        saved.append((rule, entry))
        if let index = stored.firstIndex(where: { $0.summary.id == entry }) {
            let old = stored[index]
            stored[index] = AutoTypeVaultEntry(vault: old.vault, summary: old.summary, rules: old.rules + [rule],
                                               sequence: old.sequence, protectedFields: old.protectedFields,
                                               associations: old.associations)
        }
        return true
    }
}

/// A vault entry `id` in vault `v` with a user name, a password, `rules`, its
/// own `sequence` and `associations`, and any `extra` rows.
func vaultEntry(_ id: String, vault: String = "v", rules: [AutoTypeRule] = [],
                sequence: AutoTypeSequenceSource? = nil,
                associations: [String: AutoTypeSequenceSource] = [:],
                extra: [AutoTypeFieldSummary] = []) -> AutoTypeVaultEntry {
    let base = cardEntry(id)
    let summary = AutoTypeEntrySummary(id: base.id, name: base.name, userName: base.userName, symbol: base.symbol,
                                       fields: base.fields + extra)
    return AutoTypeVaultEntry(vault: AutoTypeVaultID(raw: vault), summary: summary, rules: rules, sequence: sequence,
                              protectedFields: [], associations: associations)
}
