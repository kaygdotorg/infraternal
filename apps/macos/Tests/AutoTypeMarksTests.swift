/// Tests of the local review and trust marks (`Core/AutoTypeMarks.swift`, #888,
/// plan slice S4), row by row against the design paper's section 7 rows about
/// review, trust, `assoc_hash`, purging and imported marks.

import Foundation

/// A fake mark store: a set of canonical messages. The real store keeps keyed
/// digests only.
@MainActor
final class FakeMarkStore: AutoTypeMarkStore {
    /// The marks kept.
    private(set) var marks: Set<AutoTypeMarkMessage> = []

    /// See ``AutoTypeMarkStore/contains(_:)``.
    func contains(_ mark: AutoTypeMarkMessage) -> Bool { marks.contains(mark) }
    /// See ``AutoTypeMarkStore/insert(_:)``.
    func insert(_ mark: AutoTypeMarkMessage) { marks.insert(mark) }
    /// See ``AutoTypeMarkStore/remove(_:)``.
    func remove(_ mark: AutoTypeMarkMessage) { marks.remove(mark) }
}

/// A title rule for `app` and `pattern`, typing `field` (empty for a sequence).
func titleRule(_ app: String = "team:T:org.example.App", pattern: String = "* \u{2013} Example",
               field: String = "", assoc: String = "", source: AutoTypeRuleSource = .rulesV1) -> AutoTypeRule {
    AutoTypeRule(app: app, patternKind: .windowTitle, pattern: pattern, fieldKey: field, assocHash: assoc, source: source)
}

/// Runs every mark test; called from `main.swift`.
@MainActor
func markTests() {
    let vault = AutoTypeVaultID(raw: "v")
    let entry = AutoTypeEntryID(raw: "e")

    checks.test("an imported rule is unreviewed until reviewed here; reviewing never trusts") {
        let marks = AutoTypeMarks(store: FakeMarkStore())
        let rule = titleRule()
        checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .unreviewed)
        marks.associated(rule, vault: vault, entry: entry, trusted: false)
        checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .rule)
        checks.expect(!marks.ruleTrusted(rule, vault: vault, entry: entry), "review is not trust")
        marks.associated(rule, vault: vault, entry: entry, trusted: true)
        checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .trustedRule)
    }

    checks.test("a rule in an ungated vault counts as reviewed, but trust still needs a mark") {
        let marks = AutoTypeMarks(store: FakeMarkStore())
        checks.equal(marks.matchKind(titleRule(), vault: vault, entry: entry, gated: false), .rule)
    }

    checks.test("every field of a rule is in its marks: kind, field key, assoc_hash, app, pattern") {
        let store = FakeMarkStore()
        let marks = AutoTypeMarks(store: store)
        let base = titleRule()
        marks.associated(base, vault: vault, entry: entry, trusted: true)
        let changed = [
            AutoTypeRule(app: base.app, patternKind: .tabOrigin, pattern: base.pattern, fieldKey: "", assocHash: "",
                         source: .rulesV1),
            titleRule(field: "std:password"), titleRule(field: "std:username"), titleRule(assoc: "h1"),
            titleRule("team:T:org.example.Other"), titleRule(pattern: "* \u{2013} Other"),
        ]
        for rule in changed {
            checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .unreviewed)
        }
        checks.equal(marks.matchKind(base, vault: AutoTypeVaultID(raw: "w"), entry: entry, gated: true), .unreviewed)
        checks.equal(marks.matchKind(base, vault: vault, entry: AutoTypeEntryID(raw: "f"), gated: true), .unreviewed)
        // A custom field named "password" never collides with the standard one.
        checks.expect(AutoTypeMarkMessage(.ruleTrusted, titleRule(field: "custom:password").markFields(vault: vault, entry: entry))
                      != AutoTypeMarkMessage(.ruleTrusted, titleRule(field: "std:password").markFields(vault: vault, entry: entry)))
    }

    checks.test("the four domains never share a mark, and fields are length-prefixed") {
        let fields = ["a", "b"]
        let messages = Set(AutoTypeMarkDomain.allCases.map { AutoTypeMarkMessage($0, fields) })
        checks.equal(messages.count, 4)
        // Moving a character from one field to the next changes the bytes.
        checks.expect(AutoTypeMarkMessage(.sequenceReview, ["ab", "c"]) != AutoTypeMarkMessage(.sequenceReview, ["a", "bc"]))
        checks.expect(AutoTypeMarkMessage(.sequenceReview, ["", "a"]) != AutoTypeMarkMessage(.sequenceReview, ["a", ""]))
    }

    checks.test("Undo or Delete purges review and trust; Untrust purges only trust") {
        let store = FakeMarkStore()
        let marks = AutoTypeMarks(store: store)
        let rule = titleRule()
        marks.associated(rule, vault: vault, entry: entry, trusted: true)
        marks.untrusted(rule, vault: vault, entry: entry)
        checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .rule)
        marks.associated(rule, vault: vault, entry: entry, trusted: true)
        marks.ruleDeleted(rule, vault: vault, entry: entry)
        // A collaborator adding the same rule again finds it unreviewed.
        checks.equal(marks.matchKind(rule, vault: vault, entry: entry, gated: true), .unreviewed)
        checks.equal(store.marks.count, 0)
    }

    checks.test("a sequence in a gated vault is off until reviewed; any edit or move needs a fresh review") {
        let marks = AutoTypeMarks(store: FakeMarkStore())
        let source = AutoTypeSequenceSource(vault: vault, scope: .group, entry: entry, definingGroup: "g",
                                            windowPattern: "", text: "{USERNAME}{TAB}{PASSWORD}")
        checks.expect(!marks.sequenceUsable(source, gated: true), "off until reviewed")
        checks.expect(marks.sequenceUsable(source, gated: false), "an ungated vault's sequence is not gated")
        marks.reviewed(source)
        checks.expect(marks.sequenceUsable(source, gated: true), "reviewed")
        let edited = AutoTypeSequenceSource(vault: vault, scope: .group, entry: entry, definingGroup: "g",
                                            windowPattern: "", text: "{USERNAME}{ENTER}")
        let moved = AutoTypeSequenceSource(vault: vault, scope: .group, entry: AutoTypeEntryID(raw: "high-value"),
                                           definingGroup: "g", windowPattern: "", text: source.text)
        let otherScope = AutoTypeSequenceSource(vault: vault, scope: .entry, entry: entry, definingGroup: "g",
                                                windowPattern: "", text: source.text)
        for other in [edited, moved, otherScope] { checks.expect(!marks.sequenceUsable(other, gated: true)) }
        // Associating a rule never marks a sequence reviewed.
        marks.associated(titleRule(), vault: vault, entry: entry, trusted: true)
        checks.expect(!marks.sequenceUsable(edited, gated: true))
        marks.sequenceCleared([source])
        checks.expect(!marks.sequenceUsable(source, gated: true), "clearing purges its review")
    }

    checks.test("rules.v1 wins over apps.v1 for the same association; apps.v1 alone still counts") {
        let written = titleRule(field: "std:username")
        let imported = titleRule(field: "std:password", source: .appsV1)
        let elsewhere = titleRule(pattern: "Other", source: .appsV1)
        checks.equal(AutoTypeMarks.effectiveRules([imported, written, elsewhere]), [written, elsewhere])
        checks.equal(AutoTypeMarks.effectiveRules([imported]), [imported])
    }

    checks.test("a rule with a field key types only that field") {
        checks.expect(titleRule(field: "std:password").typesOneField)
        checks.expect(!titleRule().typesOneField)
    }

    checks.test("the opt-out is scoped to an app or an entry in an app, never a bare entry") {
        checks.expect(AutoTypeOptOutScope(vault: nil, entry: nil, app: "") == nil, "an app is required")
        checks.expect(AutoTypeOptOutScope(vault: nil, entry: entry, app: "team:T:x") == nil, "an entry needs its vault")
        checks.expect(AutoTypeOptOutScope(vault: AutoTypeVaultID(raw: ""), entry: entry, app: "team:T:x") == nil)
        let marks = AutoTypeMarks(store: FakeMarkStore())
        guard let app = AutoTypeOptOutScope(vault: nil, entry: nil, app: "team:T:x"),
              let one = AutoTypeOptOutScope(vault: vault, entry: entry, app: "team:T:x") else {
            checks.expect(false, "valid scopes")
            return
        }
        marks.optOut(one)
        checks.expect(marks.optedOut(one) && !marks.optedOut(app), "an entry's opt-out is not the app's")
        marks.revokeOptOut(one)
        checks.expect(!marks.optedOut(one), "revoking purges it")
    }
}
