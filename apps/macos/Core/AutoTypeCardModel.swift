/// What the auto-type card shows and which row it selects, without any UI (#888, D491).
///
/// A press of the auto-type shortcut opens a card over the window in front. This
/// file is the part of that card that can be tested without a screen: the plain
/// data a source hands the card (the target, the entries, the matches), the one
/// rule that decides what is preselected, the order the entries are listed in,
/// and the words read out for each row. `App/AutoTypeCard.swift` draws it.
///
/// Three invariants from `docs/design/secrets-auto-type.md` live here, so the
/// type system keeps them rather than a reviewer:
///
/// - A secret never reaches the card. `AutoTypeFieldShown.hidden` carries no
///   value and no length, so a source cannot hand the card a password even by
///   mistake; the card draws `AutoTypeMask.dots` for every secret alike.
/// - Only one kind of match is preselected: a verified site, or a rule that is
///   both trusted and reviewed on this device, when exactly one row qualifies and
///   the app has a code-signing identity this device can check.
/// - An app without such an identity fails closed: every match is unverified,
///   nothing is preselected, and the control that would trust a rule is off with
///   the reason in one line.
///
/// The identity comes from the target's code signature, never from its bundle id
/// (an unsigned string any program can claim). Resolving it is a separate slice;
/// `AutoTypeIdentityResolving` is the seam it plugs into.

import Combine
import Foundation

/// Who the app in front is, as its code signature says. The cases match the
/// resolver that reads the signature, so the card never keys anything on a name.
enum AutoTypeAppIdentity: Hashable, Sendable {
    /// An app Apple signed as part of the system, by its signing id.
    case apple(signingId: String)
    /// An app signed with a Developer ID or from the App Store: its Team ID and
    /// its signing id.
    case team(teamId: String, signingId: String)
    /// No identity this device can check, and why.
    case none(AutoTypeNoIdentityReason)

    /// Whether the identity was checked, so a match in this app may be verified
    /// and a rule for it may be trusted. An empty signing id or Team ID counts as
    /// no identity: a resolver that read nothing must not look like a checked one.
    var isVerified: Bool {
        switch self {
        case let .apple(signingId): !signingId.isEmpty
        case let .team(teamId, signingId): !teamId.isEmpty && !signingId.isEmpty
        case .none: false
        }
    }

    /// The one line the card shows where trusting is off, or nil when the app
    /// has an identity.
    var unverifiedReason: String? {
        if case let .none(reason) = self { return reason.sentence }
        return isVerified ? nil : AutoTypeNoIdentityReason.invalidSignature.sentence
    }
}

/// Why an app has no identity this device can check. Each one fails closed.
enum AutoTypeNoIdentityReason: Hashable, Sendable {
    /// The program carries no signature at all.
    case unsigned
    /// It is signed, but by no developer: an ad hoc signature anyone can make.
    case adHocSigned
    /// It is a bare program, not an app bundle.
    case noBundle
    /// It is a shared runtime that runs other programs' code, so its signature
    /// says nothing about the program in the window.
    case interpreter
    /// Its signature did not pass the check.
    case invalidSignature

    /// The reason in one line, as the card shows it under a control it turns off.
    var sentence: String {
        switch self {
        case .unsigned:
            "This app isn't signed, so this device can't tell it from another program."
        case .adHocSigned:
            "This app isn't signed by a developer, so this device can't tell it from another program."
        case .noBundle:
            "This program isn't an app, so this device can't tell it from another program."
        case .interpreter:
            "This app runs other programs' code, so this device can't tell them apart."
        case .invalidSignature:
            "This app's signature doesn't check out, so this device can't trust it."
        }
    }
}

/// Reads the code-signing identity of the process a press was made over. The
/// real resolver checks the dynamic signature; a test or the Debug mock passes
/// a fixed answer.
protocol AutoTypeIdentityResolving {
    /// The identity of process `pid`, or `.none` with the reason it has none.
    func identity(ofProcess pid: Int32) -> AutoTypeAppIdentity
}

/// The window a press was made over, as far as it can be read.
struct AutoTypeTarget: Hashable, Sendable {
    /// The app's display name. It is only shown, never used to decide anything.
    let app: String
    /// The window's title as the window states it, or nil when it cannot be read.
    /// A title is a claim, never proof.
    let title: String?
    /// The app's code-signing identity.
    let identity: AutoTypeAppIdentity

    /// "this window", or "this app" when no title could be read.
    var subject: String { title == nil ? "this app" : "this window" }
}

/// An entry, named by its id in the vault. The card keeps ids, never values.
struct AutoTypeEntryID: Hashable, Sendable {
    /// The vault's id for the entry.
    let raw: String
}

/// A field or sequence of an entry, named by its key (`std:password`, a custom
/// field's key, or a sequence's key). The card keeps keys, never values.
struct AutoTypeFieldID: Hashable, Sendable {
    /// The field's key.
    let raw: String
}

/// What a field is, so a shortcut for one kind of field can find its row.
enum AutoTypeFieldRole: Hashable, Sendable {
    /// The entry's default sequence.
    case defaultSequence
    /// Another named sequence.
    case sequence
    /// The user name.
    case userName
    /// The password.
    case password
    /// The computed one-time code.
    case code
    /// Any other field.
    case other
}

/// What a field's row shows in place of a value. A secret has a case with no
/// payload, so its value and its length cannot reach the card.
enum AutoTypeFieldShown: Hashable, Sendable {
    /// A value that is not secret, such as a user name or a URL, shown as is.
    case text(String)
    /// A password or a protected field: the fixed mask, read out as hidden.
    case hidden
    /// A one-time code: its kind in words ("Time-based, 6 digits"), never the
    /// seed and never the digits.
    case code(String)
    /// A sequence: the names of what it types, never literal text.
    case sequence([String])
    /// A field with nothing in it, shown as a quiet "Empty" so the row never
    /// looks unfinished.
    case empty
}

/// The mask drawn for every secret.
enum AutoTypeMask {
    /// Eight dots for every secret, whatever its length, so the mask never tells
    /// how long a secret is.
    static let dots = String(repeating: "\u{2022}", count: 8)
}

/// One row inside an entry: a field or a sequence that can be typed alone.
struct AutoTypeFieldSummary: Hashable, Sendable {
    /// The field's key.
    let id: AutoTypeFieldID
    /// The row's label, such as "Password".
    let label: String
    /// What kind of field it is.
    let role: AutoTypeFieldRole
    /// Whether the field is marked protected, as a custom field holding a PIN or
    /// a recovery code is.
    let protected: Bool
    /// What the row shows instead of a secret.
    let shown: AutoTypeFieldShown

    /// A row for the field `id`, labelled `label`, of `role`, showing `shown`.
    ///
    /// A secret (the password, or any field marked `protected`) is always shown
    /// as `.hidden`, whatever the caller passed: an empty secret drawn as
    /// "Empty", or read out as "empty", would tell its length, which the paper
    /// forbids on screen and to a screen reader alike. Doing it here means no
    /// source can get it wrong. `.empty` is left only to fields that are not
    /// secret.
    init(id: AutoTypeFieldID, label: String, role: AutoTypeFieldRole, shown: AutoTypeFieldShown, protected: Bool = false) {
        self.id = id
        self.label = label
        self.role = role
        self.protected = protected
        self.shown = role == .password || protected ? .hidden : shown
    }

    /// Whether the field is a secret: the password, or a protected field.
    var isSecret: Bool { role == .password || protected }

    /// The words in the value column.
    var shownText: String {
        switch shown {
        case let .text(value): value
        case .hidden: AutoTypeMask.dots
        case let .code(kind): kind
        case let .sequence(names): names.joined(separator: ", ")
        case .empty: "Empty"
        }
    }

    /// Whether the row's value is the quiet "Empty" rather than a value.
    var isEmpty: Bool { shown == .empty }

    /// What a screen reader says for the row. A secret reads "Password, hidden",
    /// with no value, no length and no mask characters.
    var accessibilityLabel: String {
        switch shown {
        case .hidden: "\(label), hidden"
        case .empty: "\(label), empty"
        default: "\(label), \(shownText)"
        }
    }
}

/// An entry as the card lists it: its name and user name, never a password.
struct AutoTypeEntrySummary: Hashable, Sendable {
    /// The entry's id.
    let id: AutoTypeEntryID
    /// The entry's name.
    let name: String
    /// The entry's user name, which is not secret.
    let userName: String
    /// A system symbol name before the entry's name.
    let symbol: String
    /// Its rows, the default sequence first.
    let fields: [AutoTypeFieldSummary]

    /// The first row of `role`, if the entry has one.
    func field(_ role: AutoTypeFieldRole) -> AutoTypeFieldSummary? {
        fields.first { $0.role == role }
    }
}

/// How strongly an entry was matched to the window. The order of the cases is
/// the order the card lists them in.
enum AutoTypeMatchKind: Int, Hashable, Sendable, Comparable {
    /// A reviewed rule for a site the browser extension verified, or a verified
    /// match on the entry's own address.
    case verifiedSite
    /// A rule for this app and title that is both trusted and reviewed on this
    /// device.
    case trustedRule
    /// A rule the person made or reviewed here, but did not trust: the title is
    /// still only the window's claim.
    case rule
    /// The title alone looks like the entry: a hint, never proof.
    case titleOnly
    /// An imported or shared rule nobody reviewed on this device, or a weak hint
    /// such as a URL entry's default rule. Listed last, never preselected.
    case unreviewed

    /// Whether this kind of match may be preselected at all.
    var mayPreselect: Bool { self == .verifiedSite || self == .trustedRule }

    /// Orders kinds from the strongest.
    static func < (left: AutoTypeMatchKind, right: AutoTypeMatchKind) -> Bool {
        left.rawValue < right.rawValue
    }
}

/// One entry matched to the window, and, for a rule bound to one field, that field.
struct AutoTypeMatch: Hashable, Sendable {
    /// The matched entry.
    let entry: AutoTypeEntryID
    /// How it matched.
    let kind: AutoTypeMatchKind
    /// The one field the rule types, or nil for the whole entry.
    var field: AutoTypeFieldID?
}

/// Which shortcut opened the card. It decides the row chosen inside an entry, and
/// never whether an entry is preselected.
enum AutoTypeCardAction: Hashable, Sendable {
    /// Type all: the entry's default sequence.
    case typeAll
    /// The user name only.
    case userName
    /// The password only.
    case password
    /// The one-time code only.
    case code
    /// The chooser with nothing preselected.
    case chooser
    /// The card in association mode.
    case associate

    /// The row this action picks inside an entry, or nil for the entry row.
    var role: AutoTypeFieldRole? {
        switch self {
        case .typeAll, .chooser, .associate: nil
        case .userName: .userName
        case .password: .password
        case .code: .code
        }
    }
}

/// Before the list shows: open at once, or what must come first. Every case but
/// `open` hides the list, so a new case can never show entries by mistake.
enum AutoTypeCardGate: Hashable, Sendable {
    /// The list shows at once.
    case open
    /// Touch ID is asked before the list shows.
    case touchID
    /// The passkey is asked before the list shows, on a Mac without Touch ID.
    case passkey
    /// A vault's second password must be typed again in the Secrets app first;
    /// Touch ID and the passkey never stand in for it.
    case secondPassword
    /// The card must ask but this Mac has no way to: nothing is listed.
    case unavailable

    /// Whether the list shows.
    var isOpen: Bool { self == .open }
}

/// A place in the card the keyboard can be on. An entry row is in the entries
/// column, a field row in the column of that entry's rows. Rows hold ids only.
enum AutoTypeCardRow: Hashable, Sendable {
    /// An entry.
    case entry(AutoTypeEntryID)
    /// One field or sequence of an entry.
    case field(AutoTypeEntryID, AutoTypeFieldID)

    /// The entry this row belongs to.
    var entry: AutoTypeEntryID? {
        switch self {
        case let .entry(id), let .field(id, _): id
        }
    }

    /// What Return on this row asks to type: an entry row its default sequence
    /// (no field), a field row that one field. An entry row never borrows the
    /// field of a rule that matched it, because that rule may be one nobody
    /// reviewed; a rule bound to a field that qualifies preselects the field's own
    /// row instead.
    var typeRequest: (entry: AutoTypeEntryID, field: AutoTypeFieldID?) {
        switch self {
        case let .entry(id): (entry: id, field: nil)
        case let .field(id, field): (entry: id, field: field)
        }
    }
}

/// What a source feeds the card. The real source reads the open vault and the
/// window; in this version only the Debug mock implements it. A source hands over
/// names, ids and masks, never a secret: it reads a value only when `type` is
/// called, into its own locked buffer.
@MainActor
protocol AutoTypeCardSource: ObservableObject {
    /// The window the press was made over.
    var target: AutoTypeTarget { get }
    /// Every entry the card may offer.
    var entries: [AutoTypeEntrySummary] { get }
    /// The entries matched to the window, and how.
    var matches: [AutoTypeMatch] { get }
    /// Which shortcut opened the card.
    var action: AutoTypeCardAction { get }
    /// Whether Touch ID comes before the list.
    var gate: AutoTypeCardGate { get }
    /// Whether some vault's entries are left out of an open list until its
    /// second password is typed; the card then says so under the list.
    var secondPasswordWaiting: Bool { get }

    /// Asks for Touch ID or the passkey; the source opens the gate when it passes.
    func unlock()
    /// Types `field` of `entry`, or its default sequence when `field` is nil. The
    /// source reads the value only now.
    func type(entry: AutoTypeEntryID, field: AutoTypeFieldID?)
    /// Saves a rule that lists `entry` first for this app and `pattern`, typing
    /// `field` or the whole entry, and trusts it when `trusted` is set. Returns
    /// whether the rule was saved; the card says "Associated" only then.
    @discardableResult
    func associate(entry: AutoTypeEntryID, field: AutoTypeFieldID?, pattern: String?, trusted: Bool) -> Bool
    /// Opens `entry` in the Secrets app, or the Secrets app itself when no entry
    /// is selected, and closes the card. Nothing is typed.
    func openInSecrets(entry: AutoTypeEntryID?)
    /// Opens the Shortcuts settings, and closes the card.
    func openShortcuts()
    /// Closes the card without typing.
    func close()
}

/// Defaults for sources with nothing behind a second password.
extension AutoTypeCardSource {
    /// No vault waits for its second password.
    var secondPasswordWaiting: Bool { false }
}

/// The card's layout for one press: its groups of entries in order, the row
/// selected when it opens, and whether trusting a rule is allowed.
struct AutoTypeCardPlan: Equatable, Sendable {
    /// A heading and the entries under it.
    struct Section: Equatable, Sendable {
        /// The heading's words.
        let heading: String
        /// Whether the heading warns: an unverified or unreviewed group.
        let warns: Bool
        /// The entries, in order.
        let entries: [AutoTypeEntryID]
    }

    /// The groups, top to bottom.
    let sections: [Section]
    /// The row selected when the card opens, or nil so the first arrow key picks.
    let selection: AutoTypeCardRow?
    /// Whether "Preselect this next time" may be turned on for a new rule. See
    /// `trustOffReason`.
    let canTrust: Bool
    /// The one line shown when the app has no identity, or nil.
    let unverifiedReason: String?
    /// The one line under the trust switch when it is off, or nil when it is on.
    let trustOffReason: String?

    /// Why a rule for `target` cannot be trusted, or nil when it can. Trust is per
    /// rule, an exact app plus a title pattern (D491's paper, sections 3 and 4):
    /// an app with no checkable identity cannot be trusted at all, and without a
    /// readable title the rule would be the whole app, which is never trusted.
    static func trustOffReason(_ target: AutoTypeTarget) -> String? {
        if let reason = target.identity.unverifiedReason { return reason }
        if target.title == nil { return "Without a readable window title, this rule can't be preselected." }
        return nil
    }

    /// The plan for `target`, its `entries` and `matches`, opened by `action`.
    ///
    /// The preselection rule is the paper's one rule: only a verified site or a
    /// trusted and reviewed rule qualifies, only when the app's identity was
    /// checked, and only when exactly one row qualifies. A tie selects nothing.
    /// A rule bound to one field selects nothing for a shortcut that asks for a
    /// different field.
    static func make(
        target: AutoTypeTarget, entries: [AutoTypeEntrySummary], matches: [AutoTypeMatch],
        action: AutoTypeCardAction
    ) -> AutoTypeCardPlan {
        let known = Set(entries.map(\.id))
        // Every match is judged against this window once, here, so the listing and
        // the preselection can never disagree about what a match is worth.
        let matches = matches.filter { known.contains($0.entry) }.map { normalised($0, target) }
        // The strongest match per entry decides where it is listed.
        var strongest: [AutoTypeEntryID: AutoTypeMatchKind] = [:]
        for match in matches {
            strongest[match.entry] = min(strongest[match.entry] ?? match.kind, match.kind)
        }

        var sections: [Section] = []
        for kind in [AutoTypeMatchKind.verifiedSite, .trustedRule, .rule, .titleOnly] {
            let group = entries.map(\.id).filter { strongest[$0] == kind }
            if !group.isEmpty {
                sections.append(Section(heading: heading(kind, target), warns: kind > .trustedRule, entries: group))
            }
        }
        let rest = entries.map(\.id).filter { strongest[$0] == nil }
        if !rest.isEmpty {
            sections.append(Section(heading: sections.isEmpty ? "Entries" : "Other entries", warns: false, entries: rest))
        }
        let low = entries.map(\.id).filter { strongest[$0] == .unreviewed }
        if !low.isEmpty {
            sections.append(Section(heading: heading(.unreviewed, target), warns: true, entries: low))
        }

        let selection = action == .chooser || action == .associate
            ? nil : preselection(entries: entries, matches: matches, action: action)
        return AutoTypeCardPlan(
            sections: sections, selection: selection,
            canTrust: trustOffReason(target) == nil, unverifiedReason: target.identity.unverifiedReason,
            trustOffReason: trustOffReason(target)
        )
    }

    /// `match` as it counts for `target`. With no checked identity nothing about
    /// the app is verified or trusted, so every stronger kind drops to an
    /// unverified rule. Without a readable window title a trusted rule could only
    /// be a rule for the whole app, which is never trusted, so it drops to an
    /// unverified rule too; a verified site does not rest on the title and keeps
    /// its kind.
    static func normalised(_ match: AutoTypeMatch, _ target: AutoTypeTarget) -> AutoTypeMatch {
        var kind = match.kind
        if !target.identity.isVerified, kind < .rule { kind = .rule }
        if target.title == nil, kind == .trustedRule { kind = .rule }
        return AutoTypeMatch(entry: match.entry, kind: kind, field: match.field)
    }

    /// The one row that qualifies for Return, or nil on none or a tie.
    private static func preselection(
        entries: [AutoTypeEntrySummary], matches: [AutoTypeMatch], action: AutoTypeCardAction
    ) -> AutoTypeCardRow? {
        let qualifying = Set(matches.filter(\.kind.mayPreselect).map { AutoTypeMatch(entry: $0.entry, kind: .trustedRule, field: $0.field) })
        guard qualifying.count == 1, let match = qualifying.first,
              let entry = entries.first(where: { $0.id == match.entry }) else { return nil }
        // A shortcut for a field the entry does not have selects nothing, so Return
        // never types the whole entry in its place.
        let wanted = action.role.map { entry.field($0)?.id }
        if case .some(.none) = wanted { return nil }
        // A rule bound to a field the entry no longer has (renamed or removed
        // since) selects nothing, rather than a row that is not drawn.
        if let bound = match.field, !entry.fields.contains(where: { $0.id == bound }) { return nil }
        switch (match.field, wanted ?? nil) {
        case (nil, nil):
            return .entry(entry.id)
        case let (nil, wanted?):
            return .field(entry.id, wanted)
        case let (bound?, nil):
            return .field(entry.id, bound)
        case let (bound?, wanted?):
            // A rule for one field never preselects another field's shortcut.
            return bound == wanted ? .field(entry.id, bound) : nil
        }
    }

    /// The heading over a group of `kind`.
    private static func heading(_ kind: AutoTypeMatchKind, _ target: AutoTypeTarget) -> String {
        switch kind {
        case .verifiedSite: "Verified site"
        case .trustedRule: "Associated with \(target.subject)"
        case .rule: "Associated, unverified"
        case .titleOnly: "Title only, unverified"
        case .unreviewed: "Imported rule, not reviewed"
        }
    }

    /// The entries in the order they are drawn.
    var order: [AutoTypeEntryID] { sections.flatMap(\.entries) }
}

/// A rule's window title pattern: `*` stands for any run of characters, `?` for
/// one, and case does not count. There are no regular expressions, so no pattern
/// can make matching slow.
///
/// A pattern with no fixed text (only `*`, `?` and spaces, or empty) matches
/// nothing. Such a rule would be the whole app under a title rule's name, and
/// it can arrive in an imported or shared vault, not only from this card, so the
/// matcher refuses it itself rather than trusting every place that saves one.
enum AutoTypeTitlePattern {
    /// Whether `title` matches `pattern`. Always false for a pattern with no
    /// fixed text.
    static func matches(_ pattern: String, _ title: String) -> Bool {
        guard hasFixedText(pattern) else { return false }
        return matches(Array(pattern.lowercased()), Array(title.lowercased()))
    }

    /// Whether `pattern` has at least one character that is not a wildcard and
    /// not white space.
    static func hasFixedText(_ pattern: String) -> Bool {
        pattern.contains { $0 != "*" && $0 != "?" && !$0.isWhitespace }
    }

    /// Glob matching on characters: each `*` remembers one place to come back to,
    /// so the work stays proportional to the two lengths multiplied.
    private static func matches(_ pattern: [Character], _ text: [Character]) -> Bool {
        var p = 0, t = 0, star = -1, mark = 0
        while t < text.count {
            if p < pattern.count, pattern[p] == "?" || pattern[p] == text[t] {
                p += 1
                t += 1
            } else if p < pattern.count, pattern[p] == "*" {
                star = p
                mark = t
                p += 1
            } else if star >= 0 {
                p = star + 1
                mark += 1
                t = mark
            } else {
                return false
            }
        }
        while p < pattern.count, pattern[p] == "*" { p += 1 }
        return p == pattern.count
    }
}
