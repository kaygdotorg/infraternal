/// The auto-type sequence language: what a sequence may say, and how it is read (#888).
///
/// A sequence tells auto-type what to type into the window in front: field
/// placeholders such as `{USERNAME}` and `{PASSWORD}`, plain text, special keys
/// such as `{TAB}` and `{ENTER}`, Shift held for one key (`+{TAB}`), and pauses.
/// The default is ``AutoTypeSequence/defaultText``.
///
/// Sequences come from vaults, and a vault can be imported or shared, so this
/// parser reads untrusted text. It follows the design paper
/// (`docs/design/secrets-auto-type.md`, section 4, "the medium set") and the
/// build plan (`docs/design/auto-type-slices.md`, slice S1):
/// - a fixed grammar, read once from left to right, with no regular expressions;
/// - no Control, Option, Command or Super modifier, no repeat count, no command,
///   no reference to another entry and nothing that reaches the clipboard, so a
///   sequence can never open a launcher, switch windows or run a program;
/// - hard limits on length, steps and pauses (``AutoTypeSequenceLimits``).
///
/// The parser never sees a secret: a placeholder names a field, and the value is
/// read from the vault only when the run types it. An error names what is wrong
/// and where (a position), never the text of the sequence, because the card and
/// the logs never show a sequence's literal text.

import Foundation

/// The limits every sequence must stay within. These are defaults to confirm
/// with kayg (owner question 6 in `docs/design/auto-type-slices.md`); a sequence
/// over any of them is refused as a whole, never cut short.
enum AutoTypeSequenceLimits {
    /// The longest sequence text, in UTF-16 code units.
    static let maxLength = 1_024
    /// The most steps one sequence may have.
    static let maxSteps = 256
    /// The longest single pause, `{DELAY n}`, in milliseconds.
    static let maxPauseMilliseconds = 10_000
    /// The longest time all pauses of a sequence may add up to, in milliseconds.
    static let maxTotalPauseMilliseconds = 30_000
    /// The longest wait between keys that `{DELAY=n}` may set, in milliseconds.
    static let maxKeyDelayMilliseconds = 500
    /// The longest custom field name in `{S:name}`, in characters.
    static let maxFieldNameLength = 128
}

/// A field of an entry that a placeholder names. Its value is read from the
/// vault only at the moment it is typed.
enum AutoTypeSequenceField: Hashable, Sendable {
    /// `{USERNAME}`.
    case userName
    /// `{PASSWORD}`, always a secret field.
    case password
    /// `{URL}`.
    case url
    /// `{NOTES}`.
    case notes
    /// `{TITLE}`, the entry's own title field.
    case title
    /// `{TOTP}`: the computed one-time code, never its seed.
    case code
    /// `{S:name}`: a named custom field. It is a secret field when the entry marks
    /// it protected, which only the vault knows (see ``AutoTypeSequence/isSecret(at:protected:)``).
    case custom(String)

    /// The field's name as the card says it, for the sequence summary.
    var label: String {
        switch self {
        case .userName: "User name"
        case .password: "Password"
        case .url: "URL"
        case .notes: "Notes"
        case .title: "Title"
        case .code: "One-time code"
        case let .custom(name): name
        }
    }
}

/// A key that is not a character.
enum AutoTypeSpecialKey: Hashable, Sendable {
    /// `{TAB}`.
    case tab
    /// `{ENTER}`.
    case enter
    /// `{ESC}`.
    case escape
    /// `{UP}`.
    case up
    /// `{DOWN}`.
    case down
    /// `{LEFT}`.
    case left
    /// `{RIGHT}`.
    case right
    /// `{HOME}`.
    case home
    /// `{END}`.
    case end
    /// `{BACKSPACE}`.
    case backspace
    /// `{DELETE}`, the forward delete key.
    case delete
    /// `{F1}` to `{F16}`: the number is always within 1...16.
    case function(Int)

    /// The key's name as the card says it, for the sequence summary.
    var label: String {
        switch self {
        case .tab: "Tab"
        case .enter: "Enter"
        case .escape: "Escape"
        case .up: "Up"
        case .down: "Down"
        case .left: "Left"
        case .right: "Right"
        case .home: "Home"
        case .end: "End"
        case .backspace: "Backspace"
        case .delete: "Delete"
        case let .function(number): "F\(number)"
        }
    }

    /// The key a placeholder name stands for, or nil when the name is not one of
    /// ours. `name` is already upper-cased.
    static func named(_ name: String) -> AutoTypeSpecialKey? {
        switch name {
        case "TAB": return .tab
        case "ENTER": return .enter
        case "ESC": return .escape
        case "UP": return .up
        case "DOWN": return .down
        case "LEFT": return .left
        case "RIGHT": return .right
        case "HOME": return .home
        case "END": return .end
        case "BACKSPACE": return .backspace
        case "DELETE": return .delete
        default: break
        }
        // F1 to F16: an F and one or two digits, no leading zero.
        guard name.hasPrefix("F"), name.count >= 2, name.count <= 3 else { return nil }
        let digits = name.dropFirst()
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.first != "0",
              let number = Int(digits), (1...16).contains(number) else { return nil }
        return .function(number)
    }
}

/// One step of a sequence, in the order it is typed.
enum AutoTypeStep: Hashable, Sendable {
    /// Plain text written in the sequence itself. It is never a secret, but the
    /// card still never shows it.
    case text(String)
    /// One ASCII letter typed with Shift held (`+a`), stored as the letter typed.
    case shiftedLetter(Character)
    /// A field's value, read from the vault when this step is typed.
    case field(AutoTypeSequenceField)
    /// A special key, with Shift held for it or not (`+{TAB}` is Shift-Tab).
    case key(AutoTypeSpecialKey, shift: Bool)
    /// `{DELAY n}`: wait this many milliseconds before the next step.
    case pause(milliseconds: Int)
    /// `{DELAY=n}`: from here on, wait this many milliseconds between keys.
    case keyDelay(milliseconds: Int)
}

/// Why a sequence was refused. Each case says what is wrong and, where it
/// helps, the position (counted in Unicode scalars from 0). No case carries the
/// sequence's text.
enum AutoTypeSequenceError: Error, Equatable, Sendable {
    /// The sequence has nothing in it.
    case empty
    /// It is longer than ``AutoTypeSequenceLimits/maxLength``.
    case tooLong
    /// It has more steps than ``AutoTypeSequenceLimits/maxSteps``.
    case tooManySteps
    /// A `{` with no `}` after it, a `}` with no `{` before it, or a `{` inside a placeholder.
    case unbalancedBrace(at: Int)
    /// A placeholder this language does not have.
    case unknownPlaceholder(at: Int)
    /// A key this language leaves out on purpose (`{INSERT}`, `{CAPSLOCK}`,
    /// `{PGUP}`, `{PGDN}`, `{CLEARFIELD}`).
    case forbiddenKey(at: Int)
    /// A Control (`^`), Option or Alt (`%`), Command or Super (`#`) modifier, or
    /// `~`, which another program reads as Enter.
    case forbiddenModifier(at: Int)
    /// A repeat count, such as `{TAB 3}` or `{KEY X}`.
    case repeatCount(at: Int)
    /// A reference to another entry, a text conversion or any other placeholder
    /// that reaches outside this entry (`{REF:...}`, `{T-CONV:...}` and the like).
    case reference(at: Int)
    /// A control character (a line break, a tab character and the like) in the text.
    case controlCharacter(at: Int)
    /// A `+` that is not followed by an ASCII letter or a special key.
    case shiftWithoutKey(at: Int)
    /// A pause or key delay that is not a plain number.
    case badNumber(at: Int)
    /// One pause longer than ``AutoTypeSequenceLimits/maxPauseMilliseconds``.
    case pauseTooLong(at: Int)
    /// All pauses together longer than ``AutoTypeSequenceLimits/maxTotalPauseMilliseconds``.
    case pausesTooLong
    /// A key delay longer than ``AutoTypeSequenceLimits/maxKeyDelayMilliseconds``.
    case keyDelayTooLong(at: Int)
    /// `{S:}` with no name, or a name longer than ``AutoTypeSequenceLimits/maxFieldNameLength``.
    case badFieldName(at: Int)
}

/// A sequence that passed every check, as steps ready to type.
struct AutoTypeSequence: Equatable, Sendable {
    /// The default sequence: user name, Tab, password, Enter.
    static let defaultText = "{USERNAME}{TAB}{PASSWORD}{ENTER}"

    /// The steps in order. Never empty, and within every limit.
    let steps: [AutoTypeStep]

    /// Reads `text`, or says why it is refused. The whole sequence is refused on
    /// the first problem; nothing is ever typed from a part of it.
    static func parse(_ text: String) -> Result<AutoTypeSequence, AutoTypeSequenceError> {
        var parser = AutoTypeSequenceParser(text)
        return parser.run().map(AutoTypeSequence.init(steps:))
    }

    /// The fields this sequence names. The run asks the vault for these and no
    /// others.
    var fields: Set<AutoTypeSequenceField> {
        var named = Set<AutoTypeSequenceField>()
        for step in steps {
            if case let .field(field) = step { named.insert(field) }
        }
        return named
    }

    /// What the card shows for this sequence: field and key names in order, with
    /// any run of plain text as one "Text". Never a literal or a value.
    var summary: [String] {
        var names: [String] = []
        for step in steps {
            let name: String
            switch step {
            case .text, .shiftedLetter: name = "Text"
            case let .field(field): name = field.label
            case let .key(key, shift): name = shift ? "Shift-\(key.label)" : key.label
            case .pause: name = "Pause"
            case .keyDelay: name = "Slower typing"
            }
            // Text next to text reads as one item.
            if name == "Text", names.last == "Text" { continue }
            names.append(name)
        }
        return names
    }

    /// Whether the step at `index` is meant to move focus to another field: Tab,
    /// Shift-Tab, or Enter followed by a pause (paper section 1, step 6). After
    /// such a step, the run waits for focus to settle before a secret is typed.
    func movesFocus(at index: Int) -> Bool {
        guard steps.indices.contains(index) else { return false }
        switch steps[index] {
        case .key(.tab, _):
            return true
        case .key(.enter, _):
            guard steps.indices.contains(index + 1) else { return false }
            if case .pause = steps[index + 1] { return true }
            return false
        default:
            return false
        }
    }

    /// Whether the step at `index` types a secret field: the password, or a custom
    /// field whose name is in `protected` (the entry's protected fields, which
    /// only the vault knows). A secret goes only into a secure text field. The
    /// one-time code is not a secret field for that rule (paper section 1), though
    /// it is still read and wiped like one.
    func isSecret(at index: Int, protected: Set<String>) -> Bool {
        guard steps.indices.contains(index) else { return false }
        switch steps[index] {
        case .field(.password): return true
        case let .field(.custom(name)): return protected.contains(name)
        default: return false
        }
    }
}

/// Whether a character may be typed from a value or from sequence text: no
/// control character and no line or paragraph separator, since a line break
/// would act as Enter (and in a terminal, run a command).
extension AutoTypeSequence {
    /// Whether `scalar` may be typed.
    static func mayType(_ scalar: Unicode.Scalar) -> Bool { !AutoTypeSequenceParser.isControl(scalar) }
}

/// Reads one sequence from left to right. Used only by ``AutoTypeSequence/parse(_:)``.
private struct AutoTypeSequenceParser {
    /// The sequence, one Unicode scalar per element, so positions are exact.
    private let scalars: [Unicode.Scalar]
    /// The text's length in UTF-16 units, for the length limit.
    private let utf16Length: Int
    /// The position being read.
    private var position = 0
    /// The steps read so far.
    private var steps: [AutoTypeStep] = []
    /// Plain text read since the last other step.
    private var pendingText = String.UnicodeScalarView()
    /// All pauses so far, in milliseconds.
    private var pausedMilliseconds = 0

    /// `{`, written as a number so no brace sits in a string in this file.
    private static let openBrace = Unicode.Scalar(UInt8(0x7B))
    /// `}`.
    private static let closeBrace = Unicode.Scalar(UInt8(0x7D))
    /// The longest text between braces that any placeholder of ours needs.
    private static let maxPlaceholderLength = 6 + AutoTypeSequenceLimits.maxFieldNameLength
    /// Keys left out of the language on purpose (paper section 4).
    private static let forbiddenKeys: Set<String> = ["INSERT", "INS", "CAPSLOCK", "PGUP", "PGDN", "CLEARFIELD",
                                                     "NUMLOCK", "SCROLLLOCK", "PRTSC", "BREAK", "WIN", "LWIN",
                                                     "RWIN", "APPS", "VKEY", "VKEY-NX", "VKEY-EX"]

    /// A parser for `text`.
    init(_ text: String) {
        scalars = Array(text.unicodeScalars)
        utf16Length = text.utf16.count
    }

    /// Reads the whole sequence.
    mutating func run() -> Result<[AutoTypeStep], AutoTypeSequenceError> {
        if scalars.isEmpty { return .failure(.empty) }
        if utf16Length > AutoTypeSequenceLimits.maxLength { return .failure(.tooLong) }
        while position < scalars.count {
            if let error = readOne() { return .failure(error) }
            if steps.count > AutoTypeSequenceLimits.maxSteps { return .failure(.tooManySteps) }
        }
        flushText()
        if steps.count > AutoTypeSequenceLimits.maxSteps { return .failure(.tooManySteps) }
        return .success(steps)
    }

    /// Reads the step at `position` and moves past it, or returns why it is refused.
    private mutating func readOne() -> AutoTypeSequenceError? {
        let scalar = scalars[position]
        let at = position
        switch scalar {
        case Self.openBrace:
            let found: (body: String, end: Int)
            switch placeholderBody() {
            case let .found(body, end): found = (body, end)
            case .unbalanced: return .unbalancedBrace(at: at)
            case let .tooLong(start): return Self.tooLong(start, at: at)
            }
            position = found.end + 1
            return placeholder(found.body, at: at, shift: false)
        case Self.closeBrace:
            return .unbalancedBrace(at: at)
        case "+":
            return shifted(at: at)
        case "^", "%", "#", "~":
            return .forbiddenModifier(at: at)
        default:
            if Self.isControl(scalar) { return .controlCharacter(at: at) }
            pendingText.append(scalar)
            position += 1
            return nil
        }
    }

    /// Reads `+` and the one key it holds Shift for: an ASCII letter or a special key.
    private mutating func shifted(at: Int) -> AutoTypeSequenceError? {
        let next = at + 1
        guard next < scalars.count else { return .shiftWithoutKey(at: at) }
        let scalar = scalars[next]
        if scalar.isASCII, scalar.properties.isAlphabetic {
            flushText()
            steps.append(.shiftedLetter(Character(Self.asciiUpper(String(scalar)))))
            position = next + 1
            return nil
        }
        guard scalar == Self.openBrace else { return .shiftWithoutKey(at: at) }
        position = next
        let found: (body: String, end: Int)
        switch placeholderBody() {
        case let .found(body, end): found = (body, end)
        case .unbalanced: return .unbalancedBrace(at: next)
        case let .tooLong(start): return Self.tooLong(start, at: next)
        }
        position = found.end + 1
        return placeholder(found.body, at: next, shift: true)
    }

    /// What scanning one placeholder found.
    private enum PlaceholderScan {
        /// Its text and where its `}` is.
        case found(String, Int)
        /// No `}`, or another `{` or a control character came first.
        case unbalanced
        /// Longer than any placeholder of ours; its first characters, to tell a
        /// field name that is too long from an unknown placeholder.
        case tooLong(String)
    }

    /// Scans the placeholder whose `{` is at `position`.
    private func placeholderBody() -> PlaceholderScan {
        var body = String.UnicodeScalarView()
        var index = position + 1
        while index < scalars.count {
            let scalar = scalars[index]
            if scalar == Self.closeBrace { return .found(String(body), index) }
            if scalar == Self.openBrace || Self.isControl(scalar) { return .unbalanced }
            if body.count >= Self.maxPlaceholderLength { return .tooLong(String(body)) }
            body.append(scalar)
            index += 1
        }
        return .unbalanced
    }

    /// The error for a placeholder that is too long: a field name that is too
    /// long when it starts with `S:`, otherwise not one of ours.
    private static func tooLong(_ start: String, at: Int) -> AutoTypeSequenceError {
        asciiUpper(String(start.prefix(2))) == "S:" ? .badFieldName(at: at) : .unknownPlaceholder(at: at)
    }

    /// `text` with only the ASCII letters a to z made upper case. Full Unicode
    /// case mapping would let `ſ` read as `S` or a dotless `ı` as `I`, so a
    /// fixed grammar never uses it.
    static func asciiUpper(_ text: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            if (0x61...0x7A).contains(scalar.value), let upper = Unicode.Scalar(scalar.value - 0x20) {
                out.append(upper)
            } else {
                out.append(scalar)
            }
        }
        return String(out)
    }

    /// Standard field names, as another manager's `{S:...}` might map them, that
    /// a custom field placeholder may not use (paper section 7: `custom:password`
    /// against `std:password`).
    private static let standardNames: Set<String> = ["TITLE", "USERNAME", "USER NAME", "PASSWORD", "URL", "NOTES", "TOTP", "OTP"]

    /// Turns one placeholder's text into a step. `at` is where its `{` is, and
    /// `shift` says a `+` came before it (allowed for special keys only).
    private mutating func placeholder(_ body: String, at: Int, shift: Bool) -> AutoTypeSequenceError? {
        // A named custom field keeps its name as written.
        if body.count >= 2, Self.asciiUpper(String(body.prefix(2))) == "S:" {
            if shift { return .shiftWithoutKey(at: at) }
            let name = String(body.dropFirst(2))
            guard !name.isEmpty, name.count <= AutoTypeSequenceLimits.maxFieldNameLength,
                  !Self.standardNames.contains(Self.asciiUpper(name)) else {
                return .badFieldName(at: at)
            }
            return add(.field(.custom(name)))
        }
        let upper = Self.asciiUpper(body)
        if let key = AutoTypeSpecialKey.named(upper) { return add(.key(key, shift: shift)) }
        // Everything below is not a key, so Shift cannot apply to it.
        if shift { return .shiftWithoutKey(at: at) }
        switch upper {
        case "USERNAME": return add(.field(.userName))
        case "PASSWORD": return add(.field(.password))
        case "URL": return add(.field(.url))
        case "NOTES": return add(.field(.notes))
        case "TITLE": return add(.field(.title))
        case "TOTP": return add(.field(.code))
        case "LEFTBRACE":
            pendingText.append(Self.openBrace)
            return nil
        case "RIGHTBRACE":
            pendingText.append(Self.closeBrace)
            return nil
        default:
            break
        }
        if upper.hasPrefix("DELAY=") {
            guard let value = Self.number(upper.dropFirst(6)) else { return .badNumber(at: at) }
            guard value <= AutoTypeSequenceLimits.maxKeyDelayMilliseconds else { return .keyDelayTooLong(at: at) }
            return add(.keyDelay(milliseconds: value))
        }
        if upper.hasPrefix("DELAY ") {
            guard let value = Self.number(upper.dropFirst(6)) else { return .badNumber(at: at) }
            guard value <= AutoTypeSequenceLimits.maxPauseMilliseconds else { return .pauseTooLong(at: at) }
            pausedMilliseconds += value
            guard pausedMilliseconds <= AutoTypeSequenceLimits.maxTotalPauseMilliseconds else {
                return .pausesTooLong
            }
            return add(.pause(milliseconds: value))
        }
        return refusal(upper, at: at)
    }

    /// Says why a placeholder that is not ours is refused, as precisely as possible.
    private func refusal(_ upper: String, at: Int) -> AutoTypeSequenceError {
        if Self.forbiddenKeys.contains(upper) { return .forbiddenKey(at: at) }
        // `{TAB 3}`, `{KEY X}`: a key name and a count.
        if let space = upper.firstIndex(of: " ") {
            let head = String(upper[..<space])
            if head == "KEY" || AutoTypeSpecialKey.named(head) != nil || Self.forbiddenKeys.contains(head) {
                return .repeatCount(at: at)
            }
        }
        // `{REF:...}`, `{T-CONV:...}`, `{T-REPLACE-RX:...}`, `{URL:HOST}`, `{CMD:...}`
        // and anything else with a colon reaches beyond the entry's own fields.
        if upper.contains(":") { return .reference(at: at) }
        return .unknownPlaceholder(at: at)
    }

    /// Adds `step` after any pending text.
    private mutating func add(_ step: AutoTypeStep) -> AutoTypeSequenceError? {
        flushText()
        steps.append(step)
        return nil
    }

    /// Ends the current run of plain text as one step.
    private mutating func flushText() {
        guard !pendingText.isEmpty else { return }
        steps.append(.text(String(pendingText)))
        pendingText = String.UnicodeScalarView()
    }

    /// A plain decimal number of one to six ASCII digits, or nil.
    private static func number(_ text: Substring) -> Int? {
        guard !text.isEmpty, text.count <= 6, text.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return Int(text)
    }

    /// Whether `scalar` is a control character or a line or paragraph separator,
    /// none of which a sequence may type as text: a line break would act as Enter.
    /// The typing run applies the same test to field values.
    static func isControl(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x00...0x1F, 0x7F...0x9F, 0x2028, 0x2029: return true
        default: return false
        }
    }
}
