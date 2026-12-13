/// Tests of the auto-type sequence language (`Core/AutoTypeSequence.swift`, #888, plan slice S1).
///
/// The table rows follow the design paper's section 7 parser rows: the medium set
/// is accepted, everything left out is refused with its reason, the limits hold,
/// and random input never traps and always ends.

import Foundation

/// Parses `text`, or nil when it is refused.
func parsedSteps(_ text: String) -> [AutoTypeStep]? {
    try? AutoTypeSequence.parse(text).get().steps
}

/// The reason `text` is refused, or nil when it parses.
func refusal(_ text: String) -> AutoTypeSequenceError? {
    if case let .failure(error) = AutoTypeSequence.parse(text) { return error }
    return nil
}

/// A small deterministic generator, so a failing generated case can be replayed.
struct SequenceTestRandom {
    /// The generator's state.
    var state: UInt64

    /// The next number in 0..<bound.
    mutating func next(_ bound: Int) -> Int {
        // xorshift64: enough spread for test input, and the same on every Mac.
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        return Int(state % UInt64(bound))
    }
}

/// Runs every sequence test; called from `main.swift`.
func sequenceTests() {
    checks.test("the default sequence is user name, Tab, password, Enter") {
        checks.equal(parsedSteps(AutoTypeSequence.defaultText),
                     [.field(.userName), .key(.tab, shift: false), .field(.password), .key(.enter, shift: false)])
        let sequence = try AutoTypeSequence.parse(AutoTypeSequence.defaultText).get()
        checks.equal(sequence.summary, ["User name", "Tab", "Password", "Enter"])
        checks.equal(sequence.fields, [.userName, .password])
    }

    checks.test("every placeholder of the medium set parses, in any case") {
        checks.equal(parsedSteps("{username}{Password}{URL}{notes}{TITLE}{totp}"),
                     [.field(.userName), .field(.password), .field(.url), .field(.notes), .field(.title), .field(.code)])
        checks.equal(parsedSteps("{S:PIN}{s:Recovery email}"),
                     [.field(.custom("PIN")), .field(.custom("Recovery email"))])
        let keys: [(String, AutoTypeSpecialKey)] = [
            ("TAB", .tab), ("ENTER", .enter), ("ESC", .escape), ("UP", .up), ("DOWN", .down), ("LEFT", .left),
            ("RIGHT", .right), ("HOME", .home), ("END", .end), ("BACKSPACE", .backspace), ("DELETE", .delete),
            ("F1", .function(1)), ("F12", .function(12)), ("F16", .function(16)),
        ]
        for (name, key) in keys {
            checks.equal(parsedSteps("{\(name)}"), [.key(key, shift: false)])
        }
    }

    checks.test("text, braces, Shift, delays") {
        checks.equal(parsedSteps("ab{LEFTBRACE}c{RIGHTBRACE}"), [.text("ab{c}")])
        checks.equal(parsedSteps("+{TAB}"), [.key(.tab, shift: true)])
        checks.equal(parsedSteps("x+ay"), [.text("x"), .shiftedLetter("A"), .text("y")])
        checks.equal(parsedSteps("{DELAY 250}{DELAY=20}"), [.pause(milliseconds: 250), .keyDelay(milliseconds: 20)])
        checks.equal(parsedSteps("caf\u{E9} \u{1F511}"), [.text("caf\u{E9} \u{1F511}")])
        let sequence = try AutoTypeSequence.parse("{USERNAME}ab+c{ENTER}{DELAY 500}{S:PIN}").get()
        checks.equal(sequence.summary, ["User name", "Text", "Enter", "Pause", "PIN"])
    }

    checks.test("focus-moving steps and secret steps are told apart") {
        let sequence = try AutoTypeSequence.parse("{USERNAME}{TAB}{PASSWORD}+{TAB}{ENTER}{DELAY 100}{S:PIN}{ENTER}{TOTP}").get()
        let moves = sequence.steps.indices.filter { sequence.movesFocus(at: $0) }
        checks.equal(moves, [1, 3, 4])
        let secrets = sequence.steps.indices.filter { sequence.isSecret(at: $0, protected: ["PIN"]) }
        checks.equal(secrets, [2, 6])
        // Unprotected, the custom field is not a secret; the code never is.
        checks.equal(sequence.steps.indices.filter { sequence.isSecret(at: $0, protected: []) }, [2])
        checks.expect(!sequence.movesFocus(at: 99) && !sequence.isSecret(at: -1, protected: []), "out of range is false")
    }

    checks.test("modifiers, commands, repeats and references are refused") {
        checks.equal(refusal("^v"), .forbiddenModifier(at: 0))
        checks.equal(refusal("a%{TAB}"), .forbiddenModifier(at: 1))
        checks.equal(refusal("#r"), .forbiddenModifier(at: 0))
        checks.equal(refusal("~"), .forbiddenModifier(at: 0))
        checks.equal(refusal("{INSERT}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{CAPSLOCK}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{PGUP}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{PGDN}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{CLEARFIELD}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{WIN}"), .forbiddenKey(at: 0))
        checks.equal(refusal("{TAB 3}"), .repeatCount(at: 0))
        checks.equal(refusal("{KEY X}"), .repeatCount(at: 0))
        checks.equal(refusal("{REF:P@I:1234}"), .reference(at: 0))
        checks.equal(refusal("{T-CONV:/x/u/}"), .reference(at: 0))
        checks.equal(refusal("{T-REPLACE-RX:/a/b/c/}"), .reference(at: 0))
        checks.equal(refusal("{CMD:/calc/}"), .reference(at: 0))
        checks.equal(refusal("{URL:HOST}"), .reference(at: 0))
        checks.equal(refusal("{CLIPBOARD}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("{PICKCHARS}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("{F0}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("{F17}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("{F01}"), .unknownPlaceholder(at: 0))
    }

    checks.test("broken text is refused") {
        checks.equal(refusal(""), .empty)
        checks.equal(refusal("{TAB"), .unbalancedBrace(at: 0))
        checks.equal(refusal("a}"), .unbalancedBrace(at: 1))
        checks.equal(refusal("{TA{B}"), .unbalancedBrace(at: 0))
        checks.equal(refusal("{}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("a\nb"), .controlCharacter(at: 1))
        checks.equal(refusal("a\tb"), .controlCharacter(at: 1))
        checks.equal(refusal("a\u{2028}"), .controlCharacter(at: 1))
        checks.equal(refusal("+"), .shiftWithoutKey(at: 0))
        checks.equal(refusal("+1"), .shiftWithoutKey(at: 0))
        checks.equal(refusal("+\u{E9}"), .shiftWithoutKey(at: 0))
        checks.equal(refusal("+{PASSWORD}"), .shiftWithoutKey(at: 1))
        checks.equal(refusal("+{S:PIN}"), .shiftWithoutKey(at: 1))
        checks.equal(refusal("{S:}"), .badFieldName(at: 0))
        checks.equal(refusal("{DELAY x}"), .badNumber(at: 0))
        checks.equal(refusal("{DELAY -1}"), .badNumber(at: 0))
        checks.equal(refusal("{DELAY=}"), .badNumber(at: 0))
    }

    checks.test("placeholders read ASCII case only; standard names are not custom fields") {
        // Full Unicode case mapping would read the long s as S and dotless i as I.
        checks.equal(refusal("{\u{17F}:PIN}"), .reference(at: 0))
        checks.equal(refusal("{t\u{131}tle}"), .unknownPlaceholder(at: 0))
        checks.expect(parsedSteps("{s:PIN}{title}") != nil, "lower-case ASCII still parses")
        for name in ["Password", "password", "UserName", "User Name", "URL", "Notes", "Title", "TOTP", "otp"] {
            checks.equal(refusal("{S:\(name)}"), .badFieldName(at: 0))
        }
        checks.expect(parsedSteps("{S:Password2}") != nil, "only the exact standard names are refused")
        // A placeholder too long for any of ours says what it was.
        checks.equal(refusal("{" + String(repeating: "X", count: 300) + "}"), .unknownPlaceholder(at: 0))
        checks.equal(refusal("{S:" + String(repeating: "n", count: 200) + "}"), .badFieldName(at: 0))
        checks.equal(refusal("{s:" + String(repeating: "n", count: 200) + "}"), .badFieldName(at: 0))
    }

    checks.test("the run's test for typeable characters is the parser's") {
        for scalar: Unicode.Scalar in ["\n", "\t", "\r", "\u{0}", "\u{7F}", "\u{85}", "\u{9F}", "\u{2028}", "\u{2029}"] {
            checks.expect(!AutoTypeSequence.mayType(scalar), "U+\(String(scalar.value, radix: 16)) is refused")
        }
        for scalar: Unicode.Scalar in ["a", " ", "\u{E9}", "\u{1F511}", "\u{A0}"] {
            checks.expect(AutoTypeSequence.mayType(scalar), "U+\(String(scalar.value, radix: 16)) may be typed")
        }
    }

    checks.test("the limits hold, and an error never carries the text") {
        let limit = AutoTypeSequenceLimits.self
        checks.equal(refusal("{DELAY \(limit.maxPauseMilliseconds + 1)}"), .pauseTooLong(at: 0))
        checks.expect(refusal("{DELAY \(limit.maxPauseMilliseconds)}") == nil, "the cap itself is allowed")
        checks.equal(refusal(String(repeating: "{DELAY 10000}", count: 4)), .pausesTooLong)
        checks.expect(refusal(String(repeating: "{DELAY 10000}", count: 3)) == nil, "exactly the total cap")
        checks.equal(refusal("{DELAY=\(limit.maxKeyDelayMilliseconds + 1)}"), .keyDelayTooLong(at: 0))
        checks.equal(refusal(String(repeating: "a", count: limit.maxLength + 1)), .tooLong)
        checks.expect(refusal(String(repeating: "a", count: limit.maxLength)) == nil, "exactly the length cap")
        // Length counts UTF-16 units: a character outside the basic plane is two.
        checks.equal(refusal(String(repeating: "\u{1F511}", count: limit.maxLength / 2 + 1)), .tooLong)
        // "+a" is one step in two characters, so the step cap is hit before the length cap.
        checks.equal(refusal(String(repeating: "+a", count: limit.maxSteps + 1)), .tooManySteps)
        checks.equal(refusal(String(repeating: "+a", count: limit.maxSteps) + "x"), .tooManySteps)
        checks.expect(refusal(String(repeating: "+a", count: limit.maxSteps)) == nil, "exactly the step cap")
        checks.equal(refusal("{S:\(String(repeating: "n", count: limit.maxFieldNameLength + 1))}"),
                     .badFieldName(at: 0))
        checks.expect(refusal("{S:\(String(repeating: "n", count: limit.maxFieldNameLength))}") == nil,
                      "exactly the name cap")
        // No error case holds a String, so no refusal can echo the sequence.
        let error = refusal("{REF:secret-looking-text}")
        checks.expect(!String(describing: error).contains("secret-looking-text"), "the reason names no text")
    }

    checks.test("random input never traps and always ends") {
        var random = SequenceTestRandom(state: 0x9E37_79B9_7F4A_7C15)
        let pieces = ["{", "}", "+", "^", "%", "#", "~", "a", "Z", "1", " ", "=", ":", "S", "DELAY", "TAB", "F1",
                      "\n", "\u{1F511}", "\u{E9}", "USERNAME", "{TAB}", "{DELAY 9999}", "{S:", "REF:"]
        var parsed = 0
        for _ in 0..<5_000 {
            var text = ""
            for _ in 0..<random.next(40) { text += pieces[random.next(pieces.count)] }
            if case let .success(sequence) = AutoTypeSequence.parse(text) {
                parsed += 1
                checks.expect(!sequence.steps.isEmpty && sequence.steps.count <= AutoTypeSequenceLimits.maxSteps,
                              "a parsed sequence is within the limits")
            }
        }
        checks.expect(parsed > 0, "some generated sequences parse")
    }

    checks.test("the parser uses no regular expression") {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Core/AutoTypeSequence.swift")
        let text = try String(contentsOf: source, encoding: .utf8)
        checks.expect(!text.contains("NSRegularExpression") && !text.contains("Regex") && !text.contains("#/"),
                      "no regular expression in the sequence parser")
    }
}
