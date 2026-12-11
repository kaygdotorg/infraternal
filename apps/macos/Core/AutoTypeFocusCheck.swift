/// Whether the auto-type card leaves the keyboard where it found it (#888).
///
/// The card's panel never activates this app: the app the person was typing in
/// stays frontmost and keeps the menu bar, the panel takes key focus only for
/// the card's own keys, and once the card closes, by Escape or by typing, the
/// keys belong to that app again. The Debug mock's focus probe
/// (`-AutoTypeFocusProbe`) takes a snapshot of focus before the card opens,
/// while it is open and after it closes, counts any activation of this app,
/// and judges them here. This file is plain logic, so the tests can check the
/// rule without a screen.

import Foundation

/// Focus at one moment, as this app sees it.
struct AutoTypeFocusSnapshot: Equatable, Sendable {
    /// Whether one of this app's windows is the key window.
    let keyIsOurs: Bool
    /// Whether the app itself reported being active, printed only: on macOS 26
    /// that reads true while the non-activating panel is key, with no
    /// activation (mac01, ab2a060e3c).
    let appIsActive: Bool
    /// The frontmost app's process id, or 0 when no app was frontmost.
    let front: Int32
    /// The process id of the app that owns the menu bar, or 0 when unknown.
    let menuBar: Int32
    /// The process whose window is the topmost ordinary one on screen, other
    /// than this app's, or 0 when there is none.
    let targetTop: Int32
}

/// The focus rule, judged on snapshots.
enum AutoTypeFocusCheck {
    /// Whether `before` can show anything: a real app other than this one was
    /// frontmost, owned the menu bar and had the topmost window, and this app
    /// held no key window. A target of 0 fails, because "the same app is still
    /// frontmost" would hold for any later moment that also has none.
    static func isFairStart(_ before: AutoTypeFocusSnapshot, me: Int32) -> Bool {
        before.front > 0 && before.front != me && !before.keyIsOurs
            && before.menuBar == before.front && before.targetTop == before.front
    }

    /// Whether the open card took the keys without taking the front: this app
    /// holds the key window, and the target is still frontmost and still owns
    /// the menu bar. The topmost ordinary window is judged only before and
    /// after the card, as the rule asks; while the card is up it is printed.
    static func opened(before: AutoTypeFocusSnapshot, open: AutoTypeFocusSnapshot, me: Int32) -> Bool {
        isFairStart(before, me: me) && open.keyIsOurs
            && open.front == before.front && open.menuBar == before.front
    }

    /// Whether, after the card closed, the keys went back: this app holds no
    /// key window, and the target is frontmost, owns the menu bar and has the
    /// topmost window again.
    static func returned(before: AutoTypeFocusSnapshot, after: AutoTypeFocusSnapshot, me: Int32) -> Bool {
        isFairStart(before, me: me) && !after.keyIsOurs
            && after.front == before.front && after.menuBar == before.front && after.targetTop == before.front
    }
}

/// One focus probe run, judged as it goes: a fair start, then each open and
/// close in turn, with any activation of this app failing the whole run.
///
/// A run passes only once it has seen every stage, in order: the card shown
/// and settled open, closed by Escape, shown and settled open again, closed by
/// Return. A run that stops short, skips a stage or meets one out of order
/// fails, so a probe that never reached a stage cannot pass by default.
struct AutoTypeFocusRun: Equatable, Sendable {
    /// What each stage of a whole run is, in order.
    enum Stage: Equatable, Sendable {
        /// The card is up: just shown, or settled a turn later.
        case open
        /// The card closed.
        case close
    }

    /// Every stage of a whole run: shown, open, Escape, shown again, open
    /// again, Return.
    static let stages: [Stage] = [.open, .open, .close, .open, .open, .close]

    /// This app's process id.
    let me: Int32
    /// Focus before the card first opened.
    let before: AutoTypeFocusSnapshot
    /// Whether the start and every stage so far kept the rule.
    private(set) var ok: Bool
    /// How many stages have been judged.
    private(set) var seen = 0

    /// Whether the run passed: every stage kept the rule and all of them were
    /// seen, in order.
    var passed: Bool { ok && seen == Self.stages.count }

    /// A run starting from `before`; it fails at once if the start is unfair.
    init(before: AutoTypeFocusSnapshot, me: Int32) {
        self.me = me
        self.before = before
        ok = AutoTypeFocusCheck.isFairStart(before, me: me)
    }

    /// This app was told it is becoming or has become active: the run fails.
    mutating func activated() {
        ok = false
    }

    /// The card is up, just shown or settled, as `snapshot` saw it.
    mutating func open(_ snapshot: AutoTypeFocusSnapshot) {
        ok = next(.open) && ok && AutoTypeFocusCheck.opened(before: before, open: snapshot, me: me)
    }

    /// The card closed, as `snapshot` saw it afterwards. `expectedCause` says
    /// whether it closed the way this stage needs (Escape first, then Return).
    mutating func closed(_ snapshot: AutoTypeFocusSnapshot, expectedCause: Bool) {
        ok = next(.close) && ok && expectedCause
            && AutoTypeFocusCheck.returned(before: before, after: snapshot, me: me)
    }

    /// Counts a stage of kind `stage`, and says whether it is the one due.
    private mutating func next(_ stage: Stage) -> Bool {
        defer { seen += 1 }
        return seen < Self.stages.count && Self.stages[seen] == stage
    }
}
