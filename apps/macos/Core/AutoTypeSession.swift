/// What ends an auto-type card or run early, and what it does to the clocks
/// (#888, plan slice S4: "Lock, sleep, screen lock, fast user switch and any
/// preset change close an open card and wipe any run").
///
/// ``AutoTypeSession`` is the one object the Mac app keeps for auto-type. It
/// knows the open card (by the closure that closes it), the lender of the run in
/// progress, and the clocks (``AutoTypeHolds``). The Mac's listeners
/// (`App/MacSystem.swift`) call ``end(_:)`` on every event below; the session
/// then, in this order, wipes the value on loan and refuses the rest of the run
/// (``AutoTypeSecretValues/wipeNow()``), closes the card, and updates the clocks:
/// - the screen locks, the Mac sleeps, or another user takes the session: the
///   app locks and every typed second password is dropped, so the next press
///   asks again;
/// - the preset changes: a tighter preset locks the app the same way, a looser
///   one keeps the clocks (``AutoTypeGate/afterPresetChange(_:from:to:)``). The
///   preset store that reports the change is built in plan slice S9, so nothing
///   calls this case yet.
///
/// Contract for callers (the shortcut in plan slice S6 and the run's starter):
/// - ``cardOpened(close:)`` returns a number for that card; pass it back to
///   ``cardClosed(_:)``, so a late close of an old card never forgets a newer one.
/// - ``runEnded(_:)`` names the run's lender, so a run that stops late never
///   drops the lender of the run that replaced it.
/// - ``update(_:epoch:)`` takes clocks only from a press made since the last
///   ``end(_:)``: read ``epoch`` when the press starts and pass it back. Clocks
///   from a press that a lock already ended are ignored, so they cannot undo it.
/// - a run's ``AutoTypeRunGuards/live`` is ``runIsLive(_:)`` with its lender:
///   after ``end(_:)``, or once a newer run started, it is false, and the run
///   checks it before every key, so keys that read no value (Tab, literal text,
///   Enter) stop too, not only the next loan (plan slice S7's stop hook).

import Foundation

/// Why a card or run ends early.
enum AutoTypeEndReason: Hashable, Sendable {
    /// The screen locked.
    case screenLocked
    /// The Mac is going to sleep.
    case sleep
    /// Another user took the session (fast user switching).
    case sessionSwitched
    /// The app locked by itself.
    case appLocked
    /// This device's preset changed.
    case presetChanged(from: AutoTypePreset, to: AutoTypePreset)
}

/// Auto-type's state for the app: the open card, the run, the clocks.
@MainActor
final class AutoTypeSession {
    /// The clocks.
    private(set) var holds: AutoTypeHolds
    /// Closes the open card, if any.
    private var closeCard: (() -> Void)?
    /// The number of the open card, from ``cardOpened(close:)``.
    private var card = 0
    /// The lender of the run in progress, if any.
    private var lender: AutoTypeSecretValues?
    /// Moves on every ``end(_:)``; see ``update(_:epoch:)``.
    private(set) var epoch = 0

    /// A session starting with `holds`.
    init(holds: AutoTypeHolds = AutoTypeHolds(lastUse: nil)) {
        self.holds = holds
    }

    /// A card opened; `close` closes it. One card at a time: an older card still
    /// open is closed first. Returns the card's number for ``cardClosed(_:)``.
    @discardableResult
    func cardOpened(close: @escaping () -> Void) -> Int {
        let older = closeCard
        closeCard = nil
        older?()
        card += 1
        closeCard = close
        return card
    }

    /// Card `number` closed by itself. A number other than the open card's is
    /// an older card and changes nothing.
    func cardClosed(_ number: Int) {
        if number == card { closeCard = nil }
    }

    /// A run started with `values`. One run at a time: a new run ends the old
    /// one's loans first.
    func runStarted(_ values: AutoTypeSecretValues) {
        lender?.wipeNow()
        lender = values
    }

    /// Whether the run lending through `values` may go on: it is the current
    /// run and nothing ended it. The run's stop hook.
    func runIsLive(_ values: AutoTypeSecretValues) -> Bool {
        lender === values && !values.revoked
    }

    /// The run lending through `values` ended by itself. Another run's lender is
    /// left alone.
    func runEnded(_ values: AutoTypeSecretValues) {
        if lender === values { lender = nil }
    }

    /// Takes the clocks a card's source kept for its press, when the press began
    /// at `epoch` and no ``end(_:)`` came since.
    func update(_ holds: AutoTypeHolds, epoch: Int) {
        guard epoch == self.epoch else { return }
        self.holds = holds
    }

    /// Ends the card and the run for `reason`: wipe first, then close, then the
    /// clocks.
    func end(_ reason: AutoTypeEndReason) {
        epoch += 1
        lender?.wipeNow()
        lender = nil
        let close = closeCard
        closeCard = nil
        close?()
        switch reason {
        case .screenLocked, .sleep, .sessionSwitched, .appLocked:
            holds = AutoTypeHolds(lastUse: nil)
        case let .presetChanged(old, new):
            holds = AutoTypeGate.afterPresetChange(holds, from: old, to: new)
        }
    }
}
