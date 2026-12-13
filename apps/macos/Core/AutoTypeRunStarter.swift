/// Starts one typing run after a pick on the card, and reports how it ended
/// (#888, plan slice S8).
///
/// The starter is where S7's pieces are wired together, so no caller can
/// forget one of them:
/// - the session learns of the run before the first key
///   (``AutoTypeSession/runStarted(_:)``), so a lock, sleep or user switch
///   wipes its value and ends it;
/// - the run's stop hook is ``AutoTypeSession/runIsLive(_:)`` with the run's
///   own lender, never a constant, so the run checks the session before every
///   key;
/// - the key sink is made for the pressed process with the press-time mark;
///   a press with no mark, or a sink the system will not give, types nothing;
/// - when the run ends, the session forgets its lender
///   (``AutoTypeSession/runEnded(_:)``), the lender is wiped, and one status
///   line says how it went.
///
/// The starter holds no value and logs nothing; the line goes only to `show`.

import Foundation

/// What the starter needs from the press: focus, identity, the device's
/// opt-out for an opaque element, and the app's display name.
struct AutoTypeRunTarget {
    /// Focus at the press. Its process, window and element are pinned.
    let focus: AutoTypeFocus
    /// The pressed app's checked identity.
    let identity: AutoTypeAppIdentity
    /// Whether this device lets a secret go into an opaque element in this app.
    let opaqueOptOut: Bool
    /// The app's name for the success note only; a display hint, never logged.
    let appName: String

    /// The run's press for `request`. The protected fields come from the
    /// request, so they always match the entry being typed. The window title
    /// must stay the press's own: the request does not yet say which rule
    /// matched, so a title change stops the run (a conservative default until
    /// plan slice S9 carries the rule).
    func press(for request: AutoTypeTypeRequest) -> AutoTypePress {
        let title = focus.title
        return AutoTypePress(focus: focus, identity: identity, opaqueOptOut: opaqueOptOut,
                             protectedFields: request.protectedFields, titleMatches: { $0 == title })
    }
}

/// Starts runs. Make one for the app and keep it; each ``start(_:on:epoch:)`` is
/// one run.
@MainActor
final class AutoTypeRunStarter {
    /// The session that ends runs on a lock, sleep or user switch.
    private let session: AutoTypeSession
    /// Reads focus.
    private let reader: AutoTypeFocusReader
    /// Makes the key sink for the pressed process, or nil when it may not.
    private let makeSink: (AutoTypePress) -> AutoTypeKeySink?
    /// Waits.
    private let clock: AutoTypeRunClock
    /// Builds the guards around the run's stop hook.
    private let makeGuards: (@escaping () -> Bool) -> AutoTypeRunGuards
    /// Shows the one status line.
    private let show: (AutoTypeOutcome) -> Void

    /// A starter over `session`. `makeGuards` gets the run's stop hook and
    /// returns the guards with it as `live`; the app passes
    /// `MacAutoTypeSecureInput.guards(live:)`.
    init(session: AutoTypeSession, reader: AutoTypeFocusReader,
         makeSink: @escaping (AutoTypePress) -> AutoTypeKeySink?, clock: AutoTypeRunClock,
         makeGuards: @escaping (@escaping () -> Bool) -> AutoTypeRunGuards,
         show: @escaping (AutoTypeOutcome) -> Void) {
        self.session = session
        self.reader = reader
        self.makeSink = makeSink
        self.clock = clock
        self.makeGuards = makeGuards
        self.show = show
    }

    /// Types `request` into `target`, shows how it went and returns the
    /// result. The card must already be closed. `epoch` is the session's epoch
    /// when the press began: a lock, sleep or user switch since then (even one
    /// that arrived after the pick, before this call) ended the press, so
    /// nothing is typed and the lender is wiped.
    @discardableResult
    func start(_ request: AutoTypeTypeRequest, on target: AutoTypeRunTarget, epoch: Int) async -> AutoTypeRunResult {
        let values = request.values
        let press = target.press(for: request)
        guard session.epoch == epoch else {
            // The end found no lender to wipe; wipe it here, and never register it.
            values.wipeNow()
            let ended = AutoTypeRunResult.stopped(.ended, keysPosted: 0)
            show(AutoTypeOutcome(ended, appName: target.appName))
            return ended
        }
        session.runStarted(values)
        let result: AutoTypeRunResult
        if let sink = makeSink(press) {
            let session = self.session
            let guards = makeGuards { session.runIsLive(values) }
            result = await AutoTypeRun(sequence: request.sequence, press: press, reader: reader, sink: sink,
                                       values: values, clock: clock, guards: guards).run()
        } else {
            // No sink: the press-time mark was not read, or the system gave no
            // event source. Nothing can be typed safely.
            result = .stopped(.keyRefused, keysPosted: 0)
        }
        session.runEnded(values)
        values.wipeNow()
        show(AutoTypeOutcome(result, appName: target.appName))
        return result
    }
}
