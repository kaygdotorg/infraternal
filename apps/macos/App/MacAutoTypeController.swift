/// Auto-type's whole path on the Mac, from a shortcut press to the status line
/// (#888, plan slice S8).
///
/// A press is snapshotted by ``MacAutoTypeHotKeys`` before anything of ours
/// runs. The controller then opens the card for that press over the vault,
/// and a pick closes the card and hands the request to ``AutoTypeRunStarter``,
/// which types into the pressed process with the press-time mark and shows one
/// status line. The session (``AutoTypeSession``) knows the open card and the
/// run, so a screen lock, sleep or user switch closes the one and wipes the
/// other (``MacAutoTypeLifecycle``).
///
/// Release builds make no controller yet: the vault behind it is the real one,
/// which plan slice S9 brings. Debug builds make one over a stand-in vault for
/// the end-to-end probe. Nothing here logs; the app's name is a display hint
/// for the success note only.

import AppKit

/// Joins the shortcuts, the card, the run and the status line.
@MainActor
final class MacAutoTypeController {
    /// The card and the run, ended together on a lock, sleep or user switch.
    let session: AutoTypeSession
    /// Ends the session on those events; kept for the controller's life.
    private let lifecycle: MacAutoTypeLifecycle
    /// The registered shortcuts and their presses.
    private let hotKeys: MacAutoTypeHotKeys
    /// The card's panel.
    private let presenter: AutoTypeCardPresenter
    /// The status line after a run.
    private let status = MacAutoTypeStatus()
    /// The vaults the card lists and the run reads.
    private let vault: AutoTypeVault
    /// This device's preset record.
    private let presets: AutoTypePresetStore
    /// The local marks.
    private let marks: AutoTypeMarks
    /// How this Mac can ask.
    private let route: AutoTypeUnlockRoute
    /// How keys are posted. The per-app choice of the key-code route comes
    /// with the app's settings in plan slice S9; until then every app gets the
    /// text route.
    private let keys: AutoTypeKeyRoute = .unicode
    /// The run in progress, if any.
    private var running: Task<Void, Never>?
    /// The number of the card now open (``AutoTypeSession/cardOpened(close:)``),
    /// so a callback from a card already replaced changes nothing.
    private var openCard: Int?
    /// Called once a run has ended, with its result; the probe reads it.
    var onRunEnded: (AutoTypeRunResult) -> Void = { _ in }
    /// Called once a card is open, with its source, its press, and the
    /// nanoseconds from the press handler to the card being presented; the
    /// probe picks with it and times the press.
    var onCardOpened: (LiveAutoTypeSource, MacAutoTypePress, UInt64) -> Void = { _, _, _ in }
    /// Called when the run's first key was taken by the system; the probe times it.
    var onFirstKey: () -> Void = {}

    /// A controller over `vault`, starting with the clocks `holds` (the app
    /// locked, by default). It registers nothing until ``apply(_:)``. The
    /// main-actor parts are made here rather than as property defaults, which
    /// run outside the main actor.
    init(vault: AutoTypeVault, presets: AutoTypePresetStore, marks: AutoTypeMarks, route: AutoTypeUnlockRoute,
         holds: AutoTypeHolds = AutoTypeHolds(lastUse: nil)) {
        let session = AutoTypeSession(holds: holds)
        self.session = session
        hotKeys = MacAutoTypeHotKeys()
        presenter = AutoTypeCardPresenter()
        self.vault = vault
        self.presets = presets
        self.marks = marks
        self.route = route
        lifecycle = MacAutoTypeLifecycle(session: session)
        hotKeys.onPress = { [weak self] press in self?.pressed(press) }
    }

    /// Registers exactly `shortcuts` and answers which could not be registered;
    /// the Shortcuts page's `apply`.
    func apply(_ shortcuts: [AutoTypeAction: AutoTypeShortcut]) -> [AutoTypeAction: AutoTypeHotKeyFailure] {
        hotKeys.apply(shortcuts)
    }

    /// Opens the card for `press`. A press while a run is typing is ignored,
    /// so a second card never opens over keys still going out.
    func pressed(_ press: MacAutoTypePress) {
        guard running == nil else { return }
        let began = DispatchTime.now().uptimeNanoseconds
        let epoch = session.epoch
        let name = Self.appName(press.focus.pid)
        let target = AutoTypePressTarget(app: name, pid: press.focus.pid, identity: press.identity,
                                         title: press.focus.title)
        let source = LiveAutoTypeSource(press: target, action: Self.cardAction(press.action), vault: vault,
                                        presets: presets, marks: marks, route: route, holds: session.holds)
        let presenter = self.presenter
        // A card replaced by a newer press is closed through the presenter, not
        // through its source, so an unlock or second password typed on it is
        // not kept: the next press asks again, which is the safe side.
        var card = 0
        card = session.cardOpened { [weak self] in
            // Closed by the session (a lock, sleep or newer press): forget it.
            if self?.openCard == card { self?.openCard = nil }
            presenter.dismiss()
        }
        openCard = card
        source.onClose = { [weak self] in
            guard let self, self.openCard == card else { return }
            self.openCard = nil
            presenter.dismiss()
            self.session.update(source.currentHolds, epoch: epoch)
            self.session.cardClosed(card)
        }
        source.onType = { [weak self] request in
            // Wipe first on every path that will not type.
            guard let self, self.openCard == card else { return request.values.wipeNow() }
            self.openCard = nil
            presenter.dismiss()
            self.session.update(source.currentHolds, epoch: epoch)
            self.session.cardClosed(card)
            let run = AutoTypeRunTarget(focus: press.focus, identity: press.identity, opaqueOptOut: false, appName: name)
            // The starter refuses when the session's epoch moved since the
            // press, checked right before the run registers.
            self.start(request, on: run, mark: press.mark, epoch: epoch)
        }
        presenter.present(source, icon: nil)
        onCardOpened(source, press, DispatchTime.now().uptimeNanoseconds - began)
    }

    /// Types `request` with a starter for this press's mark and epoch.
    private func start(_ request: AutoTypeTypeRequest, on target: AutoTypeRunTarget, mark: MacProcessMark?,
                       epoch: Int) {
        let keys = self.keys
        let status = self.status
        let firstKey: () -> Void = { [weak self] in self?.onFirstKey() }
        let starter = AutoTypeRunStarter(
            session: session, reader: MacAutoTypeFocusReader(),
            // A press whose mark was not read types nothing: the sink would
            // otherwise take the mark now, after the card, which proves nothing
            // about the process pressed over.
            makeSink: { press in
                mark.flatMap { MacAutoTypeKeySink(pid: press.focus.pid, route: keys, pressed: $0) }
                    .map { AutoTypeFirstKeySink(inner: $0, first: firstKey) }
            },
            clock: MacAutoTypeClock(),
            makeGuards: { live in MacAutoTypeSecureInput.guards(live: live) },
            show: { status.show($0) }
        )
        running = Task { [weak self] in
            let result = await starter.start(request, on: target, epoch: epoch)
            self?.running = nil
            self?.onRunEnded(result)
        }
    }

    /// The card's action for a shortcut's action.
    static func cardAction(_ action: AutoTypeAction) -> AutoTypeCardAction {
        switch action {
        case .typeAll: .typeAll
        case .userName: .userName
        case .password: .password
        case .code: .code
        case .chooser: .chooser
        case .associate: .associate
        }
    }

    /// The number of the card now open, for tests.
    var openCardNumber: Int? { openCard }

    /// The pressed app's name for the card and the success note; a display
    /// hint the app chooses itself, never used to decide anything.
    private static func appName(_ pid: Int32) -> String {
        NSRunningApplication(processIdentifier: pid)?.localizedName ?? "this app"
    }
}

/// A sink that reports when the system took the run's first key, and
/// otherwise passes everything to the real sink unchanged. Used on the main
/// actor only, where the run posts.
private final class AutoTypeFirstKeySink: AutoTypeKeySink {
    /// The real sink.
    private let inner: AutoTypeKeySink
    /// Called once, after the first key the system took.
    private var first: (() -> Void)?

    /// Wraps `inner`, calling `first` once.
    init(inner: AutoTypeKeySink, first: @escaping () -> Void) {
        self.inner = inner
        self.first = first
    }

    /// See ``AutoTypeKeySink/post(_:to:)``.
    @MainActor
    func post(_ key: AutoTypeKey, to pid: Int32) -> Bool {
        let taken = inner.post(key, to: pid)
        if taken, let first {
            self.first = nil
            first()
        }
        return taken
    }

    /// See ``AutoTypeKeySink/accepts(_:)``.
    func accepts(_ scalar: Unicode.Scalar) -> Bool { inner.accepts(scalar) }

    /// See ``AutoTypeKeySink/acceptsEverything``.
    var acceptsEverything: Bool { inner.acceptsEverything }
}
