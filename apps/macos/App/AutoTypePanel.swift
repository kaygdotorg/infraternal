/// The panel the auto-type card floats in, and the presenter that opens it (#888, D491).
///
/// This file and the Mac system files are the only ones that name AppKit, which
/// `scripts/macos-app-portability` checks: the card's SwiftUI stays usable on its
/// own, and the window that keeps it out of screen captures lives here.

import AppKit
import Combine
import SwiftUI

/// The floating chrome every auto-type panel shares, the card and the status
/// line alike: above normal windows on every space and over full-screen apps,
/// kept out of window-list captures (`sharingType` `.none`), see-through so the
/// glass draws its own shape, still shown when this app is not active, and
/// kept after closing so its owner decides when it goes. Each panel adds its
/// own focus rules on top: the card may take key focus, the status line never.
extension NSPanel {
    /// Applies the shared chrome. Call it once, right after the panel is made.
    @MainActor
    func useAutoTypeFloatingChrome() {
        sharingType = .none
        isFloatingPanel = true
        level = .floating
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
    }
}

/// The floating panel the auto-type card lives in (#888, D491).
///
/// It is non-activating: the app the person was typing into stays the active app
/// the whole time, so its window keeps its focused field, and the panel takes key
/// focus only for the card's own keys. When the panel closes, keys go back to that
/// window without the app ever having lost the front, which the typing step then
/// checks again. Its `sharingType` is `.none`, a best-effort barrier that keeps the
/// card out of screen sharing and screen captures.
///
/// Two frames, chosen by `AutoTypeCardChrome`:
///
/// - `.window`: a titled panel with the three window buttons at the top left and
///   a transparent title bar over the card's glass. AppKit's documentation ties
///   "does not activate the owning app" to the `nonactivatingPanel` style alone,
///   not to the panel being borderless, so a title bar does not change focus. The
///   style is set when the panel is made, never changed afterwards, because the
///   window server reads it then. Minimize and zoom are shown but disabled, the
///   way macOS draws them on any window that cannot do either: the card lives for
///   one press, so there is nothing to keep in the Dock or to fill the screen with.
/// - `.floating`, in Debug builds only: a borderless panel with a clear margin
///   for the card's own shadow, kept so the mock can compare the two frames. A
///   release build compiles only the window frame.
@MainActor
final class AutoTypePanel: NSPanel {
    #if DEBUG
    /// The clear space around a floating card, for its shadow. Debug builds only.
    static let margin: CGFloat = 40
    #endif

    /// Called when the panel stops being key, such as a click on another window,
    /// so the card closes instead of floating over a window that moved on.
    var resigned: () -> Void = {}

    /// Called by the close button and by Command-W, so the card's source decides
    /// how to close, as Escape does, instead of the window vanishing under it.
    var closeRequested: () -> Void = {}

    /// A panel showing `content` in `chrome`, sized by the content's preferred
    /// size, and kept out of screen captures. It is a convenience initializer so
    /// the panel keeps every initializer it inherits.
    convenience init(content: NSViewController, chrome: AutoTypeCardChrome) {
        #if DEBUG
        let style: NSWindow.StyleMask = chrome == .floating
            ? [.nonactivatingPanel, .borderless, .fullSizeContentView]
            : [.titled, .closable, .nonactivatingPanel, .fullSizeContentView]
        #else
        let style: NSWindow.StyleMask = [.titled, .closable, .nonactivatingPanel, .fullSizeContentView]
        #endif
        self.init(contentRect: NSRect(x: 0, y: 0, width: 720, height: 420), styleMask: style, backing: .buffered, defer: true)
        useAutoTypeFloatingChrome()
        becomesKeyOnlyIfNeeded = false
        animationBehavior = .utilityWindow
        switch chrome {
        case .window:
            // The glass runs under a see-through title bar; the frame gives the
            // card its corner, hairline and shadow.
            title = "Auto-type"
            titleVisibility = .hidden
            titlebarAppearsTransparent = true
            titlebarSeparatorStyle = .none
            // All three buttons, as every macOS window has them. The style has no
            // miniaturizable or resizable, so AppKit draws minimize and zoom
            // in their disabled look; saying so here keeps it that way.
            standardWindowButton(.miniaturizeButton)?.isEnabled = false
            standardWindowButton(.zoomButton)?.isEnabled = false
            hasShadow = true
            isMovable = true
        #if DEBUG
        case .floating:
            // The card draws its own glass, edge and shadow inside the margin the
            // presenter leaves around it; a window shadow would follow the margin.
            hasShadow = false
            isMovable = false
        #endif
        }
        contentViewController = content
    }

    /// A borderless panel refuses key focus unless it says otherwise; the card
    /// needs its keys in either frame.
    override var canBecomeKey: Bool { true }

    /// The panel is never the main window: the target's window stays main.
    override var canBecomeMain: Bool { false }

    /// Tells the owner the panel lost key focus.
    override func resignKey() {
        super.resignKey()
        resigned()
    }

    /// Where the window buttons sit, in window coordinates from the top left: the
    /// right edge of the last visible one and their vertical middle. Nil for a
    /// panel without them or one not laid out yet.
    var windowButtonsPlace: AutoTypeCardTitleBar? {
        let buttons = [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton]
            .compactMap { standardWindowButton($0) }
            .filter { !$0.isHidden && $0.frame.width > 0 }
        guard let close = buttons.first, let bar = close.superview, bar.bounds.height > 0 else { return nil }
        let right = buttons.map { $0.convert($0.bounds, to: nil).maxX }.max() ?? 0
        let middle = bar.isFlipped ? close.frame.midY : bar.bounds.height - close.frame.midY
        return AutoTypeCardTitleBar(leading: right.rounded(), centre: middle.rounded())
    }

    /// The close button asks the owner to close the card.
    override func performClose(_ sender: Any?) {
        closeRequested()
    }

    /// Whether `place` is setting the frame, which then lands exactly where asked.
    private var placing = false

    /// Puts the panel at `rect`, as worked out by AutoTypeCardPlacement.
    func place(_ rect: NSRect) {
        placing = true
        defer { placing = false }
        setFrame(rect, display: false)
    }

    /// Keeps the top edge still whenever the card's size changes, such as when it
    /// shrinks to its content after being placed at its tallest, so the card
    /// grows and shrinks downwards and never past where it was placed.
    override func setFrame(_ frameRect: NSRect, display flag: Bool) {
        var rect = frameRect
        if !placing, frame.height > 0, rect.size != frame.size { rect.origin.y = frame.maxY - rect.height }
        super.setFrame(rect, display: flag)
    }

    /// Shows the panel where the presenter placed it and takes key focus,
    /// without activating this app.
    func present() {
        orderFrontRegardless()
        makeKey()
    }
}

#if DEBUG
/// The Debug mock's capture probe, `-AutoTypeCaptureProbe` (#888).
///
/// A screenshot from outside the guest cannot show whether the card is kept out
/// of screen captures, because a VNC framebuffer is read below the window
/// server, and a capture over ssh has no Screen Recording grant. The probe asks
/// the window server instead: after the card is shown it reads every window of
/// this process with CGWindowListCopyWindowInfo and prints, for each auto-type
/// panel, its window number and kCGWindowSharingState, which must be 0 (none).
/// It then quits, with status 0 when every panel is 0 and there was at least one,
/// and 1 otherwise. It prints no title and no value.
///
/// What it proves is the window server's flag only, which keeps the panel out
/// of window-list captures. Recorders built on ScreenCaptureKit, the current
/// capture API, read the composited screen and are not bound by it on macOS 15
/// and later, which is why AutoTypePanel calls `.none` a best-effort barrier. Listing the shared
/// content through ScreenCaptureKit is left out on purpose: it asks for the
/// Screen Recording permission, which would prompt on the shared test device.
enum AutoTypeCaptureProbe {
    /// The launch argument that asks for the probe.
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeCaptureProbe") }

    /// How long the probe waits for a card before it gives up and quits with 2,
    /// so a runner waiting on the app never hangs.
    static let deadline: TimeInterval = 30

    /// Quits with 2 after `deadline` if no card was probed by then.
    static func armDeadline() {
        // A deadline, not a wait for state: the probe itself runs as soon as the
        // card is shown.
        DispatchQueue.main.asyncAfter(deadline: .now() + deadline) {
            print("AUTOTYPE_CAPTURE_PROBE result=timeout")
            exit(2)
        }
    }

    /// Reads the open auto-type panels' sharing state, prints one line each and
    /// a result line, and quits.
    @MainActor
    static func run() {
        let panels = NSApp.windows.compactMap { $0 as? AutoTypePanel }.filter(\.isVisible)
        let listed = CGWindowListCopyWindowInfo(.optionAll, kCGNullWindowID) as? [[String: Any]] ?? []
        let me = Int(ProcessInfo.processInfo.processIdentifier)
        var passed = !panels.isEmpty
        for panel in panels {
            let entry = listed.first {
                ($0[kCGWindowNumber as String] as? Int) == panel.windowNumber
                    && ($0[kCGWindowOwnerPID as String] as? Int) == me
            }
            let state = entry?[kCGWindowSharingState as String] as? Int
            passed = passed && state == 0
            print("AUTOTYPE_CAPTURE_PROBE window=\(panel.windowNumber) sharing=\(state.map(String.init) ?? "unlisted")")
        }
        print("AUTOTYPE_CAPTURE_PROBE result=\(passed ? "pass" : "fail") panels=\(panels.count)")
        exit(passed ? 0 : 1)
    }
}
#endif

#if DEBUG
/// The Debug mock's focus probe, `-AutoTypeFocusProbe` (#888), and the AppKit
/// side of its panel-only mode, `-AutoTypePanelOnly`.
///
/// Typing into the target while the card is up proves nothing, because those
/// keys go to the card by design. The probe instead records focus as this app
/// sees it (whether it holds the key window, which app is frontmost, which owns
/// the menu bar and whose window is on top) before the card opens, while it is
/// open, after Escape closes it and after Return types, counts every
/// activation of this app from launch on, and judges it all with
/// AutoTypeFocusRun. `NSApp.isActive` is printed but not judged, because macOS
/// 26 reports it true while the non-activating panel is key.
/// It prints one line per moment and a result line, then quits with 0 on a
/// pass, 1 on a fail and 2 when no one pressed the keys in time. It prints
/// process ids and the frontmost app's bundle id, never a title or a value.
enum AutoTypeFocusProbe {
    /// The launch argument that asks for the probe.
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-AutoTypeFocusProbe") }

    /// How long the probe waits for the two key presses before it gives up.
    static let deadline: TimeInterval = 120

    /// This app's process id.
    static var me: Int32 { ProcessInfo.processInfo.processIdentifier }

    /// Whether the result line has been printed. Read at exit, outside the
    /// main actor, so it is a plain flag; only the main thread writes it.
    nonisolated(unsafe) private static var resultPrinted = false

    /// Whether a quit must wait: the probe runs and has not printed its result.
    /// The app's quit hook refuses a quit while this holds, because the panel
    /// closing on Escape can be the app's last window, and a quit then ended
    /// the run before it reported (seen on mac01 at 45ef4d1eb4).
    static var holdsQuit: Bool { requested && !resultPrinted }

    /// Readies the probe's output when the app launches: each line is written
    /// out as it is printed, and an exit before the result line adds a failing
    /// one, so a run that ends early can never read as a pass.
    static func prepareOutput() {
        setvbuf(stdout, nil, _IOLBF, 0)
        atexit { AutoTypeFocusProbe.exitedBeforeResult() }
    }

    /// Prints a failing result line if the app exits without one.
    private static func exitedBeforeResult() {
        guard !resultPrinted else { return }
        resultPrinted = true
        print("AUTOTYPE_FOCUS_PROBE result=fail reason=exited-before-result")
        fflush(stdout)
    }

    /// Notes a quit the app refused while the probe still runs.
    static func refusedQuit() {
        print("AUTOTYPE_FOCUS_PROBE note=quit-refused-until-result")
    }

    /// Focus now.
    @MainActor
    static func snapshot() -> AutoTypeFocusSnapshot {
        AutoTypeFocusSnapshot(
            keyIsOurs: NSApp.keyWindow != nil,
            // Information only: macOS 26 reports true while the panel is key.
            appIsActive: NSApp.isActive,
            front: NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0,
            menuBar: NSWorkspace.shared.menuBarOwningApplication?.processIdentifier ?? 0,
            targetTop: topWindowOwner() ?? 0
        )
    }

    /// Prints `snapshot` as the line for `moment`, with how the card closed
    /// when the moment follows a close.
    ///
    /// Beside the snapshot it prints the app that owns the menu bar, which
    /// changes only when an app truly comes forward, and `targetTop`, the
    /// process whose window is the topmost ordinary one on screen. Whether the
    /// target's window is key cannot be read from another process without the
    /// Accessibility permission, which would prompt on the shared test device,
    /// so the topmost window stands in for it: the panel floats above the
    /// ordinary windows, and the target's window should stay first under it.
    @MainActor
    static func report(_ moment: String, _ snapshot: AutoTypeFocusSnapshot, cause: String? = nil) {
        let front = NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? "unknown"
        let menuBar = NSWorkspace.shared.menuBarOwningApplication?.bundleIdentifier ?? "unknown"
        let closed = cause.map { " cause=\($0)" } ?? ""
        print("AUTOTYPE_FOCUS_PROBE stage=\(moment)\(closed) key=\(snapshot.keyIsOurs ? "ours" : "none") appIsActive=\(snapshot.appIsActive) front=\(snapshot.front) frontApp=\(front) menuBar=\(menuBar) menuBarPid=\(snapshot.menuBar) targetTop=\(snapshot.targetTop) me=\(me)")
    }

    /// The process owning the topmost ordinary on-screen window that is not
    /// this app's, read from the window list, which needs no permission for
    /// owners and layers.
    static func topWindowOwner() -> Int32? {
        let listed = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
            as? [[String: Any]] ?? []
        let window = listed.first {
            ($0[kCGWindowLayer as String] as? Int) == 0 && ($0[kCGWindowOwnerPID as String] as? Int32) != me
        }
        return window?[kCGWindowOwnerPID as String] as? Int32
    }

    /// The observers `watchActivation` added, kept for the app's lifetime.
    @MainActor private static var observers: [NSObjectProtocol] = []

    /// How many times this app was told it is becoming or has become active
    /// since launching began. Any at all fails the run. Written only on the
    /// main thread, where AppKit posts these notifications.
    nonisolated(unsafe) private(set) static var activations = 0

    /// Prints a line when this app is already active as the watch begins, and
    /// each time it is about to become active, has become active or stops
    /// being active, and each time another app comes forward,
    /// so a run shows when activation happened against the stage lines. Each
    /// activation is counted and fails the run. On becoming active it also
    /// prints the call stack, one `stack=` line per frame, which names what
    /// asked for it: a call in this process, a launch or reopen event, or the
    /// card's panel taking the keys.
    @MainActor
    static func watchActivation() {
        // Called before launching finishes, when no panel exists yet: an app
        // already active here was activated by something else, such as its
        // launch, and no notification for that will come.
        if NSApp.isActive {
            activations += 1
            print("AUTOTYPE_FOCUS_PROBE event=already-active")
        }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: NSApplication.willBecomeActiveNotification, object: nil, queue: nil) { _ in
            AutoTypeFocusProbe.activations += 1
            print("AUTOTYPE_FOCUS_PROBE event=will-become-active")
            for frame in Thread.callStackSymbols.prefix(48) {
                print("AUTOTYPE_FOCUS_PROBE stack=\(frame.split(separator: " ").joined(separator: " "))")
            }
        })
        observers.append(center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: nil) { _ in
            AutoTypeFocusProbe.activations += 1
            print("AUTOTYPE_FOCUS_PROBE event=did-become-active")
        })
        observers.append(center.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: nil) { _ in
            print("AUTOTYPE_FOCUS_PROBE event=did-resign-active")
        })
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append(workspace.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: nil) { note in
            let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            print("AUTOTYPE_FOCUS_PROBE event=app-activated app=\(app?.bundleIdentifier ?? "unknown") pid=\(app?.processIdentifier ?? 0)")
        })
    }

    /// Prints the result line and quits with 0 on a pass and 1 otherwise.
    static func finish(passed: Bool) -> Never {
        resultPrinted = true
        print("AUTOTYPE_FOCUS_PROBE result=\(passed ? "pass" : "fail")")
        exit(passed ? 0 : 1)
    }

    /// Quits with 2 after `deadline` if the probe has not finished by then.
    static func armDeadline() {
        // A deadline, not a wait for state: the probe finishes as soon as both
        // keys have been pressed.
        DispatchQueue.main.asyncAfter(deadline: .now() + deadline) {
            AutoTypeFocusProbe.resultPrinted = true
            print("AUTOTYPE_FOCUS_PROBE result=timeout")
            exit(2)
        }
    }

    /// Makes this app an accessory, with no Dock icon and no menu bar of its
    /// own, so showing the card's panel never brings it forward and the app the
    /// person was in stays frontmost. Called before launching finishes, so the
    /// app never starts as an ordinary app that a launch may bring forward.
    @MainActor
    static func becomeAccessory() {
        NSApp.setActivationPolicy(.accessory)
    }
}
#endif

/// A content controller with an empty view, for a panel whose real content is
/// set once the panel's own layout is known.
private extension NSViewController {
    /// A controller holding an empty view.
    static var empty: NSViewController {
        let controller = NSViewController()
        controller.view = NSView()
        return controller
    }
}

/// Opens the auto-type card in its panel, and closes it (#888).
///
/// One card at a time: a second press replaces the first card. The panel closes
/// the card when it stops being key, such as on a click into another window,
/// unless the card is waiting for Touch ID, whose system prompt takes key focus
/// for a moment.
@MainActor
final class AutoTypeCardPresenter {
    /// The open panel, if any. Tests read it.
    private(set) var panel: AutoTypePanel?
    /// Watches the open card's source for Touch ID opening the list.
    private var watch: AnyCancellable?
    /// The source's gate the last time it was seen.
    private var lastGate: AutoTypeCardGate?
    #if DEBUG
    /// The Debug mock's wait for its stand-in window, on a cold launch.
    private var waitForWindow: AnyCancellable?
    #endif

    /// Opens a card for `source` in `chrome`, with `icon` beside the app's name,
    /// as a press does.
    func present<Source: AutoTypeCardSource>(_ source: Source, icon: Image?, chrome: AutoTypeCardChrome = .window) {
        show(AutoTypeCard(source: source, icon: icon, chrome: chrome), source: source, chrome: chrome)
    }

    /// Opens `card`, made for `source`, in a panel of `chrome`, at the pointer.
    func show<Source: AutoTypeCardSource>(_ card: AutoTypeCard<Source>, source: Source, chrome: AutoTypeCardChrome) {
        open(card, source: source, chrome: chrome, over: nil, within: nil).present()
    }

    #if DEBUG
    /// Opens `card` as `show` does, for the Debug mock: `capturable` lets its
    /// screenshots of made-up data show the card, `overMainWindow` places the card
    /// over its stand-in page rather than at the pointer, and `dark` draws the
    /// panel in the appearance its menu asked for. Over the stage window the card
    /// stays inside it, under its title bar and above the bottom
    /// `keepClearBelow` points, where the mock's menus are. A release build has
    /// none of these, so its card is always kept out of captures.
    func show<Source: AutoTypeCardSource>(
        _ card: AutoTypeCard<Source>, source: Source, chrome: AutoTypeCardChrome,
        capturable: Bool, overMainWindow: Bool, dark: Bool?, keepClearBelow: CGFloat = 0
    ) {
        dismiss()
        let place = { [weak self] (window: NSWindow?) in
            guard let self else { return }
            let stage = window.map { window -> NSRect in
                var stage = window.frame
                let titleBar = window.frame.height - window.contentLayoutRect.height
                stage.origin.y += keepClearBelow
                // A window shorter than its menus and title bar leaves no stage;
                // placement then falls back to the screen.
                stage.size.height = max(0, stage.size.height - keepClearBelow - titleBar)
                return stage
            }
            let panel = self.open(card, source: source, chrome: chrome, over: window?.frame, within: stage)
            if capturable { panel.sharingType = .readOnly }
            if let dark { panel.appearance = NSAppearance(named: dark ? .darkAqua : .aqua) }
            panel.present()
            // The window server lists the panel once this turn has ended.
            if AutoTypeCaptureProbe.requested { DispatchQueue.main.async { AutoTypeCaptureProbe.run() } }
        }
        guard overMainWindow else { return place(nil) }
        let page = { (window: NSWindow) in !(window is NSPanel) && window.isVisible }
        if let window = NSApp.windows.first(where: page) { return place(window) }
        // On a cold launch the stand-in window may not be on screen yet, and a
        // card placed at the pointer would miss it, so wait for the window to
        // show or become main, and only then make the card for its screen. No
        // timer: the card opens as soon as the window is there.
        let center = NotificationCenter.default
        waitForWindow = center.publisher(for: NSWindow.didChangeOcclusionStateNotification)
            .merge(with: center.publisher(for: NSWindow.didBecomeMainNotification))
            .compactMap { $0.object as? NSWindow }
            .sink { [weak self] window in
                Task { @MainActor in
                    guard let self, self.waitForWindow != nil, page(window) else { return }
                    self.waitForWindow = nil
                    place(window)
                }
            }
    }
    #endif

    /// Makes the panel for `card` and wires it to `source`, replacing any open
    /// card, placed over the window at `anchor` or else at the pointer, and kept
    /// inside `within` when one is given. The caller shows it.
    ///
    /// The frame is worked out here, before the panel exists, from the screens'
    /// visible frames (AutoTypeCardPlacement): the panel is never shown at a size
    /// SwiftUI has not settled yet, and never across a screen's edge. The card
    /// is drawn at the metrics that placement chose, so its size and the frame
    /// agree from the first frame on.
    private func open<Source: AutoTypeCardSource>(
        _ card: AutoTypeCard<Source>, source: Source, chrome: AutoTypeCardChrome, over anchor: NSRect?,
        within: NSRect?
    ) -> AutoTypePanel {
        dismiss()
        #if DEBUG
        // A floating card keeps a margin for its own shadow, which the window would
        // otherwise cut off at its edge; clicks on its clear pixels pass through.
        let inset: CGFloat = chrome == .floating ? AutoTypePanel.margin : 0
        #else
        let inset: CGFloat = 0
        #endif
        let placed = AutoTypeCardPlacement.place(
            screens: NSScreen.screens.map(\.visibleFrame), anchor: anchor, pointer: NSEvent.mouseLocation, outset: inset,
            within: within
        )
        // The panel is made first, with no content, so the header can be built
        // around where its window buttons really are.
        let panel = AutoTypePanel(content: NSViewController.empty, chrome: chrome)
        panel.place(placed.frame)
        // Lays the frame's own views out now, so the window buttons have their place.
        panel.layoutIfNeeded()
        let root = card
            .environment(\.autoTypeCardMetrics, placed.metrics)
            .environment(\.autoTypeCardTitleBar, panel.windowButtonsPlace ?? .standard)
            // The card sets the same fonts itself; every panel root sets them
            // too, so no hosted view falls back to the defaults (#888).
            .environment(\.appFonts, LookFonts.current())
            // The card fills the whole window, under the see-through title bar
            // too, so the frame and the card are one surface.
            .ignoresSafeArea()
            .padding(inset)
        let host = NSHostingController(rootView: root)
        // The panel follows the card's size, and only the card's: with the
        // title bar's safe area added, the size the controller asked for was
        // the card plus the title bar, and the card, pinned to the top, left a
        // band of empty window that height under itself. The card ignores the
        // safe area as well, so it stays at the top either way.
        host.safeAreaRegions = []
        host.sizingOptions = .preferredContentSize
        panel.contentViewController = host
        panel.place(placed.frame)
        panel.resigned = { [weak source] in
            // Only an unlock prompt may take the keys without closing the card.
            guard let source, source.gate != .touchID, source.gate != .passkey else { return }
            source.close()
        }
        panel.closeRequested = { [weak source] in source?.close() }
        self.panel = panel
        // Touch ID's or the passkey's prompt takes key focus while it is up. When it passes and the
        // list opens, the panel takes the keys back, still without activating
        // this app, so the person's next key reaches the card and not the target.
        lastGate = source.gate
        watch = source.objectWillChange.sink { [weak self, weak source] _ in
            // The publisher fires before the change lands; read the gate after it.
            Task { @MainActor in
                guard let self, let source, let panel = self.panel else { return }
                if self.lastGate == .touchID || self.lastGate == .passkey, source.gate == .open {
                    panel.orderFrontRegardless()
                    panel.makeKey()
                }
                self.lastGate = source.gate
            }
        }
        return panel
    }

    /// Closes the card, if one is open.
    func dismiss() {
        watch = nil
        #if DEBUG
        waitForWindow = nil
        #endif
        lastGate = nil
        panel?.resigned = {}
        panel?.closeRequested = {}
        panel?.close()
        panel = nil
    }

    /// Whether a card is open; tests read it.
    var isPresenting: Bool { panel != nil }

    /// The open panel's sharing type, so a test can check that a live card is
    /// kept out of screen captures.
    var sharingType: NSWindow.SharingType? { panel?.sharingType }
}
