/// The app's lifetime: owns the model, and finishes or undoes work before quitting (#580).

import AppKit

/// Owns the app model for as long as the app runs, with or without a window.
///
/// The quit hook lives here and not on a view: a closed window takes its views
/// with it, and a quit after that must still clean up.
@MainActor
final class MacAppDelegate: NSObject, NSApplicationDelegate {
    /// The app's one source of truth.
    let model: AppModel
    /// Answers a quit that waited. Tests replace it.
    var reply: (Bool) -> Void = { NSApp.reply(toApplicationShouldTerminate: $0) }

    /// The delegate of the running app.
    override convenience init() {
        self.init(model: AppModel(
            platform: MacSystem(),
            command: Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/infraternal"),
            defaults: .standard
        ))
    }

    /// A delegate for `model`.
    init(model: AppModel) {
        self.model = model
        super.init()
    }

    #if DEBUG
    /// Readies the Debug auto-type mock's panel-only mode and focus probe
    /// before launching finishes: the app becomes an accessory before it could
    /// start as an ordinary one, and the probe watches activation from the
    /// first moment. The key-arrival probe's typist and the shortcut probe
    /// become accessories too, so they never take the front from the app they
    /// type into or read. Release builds do nothing here.
    func applicationWillFinishLaunching(_ notification: Notification) {
        // The key-arrival probe's typist runs in the background with no
        // window, so the stage it types into keeps the front.
        if AutoTypeTypeProbe.role == .typist || AutoTypeHotKeyProbe.role != nil || AutoTypeStatusShot.requested != nil
            || (AutoTypeEndToEndProbe.requested && AutoTypeTypeProbe.role == nil) {
            setvbuf(stdout, nil, _IOLBF, 0)
            AutoTypeFocusProbe.becomeAccessory()
            return
        }
        guard AutoTypeMockOptions.requested else { return }
        // The probe watches first, so changing the activation policy is
        // watched too.
        if AutoTypeFocusProbe.requested {
            AutoTypeFocusProbe.prepareOutput()
            AutoTypeFocusProbe.watchActivation()
        }
        if AutoTypeMockOptions.panelOnly { AutoTypeFocusProbe.becomeAccessory() }
    }
    #endif

    /// Writing to a command that already ended must not end the app, and a crash
    /// must never write auto-type's or the vault's memory to disk (D432, #888).
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        // If this fails, auto-type's lender sees core dumps still on and types
        // nothing (AutoTypeSecretValues), so the answer is not needed here.
        AutoTypeSecret.disableCoreDumps()
        // Load the look's fonts now, off the main thread, so the first auto-type
        // card does not wait for them (#888).
        LookFonts.warm()
        #if DEBUG
        // Every Debug role draws in the look asked for (the stage, the e2e
        // card, the mock), so their shots come in both looks on a shared Mac.
        if let dark = AutoTypeEndToEndProbe.look {
            NSApp.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        }
        if AutoTypeTypeProbe.role == .typist {
            Task { await AutoTypeTypist.run() }
            return
        }
        if AutoTypeHotKeyProbe.role != nil {
            AutoTypeHotKeyProbe.run()
            return
        }
        if AutoTypeStatusShot.requested != nil {
            AutoTypeStatusShot.run()
            return
        }
        if AutoTypeEndToEndProbe.requested, AutoTypeTypeProbe.role == nil {
            AutoTypeEndToEndProbe.run()
            return
        }
        if AutoTypeMockOptions.requested, AutoTypeMockOptions.panelOnly {
            AutoTypePanelOnlyRun.start()
        } else if AutoTypeMockOptions.requested || AutoTypeTypeProbe.role == .stage {
            // The probes' stage (-AutoTypeTypeStage, also the e2e login form)
            // is the scene's window too, and a fresh launch leaves it unshown
            // just like the card mock's: without the reopen it never says ready.
            Self.askToReopen()
        }
        if AutoTypeMockOptions.requested, AutoTypeFocusProbe.requested { AutoTypeFocusProbe.armDeadline() }
        if AutoTypeMockOptions.requested, AutoTypeCaptureProbe.requested { AutoTypeCaptureProbe.armDeadline() }
        #endif
    }

    #if DEBUG
    /// Sends this app the reopen event that a second `open -b` sends, for the
    /// Debug auto-type mock and the probes' stage window.
    ///
    /// Launched fresh by scripts/macos-autotype-mock, the mock often started with
    /// no window at all, and only a second `open -b` brought one up, which
    /// points to SwiftUI keeping the window scene from presenting at launch and
    /// presenting it on reopen. The card's own wait for its stand-in window cannot help, because
    /// without the window the stage that opens the card never exists. Asking
    /// for the same reopen from inside the app does what the second command did.
    /// When the window is already up, a reopen only brings it forward: the scene
    /// is a single window, so no second one appears. Release builds never do this.
    private static func askToReopen() {
        let me = NSAppleEventDescriptor(processIdentifier: ProcessInfo.processInfo.processIdentifier)
        let reopen = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEReopenApplication),
            targetDescriptor: me, returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        // No reply: the event is handled on this run loop after launch finishes.
        _ = try? reopen.sendEvent(options: [.noReply], timeout: 5)
    }
    #endif

    #if DEBUG
    /// Keeps a windowless Debug run alive when its placeholder closes the app's
    /// only window (AutoTypeWindowless). Every other launch answers true, which
    /// is what a lone `Window` scene does anyway. Release builds do not
    /// implement this at all, so their behaviour is unchanged.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !AutoTypeWindowless.requested
    }
    #endif

    /// Reads again what the person may have changed while the app was behind,
    /// such as a permission in System Settings.
    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.cameForward() }
    }

    /// Quits at once when nothing is in progress; otherwise after the model has
    /// finished or undone it.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        #if DEBUG
        // The Debug focus probe's panel-only run has no window but the card's
        // panel, so closing the card on Escape asks the app to quit before the
        // probe has checked where the keys went. It finishes on its own.
        if AutoTypeMockOptions.requested, AutoTypeFocusProbe.holdsQuit {
            AutoTypeFocusProbe.refusedQuit()
            return .terminateCancel
        }
        // A windowless Debug run ends itself with `exit`; a quit asked for
        // because its placeholder closed the last window would end it before
        // its panel or timer has done its job (AutoTypeWindowless).
        if AutoTypeWindowless.requested { return .terminateCancel }
        #endif
        guard model.hasQuitWork else { return .terminateNow }
        Task {
            await model.prepareToQuit()
            reply(true)
        }
        return .terminateLater
    }
}
