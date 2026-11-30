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

    /// Writing to a command that already ended must not end the app.
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
    }

    /// Reads again what the person may have changed while the app was behind,
    /// such as a permission in System Settings.
    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.cameForward() }
    }

    /// Quits at once when nothing is in progress; otherwise after the model has
    /// finished or undone it.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model.hasQuitWork else { return .terminateNow }
        Task {
            await model.prepareToQuit()
            reply(true)
        }
        return .terminateLater
    }
}
