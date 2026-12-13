/// The transient status panel a run leaves behind: one line saying why it
/// stopped, or the success note "Typed into app" (#888, plan slice S7).
///
/// The card has already closed when typing starts, so the line cannot live in
/// it. The panel uses the card's window frame and glass (`cardGlass(.window)`)
/// with its window buttons hidden, floats over every space, never takes key
/// focus (so the app typed into keeps its keys), never activates this app, is
/// kept out of window-list captures like the card, and closes by itself. It is
/// never Notification Center, and the line is never logged: the success note's
/// app name is a display hint from the press snapshot.

import AppKit
import SwiftUI

/// The status line's look: an icon and the sentence on the card's glass.
struct AutoTypeStatusLine: View {
    /// What to say.
    let outcome: AutoTypeOutcome

    /// The icon and the line.
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: outcome.isStop ? "exclamationmark.triangle" : "checkmark.circle")
                .foregroundStyle(outcome.isStop ? Ink.warning : Ink.secondary)
            Text(outcome.line)
                .typeRole(.body)
                .foregroundStyle(Ink.text)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .frame(width: 420, alignment: .leading)
        .cardGlass(.window)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("autotype-status")
    }
}

/// The panel itself: a titled, non-activating panel that can never be key.
private final class MacAutoTypeStatusPanel: NSPanel {
    /// Never key: the app typed into keeps its keys.
    override var canBecomeKey: Bool { false }
    /// Never main.
    override var canBecomeMain: Bool { false }
}

/// Shows one status line at a time and closes it after a few seconds.
@MainActor
final class MacAutoTypeStatus {
    /// How long a line stays: long enough to read a two-sentence stop line.
    static let seconds: UInt64 = 4
    /// The panel on screen, if any.
    private var panel: NSPanel?
    /// The pending close.
    private var closing: Task<Void, Never>?

    /// A status with nothing shown. Nonisolated, so it can be a stored
    /// property's initial value.
    nonisolated init() {}

    /// Shows `outcome`'s line near the top of the screen with the pointer,
    /// replacing any line still shown.
    func show(_ outcome: AutoTypeOutcome) {
        present(outcome) { _ in }
    }

    /// Shows the line; `adjust` runs on the made panel just before it is
    /// ordered front. Only the Debug shot adjusts it, so a release line is
    /// always kept out of captures.
    fileprivate func present(_ outcome: AutoTypeOutcome, adjust: (NSPanel) -> Void) {
        dismiss()
        // The line sits in its own panel, outside the app window's root, so it
        // hands the settings fonts down itself (#888).
        let line = AutoTypeStatusLine(outcome: outcome).environment(\.appFonts, LookFonts.current())
        let hosting = NSHostingController(rootView: line)
        hosting.sizingOptions = [.preferredContentSize]
        // The frame's title bar would otherwise add an empty band under the line.
        hosting.safeAreaRegions = []
        let style: NSWindow.StyleMask = [.titled, .nonactivatingPanel, .fullSizeContentView]
        let panel = MacAutoTypeStatusPanel(contentRect: NSRect(x: 0, y: 0, width: 420, height: 56),
                                           styleMask: style, backing: .buffered, defer: true)
        panel.useAutoTypeFloatingChrome()
        panel.ignoresMouseEvents = true
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.titlebarSeparatorStyle = .none
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            panel.standardWindowButton(button)?.isHidden = true
        }
        panel.contentViewController = hosting
        panel.layoutIfNeeded()
        panel.setFrameOrigin(Self.origin(for: panel.frame.size))
        adjust(panel)
        panel.orderFrontRegardless()
        self.panel = panel
        closing = Task { [weak self] in
            // sleep: the line closes by itself after it has been read.
            try? await Task.sleep(nanoseconds: Self.seconds * 1_000_000_000)
            guard !Task.isCancelled else { return }
            self?.dismiss()
        }
    }

    /// Closes the line now, if one is shown.
    func dismiss() {
        closing?.cancel()
        closing = nil
        panel?.orderOut(nil)
        panel = nil
    }

    /// Top centre of the screen with the pointer, under the menu bar.
    private static func origin(for size: NSSize) -> NSPoint {
        let pointer = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { $0.frame.contains(pointer) } ?? NSScreen.main
        let area = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1280, height: 800)
        return NSPoint(x: (area.midX - size.width / 2).rounded(), y: (area.maxY - size.height - 24).rounded())
    }
}

#if DEBUG
/// The Debug shot of the status panel: `-AutoTypeStatusShot typed|stop` shows
/// one line (the success note, or a secure-input stop after some keys) with a
/// stand-in app name and keeps it up for capture, then quits. Nothing is typed.
/// The shot's panel is capturable (`sharingType` `.readOnly`), as the card
/// mock's is, because it shows only made-up text; `-AutoTypeStatusLook
/// light|dark` draws it in that appearance, or the system's when absent.
@MainActor
enum AutoTypeStatusShot {
    /// The requested line, or nil when the launch asked for none.
    nonisolated static var requested: String? {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: "-AutoTypeStatusShot"), index + 1 < arguments.count else {
            return nil
        }
        return arguments[index + 1]
    }

    /// The appearance asked for: true for dark, false for light, nil for the
    /// system's.
    nonisolated static var dark: Bool? {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: "-AutoTypeStatusLook"), index + 1 < arguments.count else {
            return nil
        }
        switch arguments[index + 1] {
        case "dark": return true
        case "light": return false
        default: return nil
        }
    }

    /// The status shown, kept for the shot.
    private static let status = MacAutoTypeStatus()

    /// Shows the line and quits after the capture window.
    static func run() {
        let outcome: AutoTypeOutcome = requested == "stop"
            ? .stopped(.secureInput(.password), keysPosted: 4)
            : .typed(appName: "Mail")
        let look = Self.dark
        var shown: NSPanel?
        status.present(outcome) { panel in
            panel.sharingType = .readOnly
            if let look { panel.appearance = NSAppearance(named: look ? .darkAqua : .aqua) }
            shown = panel
        }
        let panel = shown
        report("ordered", panel)
        Task {
            // sleep: lets SwiftUI size the line and the window server place it
            // before the second report; real by design.
            try? await Task.sleep(nanoseconds: 500_000_000)
            report("settled", panel)
            // sleep: the rest of the shot's capture window; real by design.
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            exit(0)
        }
    }

    /// Prints where the shot's panel is, so a run whose capture shows no line
    /// says why (mac01, 2026-12-12: the app lived 3 s and no frame showed the
    /// line). One stdout line per call: the panel's frame, whether AppKit and
    /// the window server consider it visible, the screens, the pointer and the
    /// activation policy. Only made-up text is ever on this panel.
    private static func report(_ moment: String, _ panel: NSPanel?) {
        guard let panel else {
            print("AUTOTYPE_STATUS_SHOT \(moment) panel=none")
            return
        }
        let screens = NSScreen.screens.map { NSStringFromRect($0.frame) }.joined(separator: ";")
        let content = panel.contentView.map { NSStringFromRect($0.frame) } ?? "none"
        print("AUTOTYPE_STATUS_SHOT \(moment) frame=\(NSStringFromRect(panel.frame)) content=\(content)"
            + " visible=\(panel.isVisible) onScreen=\(panel.isOnActiveSpace) window=\(panel.windowNumber)"
            + " occlusion=\(panel.occlusionState.rawValue) level=\(panel.level.rawValue) alpha=\(panel.alphaValue)"
            + " screen=\(panel.screen.map { NSStringFromRect($0.frame) } ?? "none") screens=\(screens)"
            + " pointer=\(NSStringFromPoint(NSEvent.mouseLocation)) policy=\(NSApp.activationPolicy().rawValue)")
    }
}
#endif
