/// A Debug-only screen that feeds the real terminal renderer a fixed ANSI sample (#726).
///
/// A signed-in Console cannot run on the Simulator (signing in needs this device's mesh
/// join, which needs the VPN extension). The renderer's colours still need a screenshot
/// review, so launching a Debug build with `-TerminalSample` shows this screen instead of
/// the app: the theme's sixteen colours as text and as fills, the 256-colour cube and grey
/// ramp, direct colours, inverse, faint and invisible. Release builds do not contain it.
///
/// `-AppearanceTheme <id>` picks the theme, as for the rest of the app. `-TerminalPage`
/// shows it as a terminal page in the app's shell (`TerminalPageSample`), and
/// `-LongSessionName` gives that page's first session a long name.

#if DEBUG
import SwiftUI

/// The sample in the launch theme, with the theme's colour scheme.
struct TerminalSampleRoot: View {
    /// Picks the light or dark default theme.
    @Environment(\.colorScheme) private var colorScheme
    /// The key row on the sample's keyboard; its keys type nowhere.
    @StateObject private var keys = TerminalKeys(send: { _ in })

    /// Inside a navigation stack with a title, as the Console's terminal is, so the top
    /// inset is checked under a real navigation bar. With `-TerminalPage`, inside the app's
    /// shell as a pushed terminal page instead (`TerminalPageSample`).
    var body: some View {
        Group {
            if TerminalPageSample.requested {
                TerminalPageSample(keys: keys)
            } else {
                NavigationStack { TerminalSample(keys: keys, step: { _ in }).canvasTitle("Terminal sample") }
            }
        }
        .appLook(for: colorScheme)
    }
}

/// The terminal page as the Console shows it, with the sample in place of a session: the
/// shell's one bar with the window pill (name and host), a Console list to go back to, and
/// the page pushed on it with `terminalPage`'s chrome. Launch with `-TerminalSample
/// -TerminalPage`; the UI tests and the captures of the terminal page (#726) use it,
/// since a signed-in Console cannot run on the Simulator.
struct TerminalPageSample: View {
    /// Whether this launch asked for the page.
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-TerminalPage") }

    /// The sample's key row and keyboard.
    @ObservedObject var keys: TerminalKeys
    /// The section in front; the sample only has the Console.
    @State private var section: AppSection = .console
    /// The Console's stack: empty for its list, the shown window's place for a terminal page.
    @State private var path: [Int] = []

    /// The sample sessions, in the Console's order, all on one host as a real list would
    /// read. Three, so a step has somewhere to go both ways from the middle and nowhere
    /// past either end (Q-PILL-TERM: no wrap).
    private static let ids = ["1bbd0e41", "2c4f9a07", "3e81d5b2"], host = "mbp"
    /// The first session's name with `-LongSessionName`: a shell title too long for the
    /// window pill at 402 pt, to check how the pill shortens it (#726).
    static let longName = "vim ~/Developer/infraternal/apps/tracer/src/core-screen.ts"
    /// A session's name, as the Console shows it; the first one is `longName` when the
    /// launch asks for it.
    private static func name(_ id: String) -> String {
        if id == ids[0], ProcessInfo.processInfo.arguments.contains("-LongSessionName") { return longName }
        return "Terminal \(id)"
    }

    /// The shell with the Console list, the terminal page pushed on it.
    var body: some View {
        AppShell(section: $section, canGoBack: !path.isEmpty, pill: pill, search: {}) {
            NavigationStack(path: $path) {
                List {
                    ForEach(Self.ids.indices, id: \.self) { at in
                        Button(Self.name(Self.ids[at])) { path = [at] }.appRow()
                    }
                }
                .listStyle(.insetGrouped)
                .appListLook()
                .canvasTitle("Console")
                .navigationDestination(for: Int.self) { at in
                    TerminalSample(keys: keys, step: step).terminalPage(title: Self.name(Self.ids[at]))
                }
            }
        }
    }

    /// Shows the window one step along, as the Console does; nothing past either end.
    private func step(_ forward: Bool) {
        guard let at = path.last, Self.ids.indices.contains(at + (forward ? 1 : -1)) else { return }
        path = [at + (forward ? 1 : -1)]
    }

    /// The window pill on the terminal page, the server's name on the list.
    private var pill: ShellPill {
        guard let at = path.last else { return ShellPill(title: "sample.server", symbol: "server.rack") }
        let id = Self.ids[at]
        return ShellPill(title: Self.name(id), detail: Self.host,
                         windows: Self.ids.map { (id: $0, title: Self.name($0)) }, current: id,
                         show: { shown in path = Self.ids.firstIndex(of: shown).map { [$0] } ?? path },
                         windowControls: true, keyboard: keys.showKeyboard, hideKeyboard: keys.hideKeyboard,
                         previous: at > 0 ? { step(false) } : nil,
                         next: at < Self.ids.count - 1 ? { step(true) } : nil,
                         actions: [ShellPillAction(title: "Back to Console", symbol: "chevron.backward") { path = [] }])
    }
}

/// The sample terminal, full screen, in the launch theme's colours.
struct TerminalSample: View {
    /// Whether this launch asked for the sample.
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("-TerminalSample") }

    /// The theme the sample terminal is drawn in.
    @Environment(\.appTheme) private var theme
    /// One engine, written once.
    @State private var screen = TerminalSample.filled()
    /// The key row on the keyboard, as the Console's terminal has it, so a capture can show
    /// a held ctrl or opt key (#726).
    let keys: TerminalKeys
    /// Steps to the next window (true) or the previous one (false), from the terminal's
    /// two-finger swipe, as on the Console's terminal page.
    let step: (Bool) -> Void
    /// The two-finger swipe, kept for the view's life.
    @State private var swipe = TwoFingerWindowSwipe(step: { _ in })

    /// The sample terminal filling the page.
    var body: some View {
        NativeTerminalSurface(screen: screen, input: { _ in }, resize: { _, _, _, _ in }) { view in
            keys.attach(to: view, theme: theme)
            swipe.step = step
            swipe.attach(to: view)
            view.clearColor = AppLook.metalColour(theme.bg)
            view.colours = TerminalColours(ink: AppLook.inkColour(theme.fg), page: AppLook.inkColour(theme.bg),
                                           ansi: (theme.ansi + theme.bright).map(AppLook.inkColour))
        }
        .terminalInsets()
        .accessibilityLabel("Terminal sample")
        // The UI tests find the surface by this, and read its frame as where the rows are
        // drawn. It goes before the page colour, which fills the safe areas behind the bar
        // and would otherwise widen the frame to the screen's foot.
        .accessibilityIdentifier("terminal-sample")
        .background(Color(web: theme.bg))
    }

    /// A screen holding the sample.
    private static func filled() -> NativeTerminalScreen {
        let screen = NativeTerminalScreen()
        screen.write(Data(sample.utf8))
        return screen
    }

    /// The bytes: SGR codes only, so it checks the colours and nothing else.
    private static var sample: String {
        let esc = "\u{1b}["
        var lines = ["\(esc)1mANSI sample\(esc)0m  default text"]
        lines.append((0..<8).map { "\(esc)3\($0)m fg\($0)" }.joined() + "\(esc)0m")
        lines.append((0..<8).map { "\(esc)9\($0)m br\($0)" }.joined() + "\(esc)0m")
        lines.append((0..<8).map { "\(esc)4\($0)m \($0) " }.joined() + "\(esc)0m")
        lines.append((0..<8).map { "\(esc)10\($0)m \($0) " }.joined() + "\(esc)0m")
        for row in 0..<6 {
            lines.append((0..<36).map { "\(esc)48;5;\(16 + row * 36 + $0)m " }.joined() + "\(esc)0m")
        }
        lines.append((232...255).map { "\(esc)48;5;\($0)m " }.joined() + "\(esc)0m")
        lines.append((0..<36).map { step -> String in
            let red = step * 7, blue = 255 - step * 7
            return "\(esc)48;2;\(red);80;\(blue)m "
        }.joined() + "\(esc)0m")
        lines.append("\(esc)38;2;255;140;0mtruecolor orange\(esc)0m \(esc)7minverse\(esc)0m \(esc)2mfaint\(esc)0m [\(esc)8mhidden\(esc)0m]")
        lines.append("\(esc)31;7mred inverse\(esc)0m \(esc)42;30mblack on green\(esc)0m")
        return lines.joined(separator: "\r\n") + "\r\n"
    }
}
#endif
