/// A Debug-only screen that feeds the real terminal renderer a fixed ANSI sample (#726).
///
/// A signed-in Console cannot run on the Simulator (signing in needs this device's mesh
/// join, which needs the VPN extension). The renderer's colours still need a screenshot
/// review, so launching a Debug build with `-TerminalSample` shows this screen instead of
/// the app: the theme's sixteen colours as text and as fills, the 256-colour cube and grey
/// ramp, direct colours, inverse, faint and invisible. Release builds do not contain it.
///
/// `-AppearanceTheme <id>` picks the theme, as for the rest of the app.

#if DEBUG
import SwiftUI

/// The sample in the launch theme, with the theme's colour scheme.
struct TerminalSampleRoot: View {
    /// Picks the light or dark default theme.
    @Environment(\.colorScheme) private var colorScheme

    /// Inside a navigation stack with a title, as the Console's terminal is, so the top
    /// inset is checked under a real navigation bar.
    var body: some View {
        NavigationStack { TerminalSample().canvasTitle("Terminal sample") }
            .appLook(for: colorScheme)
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

    /// The sample terminal filling the page.
    var body: some View {
        NativeTerminalSurface(screen: screen, input: { _ in }, resize: { _, _, _, _ in }) { view in
            view.clearColor = AppLook.metalColour(theme.bg)
            view.colours = TerminalColours(ink: AppLook.inkColour(theme.fg), page: AppLook.inkColour(theme.bg),
                                           ansi: (theme.ansi + theme.bright).map(AppLook.inkColour))
        }
        .terminalInsets()
        .background(Color(web: theme.bg))
        .accessibilityLabel("Terminal sample")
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
