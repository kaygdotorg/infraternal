/// The account's Appearance on the iPhone: the web's themes and backgrounds, never
/// colours picked for the app (#726).
///
/// Every token comes from `WebAppearance.swift`, which `scripts/ios/gen-appearance.ts`
/// writes from the web's own theme and background modules. On the web the chosen look
/// lives in the account's canvas document (D352). Signed out, the app shows what an
/// account that never chose a theme sees (D390): Ink in dark mode, Paper in light mode,
/// with the default background, following the device's light or dark setting.
///
/// Once the Console is signed in, the app follows the account's look instead: the
/// selected theme's colours (when the person chose one, D390), its background, and the
/// accent override, read by the client core from the canvas document (A1 on #726) and
/// kept on the device so the next launch paints it at once. Fonts and UI size are
/// not followed yet.
///
/// The headings' Victor Mono Bold is the web's `apps/tracer/fonts/victor-mono/roman-700.latin.woff2`
/// decompressed to TrueType (fontTools), shipped with its OFL notice.
///
/// The accent override is repaired to 4.5:1 against the theme's page colour before it
/// is handed down, exactly as the web does (`AccentRepair`), so a pale or dark pick stays
/// readable on every theme and the phone draws the same colour as the web.
///
/// For review captures, `-AppearanceTheme <id>`, `-AppearanceBackground <id>` and
/// `-AppearanceAccent <#rrggbb>` pick any other look at launch.

import MetalKit
import SwiftUI
import UIKit

/// The decoded web Appearance tokens: every theme with its backgrounds.
struct AppLook: Decodable {
    /// The card material of the web's default card level.
    struct Card: Decodable {
        /// Fill behind grouped rows.
        let overlay: String
        /// Separator and hairline colour.
        let line: String
        /// Opaque fill for surfaces that must not show the background.
        let solid: String
        /// The page surface behind cards.
        let surface: String
    }

    /// One background: the web's samples on a square grid, or a shader preset's palette.
    struct Background: Decodable {
        /// The web's background id, as stored in the account's look.
        let id: String
        /// The name the web shows.
        let name: String
        /// Whether `colours` is the full grid; otherwise it is a palette to blend.
        let grid: Bool
        /// Row-major samples, top-left first, as `#rrggbb`.
        let colours: [String]

        /// The packed JSON keys the generator writes.
        private enum CodingKeys: String, CodingKey { case id, name, grid, colours }

        /// Reads `colours` from the generator's packed form: every sample's six hex digits
        /// back to back, with no `#`. That keeps `WebAppearance.swift` under the repository's
        /// 200,000-byte file cap: 16,072 samples cost 6 bytes each instead of 10.
        init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            id = try values.decode(String.self, forKey: .id)
            name = try values.decode(String.self, forKey: .name)
            grid = try values.decode(Bool.self, forKey: .grid)
            let packed = Array(try values.decode(String.self, forKey: .colours))
            guard packed.count % 6 == 0 else {
                throw DecodingError.dataCorruptedError(forKey: .colours, in: values,
                                                       debugDescription: "packed colours are not whole #rrggbb samples")
            }
            colours = stride(from: 0, to: packed.count, by: 6).map { "#" + String(packed[$0..<$0 + 6]) }
        }
    }

    /// One web colour theme.
    struct Theme: Decodable {
        /// The web's theme id.
        let id: String
        /// The name the web shows.
        let name: String
        /// Whether the theme is dark, so system materials match it.
        let dark: Bool
        /// Page background.
        let bg: String
        /// Primary, secondary and tertiary text.
        let fg: String, fg2: String, fg3: String
        /// The accent colour. It is `var` so an account's override can replace it in the
        /// theme handed down the tree.
        var accent: String
        /// The success colour.
        let ok: String
        /// The sixteen terminal colours, normal then bright.
        let ansi: [String], bright: [String]
        /// The sidebar's tone and the glass tint over the background.
        let sidebar: String, glassTint: String
        /// The default card material.
        let card: Card
        /// Every background in this theme's colours.
        let backgrounds: [Background]
        /// The solid backgrounds the web offers this scheme, besides its own `bg`.
        let solids: [Solid]
        /// The secondary text colour checked against the background in effect, set by
        /// `appLook(for:account:)`; absent from the tokens, so it decodes as nil.
        var secondary: String?

        /// The colour for secondary lines on rows: `fg2` moved until it reads at 4.5:1 on
        /// the rows over the account's background (`SecondaryText`). Every secondary line
        /// uses this, never the system's secondary label or a faded `fg`.
        var secondaryText: String { secondary ?? fg2 }
    }

    /// One solid background: `solid-<role>`, a hue of the scheme's palette in its bg.
    struct Solid: Decodable {
        /// The web's background id, such as `solid-blue`.
        let id: String
        /// The colour, `#rrggbb`.
        let colour: String
    }

    /// Sample points per side of a gridded background.
    let grid: Int
    /// The web's default background id.
    let defaultBackground: String
    /// Every theme, in the web's order.
    let themes: [Theme]

    /// The tokens, decoded once. The generated JSON is checked into the app, so a
    /// failure here is a build mistake, caught by the first launch of any test.
    static let shared: AppLook = {
        do { return try JSONDecoder().decode(AppLook.self, from: Data(webAppearanceJSON.utf8)) }
        catch { preconditionFailure("WebAppearance.swift does not decode: \(error)") }
    }()

    /// A launch argument's value, for review captures.
    private static func argument(_ name: String) -> String? {
        let args = ProcessInfo.processInfo.arguments
        guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    /// The theme to show: the review argument, else the account's chosen theme, else the
    /// D390 default for this scheme. An account's accent override replaces the theme's,
    /// repaired to 4.5:1 against the page as on the web.
    func theme(for scheme: ColorScheme, account: AccountAppearance? = nil) -> Theme {
        let fallback = scheme == .dark ? "ink" : "paper"
        let chosen = account.flatMap { $0.themeChosen ? $0.colors : nil }
        let id = Self.argument("-AppearanceTheme") ?? chosen ?? fallback
        var theme = themes.first { $0.id == id } ?? themes.first { $0.id == fallback } ?? themes[0]
        if let accent = Self.argument("-AppearanceAccent") ?? account?.accent, Self.isColour(accent) {
            theme.accent = AccentRepair.repair(accent.lowercased(), on: theme.bg)
        }
        return theme
    }

    /// What to paint behind every page in `theme`: the review argument, else the
    /// account's background, else the web's default gradient.
    func paint(in theme: Theme, account: AccountAppearance? = nil) -> BackgroundPaint {
        let id = Self.argument("-AppearanceBackground") ?? account?.background ?? defaultBackground
        switch id {
        case "solid":
            return .solid(theme.bg)
        case "solid-custom":
            let custom = account?.customSolid ?? ""
            return .solid(Self.isColour(custom) ? custom : theme.bg)
        case "custom":
            guard let account, account.customStops.count >= 2, account.customStops.allSatisfy(Self.isColour) else {
                return gradient(defaultBackground, in: theme)
            }
            return .linear(account.customStops, angle: account.customAngle)
        case _ where id.hasPrefix("solid-"):
            // A role whose colour repeats an earlier one is left out of the theme's
            // solids; the web paints the plain theme background for it, and so does this.
            return .solid(theme.solids.first { $0.id == id }?.colour ?? theme.bg)
        default:
            return gradient(id, in: theme)
        }
    }

    /// A built-in gradient by id, falling back to the default one and then to the bg.
    private func gradient(_ id: String, in theme: Theme) -> BackgroundPaint {
        let found = theme.backgrounds.first { $0.id == id }
            ?? theme.backgrounds.first { $0.id == defaultBackground }
        guard let found else { return .solid(theme.bg) }
        return found.grid ? .grid(found.colours) : .palette(found.colours)
    }

    /// Whether a string is a `#rrggbb` colour, the only form the canvas document accepts
    /// for an account's own colours (no alpha, ASCII digits only). Anything else falls
    /// back to the theme.
    static func isColour(_ value: String) -> Bool {
        guard value.hasPrefix("#"), value.utf8.count == 7 else { return false }
        return value.utf8.dropFirst().allSatisfy { byte in
            (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
                || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
                || (UInt8(ascii: "A")...UInt8(ascii: "F")).contains(byte)
        }
    }

    /// Whether a theme was picked on purpose, by the account (D390) or by the review
    /// argument. Only then is the app held in that theme's light or dark mode; otherwise
    /// it follows the device.
    /// An id this build doesn't know (a newer web theme) shows the D390 default and so
    /// follows the device too.
    func themePinned(account: AccountAppearance?) -> Bool {
        let id = Self.argument("-AppearanceTheme") ?? account.flatMap { $0.themeChosen ? $0.colors : nil }
        guard let id else { return false }
        return themes.contains { $0.id == id }
    }
}

/// How the page background is drawn.
enum BackgroundPaint: Equatable {
    /// One colour.
    case solid(String)
    /// The web's samples on a square grid, drawn as a mesh.
    case grid([String])
    /// A shader preset's palette, drawn as a soft diagonal gradient (the animated shader
    /// is not native yet).
    case palette([String])
    /// The person's own gradient at a CSS angle (0 points up, 90 points right).
    case linear([String], angle: Double)

    /// Every colour this paint can put behind a row: the solid, each sample, each stop.
    /// A mesh or gradient between them stays between their lightnesses.
    var colours: [String] {
        switch self {
        case let .solid(colour): [colour]
        case let .grid(colours), let .palette(colours), let .linear(colours, _): colours
        }
    }
}

/// The account's look as the app keeps it: the client core's `AccountLook`, saved so the
/// next launch paints the account's look before the Console connects.
struct AccountAppearance: Codable, Equatable {
    /// Whether the person picked a theme (D390); otherwise the device's light or dark default shows.
    var themeChosen: Bool
    /// The chosen theme's colour scheme id, such as `nord`.
    var colors: String
    /// The background id: solid, a solid role, solid-custom, a gradient, or custom.
    var background: String
    /// The person's own solid colour, for `solid-custom`.
    var customSolid: String
    /// The person's own gradient stops, for `custom`.
    var customStops: [String]
    /// The person's own gradient angle in CSS degrees.
    var customAngle: Double
    /// An accent override, or empty to follow the theme.
    var accent: String
    /// The Interface font id, or empty for the web's default. Optional, as are the two
    /// below, so a look saved by a build before them still decodes.
    var interfaceFont: String?
    /// The Headings font id, or empty for the web's default.
    var headingsFont: String?
    /// The Numbers font id, or empty for the web's default.
    var numbersFont: String?

    /// Where the last look is kept on this device.
    private static let key = "account.look"

    /// Keeps what the app draws from the core's record.
    init(_ look: AccountLook) {
        themeChosen = look.themeChosen
        colors = look.colors
        background = look.background
        customSolid = look.customSolid
        customStops = look.customStops
        customAngle = look.customAngle
        accent = look.accent
        interfaceFont = look.interfaceFont
        headingsFont = look.headingsFont
        numbersFont = look.numbersFont
    }

    /// The look saved by the last launch, if any.
    static func saved() -> AccountAppearance? {
        UserDefaults.standard.data(forKey: key).flatMap { try? JSONDecoder().decode(Self.self, from: $0) }
    }

    /// Saves this look for the next launch.
    func save() {
        if let data = try? JSONEncoder().encode(self) { UserDefaults.standard.set(data, forKey: Self.key) }
    }

    /// Drops the saved look, when the session ends or the account has none.
    static func forget() {
        UserDefaults.standard.removeObject(forKey: key)
    }
}

extension AppFonts {
    /// The fonts for an account's look: a review argument first (`-AppearanceInterface`,
    /// `-AppearanceHeadings`, `-AppearanceNumbers`, each a font id), then the account's
    /// choice, then the defaults. It lives here, beside `AccountAppearance`, because the
    /// shared `AppFonts` (ios/Shared/AppFonts.swift) also builds into the Mac app, which
    /// has no account look yet.
    init(account: AccountAppearance?) {
        self.init(look: account?.interfaceFont, headings: account?.headingsFont, numbers: account?.numbersFont)
    }
}

extension AppLook {
    /// A web token's red, green and blue in 0...1; alpha is dropped.
    static func components(_ web: String) -> SIMD3<Double> {
        let resolved = UIColor(Color(web: web))
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        resolved.getRed(&r, green: &g, blue: &b, alpha: &a)
        return SIMD3(Double(r), Double(g), Double(b))
    }

    /// A web token as a Metal clear colour.
    static func metalColour(_ web: String) -> MTLClearColor {
        let c = components(web)
        return MTLClearColorMake(c.x, c.y, c.z, 1)
    }

    /// A web token as the terminal renderer's glyph colour.
    static func inkColour(_ web: String) -> SIMD4<Float> {
        let c = components(web)
        return SIMD4(Float(c.x), Float(c.y), Float(c.z), 1)
    }
}

extension Color {
    /// A web token: `#rrggbb`, `#rrggbbaa` or `rgb(r g b / a)`.
    init(web: String) {
        if web.hasPrefix("rgb(") {
            let parts = web.dropFirst(4).dropLast().replacingOccurrences(of: "/", with: " ")
                .split(separator: " ").compactMap { Double($0) }
            guard parts.count >= 3 else { self = .clear; return }
            self.init(.sRGB, red: parts[0] / 255, green: parts[1] / 255, blue: parts[2] / 255,
                      opacity: parts.count > 3 ? parts[3] : 1)
            return
        }
        let digits = web.dropFirst()
        let hex = UInt64(digits, radix: 16) ?? 0
        let alpha = digits.count == 8
        let v = alpha ? hex >> 8 : hex
        self.init(.sRGB, red: Double((v >> 16) & 0xff) / 255, green: Double((v >> 8) & 0xff) / 255,
                  blue: Double(v & 0xff) / 255, opacity: alpha ? Double(hex & 0xff) / 255 : 1)
    }
}

/// The theme in effect, handed down the view tree.
private struct AppThemeKey: EnvironmentKey {
    /// Ink, the dark default, until `appLook(for:)` sets the real theme.
    static let defaultValue: AppLook.Theme = AppLook.shared.theme(for: .dark)
}

/// The page background in effect, handed down the view tree.
private struct AppPaintKey: EnvironmentKey {
    /// Ink's default background, until `appLook(for:account:)` sets the real one.
    static let defaultValue: BackgroundPaint = AppLook.shared.paint(in: AppLook.shared.theme(for: .dark))
}

extension EnvironmentValues {
    /// The account's theme in effect for this view.
    var appTheme: AppLook.Theme {
        get { self[AppThemeKey.self] }
        set { self[AppThemeKey.self] = newValue }
    }

    /// The account's page background in effect for this view.
    var appPaint: BackgroundPaint {
        get { self[AppPaintKey.self] }
        set { self[AppPaintKey.self] = newValue }
    }
}

/// The account's background behind every page: the web's samples drawn as a mesh, or a
/// shader preset's palette as a soft gradient (the animated shader is not native yet).
struct AppBackground: View {
    /// What to paint: the account's background in its theme, or the default.
    @Environment(\.appPaint) private var paint

    /// The background, filling the whole screen behind the safe areas.
    var body: some View {
        switch paint {
        case let .solid(colour):
            Color(web: colour).ignoresSafeArea()
        case let .grid(colours):
            let n = AppLook.shared.grid
            MeshGradient(
                width: n, height: n,
                points: (0..<n * n).map { i in SIMD2(Float(i % n) / Float(n - 1), Float(i / n) / Float(n - 1)) },
                colors: colours.map(Color.init(web:))
            )
            .ignoresSafeArea()
        case let .palette(colours):
            LinearGradient(colors: colours.map(Color.init(web:)), startPoint: .topLeading, endPoint: .bottomTrailing)
                .ignoresSafeArea()
        case let .linear(stops, angle):
            GeometryReader { proxy in
                let (start, end) = Self.points(angle: angle, in: proxy.size)
                LinearGradient(colors: stops.map(Color.init(web:)), startPoint: start, endPoint: end)
            }
            .ignoresSafeArea()
        }
    }

    /// A CSS gradient angle as unit points in a box of `size`: 0 runs bottom to top, 90
    /// left to right. As in CSS, the line runs through the centre at the true angle on
    /// screen, and is just long enough that the corners take the first and last stops,
    /// so a tall phone neither skews the angle nor crops the ends.
    static func points(angle: Double, in size: CGSize) -> (UnitPoint, UnitPoint) {
        guard size.width > 0, size.height > 0 else { return (.top, .bottom) }
        let radians = angle * .pi / 180
        let dx = sin(radians), dy = -cos(radians)
        let half = (abs(size.width * dx) + abs(size.height * dy)) / 2
        let x = half * dx / size.width, y = half * dy / size.height
        return (UnitPoint(x: 0.5 - x, y: 0.5 - y), UnitPoint(x: 0.5 + x, y: 0.5 + y))
    }
}

extension View {
    /// Applies the account's theme for `scheme`: the theme and background environment
    /// values, the accent and the matching light or dark system materials. With no
    /// `account` (signed out, never synced) it is the D390 default.
    ///
    /// Only a chosen theme holds the app in its light or dark mode. The mode is set on
    /// the window itself: a forced mode also changes the `colorScheme` the caller reads,
    /// so forcing one for the D390 default would freeze the app in whichever mode it
    /// launched in, and a SwiftUI preferred scheme set back to nil is not reliably
    /// undone. The window's own style is: `.unspecified` follows the device again.
    func appLook(for scheme: ColorScheme, account: AccountAppearance? = nil) -> some View {
        var theme = AppLook.shared.theme(for: scheme, account: account)
        let paint = AppLook.shared.paint(in: theme, account: account)
        theme.secondary = SecondaryText.colour(fg2: theme.fg2, fg: theme.fg, overlay: theme.card.overlay,
                                               over: paint.colours + [theme.bg])
        let pinned = AppLook.shared.themePinned(account: account)
        return environment(\.appTheme, theme)
            .environment(\.appFonts, AppFonts(account: account))
            .environment(\.appPaint, paint)
            .tint(Color(web: theme.accent))
            .background {
                WindowStyle(style: pinned ? (theme.dark ? .dark : .light) : .unspecified)
                    .frame(width: 0, height: 0)
                    .accessibilityHidden(true)
            }
    }

    /// Puts the account's background behind a grouped list in place of the system's grey.
    /// Rows keep the system's metrics; give each one `appRow()` for the card material.
    func appListLook() -> some View {
        scrollContentBackground(.hidden).background(AppBackground())
    }

    /// Gives a list row the web's default card material and separator colour.
    func appRow() -> some View { modifier(AppRow()) }

    /// Draws text in the theme's contrast-checked secondary colour (`Theme.secondaryText`):
    /// a row's detail, a state, an empty-list line. Never the system's secondary label,
    /// which is a translucent grey that measured 3.2:1 on light rows.
    func secondaryText() -> some View { modifier(SecondaryTextColour()) }

    /// The room around a terminal's text, from the web's phone terminal (apps/tracer/shell.css):
    /// 16 pt at the sides (`--sh-inset`), 8 pt at the foot, and the web's 12 pt content gap at
    /// the top, where the native navigation bar stands in for the web's 32 pt clearance of
    /// Safari's own edge. The padding sits inside the safe area, so in landscape the text
    /// also clears the notch and the home indicator; the page colour behind it still fills
    /// the screen.
    func terminalInsets() -> some View {
        padding(EdgeInsets(top: 12, leading: 16, bottom: 8, trailing: 16))
    }
}

/// The theme's contrast-checked secondary colour for the text under it.
private struct SecondaryTextColour: ViewModifier {
    /// The account's theme in effect.
    @Environment(\.appTheme) private var theme

    /// Colours the content.
    func body(content: Content) -> some View {
        content.foregroundStyle(Color(web: theme.secondaryText))
    }
}

/// The app's prominent button: filled with the accent, its title and symbol in the colour
/// that reads on the fill actually drawn (`AccentRepair.prominentText`). Every accent-filled
/// button uses this one, so none can pair a disabled glass fill with accent-ink text.
///
/// Put `.disabled(_:)` outside it: the enabled state is read from the environment.
struct ProminentButton<Title: View>: View {
    /// What the button does.
    let action: () -> Void
    /// The title, usually a `Label`.
    @ViewBuilder let title: () -> Title
    /// Whether the button is enabled, set by `.disabled(_:)` around it.
    @Environment(\.isEnabled) private var enabled
    /// The theme, for the accent and the glass text colour.
    @Environment(\.appTheme) private var theme

    /// The system's prominent glass button with the title coloured for its fill.
    var body: some View {
        Button(action: action) {
            title()
                .foregroundStyle(Color(web: AccentRepair.prominentText(accent: theme.accent, enabled: enabled,
                                                                       glassText: theme.fg)))
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .controlSize(.large)
    }
}

/// The web's default card material behind one list row.
private struct AppRow: ViewModifier {
    /// The theme whose card material the row takes.
    @Environment(\.appTheme) private var theme
    /// The row with the card fill and separator colour.
    func body(content: Content) -> some View {
        content
            .listRowBackground(Color(web: theme.card.overlay))
            .listRowSeparatorTint(Color(web: theme.card.line))
    }
}

/// Holds its window in light or dark mode, or (`.unspecified`) lets it follow the
/// device. An empty view placed behind the content; it only reaches its window.
private struct WindowStyle: UIViewRepresentable {
    /// The mode the window shows.
    let style: UIUserInterfaceStyle

    /// The empty view that finds the window.
    func makeUIView(context: Context) -> StyleView { StyleView() }

    /// Hands the current mode to the view, which applies it to its window.
    func updateUIView(_ view: StyleView, context: Context) { view.style = style }

    /// Applies `style` to its window whenever either changes.
    final class StyleView: UIView {
        /// The mode for the window.
        var style: UIUserInterfaceStyle = .unspecified {
            didSet { apply() }
        }

        /// Applies the mode once the view joins a window.
        override func didMoveToWindow() {
            super.didMoveToWindow()
            apply()
        }

        /// Sets the window's mode, only when it differs, so a redraw never churns traits.
        private func apply() {
            guard let window, window.overrideUserInterfaceStyle != style else { return }
            window.overrideUserInterfaceStyle = style
        }
    }
}

/// Glass whose text reads at 4.5:1 over whatever the app can put behind it, from the web's
/// shared solver (`GlassSolver`, #726 Q-GLASS-DARK).
///
/// TASTE (taste/look.md, owner 2026-11-20, #448): contrast on glass comes from the text
/// colour first, then from more tint inside the look's range, and glass that still cannot
/// reach 4.5:1 is the theme's solid card. The system glass alone does not hold that: over
/// the default Aurora it showed the gradient's bright colours, and even full-strength text
/// measured 3.19 to 4.42:1 in 15 of the 16 dark themes.
///
/// What can be behind a surface at the top of a page is the account's background and the
/// app's own rows scrolling under it (their card overlay over that background). The range
/// covers both, so one answer holds at every scroll position: nothing is sampled while
/// scrolling, and nothing can flicker. The answer only changes with the theme or the
/// background, and then it cross-fades.
enum SolvedGlass {
    /// Answers by theme and background: the solver walks opacities and lightness, which is
    /// too much to redo on each keystroke that redraws the field.
    @MainActor private static var answers: [String: GlassSolver.Solution] = [:]

    /// The glass for a surface over `paint` in `theme`, starting from no tint of our own
    /// (the system glass as it is). `terminal` adds what a terminal can put behind it (the
    /// bar floats over terminal pages): the web's `themedBackdrop`, the page colour and each
    /// of the theme's text and terminal colours as a block covering a fifth of the glass.
    @MainActor static func solution(theme: AppLook.Theme, paint: BackgroundPaint,
                                    terminal: Bool = false) -> GlassSolver.Solution {
        let colours = paint.colours
        let key = theme.id + "|" + theme.accent + "|" + (terminal ? "t|" : "") + colours.joined()
        if let known = answers[key] { return known }
        let rows = SecondaryText.surfaces(overlay: theme.card.overlay, over: colours)
        let blocks = terminal
            ? [theme.bg] + ([theme.fg] + theme.ansi + theme.bright).map { GlassSolver.mix(theme.bg, $0, 0.2) }
            : []
        let answer: GlassSolver.Solution
        if let range = GlassSolver.range(of: colours + rows + blocks) {
            answer = GlassSolver.solve(
                tint: theme.glassTint, nominal: 0, lighter: theme.dark,
                roles: GlassSolver.roles(fg: theme.fg, fg2: theme.fg2, fg3: theme.fg3, bg: theme.bg,
                                         accent: theme.accent, ok: theme.ok, ansi: theme.ansi),
                range: range, fills: GlassSolver.fills(fg: theme.fg, accent: theme.accent))
        } else {
            answer = GlassSolver.Solution(alpha: 0, colours: [:], solid: false)
        }
        if answers.count > 64 { answers.removeAll() }
        answers[key] = answer
        return answer
    }
}

/// Draws a surface as solved glass: the theme's tint at the solved opacity over the
/// system glass, so the colour under the text is what the solver measured. The solid
/// answer is the same fill at full opacity, which covers the glass completely; it is one
/// view either way, so a field keeps its focus and the change cross-fades.
struct SolvedGlassSurface<S: Shape>: ViewModifier {
    /// The solver's answer.
    let solution: GlassSolver.Solution
    /// The theme's glass tint, `#rrggbb`.
    let tint: String
    /// The surface's outline.
    let shape: S

    /// The tint under the content, then the interactive system glass behind both.
    func body(content: Content) -> some View {
        content
            .background(shape.fill(Color(web: tint).opacity(solution.alpha)))
            .glassEffect(.regular.interactive(), in: shape)
            .animation(.easeInOut(duration: 0.2), value: solution)
    }
}

extension View {
    /// Draws this view on glass solved for 4.5:1 (`SolvedGlass`), in `shape`.
    func solvedGlass<S: Shape>(_ solution: GlassSolver.Solution, tint: String, in shape: S) -> some View {
        modifier(SolvedGlassSurface(solution: solution, tint: tint, shape: shape))
    }
}
