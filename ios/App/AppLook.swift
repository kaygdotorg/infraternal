/// The account's Appearance on the iPhone: the web's themes and backgrounds, never
/// colours picked for the app (#726).
///
/// Every token comes from `WebAppearance.swift`, which `scripts/ios/gen-appearance.ts`
/// writes from the web's own theme and background modules. On the web the chosen look
/// lives in the account's canvas document (D352), and the app does not subscribe to it
/// yet. Until it does, the app shows what an account that never chose a theme sees
/// (D390): Ink in dark mode, Paper in light mode, with the default background.
///
/// The headings' Victor Mono Bold is the web's `apps/tracer/fonts/victor-mono/roman-700.latin.woff2`
/// decompressed to TrueType (fontTools), shipped with its OFL notice.
///
/// For review captures, `-AppearanceTheme <id>` and `-AppearanceBackground <id>` pick
/// any other look at launch.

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
        /// Accent and success colours.
        let accent: String, ok: String
        /// The sixteen terminal colours, normal then bright.
        let ansi: [String], bright: [String]
        /// The sidebar's tone and the glass tint over the background.
        let sidebar: String, glassTint: String
        /// The default card material.
        let card: Card
        /// Every background in this theme's colours.
        let backgrounds: [Background]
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

    /// The theme to show: the review argument, else the D390 default for this scheme.
    func theme(for scheme: ColorScheme) -> Theme {
        let id = Self.argument("-AppearanceTheme") ?? (scheme == .dark ? "ink" : "paper")
        return themes.first { $0.id == id } ?? themes.first { $0.id == (scheme == .dark ? "ink" : "paper") } ?? themes[0]
    }

    /// The background to show in `theme`.
    func background(in theme: Theme) -> Background? {
        let id = Self.argument("-AppearanceBackground") ?? defaultBackground
        return theme.backgrounds.first { $0.id == id } ?? theme.backgrounds.first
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

extension EnvironmentValues {
    /// The account's theme in effect for this view.
    var appTheme: AppLook.Theme {
        get { self[AppThemeKey.self] }
        set { self[AppThemeKey.self] = newValue }
    }
}

/// The account's background behind every page: the web's samples drawn as a mesh, or a
/// shader preset's palette as a soft gradient (the animated shader is not native yet).
struct AppBackground: View {
    /// The theme whose background is drawn.
    @Environment(\.appTheme) private var theme

    /// The background, filling the whole screen behind the safe areas.
    var body: some View {
        let look = AppLook.shared
        if let bg = look.background(in: theme), bg.grid {
            let n = look.grid
            MeshGradient(
                width: n, height: n,
                points: (0..<n * n).map { i in SIMD2(Float(i % n) / Float(n - 1), Float(i / n) / Float(n - 1)) },
                colors: bg.colours.map(Color.init(web:))
            )
            .ignoresSafeArea()
        } else if let bg = look.background(in: theme) {
            LinearGradient(colors: bg.colours.map(Color.init(web:)), startPoint: .topLeading, endPoint: .bottomTrailing)
                .ignoresSafeArea()
        } else {
            Color(web: theme.bg).ignoresSafeArea()
        }
    }
}

extension View {
    /// Applies the account's theme for `scheme`: the environment value, the accent and
    /// the matching light or dark system materials.
    func appLook(for scheme: ColorScheme) -> some View {
        let theme = AppLook.shared.theme(for: scheme)
        return environment(\.appTheme, theme)
            .tint(Color(web: theme.accent))
            .preferredColorScheme(theme.dark ? .dark : .light)
    }

    /// Puts the account's background behind a grouped list in place of the system's grey.
    /// Rows keep the system's metrics; give each one `appRow()` for the card material.
    func appListLook() -> some View {
        scrollContentBackground(.hidden).background(AppBackground())
    }

    /// Gives a list row the web's default card material and separator colour.
    func appRow() -> some View { modifier(AppRow()) }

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
