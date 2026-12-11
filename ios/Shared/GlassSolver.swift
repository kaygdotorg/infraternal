/// How much tint a glass surface needs so its text reads at 4.5:1, and when it must turn
/// solid instead: the web's shared glass solver, ported (#726, Q-GLASS-DARK).
///
/// TASTE (taste/look.md, owner 2026-11-20, #448) says contrast on glass comes from the text
/// colour first, then from more tint inside the look's range, and that glass which still
/// cannot reach 4.5:1 becomes the theme's solid card: never a glow behind the text, never a
/// grey slab. The web holds that with `solveGlass` in `packages/ui/src/glass-contrast.ts`,
/// called through `glassSeen` (`glass-rules.on-demand.ts`) for a backdrop it has seen. The
/// web is the reference (parity rule), so this is the same arithmetic, constant for
/// constant, in the same order: the iPhone and the web pick the same opacity, the same
/// text colours and the same solid-or-glass answer for the same theme and backdrop.
/// `scripts/ios/test-tunnel` checks the answers against values the web's own functions
/// printed.
///
/// What is ported, and where each number comes from:
/// - `worstRatio`, `nudge`, `solveGlass`, `solidAnswer`: `glass-contrast.ts`.
/// - `TEXT_LINE` 4.5, `MARGIN` 0.02, `ADAPT_LIMIT` 0.8, `MAX_DRIFT` 0.1: `glass-contrast.ts`.
/// - The roles (`glassRoles`) and the fill states under labels (`glassFills`):
///   `glass-rules.on-demand.ts`.
/// - `SAMPLE_PAD` 20 and `SOLID_HYSTERESIS` 24: `glass-adapt.on-demand.ts`.
///
/// One difference, on purpose: the web samples the picture under a card four times a
/// second. The phone knows what is behind its glass without reading pixels (the account's
/// background colours, and the app's own rows that scroll under it), so the caller passes
/// that whole range once and the answer holds for every scroll position. With nothing
/// sampled, there is nothing to flicker.
///
/// Foundation only, so the test harness can check it without a simulator.

import Foundation

/// The web's glass solver.
enum GlassSolver {
    /// A colour as three channels, 0...255, not rounded: the web composites in floats.
    typealias RGB = (r: Double, g: Double, b: Double)

    /// The darkest and the lightest colour a backdrop can have, channel by channel.
    struct Range {
        /// The lowest value of each channel.
        var dark: RGB
        /// The highest value of each channel.
        var light: RGB
    }

    /// One layer a surface paints under its labels: a colour at an opacity.
    struct Fill {
        /// The layer's colour.
        let rgb: RGB
        /// The layer's opacity.
        let alpha: Double
    }

    /// One text colour on glass: its role name and its `#rrggbb` colour.
    struct Role {
        /// The role, such as `fg` or `fg2`.
        let role: String
        /// The colour as the theme writes it.
        let colour: String
    }

    /// The answer for one theme over one backdrop range.
    struct Solution: Equatable {
        /// The tint's opacity over the backdrop; 1 when `solid`.
        let alpha: Double
        /// Each role's colour to draw on this glass.
        let colours: [String: String]
        /// True when the glass cannot hold the line inside the look's range, so the surface
        /// is the theme's solid card: the opaque tint, no glass, the theme's own text colours.
        let solid: Bool
    }

    /// The WCAG line for text (D365).
    static let textLine = 4.5
    /// Added to a line so eight-bit rounding cannot drop a colour back under it.
    static let margin = 0.02
    /// The most opaque the adaptive path lets glass get before it turns solid.
    static let adaptLimit = 0.8
    /// How far (OKLab lightness) the glass may drift from its own tint over either end.
    static let maxDrift = 0.1
    /// Added around a seen backdrop, per channel: what the glass's own light adds on top.
    static let samplePad = 20.0
    /// How much wider the range is taken while a surface is solid, before it may turn back.
    static let solidHysteresis = 24.0

    // MARK: - Contrast over a range

    /// `tint` at `alpha` over `backdrop`, in sRGB as the browser composites a fill.
    static func composite(_ tint: RGB, _ alpha: Double, _ backdrop: RGB) -> RGB {
        (tint.r * alpha + backdrop.r * (1 - alpha), tint.g * alpha + backdrop.g * (1 - alpha),
         tint.b * alpha + backdrop.b * (1 - alpha))
    }

    /// The colour under text: `tint` at `alpha` over `backdrop`, then each fill layer.
    static func surface(_ tint: RGB, _ alpha: Double, _ backdrop: RGB, _ stack: [Fill]) -> RGB {
        var under = composite(tint, alpha, backdrop)
        for layer in stack { under = composite(under, 1 - layer.alpha, layer.rgb) }
        return under
    }

    /// WCAG relative luminance, with the web audit's 0.03928 knee.
    static func luminance(_ c: RGB) -> Double {
        func channel(_ v: Double) -> Double {
            let s = v / 255
            return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
    }

    /// The contrast of two luminances.
    static func ratio(_ a: Double, _ b: Double) -> Double { (max(a, b) + 0.05) / (min(a, b) + 0.05) }

    /// The lowest contrast `text` reaches on `tint` at `alpha` over any backdrop in `range`,
    /// in any fill state and with none. Exact: the glass's luminance runs between its value
    /// over the dark end and over the light end, and text whose luminance falls between
    /// them vanishes over some backdrop (1:1).
    static func worstRatio(_ text: String, _ tint: RGB, _ alpha: Double, _ range: Range, _ fills: [[Fill]]) -> Double {
        guard let t = rgb(text).map(luminance) else { return 1 }
        var worst = Double.infinity
        for stack in [[]] + fills {
            let lo = luminance(surface(tint, alpha, range.dark, stack))
            let hi = luminance(surface(tint, alpha, range.light, stack))
            worst = min(worst, t >= lo && t <= hi ? 1 : min(ratio(t, lo), ratio(t, hi)))
        }
        return worst
    }

    // MARK: - The solver

    /// Moves `colour` in OKLab lightness, away from the surface, to the first value that
    /// reaches `need` over `range`; nil when lightness alone cannot, or the move would pass
    /// `maxShift`. Hue and chroma stay.
    static func nudge(_ colour: String, lighter: Bool, need: Double, _ tint: RGB, _ alpha: Double,
                      _ range: Range, maxShift: Double, _ fills: [[Fill]]) -> String? {
        if worstRatio(colour, tint, alpha, range, fills) >= need { return colour }
        guard let start = AccentRepair.rgb(colour) else { return nil }
        let lab = AccentRepair.oklab(start)
        func at(_ shift: Double) -> String {
            AccentRepair.hex(AccentRepair.srgb(l: min(1, max(0, lab.l + (lighter ? shift : -shift))), a: lab.a, b: lab.b))
        }
        let far = min(maxShift, lighter ? 1 - lab.l : lab.l)
        if far <= 0 || worstRatio(at(far), tint, alpha, range, fills) < need { return nil }
        var lo = 0.0, hi = far
        for _ in 0..<9 {
            let mid = (lo + hi) / 2
            if worstRatio(at(mid), tint, alpha, range, fills) >= need { hi = mid } else { lo = mid }
        }
        return at(hi)
    }

    /// The web's `solveGlass` with `glassSeen`'s options (`maxShift` 1, `maxAlpha`
    /// `adaptLimit`, `maxDrift`): from `nominal`, the least whole-percent opacity at which
    /// every role reaches the line over `range` in every fill state, or the solid card.
    /// `lighter` is the theme's darkness: text moves lighter on a dark theme.
    static func solve(tint tintHex: String, nominal: Double, lighter: Bool, roles rolesIn: [Role],
                      range: Range, fills: [[Fill]]) -> Solution {
        guard let tint = rgb(tintHex) else { return Solution(alpha: 1, colours: [:], solid: true) }
        // Stage 0: a colour under its line on the theme's own opaque surface is brought to it
        // first, uncapped; then the glass is measured for what it alone costs.
        let opaque = Range(dark: tint, light: tint)
        let roles = rolesIn.map { role in
            Role(role: role.role, colour: nudge(role.colour, lighter: lighter, need: textLine + margin, tint, 1,
                                                opaque, maxShift: 1, fills) ?? role.colour)
        }
        let ceiling = max(nominal, adaptLimit)
        func attempt(_ alpha: Double) -> Solution? {
            var colours: [String: String] = [:]
            for role in roles {
                guard let fixed = nudge(role.colour, lighter: lighter, need: textLine + margin, tint, alpha, range,
                                        maxShift: 1, fills) else { return nil }
                colours[role.role] = fixed
            }
            return Solution(alpha: alpha, colours: colours, solid: false)
        }
        let tintL = AccentRepair.oklab(rounded(tint)).l
        func drifts(_ alpha: Double) -> Bool {
            [range.dark, range.light].allSatisfy {
                abs(AccentRepair.oklab(rounded(composite(tint, alpha, $0))).l - tintL) <= maxDrift
            }
        }
        func at(_ percent: Int) -> Solution? { drifts(Double(percent) / 100) ? attempt(Double(percent) / 100) : nil }
        let first = Int((nominal * 100).rounded()), last = Int((ceiling * 100).rounded())
        if first < last {
            if let found = at(first) { return found }
            var lo = first, hi = last
            if at(last) == nil { hi = -1 }
            if hi > 0 {
                while hi - lo > 1 {
                    let mid = (lo + hi) >> 1
                    if at(mid) != nil { hi = mid } else { lo = mid }
                }
                if let found = at(hi) { return found }
            }
        }
        if nominal >= ceiling, let kept = attempt(ceiling) { return kept }
        return Solution(alpha: 1, colours: Dictionary(uniqueKeysWithValues: roles.map { ($0.role, $0.colour) }), solid: true)
    }

    // MARK: - A theme's inputs, as the web builds them

    /// Every text colour a theme puts on glass (`glassRoles`): `secondary` is the theme's
    /// text mixed 20% toward its page.
    static func roles(fg: String, fg2: String, fg3: String, bg: String, accent: String, ok: String,
                      ansi: [String]) -> [Role] {
        [Role(role: "fg", colour: fg), Role(role: "fg2", colour: fg2), Role(role: "fg3", colour: fg3),
         Role(role: "secondary", colour: mix(fg, bg, 0.2)), Role(role: "accent", colour: accent),
         Role(role: "ok", colour: ok), Role(role: "danger", colour: ansi.count > 1 ? ansi[1] : fg),
         Role(role: "warn", colour: ansi.count > 3 ? ansi[3] : fg)]
    }

    /// The fill states under labels (`glassFills`): hovered, a chip, selected, and selected
    /// while hovered.
    static func fills(fg: String, accent: String) -> [[Fill]] {
        let text = rgb(fg) ?? (0, 0, 0), tone = rgb(accent) ?? (0, 0, 0)
        let hover = Fill(rgb: text, alpha: 0.08), chip = Fill(rgb: text, alpha: 0.11), selected = Fill(rgb: tone, alpha: 0.18)
        return [[hover], [chip], [selected], [selected, hover]]
    }

    /// The range covering `colours` (`#rrggbb`), padded by `samplePad`, as the web takes a
    /// seen backdrop (`rangeOfSample`); widened by `solidHysteresis` more while `wasSolid`.
    static func range(of colours: [String], wasSolid: Bool = false) -> Range? {
        let values = colours.compactMap(rgb)
        guard let firstValue = values.first else { return nil }
        var dark = firstValue, light = firstValue
        for v in values.dropFirst() {
            dark = (min(dark.r, v.r), min(dark.g, v.g), min(dark.b, v.b))
            light = (max(light.r, v.r), max(light.g, v.g), max(light.b, v.b))
        }
        let pad = samplePad + (wasSolid ? solidHysteresis : 0)
        func clamp(_ v: Double) -> Double { min(255, max(0, v)) }
        return Range(dark: (clamp(dark.r - pad), clamp(dark.g - pad), clamp(dark.b - pad)),
                     light: (clamp(light.r + pad), clamp(light.g + pad), clamp(light.b + pad)))
    }

    // MARK: - Helpers

    /// Reads `#rrggbb` as channels.
    static func rgb(_ hex: String) -> RGB? {
        AccentRepair.rgb(hex).map { (Double($0.r), Double($0.g), Double($0.b)) }
    }

    /// Channels rounded and clamped to eight bits, as the web's `rgbToHex`.
    private static func rounded(_ c: RGB) -> AccentRepair.RGB {
        func byte(_ v: Double) -> Int { Int(min(255, max(0, v)).rounded()) }
        return (byte(c.r), byte(c.g), byte(c.b))
    }

    /// `left` moved `amount` of the way to `right`, per eight-bit channel (`themes.ts` `mix`).
    static func mix(_ left: String, _ right: String, _ amount: Double) -> String {
        guard let a = AccentRepair.rgb(left), let b = AccentRepair.rgb(right) else { return left }
        func channel(_ x: Int, _ y: Int) -> Int { Int((Double(x) + Double(y - x) * amount).rounded()) }
        return AccentRepair.hex((channel(a.r, b.r), channel(a.g, b.g), channel(a.b, b.b)))
    }
}
