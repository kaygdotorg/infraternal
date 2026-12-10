/// Keeps the person's accent readable on every theme, as the web does (#726).
///
/// The web writes the chosen accent onto every surface only after repairing it to 4.5:1
/// against the theme's page colour (`apps/tracer/src/shell/appearance.on-demand.ts`, owner
/// 2026-12-08: "make sure accent colour is the same throughout!"). The repair keeps the
/// colour's OKLab hue and chroma and moves only its lightness, away from the page's, by the
/// least amount that reaches the ratio (`packages/ui/src/theme-audit.ts` `repair`). This is
/// the same arithmetic in Swift, so the phone and the web draw the same accent for the same
/// choice; `scripts/ios/test-tunnel` checks it against the web's own results.
///
/// Foundation only, so the test harness can compile it without a simulator.

import Foundation

/// The accent repair and the contrast arithmetic it rests on.
enum AccentRepair {
    /// The contrast the accent needs against the page: WCAG 2.2 AA for text (D365).
    static let need = 4.5

    /// The accent to draw for `colour` on a page of `bg`: `colour` itself when it already
    /// reaches `need`, else the nearest lightness that does. Both are `#rrggbb`; anything
    /// else comes back unchanged, and the caller only passes colours it has checked.
    static func repair(_ colour: String, on bg: String, need: Double = need) -> String {
        guard let start = rgb(colour), let page = rgb(bg) else { return colour }
        if contrast(start, page) >= need { return colour }
        let lab = oklab(start)
        let direction: Double = lab.l >= oklab(page).l ? 1 : -1
        var lightness = lab.l
        // The web's walk: steps of 0.0025 until the ratio clears `need` by a margin that
        // rounding to eight bits cannot take back, or lightness reaches black or white.
        for _ in 0..<400 {
            lightness += direction * 0.0025
            let next = srgb(l: min(1, max(0, lightness)), a: lab.a, b: lab.b)
            if contrast(next, page) >= need + 0.02 { return hex(next) }
            if lightness <= 0 || lightness >= 1 { return hex(next) }
        }
        return colour
    }

    /// The text colour on an accent fill: black when it reaches 4.5:1 there, else white,
    /// as the web's `--accent-user-fg`.
    static func ink(on accent: String) -> String {
        guard let fill = rgb(accent) else { return "#ffffff" }
        return contrast(fill, (0, 0, 0)) >= 4.5 ? "#000000" : "#ffffff"
    }

    /// The text colour of a prominent button: `ink(on: accent)` while it is enabled and
    /// filled with the accent, and `glassText` (the theme's text colour) while it is
    /// disabled, when the system draws it as plain glass instead. The text always follows
    /// the fill actually drawn: black accent-ink on a disabled button over dark glass was
    /// unreadable (orchestrator review, 2026-12-10).
    static func prominentText(accent: String, enabled: Bool, glassText: String) -> String {
        enabled ? ink(on: accent) : glassText
    }

    /// The WCAG 2 contrast ratio of two `#rrggbb` colours, 1 to 21; 1 when either is not one.
    static func contrast(_ a: String, _ b: String) -> Double {
        guard let a = rgb(a), let b = rgb(b) else { return 1 }
        return contrast(a, b)
    }

    // MARK: - Arithmetic, in the web's order of operations

    /// Eight-bit red, green and blue in 0...255.
    typealias RGB = (r: Int, g: Int, b: Int)

    /// Reads `#rrggbb`; nil for anything else.
    static func rgb(_ hex: String) -> RGB? {
        guard hex.hasPrefix("#"), hex.utf8.count == 7, let value = Int(hex.dropFirst(), radix: 16) else { return nil }
        return ((value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff)
    }

    /// Writes `#rrggbb` in lower case, as the web does.
    static func hex(_ c: RGB) -> String {
        String(format: "#%02x%02x%02x", c.r, c.g, c.b)
    }

    /// WCAG 2 relative luminance. The web's audit uses the 0.03928 knee here (not the
    /// 0.04045 of the OKLab conversion); kept as is so the ratios match to the bit.
    private static func luminance(_ c: RGB) -> Double {
        func channel(_ v: Int) -> Double {
            let s = Double(v) / 255
            return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
    }

    /// The contrast ratio of two colours.
    private static func contrast(_ a: RGB, _ b: RGB) -> Double {
        let (x, y) = (luminance(a), luminance(b))
        return (max(x, y) + 0.05) / (min(x, y) + 0.05)
    }

    /// An sRGB channel (0...1) to linear light.
    private static func linear(_ v: Double) -> Double {
        v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
    }

    /// Linear light to an sRGB channel (0...1, not yet clipped).
    private static func gamma(_ v: Double) -> Double {
        v <= 0.0031308 ? 12.92 * v : 1.055 * pow(v, 1 / 2.4) - 0.055
    }

    /// A colour in OKLab.
    private static func oklab(_ c: RGB) -> (l: Double, a: Double, b: Double) {
        let r = linear(Double(c.r) / 255), g = linear(Double(c.g) / 255), b = linear(Double(c.b) / 255)
        let l = cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
        let m = cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
        let s = cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
        return (0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
                1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
                0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s)
    }

    /// OKLab back to clipped eight-bit sRGB.
    private static func srgb(l lightness: Double, a: Double, b: Double) -> RGB {
        let l = pow(lightness + 0.3963377774 * a + 0.2158037573 * b, 3)
        let m = pow(lightness - 0.1055613458 * a - 0.0638541728 * b, 3)
        let s = pow(lightness - 0.0894841775 * a - 1.291485548 * b, 3)
        func byte(_ v: Double) -> Int { Int((min(1, max(0, gamma(v))) * 255).rounded()) }
        return (byte(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
                byte(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
                byte(-0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s))
    }
}
