/// The secondary text colour that stays readable on the app's rows in every theme (#726).
///
/// Secondary lines (a row's detail, a peer's state, "Nothing matches") sit on the rows'
/// card material: the theme's `card.overlay`, a translucent fill, over the account's
/// background. The background differs by theme and by the person's choice, so a fixed
/// secondary colour misses somewhere. The theme's text at 70 %, which these lines used,
/// measured about 2.5:1 on Solarized Light (Neon review of 585e52984f), under the 4.5:1
/// WCAG 2.2 AA floor for text (D365, TASTE).
///
/// So the colour is worked out from what is actually behind it: the overlay is composited
/// over every colour of the background in effect (each gridded sample, each palette stop,
/// the solid), and the theme's own secondary text (`fg2`) is moved, with the accent's
/// lightness walk (`AccentRepair.repair`), until it clears 4.5:1 on the worst of those.
/// When no single shade clears every backdrop (backgrounds that run from dark to light
/// under the same row), the theme's primary text stands in.
///
/// Foundation only, so the test harness can check every theme without a simulator.

import Foundation

/// Works out the readable secondary text colour.
enum SecondaryText {
    /// The contrast a secondary line needs: WCAG 2.2 AA for text, as the accent.
    static let need = AccentRepair.need

    /// The secondary text colour for a theme whose secondary text is `fg2` and primary
    /// text `fg`, on rows filled with `overlay` (`rgb(r g b / a)` or `#rrggbb`) over each
    /// of `backdrops` (`#rrggbb`). Returns `#rrggbb`.
    static func colour(fg2: String, fg: String, overlay: String, over backdrops: [String]) -> String {
        let rows = surfaces(overlay: overlay, over: backdrops)
        guard !rows.isEmpty else { return fg2 }
        if clears(fg2, on: rows) { return fg2 }
        // Repair against the row it reads worst on, then check the rest: the rows of one
        // theme sit on one side of the text, so one walk usually clears them all.
        var colour = fg2
        for _ in 0..<3 {
            guard let worst = rows.min(by: { AccentRepair.contrast(colour, $0) < AccentRepair.contrast(colour, $1) })
            else { break }
            colour = AccentRepair.repair(colour, on: worst, need: need)
            if clears(colour, on: rows) { return colour }
        }
        return fg
    }

    /// The worst contrast `colour` has on the rows over `backdrops`, for tests and
    /// diagnostics.
    static func worst(_ colour: String, overlay: String, over backdrops: [String]) -> Double {
        surfaces(overlay: overlay, over: backdrops).map { AccentRepair.contrast(colour, $0) }.min() ?? 1
    }

    /// `colour` at `share` (0...1) over `backdrop`, as `#rrggbb`: how a faded line is seen.
    static func faded(_ colour: String, _ share: Double, over backdrop: String) -> String {
        guard let top = AccentRepair.rgb(colour), let bottom = AccentRepair.rgb(backdrop) else { return colour }
        return mix(top, share, bottom)
    }

    /// Whether `colour` reaches `need` on every surface.
    private static func clears(_ colour: String, on surfaces: [String]) -> Bool {
        surfaces.allSatisfy { AccentRepair.contrast(colour, $0) >= need }
    }

    /// The row fill as seen over each backdrop, distinct and in order.
    static func surfaces(overlay: String, over backdrops: [String]) -> [String] {
        guard let (fill, alpha) = parse(overlay) else { return [] }
        var seen = Set<String>()
        return backdrops.compactMap { AccentRepair.rgb($0).map { mix(fill, alpha, $0) } }
            .filter { seen.insert($0).inserted }
    }

    /// `top` at `alpha` over `bottom`, by eight-bit channel, as the screen composites it.
    private static func mix(_ top: AccentRepair.RGB, _ alpha: Double, _ bottom: AccentRepair.RGB) -> String {
        func channel(_ a: Int, _ b: Int) -> Int { Int((Double(a) * alpha + Double(b) * (1 - alpha)).rounded()) }
        return AccentRepair.hex((channel(top.r, bottom.r), channel(top.g, bottom.g), channel(top.b, bottom.b)))
    }

    /// Reads a web colour token with its opacity: `rgb(r g b / a)` or `#rrggbb` (opaque).
    private static func parse(_ token: String) -> (AccentRepair.RGB, Double)? {
        if let rgb = AccentRepair.rgb(token) { return (rgb, 1) }
        guard token.hasPrefix("rgb("), token.hasSuffix(")") else { return nil }
        let parts = token.dropFirst(4).dropLast().replacingOccurrences(of: "/", with: " ")
            .split(separator: " ").compactMap { Double($0) }
        guard parts.count >= 3, parts[0...2].allSatisfy({ (0...255).contains($0) }) else { return nil }
        let alpha = parts.count > 3 ? min(1, max(0, parts[3])) : 1
        return ((Int(parts[0]), Int(parts[1]), Int(parts[2])), alpha)
    }
}
