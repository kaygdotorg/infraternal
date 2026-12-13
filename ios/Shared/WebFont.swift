/// The web's interface fonts as data (#726): one family's x-height, UI weights and
/// bundled faces, and the two rules the phone shares with the web to draw them, the
/// x-height size match and the browser's weight matching. The table itself, `webFonts`,
/// is written by `scripts/ios/gen-fonts`; `ios/Shared/AppFonts.swift` turns it into fonts.
///
/// Foundation only, so `scripts/ios/test-tunnel` can check it against the web's numbers.

import Foundation

/// One of the web's interface fonts, as `scripts/ios/gen-fonts` writes them into `webFonts`.
struct WebFont: Equatable, Sendable {
    /// The four UI text weights the web derives from the family (`uiWeights`).
    struct Weights: Equatable, Sendable {
        /// Secondary text: footnotes and details.
        let secondary: Int
        /// Body text: rows and controls.
        let body: Int
        /// Labels: emphasised words such as a button's or the bar's title.
        let label: Int
        /// Titles: group labels and the heaviest text.
        let title: Int
    }

    /// One bundled face of the family.
    struct Face: Equatable, Sendable {
        /// The PostScript name iOS registered the face under.
        let postScript: String
        /// The face's weight; a variable face's default instance.
        let weight: Int
        /// Whether the face has a `wght` axis, so any weight can be drawn from it.
        let variable: Bool
    }

    /// The web's font id, as the account's look names it.
    let id: String
    /// The name shown to people.
    let label: String
    /// The regular face's x-height as a share of the font size; nil when unmeasured.
    let xHeight: Double?
    /// The family's UI weights.
    let weights: Weights
    /// The upright faces bundled for it.
    let faces: [Face]

    /// The font with this id, or nil for one this build does not bundle.
    static func named(_ id: String) -> WebFont? {
        webFonts.first { $0.id == id }
    }

    /// The x-height every font is brought to: Maple Mono NF's, the product default.
    static let referenceXHeight = named("maple-mono-nf")?.xHeight ?? 0.56

    /// The factor applied to every size so the lowercase has Maple's height: the web's
    /// `uiSizeAdjust`, rounded to a tenth of a percent as the web rounds it.
    var sizeAdjust: Double {
        guard let xHeight, xHeight > 0 else { return 1 }
        return (Self.referenceXHeight / xHeight * 1000).rounded() / 1000
    }

    /// The face to draw `weight` with, and the axis value to set on it when it is variable.
    func face(for weight: Int) -> (face: Face, axis: Int?) {
        if let variable = faces.first(where: \.variable) { return (variable, weight) }
        let weights = faces.map(\.weight)
        let chosen = Self.match(weight, in: weights)
        return (faces.first { $0.weight == chosen } ?? faces[0], nil)
    }

    /// CSS Fonts 4 weight matching over the available static weights: an exact weight;
    /// for 400 to 500, the weights up to 500, then lighter, then heavier; below 400,
    /// lighter first; above 500, heavier first.
    static func match(_ wanted: Int, in available: [Int]) -> Int {
        if available.contains(wanted) { return wanted }
        let lighter = available.filter { $0 < wanted }.sorted(by: >)
        let heavier = available.filter { $0 > wanted }.sorted()
        let order: [Int]
        if (400...500).contains(wanted) {
            let upTo500 = heavier.filter { $0 <= 500 }
            order = upTo500 + lighter + heavier.filter { $0 > 500 }
        } else if wanted < 400 {
            order = lighter + heavier
        } else {
            order = heavier + lighter
        }
        return order.first ?? wanted
    }

    /// The web's `NUMERIC_VALUE`: a number with an optional day word and unit.
    private static let numericValue = #"^(?:(?:Today|Yesterday)\s+)?:?\d[\d.,:/]*\s?(?:%|°|ms|s|min|h|days?|B|KiB|MiB|GiB)?$"#

    /// Whether `text` is wholly a numeric value, so it takes the Numbers font.
    static func isNumericValue(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).range(of: numericValue, options: .regularExpression) != nil
    }
}
