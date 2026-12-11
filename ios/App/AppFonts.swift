/// The account's interface fonts on the iPhone (#726): the web's Interface, Headings and
/// Numbers roles, drawn from the faces bundled in `Fonts/Web` (scripts/ios/gen-fonts).
///
/// The web lets a person pick a font for three roles of the shell's text
/// (`apps/tracer/src/shell/appearance.on-demand.ts`):
///   - Interface: every row, label and control.
///   - Headings: page titles and group labels (`apps/tracer/shell.css`, h1, h2, `.group-label`).
///   - Numbers: a value that is wholly numeric (`NUMERIC_VALUE`), in tabular figures.
/// The choice arrives with the account's look (client core `AccountLook`); an empty or
/// unknown id means the web's default for that role.
///
/// Every font is drawn at the size that gives its lowercase Maple Mono's height, as the
/// web's `size-adjust` does (`packages/ui/src/ui-fonts.ts`), so switching fonts never makes
/// the text look larger or smaller. Weights come from the interface font's four UI weights
/// (`uiWeights`), as on the web, where the shell's weight tokens follow the interface font
/// whichever family a role draws. A variable face is set to the exact weight on its `wght`
/// axis; a family with only static faces picks one the way a browser does (CSS Fonts 4
/// font matching), so the phone lands on the same face the web shows.
///
/// Fonts reach views through the environment (`appFonts`), so a new choice re-renders the
/// text in place, and every size follows the person's Dynamic Type setting.

import SwiftUI
import UIKit

/// The three font roles in effect, handed down the view tree.
struct AppFonts: Equatable {
    /// Rows, labels and controls.
    var interface: WebFont
    /// Page titles and group labels.
    var headings: WebFont
    /// Wholly numeric values.
    var numbers: WebFont

    /// The web's defaults (`DEFAULT_SHELL_APPEARANCE`).
    static let standard = AppFonts(interface: "", headings: "", numbers: "")

    /// The fonts for the given ids; an empty or unknown id takes the web's default.
    init(interface: String, headings: String, numbers: String) {
        func pick(_ id: String, _ fallback: String) -> WebFont {
            WebFont.named(id) ?? WebFont.named(fallback) ?? webFonts[0]
        }
        self.interface = pick(interface, "maple-mono-nf")
        self.headings = pick(headings, "victor-mono")
        self.numbers = pick(numbers, "departure-mono")
    }

    /// The fonts for an account's look: a review argument first (`-AppearanceInterface`,
    /// `-AppearanceHeadings`, `-AppearanceNumbers`, each a font id), then the account's
    /// choice, then the defaults.
    init(account: AccountAppearance?) {
        let args = ProcessInfo.processInfo.arguments
        func argument(_ name: String) -> String? {
            guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
            return args[i + 1]
        }
        self.init(interface: argument("-AppearanceInterface") ?? account?.interfaceFont ?? "",
                  headings: argument("-AppearanceHeadings") ?? account?.headingsFont ?? "",
                  numbers: argument("-AppearanceNumbers") ?? account?.numbersFont ?? "")
    }
}

/// Which role a text draws, and how heavy.
enum TextRole: Equatable {
    /// Interface text at one of the four UI weights.
    case interface(Tier)
    /// A heading: a page title (the web's 600) or a group label (the title weight).
    case heading(Tier)
    /// A numeric value, at the body weight, in tabular figures.
    case number

    /// One of the web's four UI weights.
    enum Tier: Equatable { case secondary, body, label, title }
}

/// The fonts in effect, handed down the view tree.
private struct AppFontsKey: EnvironmentKey {
    /// The web's defaults, until `appLook(for:account:)` sets the account's.
    static let defaultValue = AppFonts.standard
}

extension EnvironmentValues {
    /// The account's interface fonts in effect for this view.
    var appFonts: AppFonts {
        get { self[AppFontsKey.self] }
        set { self[AppFontsKey.self] = newValue }
    }
}

extension View {
    /// Draws this view's text in the account's font for `role`, at the phone's size for
    /// `style` (footnote 13, title3 20, else 17 pt), scaled by Dynamic Type.
    func appFont(_ style: Font.TextStyle = .body, _ role: TextRole = .interface(.body)) -> some View {
        modifier(AppFontModifier(style: style, role: role))
    }

    /// Interface text: semibold means the label weight, a footnote the secondary weight.
    func canvasFont(_ style: Font.TextStyle = .body, semibold: Bool = false) -> some View {
        appFont(style, .interface(semibold ? .label : style == .footnote ? .secondary : .body))
    }
}

/// Resolves a role to a concrete font from the environment.
private struct AppFontModifier: ViewModifier {
    /// The text style whose phone size and Dynamic Type curve the text follows.
    let style: Font.TextStyle
    /// The role and weight.
    let role: TextRole
    /// The account's fonts.
    @Environment(\.appFonts) private var fonts
    /// The person's text size.
    @Environment(\.dynamicTypeSize) private var typeSize

    /// The content with the role's font.
    func body(content: Content) -> some View {
        let (font, spacing) = AppFontModifier.font(style: style, role: role, fonts: fonts, typeSize: typeSize)
        if role == .number {
            content.font(font.monospacedDigit()).lineSpacing(spacing)
        } else {
            content.font(font).lineSpacing(spacing)
        }
    }

    /// The phone's base size for a text style, as `Font.canvas` always drew it.
    static func baseSize(_ style: Font.TextStyle) -> CGFloat {
        switch style {
        case .footnote: 13
        case .title3: 20
        default: 17
        }
    }

    /// The UIKit text style for Dynamic Type scaling.
    static func uiStyle(_ style: Font.TextStyle) -> UIFont.TextStyle {
        switch style {
        case .footnote: .footnote
        case .title3: .title3
        default: .body
        }
    }

    /// The font for a role, size-adjusted to Maple's x-height and scaled for `typeSize`,
    /// and the extra line spacing that keeps wrapped lines as far apart as Maple's. The
    /// web sets line heights in its own units, so a smaller adjusted font keeps the same
    /// rhythm there; here the line height comes from the font, so a font drawn smaller
    /// (Martian Mono at 93.3%) would pack its lines tighter without the difference added.
    static func font(style: Font.TextStyle, role: TextRole, fonts: AppFonts,
                     typeSize: DynamicTypeSize) -> (font: Font, lineSpacing: CGFloat) {
        let w = fonts.interface.weights
        func weight(_ tier: TextRole.Tier) -> Int {
            switch tier {
            case .secondary: w.secondary
            case .body: w.body
            case .label: w.label
            case .title: w.title
            }
        }
        let (family, wanted): (WebFont, Int) = switch role {
        case let .interface(tier): (fonts.interface, weight(tier))
        // The web draws page titles at 600 (`--sh-type-h1`, the compact bar title) and
        // group labels at the title weight.
        case let .heading(tier): (fonts.headings, tier == .title ? 600 : weight(tier))
        case .number: (fonts.numbers, w.body)
        }
        let (face, axis) = family.face(for: wanted)
        var attributes: [UIFontDescriptor.AttributeName: Any] = [.name: face.postScript]
        if let axis {
            // 'wght', the registered weight axis tag.
            attributes[UIFontDescriptor.AttributeName(rawValue: kCTFontVariationAttribute as String)] =
                [NSNumber(value: 0x7767_6874): NSNumber(value: axis)]
        }
        let size = baseSize(style) * family.sizeAdjust
        let base = UIFont(descriptor: UIFontDescriptor(fontAttributes: attributes), size: size)
        let traits = UITraitCollection(preferredContentSizeCategory: UIContentSizeCategory(typeSize))
        let metrics = UIFontMetrics(forTextStyle: uiStyle(style))
        let scaled = metrics.scaledFont(for: base, compatibleWith: traits)
        let reference = UIFont(name: "MapleMono-NF-Regular", size: baseSize(style))
            .map { metrics.scaledFont(for: $0, compatibleWith: traits).lineHeight } ?? scaled.lineHeight
        return (Font(scaled), max(0, reference - scaled.lineHeight))
    }
}

/// A row's value text: in the numbers font when the whole value is numeric, else the
/// interface font, as the web marks `[data-num]` slots.
struct ValueText: View {
    /// The value as shown.
    let text: String

    /// Shows `text` as a row's value.
    init(_ text: String) { self.text = text }

    /// The value in the font its content calls for.
    var body: some View {
        if WebFont.isNumericValue(text) {
            Text(text).appFont(.body, .number)
        } else {
            Text(text)
        }
    }
}

/// A list section's header in the headings font, as the web draws its group labels.
struct SectionHeading: View {
    /// The header's words.
    let text: String

    /// Makes a header from its words.
    init(_ text: String) { self.text = text }

    /// The words in the headings role at the title weight.
    var body: some View {
        Text(text).appFont(.body, .heading(.title))
    }
}

extension Section where Parent == SectionHeading, Content: View, Footer == EmptyView {
    /// A section whose header is a `SectionHeading`.
    init(heading: String, @ViewBuilder content: () -> Content) {
        self.init(content: content, header: { SectionHeading(heading) })
    }
}
