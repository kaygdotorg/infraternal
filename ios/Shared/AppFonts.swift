/// The account's interface fonts in both apps (#726 on the iPhone, #888 on the Mac): the
/// web's Interface, Headings and Numbers roles, drawn from the faces bundled in `Fonts`
/// and `Fonts/Web` (scripts/ios/gen-fonts).
///
/// The web lets a person pick a font for three roles of the shell's text
/// (`apps/tracer/src/shell/appearance.on-demand.ts`):
///   - Interface: every row, label and control.
///   - Headings: page titles and group labels (`apps/tracer/shell.css`, h1, h2, `.group-label`).
///   - Numbers: a value that is wholly numeric (`NUMERIC_VALUE`), in tabular figures.
/// The choice arrives with the account's look (client core `AccountLook` on the iPhone;
/// the Mac's `LookFonts` until the Mac reads the look too). An empty or unknown id means
/// the web's default for that role.
///
/// Every font is drawn at the size that gives its lowercase Maple Mono's height, as the
/// web's `size-adjust` does (`packages/ui/src/ui-fonts.ts`), so switching fonts never makes
/// the text look larger or smaller. Weights come from the interface font's four UI weights
/// (`uiWeights`), as on the web, where the shell's weight tokens follow the interface font
/// whichever family a role draws. A variable face is set to the exact weight on its `wght`
/// axis; a family with only static faces picks one the way a browser does (CSS Fonts 4
/// font matching), so both apps land on the same face the web shows.
///
/// Fonts reach views through the environment (`appFonts`), so a new choice re-renders the
/// text in place. On the iPhone `appFont(_:_:)` sizes text by text style and follows the
/// person's Dynamic Type setting; on the Mac, which has no Dynamic Type, `appFont(size:_:)`
/// draws a fixed point size.
///
/// Both apps compile this file: the iPhone app through the Xcode project's Shared group,
/// the Mac app through the file lists in scripts/macos-app-bundle, macos-app-test and
/// macos-autotype-mock. The fonts are registered from each app's Info.plist (`UIAppFonts`
/// on the iPhone, `ATSApplicationFontsPath` on the Mac), so no code registers them.

import CoreText
import SwiftUI
#if os(iOS)
import UIKit
#endif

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

    /// The fonts for a look's choice: a review argument first (`-AppearanceInterface`,
    /// `-AppearanceHeadings`, `-AppearanceNumbers`, each a font id, read from
    /// `arguments`), then the look's id for the role, then the defaults. A nil id means
    /// the look chose nothing.
    init(look interface: String?, headings: String?, numbers: String?,
         arguments: [String] = ProcessInfo.processInfo.arguments) {
        func argument(_ name: String) -> String? {
            guard let i = arguments.firstIndex(of: name), i + 1 < arguments.count else { return nil }
            return arguments[i + 1]
        }
        self.init(interface: argument("-AppearanceInterface") ?? interface ?? "",
                  headings: argument("-AppearanceHeadings") ?? headings ?? "",
                  numbers: argument("-AppearanceNumbers") ?? numbers ?? "")
    }

    /// The face a role draws: its family, the weight the web gives it, and the bundled
    /// face that weight lands on.
    func face(for role: TextRole) -> AppFontFace {
        let w = interface.weights
        func weight(_ tier: TextRole.Tier) -> Int {
            switch tier {
            case .secondary: w.secondary
            case .body: w.body
            case .label: w.label
            case .title: w.title
            }
        }
        let (family, wanted): (WebFont, Int) = switch role {
        case let .interface(tier): (interface, weight(tier))
        // The web draws page titles at 600 (`--sh-type-h1`, the compact bar title) and
        // group labels at the title weight.
        case let .heading(tier): (headings, tier == .title ? 600 : weight(tier))
        case .number: (numbers, w.body)
        }
        let (face, axis) = family.face(for: wanted)
        return AppFontFace(postScript: face.postScript, axis: axis, sizeAdjust: CGFloat(family.sizeAdjust))
    }
}

/// One role's face as both apps draw it.
struct AppFontFace: Equatable {
    /// The bundled face's PostScript name, as its Info.plist registers it.
    let postScript: String
    /// The weight to set on the face's `wght` axis, or nil for a static face.
    let axis: Int?
    /// The factor that brings the family to Maple Mono's lowercase height.
    let sizeAdjust: CGFloat

    /// The face's font attributes: its name and, for a variable face, the weight on
    /// the `wght` axis (tag 0x77676874, the registered weight axis).
    var attributes: [String: Any] {
        var attributes: [String: Any] = [kCTFontNameAttribute as String: postScript]
        if let axis {
            attributes[kCTFontVariationAttribute as String] = [NSNumber(value: 0x7767_6874): NSNumber(value: axis)]
        }
        return attributes
    }

    /// The face at `size` points before the size adjustment, as a CoreText font.
    /// Made once per face and size (`CoreTextFonts`) and reused after that.
    func coreTextFont(size: CGFloat) -> CTFont {
        CoreTextFonts.font(self, size: size * sizeAdjust)
    }
}

/// The CoreText fonts made so far, by face and drawn size. A view's body runs on
/// every change, and making a font from a descriptor looks the face up by name
/// each time; on mac01 the first look-font build opened the auto-type card about
/// 22 ms slower than the system font (median of 8 against 9). Reusing the font
/// also hands SwiftUI an equal `Font` on every pass. Only a registered face is
/// kept; one not registered draws the system monospaced font (`fallback`). The
/// table holds a few dozen
/// entries at most (the bundled faces times the sizes the app draws), so it is
/// never trimmed. Any thread may call it.
enum CoreTextFonts {
    /// One face at one drawn size.
    private struct Key: Hashable {
        /// The face's PostScript name.
        let postScript: String
        /// The weight on its `wght` axis, if variable.
        let axis: Int?
        /// The size in points after the size adjustment.
        let size: CGFloat
    }

    /// Guards `made`, `fallbacks` and `missing`.
    private static let lock = NSLock()
    /// The fonts made so far.
    nonisolated(unsafe) private static var made: [Key: CTFont] = [:]
    /// The system monospaced font by drawn size, for faces not registered.
    nonisolated(unsafe) private static var fallbacks: [CGFloat: CTFont] = [:]
    /// The faces Debug builds have already reported missing.
    nonisolated(unsafe) private static var missing: Set<String> = []

    /// The font for `face` at `size` points, as drawn (after any size adjustment).
    /// CoreText does the making outside the lock; the lock only guards the
    /// table, so threads making different faces never wait on each other.
    static func font(_ face: AppFontFace, size: CGFloat) -> CTFont {
        let key = Key(postScript: face.postScript, axis: face.axis, size: size)
        if let font = locked({ made[key] }) { return font }
        // Keep only a registered face. The face made by name alone answers to
        // its own name only when it is registered; the font with a weight set
        // may not (a variable face reports its named instance, such as
        // GeistMono-Medium for IFR-geist-mono-Var at 500).
        let named = CTFontCreateWithName(face.postScript as CFString, size, nil)
        guard CTFontCopyPostScriptName(named) as String == face.postScript else {
            return fallback(for: face, size: size)
        }
        let font = CTFontCreateWithFontDescriptor(
            CTFontDescriptorCreateWithAttributes(face.attributes as CFDictionary), size, nil)
        // Another thread may have made the same face meanwhile: hand back the
        // one in the table, so every caller gets the same font.
        return locked {
            if let first = made[key] { return first }
            made[key] = font
            return font
        }
    }

    /// The system's monospaced font at `size`, for a face that is not registered,
    /// so the text keeps its columns instead of falling back to a proportional
    /// face. It is kept by size in its own table, never in the face's place, so
    /// the face is drawn as soon as it is registered (a test process registers
    /// the faces after earlier tests have drawn). Debug builds say once per face
    /// that it is missing.
    private static func fallback(for face: AppFontFace, size: CGFloat) -> CTFont {
        #if DEBUG
        if locked({ missing.insert(face.postScript).inserted }) {
            print("APP_FONTS missing face=\(face.postScript): drawing the system monospaced font")
        }
        #endif
        if let font = locked({ fallbacks[size] }) { return font }
        let font = CTFontCreateUIFontForLanguage(.userFixedPitch, size, nil)
            ?? CTFontCreateWithName("Menlo-Regular" as CFString, size, nil)
        return locked {
            if let first = fallbacks[size] { return first }
            fallbacks[size] = font
            return font
        }
    }

    /// Runs `body` holding the lock.
    private static func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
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
    /// The web's defaults, until the app's root sets the look's.
    static let defaultValue = AppFonts.standard
}

extension EnvironmentValues {
    /// The account's interface fonts in effect for this view.
    var appFonts: AppFonts {
        get { self[AppFontsKey.self] }
        set { self[AppFontsKey.self] = newValue }
    }
}

/// Text of a fixed size in the look's fonts, for the Mac.
extension View {
    /// Draws this view's text in the account's font for `role` at `size` points, with no
    /// Dynamic Type: the Mac's text sizes are fixed.
    func appFont(size: CGFloat, _ role: TextRole) -> some View {
        modifier(FixedAppFontModifier(size: size, role: role))
    }
}

/// Resolves a role to a font of a fixed size from the environment.
private struct FixedAppFontModifier: ViewModifier {
    /// The size in points before the size adjustment.
    let size: CGFloat
    /// The role and weight.
    let role: TextRole
    /// The account's fonts.
    @Environment(\.appFonts) private var fonts

    /// The content with the role's font, and the extra line spacing that keeps wrapped
    /// lines as far apart as Maple's (see `AppFontModifier.font` on the iPhone).
    func body(content: Content) -> some View {
        let font = fonts.face(for: role).coreTextFont(size: size)
        let reference = Self.maple.coreTextFont(size: size)
        let spacing = max(0, Self.lineHeight(reference) - Self.lineHeight(font))
        if role == .number {
            content.font(Font(font).monospacedDigit()).lineSpacing(spacing)
        } else {
            content.font(Font(font)).lineSpacing(spacing)
        }
    }

    /// Maple Mono NF's regular face, whose line height every family keeps.
    static let maple = AppFontFace(postScript: "MapleMono-NF-Regular", axis: nil, sizeAdjust: 1)

    /// A font's line height: its ascent, descent and leading.
    static func lineHeight(_ font: CTFont) -> CGFloat {
        CTFontGetAscent(font) + CTFontGetDescent(font) + CTFontGetLeading(font)
    }
}

#if os(iOS)
/// Text in the look's fonts at the phone's text-style sizes, with Dynamic Type.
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
        let face = fonts.face(for: role)
        let attributes = Dictionary(uniqueKeysWithValues: face.attributes.map {
            (UIFontDescriptor.AttributeName(rawValue: $0.key), $0.value)
        })
        let size = baseSize(style) * face.sizeAdjust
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
#endif
