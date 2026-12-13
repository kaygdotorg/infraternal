/// The product's Ink and Paper look for the native chrome (#580).
///
/// The colours are the web app's Ink (dark) and Paper (light) themes, chosen by
/// the device's appearance. Text is in the look's fonts (`TypeRole`). Controls are
/// 32 points high, spacing sits on a 4 point grid, and nothing overshoots.

import CoreText
import SwiftUI

/// The theme's colours.
enum Ink {
    /// The window and canvas background.
    static let background = dynamic(light: 0xF6F6F4, dark: 0x0D0E10)
    /// Primary text.
    static let text = dynamic(light: 0x1D1D1F, dark: 0xECECEE)
    /// Secondary text.
    static let secondary = dynamic(light: 0x65656A, dark: 0x8D8D93)
    /// Cards raised above the background.
    static let card = dynamic(light: 0xFFFFFF, dark: 0x141518)
    /// Hairline borders.
    static let line = dynamic(light: 0xE2E2DF, dark: 0x23242A)
    /// Links and focus.
    static let accent = dynamic(light: 0x3D63DD, dark: 0x7A9CFF)
    /// A working state.
    static let good = dynamic(light: 0x00823C, dark: 0x3CCF7E)
    /// A state a person should look at.
    static let warning = dynamic(light: 0x8C5D00, dark: 0xF2CC60)
    /// Destructive actions and errors.
    static let danger = dynamic(light: 0xBF3228, dark: 0xFF7B72)
    /// The faint fill of the selected row in a list a person moves through with
    /// the keyboard. It is the accent, quietly: no border, no outline.
    static let selection = accent.opacity(0.14)

    /// A colour that follows the light or dark appearance.
    private static func dynamic(light: UInt32, dark: UInt32) -> Color {
        Platform.colour(light: light, dark: dark)
    }
}

/// The Mac's type roles. Each is a size and a role in the look's fonts (`AppFonts`,
/// ios/Shared/AppFonts.swift, shared with the iPhone app), so every Mac screen draws
/// the fonts set in the app's settings, as the iPhone and the web do (#888). Draw
/// one with `.typeRole(_:)`; the fonts come from the environment, which the app's
/// root and the auto-type card set from `LookFonts.current()`.
enum TypeRole: CaseIterable {
    /// A step's title: a page title in the headings font.
    case title
    /// Sentences and values.
    case body
    /// Field labels and row details, at the secondary weight.
    case label
    /// Buttons and row names, at the label weight (what was semibold).
    case button
    /// A list's group labels, in the headings font as the web's `.group-label`
    /// and the iPhone's `SectionHeading` draw them.
    case group

    /// The size in points, before the family's size adjustment.
    var size: CGFloat {
        switch self {
        case .title: 22
        case .body: 14
        case .label, .button, .group: 13
        }
    }

    /// The role in the look's fonts.
    var role: TextRole {
        switch self {
        case .title: .heading(.title)
        case .body: .interface(.body)
        case .label: .interface(.secondary)
        case .button: .interface(.label)
        case .group: .heading(.title)
        }
    }

    /// The face this role draws in `fonts`.
    func face(in fonts: AppFonts) -> AppFontFace { fonts.face(for: role) }

    /// The height of one line of this role in `fonts`: its face's ascent,
    /// descent and leading, which is what a single line of text takes. It is
    /// not rounded: SwiftUI stacks lines at their exact height (Maple Mono NF's
    /// 17.16-point lines make a 52-point entry row on mac01, not 54), so a layout
    /// that counts rows adds these up and rounds only its total.
    func lineHeight(in fonts: AppFonts) -> CGFloat {
        let font = face(in: fonts).coreTextFont(size: size)
        return CTFontGetAscent(font) + CTFontGetDescent(font) + CTFontGetLeading(font)
    }
}

/// Text in one of the Mac's type roles.
extension View {
    /// Draws this view's text in `type`'s size and role, in the look's fonts.
    func typeRole(_ type: TypeRole) -> some View { appFont(size: type.size, type.role) }
}

/// The main action of a step: a filled capsule.
struct PrimaryButtonStyle: ButtonStyle {
    /// Dims the button while disabled.
    @Environment(\.isEnabled) private var enabled

    /// The capsule with a small press scale.
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .typeRole(.button)
            .foregroundStyle(Ink.background)
            .padding(.horizontal, 20)
            .frame(height: 32)
            .background(Ink.text.opacity(enabled ? 1 : 0.4), in: Capsule())
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
            .contentShape(Capsule())
    }
}

/// A secondary action: text alone, with the same height as the primary one.
struct QuietButtonStyle: ButtonStyle {
    /// Dims the text while disabled.
    @Environment(\.isEnabled) private var enabled

    /// The text with a small press scale.
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .typeRole(.button)
            .foregroundStyle(Ink.secondary.opacity(enabled ? 1 : 0.4))
            .frame(height: 32)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
            .contentShape(Rectangle())
    }
}

/// The product mark: one root and two branches.
struct BrandMark: Shape {
    /// The mark scaled to fit `rect`.
    func path(in rect: CGRect) -> Path {
        let unit = min(rect.width, rect.height) / 24
        func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: rect.minX + x * unit, y: rect.minY + y * unit)
        }
        var lines = Path()
        lines.move(to: point(12, 3))
        lines.addLine(to: point(12, 10))
        lines.addLine(to: point(5, 17))
        lines.move(to: point(12, 10))
        lines.addLine(to: point(19, 17))
        var mark = lines.strokedPath(StrokeStyle(lineWidth: 1.8 * unit, lineCap: .round, lineJoin: .round))
        for (x, y) in [(12.0, 3.0), (5.0, 18.0), (19.0, 18.0)] {
            let radius = 1.8 * unit
            let centre = point(x, y)
            mark.addEllipse(in: CGRect(
                x: centre.x - radius, y: centre.y - radius, width: radius * 2, height: radius * 2
            ))
        }
        return mark
    }
}
