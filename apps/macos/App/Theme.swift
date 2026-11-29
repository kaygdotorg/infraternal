/// The product's Ink and Paper look for the native chrome (#580).
///
/// The colours are the web app's Ink (dark) and Paper (light) themes, chosen by
/// the Mac's appearance. Text is monospaced like the sign-in card. Controls are
/// 32 points high, spacing sits on a 4 point grid, and nothing overshoots.

import AppKit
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

    /// A colour that follows the light or dark appearance.
    private static func dynamic(light: UInt32, dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(
                srgbRed: CGFloat((value >> 16) & 0xFF) / 255,
                green: CGFloat((value >> 8) & 0xFF) / 255,
                blue: CGFloat(value & 0xFF) / 255,
                alpha: 1
            )
        })
    }
}

/// The sign-in card's type roles.
enum TypeRole {
    /// A step's title.
    static let title = Font.system(size: 22, weight: .semibold, design: .monospaced)
    /// Sentences and values.
    static let body = Font.system(size: 14, weight: .regular, design: .monospaced)
    /// Field labels and row details.
    static let label = Font.system(size: 13, weight: .medium, design: .monospaced)
    /// Buttons and row names.
    static let button = Font.system(size: 13, weight: .semibold, design: .monospaced)
}

/// The main action of a step: a filled capsule.
struct PrimaryButtonStyle: ButtonStyle {
    /// Dims the button while disabled.
    @Environment(\.isEnabled) private var enabled

    /// The capsule with a small press scale.
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(TypeRole.button)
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
            .font(TypeRole.button)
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
