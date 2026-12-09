/// Turns the terminal engine's per-cell colour codes into the colours the renderer draws (#726).
///
/// `ios/Native/viewport.zig` hands out one code per cell side instead of a resolved colour,
/// so the account's theme decides what the sixteen ANSI colours look like, as on the web.
/// The codes (see `NativeTerminal.h`): 0 is the side's default colour; `0x01000000 | index`
/// a palette entry; `0x02000000 | 0xRRGGBB` a direct colour; `0x03000000` the other side's
/// default, from inverse video; bit `0x10000000` marks faint text.
///
/// Foundation only, so `scripts/ios/test-tunnel` can check it without a simulator.

import Foundation

/// Resolves colour codes against one theme. Built once per theme, read on every draw.
struct TerminalColours: Equatable {
    /// The theme's text colour: the default foreground and the cursor.
    let ink: SIMD4<Float>
    /// The page colour behind the terminal: the default background.
    let page: SIMD4<Float>
    /// The 256-colour palette, packed for the shader (`packed(_:)`).
    let palette: [UInt32]

    /// A theme's colours. `ansi` is the sixteen colours, normal then bright; entries
    /// 16-255 are the standard 6x6x6 cube and the 24-step grey ramp.
    init(ink: SIMD4<Float>, page: SIMD4<Float>, ansi: [SIMD4<Float>]) {
        self.ink = ink
        self.page = page
        var palette = [UInt32](repeating: Self.packed(ink), count: 256)
        for (index, colour) in ansi.prefix(16).enumerated() { palette[index] = Self.packed(colour) }
        let levels: [Float] = [0, 95, 135, 175, 215, 255].map { $0 / 255 }
        for index in 16..<232 {
            let n = index - 16
            palette[index] = Self.packed(SIMD4(levels[n / 36], levels[n / 6 % 6], levels[n % 6], 1))
        }
        for step in 0..<24 {
            let grey = Float(8 + 10 * step) / 255
            palette[232 + step] = Self.packed(SIMD4(grey, grey, grey, 1))
        }
        self.palette = palette
    }

    /// The foreground to draw for `code`, packed. Faint text keeps half its opacity.
    func foreground(_ code: UInt32) -> UInt32 {
        let colour = resolve(code & ~Self.faint, fallback: ink, swapped: page)
        return code & Self.faint == 0 ? colour : (colour & 0x00ff_ffff) | (0x80 << 24)
    }

    /// The background to draw for `code`, packed; 0 (fully clear) for the default, so the
    /// renderer skips blank cells on the page colour.
    func background(_ code: UInt32) -> UInt32 {
        code == 0 ? 0 : resolve(code, fallback: page, swapped: ink)
    }

    /// One side's colour: the code's palette entry or direct colour, else a default.
    private func resolve(_ code: UInt32, fallback: SIMD4<Float>, swapped: SIMD4<Float>) -> UInt32 {
        switch code & 0xff00_0000 {
        case 0x0100_0000: palette[Int(code & 0xff)]
        case 0x0200_0000: (code >> 16 & 0xff) | (code & 0xff00) | (code & 0xff) << 16 | 0xff00_0000
        case 0x0300_0000: Self.packed(swapped)
        default: Self.packed(fallback)
        }
    }

    /// The colours of a view no theme has reached yet (the Mac console): the renderer's
    /// long-standing ink and page, and the web's Ink theme's sixteen ANSI colours.
    static let fallback = TerminalColours(
        ink: SIMD4(0.82, 0.88, 0.92, 1), page: SIMD4(0.075, 0.09, 0.115, 1),
        // Copied from packages/ui/src/themes.ts (Ink); the Mac app has no theme data of its own.
        ansi: ["#797b7e", "#ff7b72", "#7ee2a8", "#f2cc60", "#8ab4ff", "#d2a8ff", "#76e3ea", "#c9c9ce",
               "#7a7a80", "#ffa198", "#a6f0c4", "#f8e3a1", "#b3ccff", "#e2c5ff", "#b3f0f4", "#ffffff"].map(hex)
    )

    /// `#rrggbb` as a colour; black for anything else.
    static func hex(_ text: String) -> SIMD4<Float> {
        guard text.count == 7, text.hasPrefix("#"), let value = UInt32(text.dropFirst(), radix: 16) else {
            return SIMD4(0, 0, 0, 1)
        }
        return SIMD4(Float(value >> 16 & 0xff), Float(value >> 8 & 0xff), Float(value & 0xff), 255) / 255
    }

    /// The faint-text flag on a foreground code.
    static let faint: UInt32 = 0x1000_0000

    /// A colour as the shader reads it with `unpack_unorm4x8_to_half`: red in the low byte.
    static func packed(_ colour: SIMD4<Float>) -> UInt32 {
        let bytes = (colour.clamped(lowerBound: .zero, upperBound: .one) * 255).rounded(.toNearestOrAwayFromZero)
        return UInt32(bytes.x) | UInt32(bytes.y) << 8 | UInt32(bytes.z) << 16 | UInt32(bytes.w) << 24
    }
}
