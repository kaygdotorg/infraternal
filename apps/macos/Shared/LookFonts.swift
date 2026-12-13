/// Where the Mac app's fonts come from: the one seam between the look a person sets
/// in the app's settings and every Mac view's text (#888).
///
/// The iPhone reads the account's look from the client core and hands its fonts to
/// `AppFonts(account:)`. The Mac app does not read the account's look yet; that
/// arrives with its look session (plan slice S9). Until then `current()` gives the
/// web's defaults (Maple Mono NF, Victor Mono, Departure Mono), still honouring the
/// review arguments (`-AppearanceInterface` and the rest), so a launch can show any
/// font. When the Mac reads the look, only this function's body changes: every
/// root that hosts SwiftUI (the app window, the auto-type card's panel and the
/// status line's panel) already draws what it returns, and a test checks that
/// each `NSHostingController` root sets it.

import CoreText
import Foundation

/// The fonts of the look in effect on this Mac.
enum LookFonts {
    /// The fonts the look asks for: today the defaults, or the font ids given as
    /// review arguments in `arguments`.
    static func current(arguments: [String] = ProcessInfo.processInfo.arguments) -> AppFonts {
        AppFonts(look: nil, headings: nil, numbers: nil, arguments: arguments)
    }

    /// Loads the faces every Mac type role draws in `fonts`, at their sizes, and
    /// their glyphs for printable ASCII, on a utility queue, so the first auto-type
    /// card a press opens does not wait for font files to load. The app calls it
    /// once at launch; the fonts stay in `CoreTextFonts` for every later view.
    static func warm(_ fonts: AppFonts = current()) {
        DispatchQueue.global(qos: .utility).async {
            let ascii = Array((0x20 ... 0x7E).map(UniChar.init))
            var glyphs = [CGGlyph](repeating: 0, count: ascii.count)
            for type in TypeRole.allCases {
                let font = type.face(in: fonts).coreTextFont(size: type.size)
                _ = CTFontGetGlyphsForCharacters(font, ascii, &glyphs, ascii.count)
            }
        }
    }
}
