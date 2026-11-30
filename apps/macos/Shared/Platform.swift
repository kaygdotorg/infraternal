/// The few things the shared views need that differ between the Mac and the iPhone,
/// all in one place (#580). Nothing else in `Shared` imports a platform framework.

import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// Platform calls behind one name.
enum Platform {
    /// A colour that follows the light or dark appearance. Values are `0xRRGGBB`.
    static func colour(light: UInt32, dark: UInt32) -> Color {
        #if os(macOS)
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(
                srgbRed: channel(value, 16), green: channel(value, 8), blue: channel(value, 0), alpha: 1
            )
        })
        #else
        Color(uiColor: UIColor { traits in
            let value = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: channel(value, 16), green: channel(value, 8), blue: channel(value, 0), alpha: 1)
        })
        #endif
    }

    /// One colour channel of `value`, from 0 to 1.
    private static func channel(_ value: UInt32, _ shift: UInt32) -> CGFloat {
        CGFloat((value >> shift) & 0xFF) / 255
    }

    /// Puts `text` on the pasteboard. Pass `secret` for a live capability such as
    /// an approval link, so histories are asked not to keep it.
    static func copy(_ text: String, secret: Bool = false) {
        #if os(macOS)
        // The conventional marker clipboard managers honour.
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        if secret { NSPasteboard.general.setString("", forType: concealed) }
        #else
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: text]],
            options: secret ? [.localOnly: true, .expirationDate: Date().addingTimeInterval(600)] : [:]
        )
        #endif
    }
}

/// Pointer behaviour the shared rows use.
extension View {
    /// The pointing hand over something that acts when clicked, where the platform
    /// has a pointer that offers it.
    @ViewBuilder func linkPointer() -> some View {
        #if os(macOS)
        if #available(macOS 15.0, *) {
            pointerStyle(.link)
        } else {
            self
        }
        #else
        self
        #endif
    }
}
