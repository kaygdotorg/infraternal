/// The name a phone or Mac suggests for itself when it joins (#580).

import Foundation

/// Turns the device's own name into one the server accepts.
enum DeviceName {
    /// The characters a joined device's name may use.
    static let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
    /// The longest name the server accepts.
    static let longest = 128

    /// Keeps letters without their accents, digits, periods, underscores and
    /// hyphens, drops apostrophes, and joins the other parts with one hyphen. A
    /// name with nothing usable becomes `fallback`.
    static func suggested(from name: String, fallback: String = "iPhone") -> String {
        let plain = name.folding(options: .diacriticInsensitive, locale: Locale(identifier: "en_US_POSIX"))
        var result = ""
        var gap = false
        for character in plain where character != "'" && character != "\u{2019}" {
            if allowed.contains(character) {
                if gap && !result.isEmpty { result.append("-") }
                gap = false
                result.append(character)
            } else {
                gap = true
            }
        }
        return result.isEmpty ? fallback : String(result.prefix(longest))
    }
}
