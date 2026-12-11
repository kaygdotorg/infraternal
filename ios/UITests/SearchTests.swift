/// UI tests for Search on the iPhone (#726, D487), run on the Simulator by
/// `scripts/ios/ui-tests` on the Mac only. Not part of the Linux gate.
///
/// They drive the real app, signed out, so Search lists what every phone has: the
/// sections and the Settings pages. The bar's round Search button opens the sheet with the
/// field focused; typing narrows the rows; choosing one closes the sheet and goes there.

import UIKit
import XCTest

/// Opening Search, typing and choosing a row.
final class SearchTests: XCTestCase {
    /// The app under test, launched fresh for every test.
    private var app: XCUIApplication!

    /// Stops at the first failure: later steps would only report its consequences.
    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launch()
    }

    /// Opens the sheet from the bar and waits for its field.
    private func openSearch() -> XCUIElement {
        let button = app.buttons["Search"]
        XCTAssertTrue(button.waitForExistence(timeout: 5), "the bar has no Search button")
        button.tap()
        let field = app.textFields["search-field"]
        XCTAssertTrue(field.waitForExistence(timeout: 5), "the Search sheet never showed its field")
        return field
    }

    /// The field takes focus on open, so typing needs no tap first; a typed query finds
    /// the Font licences page, and choosing it closes the sheet and opens that page.
    func testTypingAndChoosingARowGoesThere() {
        let field = openSearch()
        XCTAssertTrue(
            field.value(forKey: "hasKeyboardFocus") as? Bool ?? false,
            "the field should take focus when the sheet opens")
        app.typeText("font lic")
        let row = app.buttons["search-Settings-Font licences"]
        XCTAssertTrue(row.waitForExistence(timeout: 5), "the query did not find Font licences")
        row.tap()
        XCTAssertTrue(app.navigationBars["Font licence"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.textFields["search-field"].exists, "the sheet should close after a choice")
    }

    /// A query with no match says so, in place of the rows; the close button dismisses.
    func testNoMatchSaysSoAndCloseDismisses() {
        _ = openSearch()
        app.typeText("zzqqxx")
        XCTAssertTrue(
            app.staticTexts["Nothing matches \u{201C}zzqqxx\u{201D}"].waitForExistence(timeout: 5),
            "an unmatched query should say nothing matches")
        XCTAssertFalse(app.buttons["search-Sections-Settings"].exists)
        app.buttons["Close search"].tap()
        XCTAssertTrue(app.textFields["search-field"].waitForNonExistence(timeout: 5))
    }

    /// The dark themes, by the web's id: every one the app ships with `dark: true`.
    static let darkThemes = ["ink", "mocha", "rosepine", "nord", "tokyo", "gruvbox", "dracula", "solarized-dark",
                             "everforest-dark", "kanagawa-wave", "ayu-dark", "github-dark", "flexoki-dark",
                             "frappe", "macchiato", "owl-night"]

    /// The field's prompt and typed text reach 4.5:1 on its glass in every dark theme, over
    /// the default Aurora and over Solid (Q-GLASS-DARK, 2026-12-10; TASTE: glass text reads
    /// over whatever is behind it, and glass that cannot is the solid card).
    ///
    /// Measured from the screen, because the glass is the system's and its colour over a
    /// backdrop is not known in code. In a crop of the field, the most common colour is the
    /// glass and the pixel of most contrast on the text's side of it (lighter in a dark
    /// theme) is the core of a glyph stroke. The first 8 pt are left out, where the caret
    /// blinks before the prompt, and typed text is read only over its first 60 pt, before
    /// the caret that follows it. Two light themes are logged, not asserted.
    func testThePromptAndTextReadOnTheFieldGlassInEveryDarkTheme() {
        var failures: [String] = []
        for theme in Self.darkThemes + ["paper", "solarized-light"] {
            let dark = Self.darkThemes.contains(theme)
            for background in ["aurora", "solid"] {
                let field = open(theme: theme, background: background)
                let prompt = measure(field, label: "\(theme) \(background) prompt", lighterText: dark, width: nil)
                app.typeText("settings")
                let typed = measure(field, label: "\(theme) \(background) typed", lighterText: dark, width: 60)
                for (what, ratio) in [("prompt", prompt), ("typed", typed)] {
                    let line = String(format: "PROMPT_CONTRAST %@ %@ %@ %.2f", theme, background, what, ratio)
                    print(line)
                    if dark, ratio < 4.5 { failures.append(line) }
                }
            }
        }
        XCTAssertTrue(failures.isEmpty, "Search field text under 4.5:1 on its glass:\n" + failures.joined(separator: "\n"))
    }

    /// The bar's pill title reaches 4.5:1 and its Search icon 3:1 (the line for icons) on
    /// the bar's glass in every dark theme, over Aurora and Solid (Q-GLASS-DARK: the pill
    /// had the field's problem, 3.02 to 4.14:1 over Aurora in 12 of the 16 before its glass
    /// was solved). Settings is the page: its title is in the pill and its list under it.
    func testTheBarReadsOnItsGlassInEveryDarkTheme() {
        var failures: [String] = []
        for theme in Self.darkThemes {
            for background in ["aurora", "solid"] {
                app.terminate()
                app.launchArguments = ["-AppearanceTheme", theme, "-AppearanceBackground", background]
                app.launch()
                let sections = app.buttons["Sections"]
                XCTAssertTrue(sections.waitForExistence(timeout: 5), "the bar has no Sections button")
                sections.tap()
                app.buttons["Settings"].tap()
                let title = app.staticTexts["bar-pill-title"]
                XCTAssertTrue(title.waitForExistence(timeout: 5), "the pill has no title")
                XCTAssertTrue(app.staticTexts["infraternal"].waitForNonExistence(timeout: 3), "the sidebar stayed open")
                // sleep: the sidebar's closing spring ends after its wordmark leaves the tree,
                // and a screenshot taken mid-spring catches the bar under the moving sidebar.
                Thread.sleep(forTimeInterval: 0.6)
                let shot = XCUIScreen.main.screenshot()
                let attachment = XCTAttachment(screenshot: shot)
                attachment.name = "bar \(theme) \(background)"
                attachment.lifetime = .keepAlways
                add(attachment)
                let words = Self.contrast(in: shot.image, points: title.frame, lighterText: true)
                let icon = app.buttons["Search"].frame
                let glyph = Self.contrast(in: shot.image, points: icon.insetBy(dx: icon.width / 4, dy: icon.height / 4),
                                          lighterText: true)
                let line = String(format: "BAR_CONTRAST %@ %@ title %.2f icon %.2f", theme, background, words, glyph)
                print(line)
                if words < 4.5 || glyph < 3 { failures.append(line) }
            }
        }
        XCTAssertTrue(failures.isEmpty, "the bar under its line on glass:\n" + failures.joined(separator: "\n"))
    }

    /// Opens Search in `theme` over `background` and returns its field once settled.
    private func open(theme: String, background: String) -> XCUIElement {
        app.terminate()
        app.launchArguments = ["-AppearanceTheme", theme, "-AppearanceBackground", background]
        app.launch()
        let field = openSearch()
        XCTAssertTrue(app.keyboards.firstMatch.waitForExistence(timeout: 5), "the keyboard never came up")
        return field
    }

    /// Screenshots the field, attaches it under `label` and measures its text.
    private func measure(_ field: XCUIElement, label: String, lighterText: Bool, width: CGFloat?) -> Double {
        // sleep: the sheet and keyboard finish their spring after both exist, and a frame or
        // screenshot taken mid-spring crops the wrong place; no element state marks its end.
        Thread.sleep(forTimeInterval: 0.6)
        let frame = field.frame.insetBy(dx: 0, dy: 4)
        let shot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = "search field \(label)"
        attachment.lifetime = .keepAlways
        add(attachment)
        let span = min(width ?? .infinity, frame.width - 8)
        return Self.contrast(in: shot.image, points: CGRect(x: frame.minX + 8, y: frame.minY, width: max(1, span),
                                                             height: frame.height), lighterText: lighterText)
    }

    /// The contrast of a crop's text with its fill: the most common colour is the fill,
    /// and the pixel farthest from it on the text's side (`lighterText`) is the text.
    static func contrast(in image: UIImage, points rect: CGRect, lighterText: Bool) -> Double {
        guard let cg = image.cgImage else { return 0 }
        let scale = CGFloat(cg.width) / image.size.width
        let box = CGRect(x: rect.minX * scale, y: rect.minY * scale, width: rect.width * scale,
                         height: rect.height * scale).integral
            .intersection(CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        guard let cropped = cg.cropping(to: box) else { return 0 }
        let width = cropped.width, height = cropped.height
        var bytes = [UInt8](repeating: 0, count: width * height * 4)
        guard let context = CGContext(data: &bytes, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: width * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                      bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return 0 }
        context.draw(cropped, in: CGRect(x: 0, y: 0, width: width, height: height))
        func key(_ i: Int) -> Int { Int(bytes[i] >> 3) << 10 | Int(bytes[i + 1] >> 3) << 5 | Int(bytes[i + 2] >> 3) }
        var counts: [Int: Int] = [:]
        for i in stride(from: 0, to: bytes.count, by: 4) { counts[key(i), default: 0] += 1 }
        guard let mode = counts.max(by: { $0.value < $1.value })?.key else { return 0 }
        var sum = (0.0, 0.0, 0.0), n = 0.0
        for i in stride(from: 0, to: bytes.count, by: 4) where key(i) == mode {
            sum = (sum.0 + Double(bytes[i]), sum.1 + Double(bytes[i + 1]), sum.2 + Double(bytes[i + 2]))
            n += 1
        }
        let fill = luminance(sum.0 / n, sum.1 / n, sum.2 / n)
        var best = 1.0
        for i in stride(from: 0, to: bytes.count, by: 4) {
            let l = luminance(Double(bytes[i]), Double(bytes[i + 1]), Double(bytes[i + 2]))
            guard lighterText ? l > fill : l < fill else { continue }
            best = max(best, (max(l, fill) + 0.05) / (min(l, fill) + 0.05))
        }
        return best
    }

    /// WCAG relative luminance of an eight-bit sRGB colour.
    static func luminance(_ r: Double, _ g: Double, _ b: Double) -> Double {
        func linear(_ c: Double) -> Double {
            let v = c / 255
            return v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }
}
