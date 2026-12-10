/// UI tests for Search on the iPhone (#726, D487), run on the Simulator by
/// `scripts/ios/ui-tests` on the Mac only. Not part of the Linux gate.
///
/// They drive the real app, signed out, so Search lists what every phone has: the
/// sections and the Settings pages. The bar's round Search button opens the sheet with the
/// field focused; typing narrows the rows; choosing one closes the sheet and goes there.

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
}
