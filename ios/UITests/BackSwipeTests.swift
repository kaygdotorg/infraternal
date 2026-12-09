/// UI tests for the iPhone app's shell gestures, run on the Simulator by
/// `scripts/ios/ui-tests` on the Mac only (#726). Not part of the Linux gate.
///
/// The shell's sidebar (and the "infraternal" wordmark at its top) is built only while
/// the page card is moved aside, so the wordmark's presence says whether the shell's
/// own drag ran. A back swipe from a pushed page must only go back (kayg: "this double
/// swipe back should not be possible?"); the same drag on a section's root opens the
/// sidebar.

import XCTest

/// A back swipe on a pushed page belongs to the system; the sidebar drag only works on a
/// section's root page.
final class BackSwipeTests: XCTestCase {
    /// The app under test, launched fresh for every test.
    private var app: XCUIApplication!

    /// Stops at the first failure: later steps would only report its consequences.
    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launch()
    }

    /// Opens Settings from the sidebar and pushes its Font licence page.
    private func openFontLicence() {
        tap(app.buttons["Sections"])
        tap(app.buttons["Settings"])
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        XCTAssertTrue(
            wordmark.waitForNonExistence(timeout: 2),
            "the sidebar should close after choosing a section")
        tap(app.buttons["Font licence"])
        XCTAssertTrue(app.navigationBars["Font licence"].waitForExistence(timeout: 5))
    }

    /// Taps `element` once it exists, so a slow first render fails with a clear message.
    private func tap(_ element: XCUIElement) {
        XCTAssertTrue(element.waitForExistence(timeout: 5), "\(element) never appeared")
        element.tap()
    }

    /// The sidebar's wordmark; it exists only while the sidebar is shown.
    private var wordmark: XCUIElement { app.staticTexts["infraternal"] }

    /// Drags left to right across the middle of the screen, from `start` (a share of the
    /// width) to 92% of it. The finger moves at once: a hold first would start a text
    /// selection on the licence page instead of a swipe.
    private func dragRight(from start: CGFloat) {
        let from = app.coordinate(withNormalizedOffset: CGVector(dx: start, dy: 0.5))
        let to = app.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5))
        from.press(forDuration: 0, thenDragTo: to, withVelocity: .default, thenHoldForDuration: 0)
    }

    /// A drag from the middle of a pushed page goes back to Settings, and nothing else moves.
    func testMidPageBackSwipeOnlyGoesBack() {
        openFontLicence()
        dragRight(from: 0.37)
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        XCTAssertFalse(wordmark.exists, "the sidebar opened under a back swipe")
    }

    /// A drag from the left edge of a pushed page goes back to Settings, and nothing else moves.
    func testEdgeBackSwipeOnlyGoesBack() {
        openFontLicence()
        dragRight(from: 0.01)
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        XCTAssertFalse(wordmark.exists, "the sidebar opened under a back swipe")
    }

    /// The same drag on a section's root page opens the sidebar.
    func testRootDragOpensTheSidebar() {
        openFontLicence()
        dragRight(from: 0.37)
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        dragRight(from: 0.37)
        XCTAssertTrue(wordmark.waitForExistence(timeout: 5), "the root drag should open the sidebar")
    }
}
