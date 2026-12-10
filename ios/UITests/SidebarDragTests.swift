/// UI tests for the sidebar drag's direction lock on the iPhone (#726), run on the
/// Simulator by `scripts/ios/ui-tests` on the Mac only. Not part of the Linux gate.
///
/// kayg: "while swiping left for the slideover, the middle screen also scrolls down?" The
/// sidebar drag ran beside the page's scroll view, so a diagonal swipe moved both. Now a
/// drag that starts sideways belongs to the sidebar alone, and one that starts vertical
/// scrolls the page with the sidebar shut.
///
/// A drag that only rubber-bands springs back on release, which would hide the bug from a
/// check made afterwards. So Settings runs at the largest accessibility text size, where
/// its list is taller than the screen: a scroll there stays where the finger left it.

import XCTest

/// Diagonal and vertical drags on Settings, the root page with a scrolling list.
final class SidebarDragTests: XCTestCase {
    /// The app under test, launched fresh for every test.
    private var app: XCUIApplication!

    /// Launches at the largest text size and opens Settings, with the sidebar shut again.
    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments += ["-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"]
        app.launch()
        let sections = app.buttons["Sections"]
        XCTAssertTrue(sections.waitForExistence(timeout: 5), "the bar has no Sections button")
        sections.tap()
        let settings = app.buttons["Settings"]
        XCTAssertTrue(settings.waitForExistence(timeout: 5))
        settings.tap()
        XCTAssertTrue(wordmark.waitForNonExistence(timeout: 3), "the sidebar should close after choosing a section")
        XCTAssertTrue(header.waitForExistence(timeout: 5), "Settings never showed its first group")
    }

    /// The sidebar's wordmark; it exists only while the sidebar is shown.
    private var wordmark: XCUIElement { app.staticTexts["infraternal"] }

    /// Settings' first group heading, whose height on screen says whether the list moved.
    private var header: XCUIElement { app.staticTexts["This device"] }

    /// Drags from one share of the screen to another with no hold first.
    private func drag(from: CGVector, to: CGVector) {
        app.coordinate(withNormalizedOffset: from)
            .press(forDuration: 0, thenDragTo: app.coordinate(withNormalizedOffset: to),
                   withVelocity: .default, thenHoldForDuration: 0)
    }

    /// A mostly sideways drag that also climbs opens the sidebar and leaves the list where
    /// it was.
    func testDiagonalDragOpensTheSidebarAndNeverScrollsThePage() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.2, dy: 0.6), to: CGVector(dx: 0.85, dy: 0.45))
        XCTAssertTrue(wordmark.waitForExistence(timeout: 5), "the sideways drag should open the sidebar")
        XCTAssertEqual(header.frame.minY, before, accuracy: 1, "the page scrolled under the sidebar drag")
    }

    /// A drag that starts vertical scrolls the list and keeps the sidebar shut, even when
    /// it drifts sideways.
    func testVerticalDragScrollsAndKeepsTheSidebarShut() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.5, dy: 0.7), to: CGVector(dx: 0.6, dy: 0.35))
        XCTAssertFalse(wordmark.waitForExistence(timeout: 1), "a vertical drag opened the sidebar")
        XCTAssertLessThan(header.frame.minY, before - 20, "the vertical drag should scroll the list")
    }
}
