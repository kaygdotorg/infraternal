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

    /// Rows of Settings below "This device": one of them is on screen once the list has
    /// scrolled that heading away, and none of them is when something else is showing.
    private var rowsBelow: [XCUIElement] {
        [app.staticTexts["This app"], app.staticTexts["Version"], app.buttons["Font licence"]]
    }

    /// Asserts the list scrolled up from `before`, the heading's height before the drag.
    ///
    /// The list is lazy: a heading scrolled off the screen leaves the accessibility tree,
    /// and reading its frame then fails the test. So a heading that is gone counts as
    /// scrolled only when the same Settings list is still what shows: the app still runs
    /// in front, the bar's Sections button is there, Settings has not pushed a page (its
    /// Font licence page has a navigation bar of that name) and a row below the heading is
    /// on screen. A drag that opened a row or a sheet, or ended the app, fails here (Neon
    /// re-check, P3). The caller has already checked the sidebar is shut. Otherwise the
    /// heading must have climbed more than 20 pt.
    private func assertScrolled(from before: CGFloat, _ message: String) {
        guard header.exists else {
            XCTAssertEqual(app.state, .runningForeground, "\(message): the app is no longer in front")
            XCTAssertTrue(app.buttons["Sections"].exists, "\(message): the bar is gone")
            XCTAssertFalse(app.navigationBars["Font licence"].exists, "\(message): the drag opened a row")
            XCTAssertTrue(rowsBelow.contains { $0.exists }, "\(message): no Settings row below the heading is showing")
            return
        }
        XCTAssertLessThan(header.frame.minY, before - 20, message)
    }

    /// Drags from one share of the screen to another with no hold first.
    private func drag(from: CGVector, to: CGVector) {
        app.coordinate(withNormalizedOffset: from)
            .press(forDuration: 0, thenDragTo: app.coordinate(withNormalizedOffset: to),
                   withVelocity: .default, thenHoldForDuration: 0)
    }

    /// Closes the sidebar from its strip and waits until the page is back and readable
    /// (VoiceOver and the test only see the page while the sidebar is shut).
    private func closeSidebar() {
        let strip = app.buttons["Close sections"]
        if strip.waitForExistence(timeout: 2) { strip.tap() } else { app.buttons["Sections"].tap() }
        XCTAssertTrue(wordmark.waitForNonExistence(timeout: 3), "the sidebar should close")
        XCTAssertTrue(header.waitForExistence(timeout: 3), "the page should be back")
    }

    /// A clean sideways drag opens the sidebar.
    func testCleanSidewaysDragOpensTheSidebar() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.2, dy: 0.6), to: CGVector(dx: 0.85, dy: 0.6))
        XCTAssertTrue(wordmark.waitForExistence(timeout: 5), "a clean sideways drag should open the sidebar")
        closeSidebar()
        XCTAssertEqual(header.frame.minY, before, accuracy: 1, "the page moved under a sideways drag")
    }

    /// A mostly sideways drag that also climbs opens the sidebar and leaves the list where
    /// it was. The page is measured once the sidebar is shut again: while it is open the
    /// page is hidden from accessibility, so its frame would read stale.
    func testDiagonalDragOpensTheSidebarAndNeverScrollsThePage() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.2, dy: 0.6), to: CGVector(dx: 0.85, dy: 0.45))
        XCTAssertTrue(wordmark.waitForExistence(timeout: 5), "the sideways drag should open the sidebar")
        closeSidebar()
        XCTAssertEqual(header.frame.minY, before, accuracy: 1, "the page scrolled under the sidebar drag")
    }

    /// A drag that starts vertical scrolls the list and keeps the sidebar shut, even when
    /// it drifts sideways.
    func testVerticalDragScrollsAndKeepsTheSidebarShut() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.5, dy: 0.7), to: CGVector(dx: 0.6, dy: 0.35))
        XCTAssertFalse(wordmark.waitForExistence(timeout: 1), "a vertical drag opened the sidebar")
        assertScrolled(from: before, "the vertical drag should scroll the list")
    }

    /// A vertical scroll with a small sideways twitch is still a scroll: the sidebar stays
    /// shut (Neon review, P1: mixing points and points per second let it open).
    func testVerticalScrollWithASidewaysTwitchKeepsTheSidebarShut() {
        let before = header.frame.minY
        drag(from: CGVector(dx: 0.45, dy: 0.75), to: CGVector(dx: 0.5, dy: 0.3))
        XCTAssertFalse(wordmark.waitForExistence(timeout: 1), "a vertical scroll opened the sidebar")
        assertScrolled(from: before, "the vertical drag should scroll the list")
    }
}
