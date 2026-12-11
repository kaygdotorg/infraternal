/// UI tests for the terminal page's chrome on the iPhone (#726, D487), run on the
/// Simulator by `scripts/ios/ui-tests` on the Mac only. Not part of the Linux gate.
///
/// kayg, 2026-12-10: "why is the top area a band instead of it being just pills/buttons
/// floating over text? yes terminal/mbp should also be its own pill". The terminal page has
/// no top bar now: the one bottom bar's window pill names the session and its host, holds
/// the page's actions, and rides on the keyboard while typing, as the web phone's page bar
/// does. A signed-in Console cannot run on the Simulator, so these tests open the Debug
/// build's terminal page sample (`-TerminalSample -TerminalPage`), which pushes the real
/// renderer onto a Console list inside the real shell with the same `terminalPage` chrome.

import XCTest

/// The terminal page: no top bar, the window pill, the bar on the keyboard, the way back.
final class TerminalPageTests: XCTestCase {
    /// The app under test, launched fresh for every test.
    private var app: XCUIApplication!

    /// The sample session's name, as the harness shows it.
    private static let name = "Terminal 1bbd0e41"

    /// Launches the terminal page sample and opens the terminal from its Console list.
    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments = ["-TerminalSample", "-TerminalPage", "-AppearanceTheme", "ink"]
        app.launch()
        let row = app.buttons[Self.name]
        XCTAssertTrue(row.waitForExistence(timeout: 10), "the Console list never showed")
        row.tap()
        XCTAssertTrue(terminal.waitForExistence(timeout: 5), "the terminal page never opened")
    }

    /// The sample terminal's view.
    private var terminal: XCUIElement { app.descendants(matching: .any)["terminal-sample"] }
    /// The window pill's name.
    private var title: XCUIElement { app.staticTexts["bar-pill-title"] }
    /// The window pill's host.
    private var host: XCUIElement { app.staticTexts["bar-pill-detail"] }

    /// No navigation bar draws over the terminal; the pill names the session and its host;
    /// the terminal's text ends above the bar, so no row sits under the glass.
    func testThePageHasNoTopBarAndThePillNamesTheSessionAndHost() {
        XCTAssertFalse(app.navigationBars.firstMatch.exists, "the terminal page still has a top bar")
        XCTAssertFalse(app.buttons["More"].exists, "the top bar's More menu is still there")
        XCTAssertTrue(title.waitForExistence(timeout: 3))
        XCTAssertEqual(title.label, Self.name)
        XCTAssertEqual(host.label, "mbp")
        XCTAssertEqual(title.frame.midY, host.frame.midY, accuracy: 2, "the host sits beside the name, in the one pill")
        XCTAssertLessThanOrEqual(terminal.frame.maxY, app.buttons["Sections"].frame.minY,
                                 "terminal rows run under the bar")
        // The page starts right under the status bar: nothing takes the top of the screen.
        XCTAssertLessThan(terminal.frame.minY, 80, "the top of the page is still taken")
    }

    /// A session name too long for the pill at 402 pt (the Simulator the suite runs on)
    /// loses its middle, and the host stays whole beside it; on a terminal page the pill
    /// shows no page symbol, so the name gets that room (kayg, 2026-12-11, #726). Checked
    /// with the keyboard down, where Search narrows the pill, and up.
    func testALongSessionNameShortensInTheMiddleAndTheHostStays() {
        // The host's width with a short name beside it, to compare against.
        XCTAssertTrue(host.waitForExistence(timeout: 3))
        let whole = host.frame.width
        app.terminate()
        app.launchArguments = ["-TerminalSample", "-TerminalPage", "-LongSessionName", "-AppearanceTheme", "ink"]
        app.launch()
        let long = "vim ~/Developer/infraternal/apps/tracer/src/core-screen.ts"
        let row = app.buttons[long]
        XCTAssertTrue(row.waitForExistence(timeout: 10), "the Console list never showed the long name")
        row.tap()
        XCTAssertTrue(terminal.waitForExistence(timeout: 5), "the terminal page never opened")
        let pill = app.otherElements["bar-pill"]
        XCTAssertTrue(pill.waitForExistence(timeout: 3), "no window pill")
        var faults: [String] = []
        for keyboard in ["down", "up"] {
            if keyboard == "up" {
                terminal.tap()
                XCTAssertTrue(app.buttons["Control"].waitForExistence(timeout: 5), "the key row never came up")
                // sleep: the pill widens as Search steps out; no event says the layout settled.
                Thread.sleep(forTimeInterval: 0.6)
            }
            let button = app.buttons["bar-keyboard"]
            print(String(format: "PILL_LONG %@ width %.0f pill %.1f-%.1f title %.1f-%.1f host %.1f-%.1f (whole %.1f) button %.1f",
                         keyboard, app.windows.firstMatch.frame.width, pill.frame.minX, pill.frame.maxX,
                         title.frame.minX, title.frame.maxX, host.frame.minX, host.frame.maxX, whole, button.frame.minX))
            XCTAssertEqual(title.label, long, "the pill's title is not the session's name")
            // The pill's leading padding is 16 pt; a symbol before the name adds its width and 8 pt.
            if title.frame.minX - pill.frame.minX > 17 {
                faults.append(String(format: "keyboard %@: the name starts %.1f pt into the pill, after a symbol",
                                     keyboard, title.frame.minX - pill.frame.minX))
            }
            if host.frame.width < whole - 0.5 {
                faults.append(String(format: "keyboard %@: the host is cut to %.1f of %.1f pt", keyboard, host.frame.width, whole))
            }
            if host.frame.maxX > button.frame.minX {
                faults.append("keyboard \(keyboard): the host runs under the keyboard button")
            }
            if title.frame.maxX > host.frame.minX {
                faults.append("keyboard \(keyboard): the name runs into the host")
            }
        }
        XCTAssertTrue(faults.isEmpty, faults.joined(separator: "\n"))
    }

    /// With the keyboard up the bar stays, above the key row: Search steps out and the
    /// keyboard button hides the keyboard. Hidden again, the bar is as it was.
    func testTheBarRidesOnTheKeyboardAboveTheKeyRow() {
        terminal.tap()
        let control = app.buttons["Control"]
        XCTAssertTrue(control.waitForExistence(timeout: 5), "the key row never came up")
        let hide = app.buttons["bar-keyboard"]
        XCTAssertTrue(hide.waitForExistence(timeout: 3), "the bar is not on the keyboard")
        XCTAssertEqual(hide.label, "Hide keyboard", "the bar's keyboard button does not hide the keyboard")
        XCTAssertTrue(title.exists, "the pill left with the keyboard up")
        XCTAssertFalse(app.buttons["Search"].exists, "Search should step out while typing")
        XCTAssertLessThanOrEqual(title.frame.maxY, control.frame.minY, "the bar is not above the key row")
        XCTAssertLessThanOrEqual(terminal.frame.maxY, app.buttons["Sections"].frame.minY,
                                 "terminal rows run under the bar on the keyboard")
        hide.tap()
        XCTAssertTrue(control.waitForNonExistence(timeout: 3), "the keyboard stayed up")
        XCTAssertTrue(app.buttons["Search"].waitForExistence(timeout: 3), "Search did not come back")
        XCTAssertEqual(app.buttons["bar-keyboard"].label, "Show keyboard")
    }

    /// The system's edge swipe still goes back to the Console list with the top bar
    /// hidden.
    func testTheEdgeSwipeGoesBack() {
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.01, dy: 0.5))
            .press(forDuration: 0, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.5)),
                   withVelocity: .default, thenHoldForDuration: 0)
        XCTAssertTrue(app.buttons[Self.name].waitForExistence(timeout: 3), "the edge swipe did not go back")
        XCTAssertFalse(terminal.exists)
        XCTAssertFalse(app.staticTexts["infraternal"].exists, "the swipe opened the sidebar instead")
    }

    /// The pill's only button is the keyboard (Q-PILL-TERM): previous and next are its
    /// sideways swipe now, so no chevrons sit beside it.
    func testThePillKeepsOnlyTheKeyboardButton() {
        XCTAssertTrue(app.buttons["Show keyboard"].waitForExistence(timeout: 3))
        XCTAssertFalse(app.buttons["Previous window"].exists, "the pill still has a previous button")
        XCTAssertFalse(app.buttons["Next window"].exists, "the pill still has a next button")
    }

    /// One finger sideways across the pill steps one window, left for the next and right
    /// for the previous, with no wrap at either end, and never opens the pill's menu.
    func testASidewaysSwipeOnThePillStepsOneWindowWithoutWrapping() {
        let ids = ["1bbd0e41", "2c4f9a07", "3e81d5b2"].map { "Terminal \($0)" }
        // At the start of the list a swipe to the right has nowhere to go.
        swipePill(by: 120)
        expectTitle(ids[0], "a swipe right past the first window wrapped or moved")
        swipePill(by: -120)
        expectTitle(ids[1], "a swipe left did not go to the next window")
        swipePill(by: -120)
        expectTitle(ids[2], "a second swipe left did not go one more")
        swipePill(by: -120)
        expectTitle(ids[2], "a swipe left past the last window wrapped")
        swipePill(by: 120)
        expectTitle(ids[1], "a swipe right did not go to the previous window")
        // A swipe shorter than the web's 48 pt does nothing.
        swipePill(by: -30)
        expectTitle(ids[1], "a short swipe stepped")
    }

    /// Two fingers that pinch on the terminal are not a window swipe. XCTest cannot drive a
    /// two-finger drag, so the step rule itself is checked in `WindowSwipeTests`.
    func testAPinchOnTheTerminalDoesNotStepWindows() {
        terminal.pinch(withScale: 1.6, velocity: 1)
        expectTitle(Self.name, "a pinch on the terminal stepped windows")
    }

    /// Drags one finger sideways across the pill by `dx` points, from the pill's name.
    private func swipePill(by dx: CGFloat) {
        let start = title.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5))
        start.press(forDuration: 0, thenDragTo: start.withOffset(CGVector(dx: dx, dy: 0)),
                    withVelocity: .default, thenHoldForDuration: 0)
        XCTAssertFalse(app.buttons["Back to Console"].waitForExistence(timeout: 1), "the swipe opened the pill's menu")
    }

    /// Waits for the pill to name `name`, with `message` if it does not.
    private func expectTitle(_ name: String, _ message: String) {
        let named = NSPredicate(format: "label == %@", name)
        let wait = XCTNSPredicateExpectation(predicate: named, object: title)
        XCTAssertEqual(XCTWaiter.wait(for: [wait], timeout: 3), .completed, "\(message): pill reads \(title.label)")
    }

    /// The pill's menu lists the page's actions, and Back to Console leaves the page.
    func testThePillMenuGoesBackToTheConsole() {
        title.tap()
        let back = app.buttons["Back to Console"]
        XCTAssertTrue(back.waitForExistence(timeout: 3), "the pill's menu has no way back")
        back.tap()
        XCTAssertTrue(app.buttons[Self.name].waitForExistence(timeout: 3), "Back to Console did not leave the page")
    }
}
