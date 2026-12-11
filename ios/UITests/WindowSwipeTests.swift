/// Unit checks of the window step rule (#726, Q-PILL-TERM), in the UI test bundle because
/// XCTest cannot drive the two-finger drag that uses it. The bundle compiles
/// ios/App/WindowSwipe.swift itself, so these call the app's own `WindowSwipe.step`.
/// Run on the Mac by `scripts/ios/ui-tests`. Not part of the Linux gate.

import XCTest

/// Every edge of the web's rule (apps/tracer/src/shell/phone-swipes.ts): 48 pt to step,
/// 1.5 times more sideways than vertical, fingers within 24 pt, left for next.
final class WindowSwipeTests: XCTestCase {
    /// A sideways swipe of 48 pt or more steps: left to the next window, right to the
    /// previous one.
    func testFortyEightPointsSidewaysSteps() {
        XCTAssertEqual(WindowSwipe.step(travel: CGPoint(x: -48, y: 0)), true)
        XCTAssertEqual(WindowSwipe.step(travel: CGPoint(x: 48, y: 0)), false)
        XCTAssertEqual(WindowSwipe.step(travel: CGPoint(x: -200, y: 10)), true)
    }

    /// Short of 48 pt, nothing.
    func testAShortSwipeDoesNotStep() {
        XCTAssertNil(WindowSwipe.step(travel: CGPoint(x: -47.9, y: 0)))
        XCTAssertNil(WindowSwipe.step(travel: CGPoint(x: 47.9, y: 0)))
    }

    /// A swipe less than 1.5 times as sideways as it is vertical is a scroll, not a step.
    func testADiagonalSwipeDoesNotStep() {
        XCTAssertEqual(WindowSwipe.step(travel: CGPoint(x: -60, y: 40)), true)
        XCTAssertNil(WindowSwipe.step(travel: CGPoint(x: -60, y: 40.1)))
        XCTAssertNil(WindowSwipe.step(travel: CGPoint(x: 60, y: -41)))
    }

    /// Two fingers that drift more than 24 pt apart are a pinch or a turn.
    func testFingersDriftingApartDoNotStep() {
        XCTAssertEqual(WindowSwipe.step(travel: CGPoint(x: -80, y: 0), drift: 24), true)
        XCTAssertNil(WindowSwipe.step(travel: CGPoint(x: -80, y: 0), drift: 24.1))
    }
}
