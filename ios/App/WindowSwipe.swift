/// Sideways swipes that step between terminal windows on the iPhone (#726, Q-PILL-TERM).
///
/// kayg, 2026-12-10, on the window pill: "agreed, also allow two finger swipes left or
/// right on the window to move through the niri canvas like the web". Two swipes step one
/// window at a time: one finger across the window pill, and two fingers across the
/// terminal. Both use the web phone's rules (apps/tracer/src/shell/phone-swipes.ts), which
/// are the reference:
/// - a swipe counts only when it is sideways (1.5 times its vertical travel);
/// - it steps once it has travelled 48 pt (`SWIPE_DISTANCE`);
/// - two fingers must travel together, within 24 pt of each other, so a pinch or a turn
///   is never a step;
/// - a swipe to the left goes to the next window and one to the right to the previous;
///   the order is the Console's list, one step, with no wrap at either end.
///
/// One finger on the terminal still scrolls its history and selects text, so the step
/// there takes two. The left edge stays the system's back swipe: the pill starts well
/// clear of it, and a two-finger pan is not an edge pan.
///
/// `WindowSwipe.step` is the rule alone, free of UIKit, so the UI test bundle compiles
/// this file and checks every case of it directly (`WindowSwipeTests`): XCTest cannot
/// drive a two-finger drag.

import SwiftUI
import UIKit

/// The step rule shared by the pill's swipe and the terminal's two-finger swipe.
enum WindowSwipe {
    /// Sideways travel that commits a step, the web's `SWIPE_DISTANCE`.
    static let distance: CGFloat = 48
    /// How far apart two fingers may drift and still count as one swipe, the web's 24 px.
    static let together: CGFloat = 24
    /// How much more sideways than vertical a swipe must be, the web's 1.5.
    static let sideways: CGFloat = 1.5

    /// The step a released swipe makes: true for the next window, false for the previous,
    /// nil for none. `travel` is the swipe's movement (the fingers' mean with two);
    /// `drift` is how far the fingers moved apart from each other (zero with one).
    static func step(travel: CGPoint, drift: CGFloat = 0) -> Bool? {
        guard drift <= together, abs(travel.x) >= distance, abs(travel.x) >= sideways * abs(travel.y) else { return nil }
        return travel.x < 0
    }
}

/// The terminal's two-finger sideways swipe: a pan that needs exactly two fingers and
/// steps through `WindowSwipe.step` when they lift.
///
/// Attach it with `attach(to:)` from the terminal view's configure hook. The terminal's
/// own one-finger pan scrolls its history, and is limited to one finger so the two never
/// share a touch (`TerminalInputView.installInput`).
@MainActor
final class TwoFingerWindowSwipe: NSObject {
    /// Steps to the next window (true) or the previous one (false).
    var step: (Bool) -> Void
    /// Where the second finger sat relative to the first when the swipe began.
    private var startGap: CGVector?

    /// A swipe that calls `step`.
    init(step: @escaping (Bool) -> Void) {
        self.step = step
    }

    /// Adds the pan to `view`. The view keeps the recogniser and the recogniser keeps this
    /// object as its target only weakly, so the caller holds on to it.
    func attach(to view: UIView) {
        let pan = UIPanGestureRecognizer(target: self, action: #selector(moved(_:)))
        pan.minimumNumberOfTouches = 2
        pan.maximumNumberOfTouches = 2
        pan.accessibilityLabel = "Switch window"
        view.addGestureRecognizer(pan)
    }

    /// The gap from the first finger to the second, or nil without two.
    private func gap(_ pan: UIPanGestureRecognizer) -> CGVector? {
        guard pan.numberOfTouches == 2, let view = pan.view else { return nil }
        let a = pan.location(ofTouch: 0, in: view), b = pan.location(ofTouch: 1, in: view)
        return CGVector(dx: b.x - a.x, dy: b.y - a.y)
    }

    /// Follows the pan: notes where the fingers started, lets go of a pinch or a turn as
    /// soon as the fingers drift apart, and steps on release.
    @objc private func moved(_ pan: UIPanGestureRecognizer) {
        switch pan.state {
        case .began:
            startGap = gap(pan)
        case .changed:
            guard let start = startGap, let now = gap(pan) else { return }
            if hypot(now.dx - start.dx, now.dy - start.dy) > WindowSwipe.together {
                // A pinch or a turn: give the touch up, as the web leaves it to the browser.
                startGap = nil
                pan.isEnabled = false
                pan.isEnabled = true
            }
        case .ended:
            defer { startGap = nil }
            guard startGap != nil, let forward = WindowSwipe.step(travel: pan.translation(in: pan.view)) else { return }
            step(forward)
        default:
            startGap = nil
        }
    }
}

/// The window pill's one-finger sideways swipe (Q-PILL-TERM). A tap still opens the pill's
/// menu: the pan begins only on a sideways movement, and once it begins it cancels the
/// touch for the menu under it, so a swipe never opens the menu as well.
struct PillSwipe: UIGestureRecognizerRepresentable {
    /// Steps to the next window (true) or the previous one (false).
    var step: (Bool) -> Void

    /// A one-finger pan whose delegate holds it to sideways movement.
    func makeUIGestureRecognizer(context: Context) -> UIPanGestureRecognizer {
        let pan = UIPanGestureRecognizer()
        pan.maximumNumberOfTouches = 1
        pan.cancelsTouchesInView = true
        pan.delegate = context.coordinator
        return pan
    }

    /// Steps once, on release, by the shared rule.
    func handleUIGestureRecognizerAction(_ recognizer: UIPanGestureRecognizer, context: Context) {
        guard recognizer.state == .ended,
              let forward = WindowSwipe.step(travel: recognizer.translation(in: recognizer.view)) else { return }
        step(forward)
    }

    /// The direction lock.
    func makeCoordinator(converter: CoordinateSpaceConverter) -> Coordinator { Coordinator() }

    /// Lets the pan begin only on a mostly sideways first movement.
    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        /// Sideways first, by the web's ratio; the translation so far, or the velocity
        /// when the finger has not moved yet (one vector, never mixed).
        func gestureRecognizerShouldBegin(_ recognizer: UIGestureRecognizer) -> Bool {
            guard let pan = recognizer as? UIPanGestureRecognizer else { return false }
            let translation = pan.translation(in: nil)
            let first = translation != .zero ? translation : pan.velocity(in: nil)
            return abs(first.x) >= WindowSwipe.sideways * abs(first.y)
        }
    }
}
