/// Where the auto-type card goes on screen, and how big it is drawn there (#888).
///
/// The card is wider than tall (kayg, 2026-12-11), 720 by 440 points when there is
/// room. A small screen, such as a 1024 by 768 display, still gets the whole card:
/// it is placed inside the screen's visible frame, never across its edge, and when
/// even the screen is too narrow the columns shrink to a floor and then fold into
/// one column, so the header and its actions always stay on screen. This file is
/// plain geometry with no AppKit, so the tests can check every case without a
/// screen.

import Foundation

/// The card's drawn size and how its two columns share the width.
struct AutoTypeCardMetrics: Equatable, Sendable {
    /// The card's width when there is room.
    static let idealWidth: CGFloat = 720
    /// The card's height when there is room.
    static let idealHeight: CGFloat = 440
    /// The entries column's width when there is room.
    static let idealEntries: CGFloat = 300
    /// The narrowest the entries column gets before the card folds into one column.
    static let entriesFloor: CGFloat = 240
    /// The narrowest the rows column gets before the card folds into one column.
    static let rowsFloor: CGFloat = 280
    /// The card at its ideal size.
    static let ideal = AutoTypeCardMetrics(width: idealWidth, height: idealHeight, entries: idealEntries)

    /// The card's width.
    let width: CGFloat
    /// The card's height.
    let height: CGFloat
    /// The entries column's width, or nil when the card is one column: the
    /// entries, and the selected entry's rows in their place once the keyboard
    /// moves into them.
    let entries: CGFloat?

    /// Whether the card is one column.
    var oneColumn: Bool { entries == nil }

    /// The biggest card that fits in `room`. The width shrinks first, the entries
    /// column with it in proportion down to its floor, and below the two floors
    /// side by side the card is one column.
    static func fitting(_ room: CGSize) -> AutoTypeCardMetrics {
        let width = max(0, min(idealWidth, room.width)).rounded(.down)
        let height = max(0, min(idealHeight, room.height)).rounded(.down)
        // One point for the hairline between the columns.
        guard width >= entriesFloor + 1 + rowsFloor else {
            return AutoTypeCardMetrics(width: width, height: height, entries: nil)
        }
        let share = (width * idealEntries / idealWidth).rounded(.down)
        let entries = min(max(entriesFloor, share), width - 1 - rowsFloor)
        return AutoTypeCardMetrics(width: width, height: height, entries: entries)
    }
}

/// Where the card's panel goes. Coordinates are the screen's: the origin at the
/// bottom left and y growing upwards, as the window server reports them.
enum AutoTypeCardPlacement {
    /// The space kept between the panel and the edge of the visible frame.
    static let edge: CGFloat = 8
    /// How far below the top of the window it was opened over the card's top sits.
    static let belowAnchorTop: CGFloat = 96

    /// The panel's frame and the card's metrics.
    ///
    /// `screens` are the visible frames of every screen (without the menu bar and
    /// the Dock). Over `anchor`, a window, the card goes on the screen that shows
    /// most of it, centred across it a little below its top; otherwise on the
    /// screen under `pointer`, centred on the pointer and a third of the way down.
    /// Either way the frame is then moved inside the screen. `outset` is clear
    /// space around the card inside the panel, which the Debug mock's bare card
    /// keeps for its shadow; the real card has none.
    ///
    /// `within`, when given, is a part of the screen the card must stay in, such
    /// as the Debug mock's stage above its menus: the card is sized for it and
    /// moved into it the same way, so it never covers what lies outside. A
    /// `within` that misses the screen, or leaves no room inside the margins
    /// (`edge` and `outset` on each side) in either direction, is ignored.
    static func place(
        screens: [CGRect], anchor: CGRect?, pointer: CGPoint, outset: CGFloat = 0, within: CGRect? = nil
    ) -> (frame: CGRect, metrics: AutoTypeCardMetrics) {
        let overAnchor = anchor.flatMap { anchor in screen(showingMost: anchor, of: screens).map { (anchor, $0) } }
        guard let screen = overAnchor?.1 ?? screen(nearest: pointer, of: screens) else {
            // No screen is known: the ideal card at the pointer.
            let size = CGSize(width: AutoTypeCardMetrics.idealWidth + 2 * outset, height: AutoTypeCardMetrics.idealHeight + 2 * outset)
            return (CGRect(origin: pointer, size: size), .ideal)
        }
        // A part of the screen with no room left once the margins are taken
        // out, in either direction, falls back to the whole screen as well.
        let margins = 2 * (edge + outset)
        let room = within.map { screen.intersection($0) }
            .flatMap { $0.isNull || $0.width <= margins || $0.height <= margins ? nil : $0 } ?? screen
        let metrics = AutoTypeCardMetrics.fitting(CGSize(
            width: room.width - 2 * (edge + outset), height: room.height - 2 * (edge + outset)
        ))
        let size = CGSize(width: metrics.width + 2 * outset, height: metrics.height + 2 * outset)
        var origin: CGPoint
        if let anchor = overAnchor?.0 {
            origin = CGPoint(x: anchor.midX - size.width / 2, y: anchor.maxY - belowAnchorTop - size.height)
        } else {
            origin = CGPoint(x: pointer.x - size.width / 2, y: screen.maxY - screen.height / 3 - size.height / 2)
        }
        origin.x = inside(origin.x, low: room.minX + edge, high: room.maxX - edge - size.width)
        origin.y = inside(origin.y, low: room.minY + edge, high: room.maxY - edge - size.height)
        return (CGRect(origin: origin, size: size), metrics)
    }

    /// `value` on a whole point, moved between `low` and `high`. The bounds are
    /// rounded inwards, `low` up and `high` down, so a screen edge on a half
    /// point never lets the card into the margin; rounding the result instead
    /// could move it half a point past either bound. When the room is narrower
    /// than a whole point, the low edge wins.
    static func inside(_ value: CGFloat, low: CGFloat, high: CGFloat) -> CGFloat {
        let low = low.rounded(.up)
        let high = max(high.rounded(.down), low)
        return min(max(value.rounded(), low), high)
    }

    /// The screen that shows the largest part of `window`, or nil when none shows
    /// any of it.
    static func screen(showingMost window: CGRect, of screens: [CGRect]) -> CGRect? {
        let shown = screens.map { screen -> (CGRect, CGFloat) in
            let part = screen.intersection(window)
            return (screen, part.isNull ? 0 : part.width * part.height)
        }
        guard let best = shown.max(by: { $0.1 < $1.1 }), best.1 > 0 else { return nil }
        return best.0
    }

    /// The screen under `point`, or the closest one when the point is outside
    /// every visible frame (over the menu bar or the Dock), or nil with no screens.
    static func screen(nearest point: CGPoint, of screens: [CGRect]) -> CGRect? {
        if let under = screens.first(where: { $0.contains(point) }) { return under }
        return screens.min { distance(point, $0) < distance(point, $1) }
    }

    /// How far `point` is from `rect`, zero inside it.
    private static func distance(_ point: CGPoint, _ rect: CGRect) -> CGFloat {
        let dx = max(rect.minX - point.x, 0, point.x - rect.maxX)
        let dy = max(rect.minY - point.y, 0, point.y - rect.maxY)
        return (dx * dx + dy * dy).squareRoot()
    }
}
