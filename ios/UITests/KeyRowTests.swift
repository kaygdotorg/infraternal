/// UI tests for the terminal key row's held ctrl key on the iPhone (#726), run on the
/// Simulator by `scripts/ios/ui-tests` on the Mac only. Not part of the Linux gate.
///
/// kayg, 2026-12-10, on a held ctrl key: "wtf is that ctrl selection pill?" It was the
/// word in the accent on a faint accent circle. A held key now sits on the app's selected
/// look, the capsule tabs' raised thumb, with its word in the text colour. These tests open
/// the Debug build's terminal sample (`-TerminalSample`), which has the real key row, and
/// check the held word's colour and contrast from screenshots in Ink and Paper.

import UIKit
import XCTest

/// A held ctrl key, armed and then locked, in a dark and a light theme.
final class KeyRowTests: XCTestCase {
    /// The app under test, launched fresh for each theme.
    private var app: XCUIApplication!

    /// Each test stops at its first failure.
    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    /// The theme ids checked, with each one's text and accent colours (the web's computed
    /// `--fg` and `--accent` for that theme, as 8-bit sRGB).
    private static let themes: [(id: String, fg: [Double], accent: [Double])] = [
        ("ink", [236, 236, 238], [149, 186, 255]),
        ("paper", [29, 29, 31], [40, 72, 192]),
    ]

    /// Armed and locked ctrl both draw the word in the text colour, at 4.5:1 or more on
    /// what is behind it.
    func testAHeldCtrlReadsInTheTextColour() {
        var failures: [String] = []
        for theme in Self.themes {
            app.terminate()
            app.launchArguments = ["-TerminalSample", "-AppearanceTheme", theme.id]
            app.launch()
            let terminal = app.descendants(matching: .any)["terminal-sample"]
            XCTAssertTrue(terminal.waitForExistence(timeout: 10), "the terminal sample never showed")
            terminal.tap()
            let control = app.buttons["Control"]
            XCTAssertTrue(control.waitForExistence(timeout: 5), "the key row never came up with the keyboard")
            for state in ["On for the next key", "Locked on"] {
                control.tap()
                XCTAssertEqual(control.value as? String ?? "", state)
                // sleep: the key's capsule and the press feedback settle after the tap; no
                // event says the frame is drawn.
                Thread.sleep(forTimeInterval: 0.4)
                let shot = XCUIScreen.main.screenshot()
                let attachment = XCTAttachment(screenshot: shot)
                attachment.name = "ctrl \(state) \(theme.id)"
                attachment.lifetime = .keepAlways
                add(attachment)
                // The word's box: the key less its outer 8 pt at the sides and 12 pt above
                // and below, inside the capsule.
                let word = control.frame.insetBy(dx: 8, dy: 12)
                guard let ink = Self.ink(in: shot.image, points: word) else {
                    failures.append("\(theme.id) \(state): no pixels read")
                    continue
                }
                let line = String(format: "KEY_CONTRAST %@ %@ %.2f ink %.0f,%.0f,%.0f", theme.id, state,
                                  ink.contrast, ink.colour[0], ink.colour[1], ink.colour[2])
                print(line)
                if ink.contrast < 4.5 { failures.append(line + " under 4.5") }
                if Self.distance(ink.colour, theme.fg) >= Self.distance(ink.colour, theme.accent) {
                    failures.append(line + " is nearer the accent than the text colour")
                }
                // The held capsule is a pill, wider than it is tall (kayg, 2026-12-11): the
                // capsule is the key less 1 pt at the sides and 4 pt above and below.
                let capsule = Self.capsule(in: control.frame)
                let ratio = capsule.width / capsule.height
                print(String(format: "KEY_PILL %@ %@ key %.1f x %.1f capsule %.1f x %.1f ratio %.2f", theme.id, state,
                             control.frame.width, control.frame.height, capsule.width, capsule.height, ratio))
                if ratio < Self.pillRatio {
                    failures.append(String(format: "%@ %@: the held capsule is %.1f x %.1f pt, not a pill %.2f times as wide as tall",
                                           theme.id, state, capsule.width, capsule.height, Self.pillRatio))
                }
                if state == "Locked on" {
                    failures += Self.lockDotFaults(in: shot.image, key: control.frame, accent: theme.accent)
                        .map { "\(theme.id) locked: \($0)" }
                }
            }
            control.tap()
            XCTAssertEqual(control.value as? String ?? "", "", "a third tap lets ctrl go")
        }
        XCTAssertTrue(failures.isEmpty, "a held ctrl key does not read in the text colour:\n" + failures.joined(separator: "\n"))
    }

    /// How much wider than tall the held capsule must be to read as a pill and not a
    /// rounded square. 54 x 40 pt is 1.35; the 46 x 40 pt capsule before it was 1.15.
    private static let pillRatio: CGFloat = 1.3

    /// The held capsule's frame in a modifier key's frame: the key less 1 pt at the sides
    /// and 4 pt above and below (`LatchedKeyCapsule`'s padding), centred in the key.
    private static func capsule(in key: CGRect) -> CGRect { key.insetBy(dx: 1, dy: 4) }

    /// Where a locked key's dot is wrong, if anywhere (#726). As on the web tray, the dot sits
    /// centred under the word and wholly inside the held capsule, clear of its bottom edge; it
    /// once sat at the key's bottom-right, on the capsule's edge.
    ///
    /// The dot is the only accent-coloured thing in the key, so its box is the box of the
    /// pixels near the accent, read from the key's frame plus a 4 pt margin (a dot on the edge
    /// still shows). The capsule is `capsule(in:)` of the key.
    private static func lockDotFaults(in image: UIImage, key: CGRect, accent: [Double]) -> [String] {
        guard let cg = image.cgImage else { return ["no screenshot pixels"] }
        let scale = CGFloat(cg.width) / image.size.width
        let area = key.insetBy(dx: -4, dy: -4)
        let box = CGRect(x: area.minX * scale, y: area.minY * scale, width: area.width * scale,
                         height: area.height * scale).integral
            .intersection(CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        guard let cropped = cg.cropping(to: box) else { return ["no screenshot pixels"] }
        let width = cropped.width, height = cropped.height
        var bytes = [UInt8](repeating: 0, count: width * height * 4)
        guard let context = CGContext(data: &bytes, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: width * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                      bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return ["no screenshot pixels"] }
        context.draw(cropped, in: CGRect(x: 0, y: 0, width: width, height: height))
        var dot: CGRect?
        for y in 0..<height {
            for x in 0..<width {
                let i = (y * width + x) * 4
                let colour = [Double(bytes[i]), Double(bytes[i + 1]), Double(bytes[i + 2])]
                guard distance(colour, accent) < 48 else { continue }
                let pixel = CGRect(x: x, y: y, width: 1, height: 1)
                dot = dot.map { $0.union(pixel) } ?? pixel
            }
        }
        guard let found = dot else { return ["no accent dot in the key"] }
        // Back to points, in screen coordinates.
        let points = CGRect(x: (box.minX + found.minX) / scale, y: (box.minY + found.minY) / scale,
                            width: found.width / scale, height: found.height / scale)
        let capsule = Self.capsule(in: key)
        var faults: [String] = []
        let off = points.midX - key.midX
        if abs(off) > 1 { faults.append(String(format: "the dot is %.1f pt off the key's centre", off)) }
        if points.maxY > capsule.maxY - 1 {
            faults.append(String(format: "the dot's bottom %.1f pt is not clear of the capsule's %.1f pt", points.maxY, capsule.maxY))
        }
        if points.minX < capsule.minX || points.maxX > capsule.maxX { faults.append("the dot crosses the capsule's side") }
        print(String(format: "LOCK_DOT centre %.1f of key %.1f bottom %.1f capsule bottom %.1f size %.1f",
                     points.midX, key.midX, points.maxY, capsule.maxY, points.width))
        return faults
    }

    /// The word in a crop and its contrast: the most common colour is the fill, and the
    /// pixel of the greatest contrast with it is the word's ink.
    private static func ink(in image: UIImage, points rect: CGRect) -> (colour: [Double], contrast: Double)? {
        guard let cg = image.cgImage else { return nil }
        let scale = CGFloat(cg.width) / image.size.width
        let box = CGRect(x: rect.minX * scale, y: rect.minY * scale, width: rect.width * scale,
                         height: rect.height * scale).integral
            .intersection(CGRect(x: 0, y: 0, width: cg.width, height: cg.height))
        guard let cropped = cg.cropping(to: box) else { return nil }
        let width = cropped.width, height = cropped.height
        var bytes = [UInt8](repeating: 0, count: width * height * 4)
        guard let context = CGContext(data: &bytes, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: width * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                      bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { return nil }
        context.draw(cropped, in: CGRect(x: 0, y: 0, width: width, height: height))
        func key(_ i: Int) -> Int { Int(bytes[i] >> 3) << 10 | Int(bytes[i + 1] >> 3) << 5 | Int(bytes[i + 2] >> 3) }
        var counts: [Int: Int] = [:]
        for i in stride(from: 0, to: bytes.count, by: 4) { counts[key(i), default: 0] += 1 }
        guard let mode = counts.max(by: { $0.value < $1.value })?.key else { return nil }
        var sum = (0.0, 0.0, 0.0), n = 0.0
        for i in stride(from: 0, to: bytes.count, by: 4) where key(i) == mode {
            sum = (sum.0 + Double(bytes[i]), sum.1 + Double(bytes[i + 1]), sum.2 + Double(bytes[i + 2]))
            n += 1
        }
        let fill = luminance(sum.0 / n, sum.1 / n, sum.2 / n)
        var best = (colour: [Double](), contrast: 1.0)
        for i in stride(from: 0, to: bytes.count, by: 4) {
            let colour = [Double(bytes[i]), Double(bytes[i + 1]), Double(bytes[i + 2])]
            let l = luminance(colour[0], colour[1], colour[2])
            let ratio = (max(l, fill) + 0.05) / (min(l, fill) + 0.05)
            if ratio > best.contrast { best = (colour, ratio) }
        }
        return best.colour.isEmpty ? nil : best
    }

    /// Straight-line distance between two 8-bit sRGB colours.
    private static func distance(_ a: [Double], _ b: [Double]) -> Double {
        zip(a, b).map { ($0 - $1) * ($0 - $1) }.reduce(0, +).squareRoot()
    }

    /// WCAG relative luminance of an eight-bit sRGB colour.
    private static func luminance(_ r: Double, _ g: Double, _ b: Double) -> Double {
        func linear(_ c: Double) -> Double {
            let v = c / 255
            return v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }
}
