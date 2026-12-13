/// Tests that the Mac app, and the auto-type card above all, draws its text in the
/// fonts set in the app's settings (`Shared/LookFonts.swift`, ios/Shared/AppFonts.swift,
/// #888), not in a fixed system font.

import CoreText
import Foundation

/// Runs every look-font test; called from `main.swift`.
func lookFontTests() {
    checks.test("the Mac's look fonts are the web's defaults until it reads the account's look") {
        let fonts = LookFonts.current(arguments: [])
        checks.equal(fonts, AppFonts.standard)
        checks.equal(fonts.interface.id, "maple-mono-nf")
        checks.equal(fonts.headings.id, "victor-mono")
        checks.equal(fonts.numbers.id, "departure-mono")
    }

    checks.test("each Mac type role draws its face from the look's fonts") {
        let standard = LookFonts.current(arguments: [])
        // Maple's body weight (500) lands on its Regular face, as a browser picks it;
        // page titles draw at 600 in the headings font, which lands on Victor Mono Bold.
        checks.equal(TypeRole.body.face(in: standard).postScript, "MapleMono-NF-Regular")
        checks.equal(TypeRole.title.face(in: standard).postScript, "VictorMono-Bold")

        let chosen = LookFonts.current(arguments: [
            "-AppearanceInterface", "jetbrains-mono", "-AppearanceHeadings", "geist-mono",
        ])
        let body = TypeRole.body.face(in: chosen)
        checks.equal(body.postScript, "IFR-jetbrains-mono-Var")
        checks.equal(body.axis, chosen.interface.weights.body)
        checks.equal(TypeRole.label.face(in: chosen).axis, chosen.interface.weights.secondary)
        checks.equal(TypeRole.button.face(in: chosen).axis, chosen.interface.weights.label)
        let title = TypeRole.title.face(in: chosen)
        checks.equal(title.postScript, "IFR-geist-mono-Var")
        checks.equal(title.axis, 600)
        for role in TypeRole.allCases {
            checks.expect(role.face(in: chosen) != role.face(in: standard), "\(role) follows the chosen fonts")
        }
    }

    checks.test("the auto-type card and the app window draw in the look's fonts") {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        func read(_ path: String) throws -> String {
            try String(contentsOf: app.appendingPathComponent(path), encoding: .utf8)
        }
        let card = try read("App/AutoTypeCard.swift")
        checks.expect(card.contains("fonts = LookFonts.current()"), "the card reads the look's fonts as it opens")
        checks.expect(card.contains(".environment(\\.appFonts, fonts)"), "and hands them to every word on it")
        let root = try read("App/InfraternalMacApp.swift")
        checks.expect(root.contains(".environment(\\.appFonts, LookFonts.current())"), "the app window does too")
        // No text role is a fixed system font any more: the roles resolve through AppFonts.
        let theme = try read("Shared/Theme.swift")
        checks.expect(!theme.contains("Font.system("), "no type role is a fixed system font")
        for folder in ["App", "Shared"] {
            for file in try FileManager.default.contentsOfDirectory(atPath: app.appendingPathComponent(folder).path)
            where file.hasSuffix(".swift") {
                let text = try read("\(folder)/\(file)")
                checks.expect(!text.contains("design: .monospaced"), "\(file) draws no fixed monospaced font")
            }
        }
    }

    checks.test("every face the settings offer is a bundled file under its own name") {
        try registerBundledFonts()
        for family in webFonts {
            for face in family.faces {
                let font = CTFontCreateWithName(face.postScript as CFString, 13, nil)
                checks.equal(CTFontCopyPostScriptName(font) as String, face.postScript)
            }
        }
    }

    checks.test("the auto-type card's rows grow with the lines of the fonts in effect") {
        try registerBundledFonts()
        let standard = AppFonts.standard
        func line(_ type: TypeRole, _ fonts: AppFonts) -> CGFloat { type.lineHeight(in: fonts) }
        // Maple Mono NF is drawn, not a stand-in: the label line is Maple's own.
        let maple = CTFontCreateWithName("MapleMono-NF-Regular" as CFString, 13, nil)
        checks.equal(line(.label, standard),
                     CTFontGetAscent(maple) + CTFontGetDescent(maple) + CTFontGetLeading(maple))
        for family in webFonts {
            let fonts = AppFonts(interface: family.id, headings: family.id, numbers: "")
            let rows = AutoTypeCardRows.heights(fonts)
            // Within a thousandth: the sums add the same terms in another order.
            func close(_ a: CGFloat, _ b: CGFloat) -> Bool { abs(a - b) < 0.001 }
            checks.expect(close(rows.heading, 16 + line(.group, fonts)), "\(family.id) heading \(rows.heading)")
            checks.expect(close(rows.entry, 18 + line(.button, fonts) + line(.label, fonts)),
                          "\(family.id) entry \(rows.entry)")
            checks.expect(close(rows.field, max(44, 14 + line(.label, fonts) + line(.body, fonts))),
                          "\(family.id) field \(rows.field)")
        }
        // Maple's 13-point line is 17.16 points, taller than the system font's
        // 15.31, so its entry rows come to 52.3 points where the system's were 50.
        let rows = AutoTypeCardRows.heights(standard)
        checks.expect(rows.entry > 52 && rows.entry < 53, "an entry row in Maple is \(rows.entry)")
    }

    checks.test("a face is made once per drawn size and reused after that") {
        try registerBundledFonts()
        let face = TypeRole.body.face(in: .standard)
        let first = face.coreTextFont(size: 14), again = face.coreTextFont(size: 14)
        checks.expect(first === again, "the second call hands back the same font")
        checks.expect(face.coreTextFont(size: 13) !== first, "another size is another font")
        checks.equal(CTFontGetSize(first), 14 * face.sizeAdjust)
        // A variable face with a weight set is kept too, though it reports its
        // named instance (GeistMono-Medium) rather than the face's own name.
        let geist = AppFonts(interface: "geist-mono", headings: "", numbers: "").face(for: .interface(.label))
        checks.expect(geist.axis != nil, "Geist Mono is a variable face")
        checks.expect(geist.coreTextFont(size: 13) === geist.coreTextFont(size: 13), "a weighted variable face is reused")
        // A face that is not registered draws the system's monospaced font, made
        // once per size, so its text keeps its columns.
        let missing = AppFontFace(postScript: "IFR-not-bundled", axis: nil, sizeAdjust: 1)
        let stand = missing.coreTextFont(size: 14)
        checks.expect(stand === missing.coreTextFont(size: 14), "the stand-in is made once per size")
        checks.expect(CTFontGetSymbolicTraits(stand).contains(.traitMonoSpace), "the stand-in is monospaced")
        checks.expect(CTFontCopyPostScriptName(stand) as String != "IFR-not-bundled", "and is not the face")
        // It is kept apart from the faces: a face registered later is drawn at once.
        checks.expect(missing.coreTextFont(size: 15) !== stand, "another size is another stand-in")
    }

    checks.test("threads asking for one face at once all get the same font") {
        try registerBundledFonts()
        // A size no other test draws, so the face is made here, by many threads.
        let face = TypeRole.body.face(in: .standard)
        let lock = NSLock()
        var fonts: [CTFont] = []
        DispatchQueue.concurrentPerform(iterations: 32) { _ in
            let font = face.coreTextFont(size: 31)
            lock.lock()
            fonts.append(font)
            lock.unlock()
        }
        checks.equal(fonts.count, 32)
        checks.expect(fonts.allSatisfy { $0 === fonts[0] }, "every thread got the font in the table")
    }

    checks.test("the app loads the look's fonts at launch, off the main thread") {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let delegate = try String(contentsOf: app.appendingPathComponent("App/MacAppDelegate.swift"), encoding: .utf8)
        let launch = delegate.components(separatedBy: "func applicationDidFinishLaunching").dropFirst().first ?? ""
        let beforeDebug = launch.components(separatedBy: "#if DEBUG").first ?? ""
        checks.expect(beforeDebug.contains("LookFonts.warm()"), "release and Debug builds both warm the fonts")
        let look = try String(contentsOf: app.appendingPathComponent("Shared/LookFonts.swift"), encoding: .utf8)
        checks.expect(look.contains("DispatchQueue.global(qos: .utility).async"), "on a utility queue")
    }

    checks.test("every SwiftUI root the Mac hosts in a panel draws in the look's fonts") {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        var hosts = 0
        for folder in ["App", "Shared", "Core"] {
            for file in try FileManager.default.contentsOfDirectory(atPath: app.appendingPathComponent(folder).path)
            where file.hasSuffix(".swift") {
                let text = try String(contentsOf: app.appendingPathComponent("\(folder)/\(file)"), encoding: .utf8)
                let parts = text.components(separatedBy: "NSHostingController(rootView:")
                // The function each host is made in, up to the host: its root
                // view is built there and must carry the fonts.
                for index in 1 ..< parts.count {
                    hosts += 1
                    let before = parts[index - 1].components(separatedBy: "func ").last ?? ""
                    checks.expect(before.contains(".environment(\\.appFonts, LookFonts.current())"),
                                  "\(file): host \(index) sets the look's fonts on its root")
                }
            }
        }
        checks.expect(hosts >= 2, "found the card's and the status line's hosts (\(hosts))")
    }

    checks.test("both Mac bundles carry and register the settings fonts") {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        for script in ["scripts/macos-app-bundle", "scripts/macos-autotype-mock"] {
            let text = try String(contentsOf: repo.appendingPathComponent(script), encoding: .utf8)
            checks.expect(text.contains("/scripts/macos-app-fonts\""), "\(script) copies the faces")
            checks.expect(text.contains("<key>ATSApplicationFontsPath</key><string>Fonts</string>"),
                          "\(script) registers them")
            checks.expect(text.contains("ios/Shared/AppFonts.swift"), "\(script) builds the shared fonts")
        }
    }
}

/// Registers every face the Mac bundles (scripts/macos-app-fonts copies the same
/// files) for this test process, once, as the bundle's ATSApplicationFontsPath does
/// for the app.
func registerBundledFonts() throws {
    guard !registeredBundledFonts else { return }
    registeredBundledFonts = true
    let fonts = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("ios/App/Fonts")
    for folder in [fonts, fonts.appendingPathComponent("Web")] {
        for name in try FileManager.default.contentsOfDirectory(atPath: folder.path) where name.hasSuffix(".ttf") {
            var error: Unmanaged<CFError>?
            if !CTFontManagerRegisterFontsForURL(folder.appendingPathComponent(name) as CFURL, .process, &error) {
                throw error!.takeRetainedValue()
            }
        }
    }
}

/// Whether `registerBundledFonts` has run in this process.
nonisolated(unsafe) private var registeredBundledFonts = false
