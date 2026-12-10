/// Supplies the complete Mesh form to the iOS screenshot editor (#687).

import SwiftUI
import UIKit

extension Font {
    /// Match the canvas face while scaling with the device's text size.
    static func canvas(_ style: Font.TextStyle = .body, semibold: Bool = false) -> Font {
        let size: CGFloat
        switch style {
        case .footnote: size = 13
        case .title3: size = 20
        default: size = 17
        }
        return .custom(semibold ? "MapleMono-NF-SemiBold" : "MapleMono-NF-Regular",
                       size: size, relativeTo: style)
    }

    /// The wordmark's face: the web sidebar's `--sh-type-brand`, italic 600 at the
    /// phone's 17 pt body size, scaling with the person's text size.
    static let brand = Font.custom("MapleMono-SemiBoldItalic", size: 17, relativeTo: .body)
}

extension View {
    /// Give the visible title canvas type and retain the title for navigation history.
    func canvasTitle(_ title: String) -> some View {
        navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Text(title)
                        .font(.canvas(semibold: true))
                        .lineLimit(1)
                        .accessibilityAddTraits(.isHeader)
                }
            }
    }
}

/// Lets the user read the same font terms that ship inside the app bundle.
struct FontLicence: View {
    /// Shows the bundled notices at the user’s chosen text size.
    var body: some View {
        // One text block per licence, laid out lazily: the web fonts add about 25 licences,
        // and a single Text of all of them would lay out every line before the first shows.
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 24) {
                ForEach(Array(Self.licences.enumerated()), id: \.offset) { _, text in
                    Text(text)
                        .font(.canvas(.footnote))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
            }
            .padding()
        }
        // A pushed page keeps its parent's background (#726).
        .background(AppBackground())
        .canvasTitle("Font licence")
    }

    /// Read the original font licences and the included glyph notices: the app's own
    /// fonts, then each web interface font bundled in `Web` (scripts/ios/gen-fonts). Read
    /// once: the bundle never changes while the app runs.
    private static let licences: [String] = {
        let own = ["MapleMono-NF-OFL", "MapleMono-NF-Glyphs", "VictorMono-OFL"].map { name in
            guard let url = Bundle.main.url(forResource: name, withExtension: "txt"),
                  let text = try? String(contentsOf: url, encoding: .utf8) else {
                return "The font licence could not be read."
            }
            return text
        }
        let web = webFonts.compactMap { font -> String? in
            guard let url = Bundle.main.url(forResource: "\(font.id)-LICENSE", withExtension: "txt", subdirectory: "Web"),
                  let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
            return "\(font.label)\n\n\(text)"
        }
        return own + web
    }()
}

/// Owns the scene's screenshot delegate for the lifetime of the app view.
struct MeshScreenshot: UIViewRepresentable {
    /// Render the current screen to PDF at the scene's width.
    let snapshot: (CGFloat) -> Data?

    /// Create the window-scene attachment and give it the current renderer.
    func makeUIView(context: Context) -> Anchor {
        let view = Anchor()
        view.snapshot = snapshot
        return view
    }

    /// Refresh the renderer after the tab, report or text settings change.
    func updateUIView(_ view: Anchor, context: Context) {
        view.snapshot = snapshot
    }

    /// The view gets a window only after SwiftUI attaches it to the live scene.
    final class Anchor: UIView, UIScreenshotServiceDelegate {
        /// Draw the latest Mesh form at the current window width.
        var snapshot: ((CGFloat) -> Data?)?

        /// Register with the scene that actually contains the app view.
        override func didMoveToWindow() {
            super.didMoveToWindow()
            window?.windowScene?.screenshotService?.delegate = self
        }

        /// Supply the single document and let the editor show it from the top.
        func screenshotService(
            _ screenshotService: UIScreenshotService,
            generatePDFRepresentationWithCompletion complete: @escaping (Data?, Int, CGRect) -> Void
        ) {
            let data = window.flatMap { snapshot?($0.bounds.width) }
            complete(data, 0, .zero)
        }
    }
}

/// Expand the live form's sections into one page, including rows outside the viewport.
enum FullMeshPage {
    /// Render all form sections at full height in one vector page.
    @MainActor
    static func render<Sections: View>(
        width: CGFloat,
        colorScheme: ColorScheme,
        dynamicTypeSize: DynamicTypeSize,
        @ViewBuilder sections: () -> Sections
    ) -> Data? {
        guard width.isFinite, width > 0 else { return nil }
        let page = VStack(alignment: .leading, spacing: 18) {
            Text("Mesh").font(.canvas(.title3, semibold: true))
                .frame(maxWidth: .infinity)
            ForEach(sections: sections()) { section in
                VStack(alignment: .leading, spacing: 6) {
                    if !section.header.isEmpty {
                        VStack(alignment: .leading) { section.header }
                            .font(.canvas(.footnote))
                            .secondaryText()
                            .padding(.horizontal, 12)
                    }
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(section.content) { row in
                            row
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                            if row.id != section.content.last?.id { Divider() }
                        }
                    }
                    .background(Color(uiColor: .secondarySystemGroupedBackground),
                                in: RoundedRectangle(cornerRadius: 16))
                    if !section.footer.isEmpty {
                        VStack(alignment: .leading) { section.footer }
                            .font(.canvas(.footnote))
                            .secondaryText()
                            .padding(.horizontal, 12)
                    }
                }
            }
        }
        .padding(16)
        .frame(width: width)
        .background(Color(uiColor: .systemGroupedBackground))
        .font(.canvas())
        .buttonStyle(.borderless)
        .environment(\.colorScheme, colorScheme)
        .environment(\.dynamicTypeSize, dynamicTypeSize)

        let renderer = ImageRenderer(content: page)
        var data: Data?
        renderer.render { size, draw in
            guard size.height.isFinite, size.height > 0 else { return }
            let bounds = CGRect(origin: .zero, size: size)
            data = UIGraphicsPDFRenderer(bounds: bounds).pdfData { pdf in
                pdf.beginPage()
                let context = pdf.cgContext
                context.translateBy(x: 0, y: size.height)
                context.scaleBy(x: 1, y: -1)
                draw(context)
            }
        }
        return data
    }
}
