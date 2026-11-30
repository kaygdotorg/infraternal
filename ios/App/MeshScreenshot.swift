// Supplies the complete Mesh form to the iOS screenshot editor (#687).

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
}

/// Lets the user read the same font terms that ship inside the app bundle.
struct FontLicence: View {
    var body: some View {
        ScrollView {
            Text(licence)
                .font(.canvas(.footnote))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .textSelection(.enabled)
        }
        .navigationTitle("Font licence")
        .navigationBarTitleDisplayMode(.inline)
    }

    /// Read the unmodified copyright and licence from the release archive.
    private var licence: String {
        guard let url = Bundle.main.url(forResource: "MapleMono-NF-OFL", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            return "The font licence could not be read."
        }
        return text
    }
}

/// Owns the scene's screenshot delegate for the lifetime of the app view.
struct MeshScreenshot: UIViewRepresentable {
    /// Render the current screen to PDF at the scene's width.
    let snapshot: (CGFloat) -> Data?

    func makeUIView(context: Context) -> Anchor {
        let view = Anchor()
        view.snapshot = snapshot
        return view
    }

    func updateUIView(_ view: Anchor, context: Context) {
        view.snapshot = snapshot
    }

    /// The view gets a window only after SwiftUI attaches it to the live scene.
    final class Anchor: UIView, UIScreenshotServiceDelegate {
        var snapshot: ((CGFloat) -> Data?)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            window?.windowScene?.screenshotService?.delegate = self
        }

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
                            .foregroundStyle(.secondary)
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
                            .foregroundStyle(.secondary)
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
