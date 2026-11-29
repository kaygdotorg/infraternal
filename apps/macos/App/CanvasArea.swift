/// The Console's canvas (D238, #580).
///
/// The native Metal canvas replaces this view. Its host (J1433's foundation) takes
/// the same place with the same inputs: the signed-in server, filling the detail
/// area. Until then the Console is opened in the browser. A web canvas inside the
/// app is not used. Check the sidebar after the replacement: on macOS 26 its rows
/// disappeared next to a detail view that did not scroll.

import SwiftUI

/// The area the canvas fills, over the product's dotted background.
struct CanvasArea: View {
    /// The server whose terminals and app windows belong here.
    let server: String
    /// Opens the server's web app.
    let openInBrowser: () -> Void

    /// The title, one sentence and the browser button, over the dots.
    var body: some View {
        // The detail area is a scroll view like This Mac's. With a plain stack here,
        // macOS 26 drew the sidebar without its rows (found on the test Mac).
        ScrollView {
            VStack(spacing: 12) {
                Image(systemName: "terminal")
                    .font(.system(size: 28, weight: .light))
                    .foregroundStyle(Ink.secondary)
                    .accessibilityHidden(true)
                Text("Console")
                    .font(TypeRole.title)
                    .foregroundStyle(Ink.text)
                Text(server.isEmpty
                    ? "Open your server's address in your browser to use terminals and app windows."
                    : "Your terminals and app windows on \(server.hostName) open in your browser.")
                    .font(TypeRole.body)
                    .foregroundStyle(Ink.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 380)
                    .fixedSize(horizontal: false, vertical: true)
                // The app doesn't know the server of a system install, so it offers
                // no button that could only do nothing.
                if !server.isEmpty {
                    Button("Open in browser", action: openInBrowser)
                        .buttonStyle(PrimaryButtonStyle())
                        .padding(.top, 8)
                        .accessibilityIdentifier("open-in-browser")
                }
            }
            .padding(32)
            .frame(maxWidth: .infinity)
            .containerRelativeFrame(.vertical)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background { DottedBackground() }
    }
}

/// A still dot grid. It draws once per size change and costs nothing while idle.
private struct DottedBackground: View {
    /// The background colour with a dot every 24 points.
    var body: some View {
        Canvas { context, size in
            context.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Ink.background))
            let spacing: CGFloat = 24
            var dots = Path()
            for x in stride(from: spacing / 2, to: size.width, by: spacing) {
                for y in stride(from: spacing / 2, to: size.height, by: spacing) {
                    dots.addEllipse(in: CGRect(x: x - 1, y: y - 1, width: 2, height: 2))
                }
            }
            context.fill(dots, with: .color(Ink.secondary.opacity(0.25)))
        }
        .accessibilityHidden(true)
    }
}
