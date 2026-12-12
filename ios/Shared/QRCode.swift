/// Draws a link as a QR code another device's camera can read (#580).

import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

/// A request that waits for approval: its link and the link's code. A device
/// has no match words (Q-U5DEV (b), contracts/join-link.md §10).
struct WaitingApproval {
    /// The server's approval page for this one request. It approves nothing
    /// without the owner's passkey.
    let link: URL
    /// The link as a QR code, drawn once: a screen redraws far more often than
    /// the link changes.
    let code: CGImage?

    /// Draws the code for `link`.
    init(link: URL) {
        self.link = link
        code = QRCode.image(for: link.absoluteString)
    }
}

/// The system's own QR code generator, sized for a screen.
enum QRCode {
    /// Pixels per module in the drawn image, so scaling it on screen stays sharp.
    static let moduleSize: CGFloat = 10
    /// The quiet margin a reader needs around the code, in modules.
    static let margin: CGFloat = 4

    /// A black on white image of `text` with its quiet margin, or nil when the
    /// text does not fit in a code. White is part of the image, so the code also
    /// reads on a dark screen.
    static func image(for text: String) -> CGImage? {
        let generator = CIFilter.qrCodeGenerator()
        generator.message = Data(text.utf8)
        generator.correctionLevel = "M"
        guard let code = generator.outputImage else { return nil }
        let drawn = code.transformed(by: CGAffineTransform(scaleX: moduleSize, y: moduleSize))
        let framed = drawn.extent.insetBy(dx: -margin * moduleSize, dy: -margin * moduleSize)
        let page = CIImage(color: .white).cropped(to: framed)
        return CIContext().createCGImage(drawn.composited(over: page), from: framed)
    }
}
