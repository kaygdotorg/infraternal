/// One Metal terminal, drawn only after input, output, scroll, or resize.

import CoreText
import MetalKit
import QuartzCore
import SwiftUI
import infraternal_client_ffiFFI

/// Owns one terminal engine and preserves its visible state across a reconnect.
@MainActor
final class NativeTerminalScreen {
    /// Point at the visible view only while it is mounted.
    var present: (() -> Void)?
    /// Engine handle held exclusively by the main thread.
    private var terminal: UnsafeMutableRawPointer?
    /// Current fitted grid in cells.
    private(set) var cols: UInt16 = 80
    private(set) var rows: UInt16 = 24
    /// One code point per visible cell, reused on every draw.
    private var cells = [UInt32](repeating: 0, count: 80 * 24)

    /// Begin with the default terminal state before the first fit.
    init() { reset() }

    deinit { if let terminal { ghostty_terminal_free(terminal) } }

    /// Replace the screen only when changing shells or signing out.
    func reset() {
        if let terminal { ghostty_terminal_free(terminal) }
        terminal = nil
        guard ghostty_terminal_new(nil, &terminal, cols, rows) == 0, let terminal else { return }
        // Bound retained scrollback per viewer, as on the host.
        var historyBytes = 4 * 1024 * 1024
        _ = ghostty_terminal_set(terminal, 28, &historyBytes)
        write(Data([0x1b, 0x63]))
    }

    /// Feed VT bytes without decoding them as Swift text.
    func write(_ data: Data) {
        guard let terminal, !data.isEmpty else { return }
        data.withUnsafeBytes { bytes in
            if let base = bytes.bindMemory(to: UInt8.self).baseAddress {
                ghostty_terminal_vt_write(terminal, base, bytes.count)
            }
        }
    }

    /// Fit the engine and its backing storage to the visible viewport.
    func fit(cols: UInt16, rows: UInt16, cell: SIMD2<UInt32>) {
        guard self.cols != cols || self.rows != rows, let terminal else { return }
        guard ghostty_terminal_resize(terminal, cols, rows, cell.x, cell.y) == 0 else { return }
        self.cols = cols
        self.rows = rows
        cells = Array(repeating: 0, count: Int(cols) * Int(rows))
    }

    /// Read visible cells and an optional cursor as a single engine call.
    func viewport(_ read: ([UInt32], Int) -> Void) {
        guard let terminal else { return }
        var cursor = cells.count
        let ok = cells.withUnsafeMutableBufferPointer { buffer in
            infraternal_terminal_viewport(terminal, buffer.baseAddress, buffer.count, &cursor)
        }
        if ok { read(cells, cursor) }
    }

    /// Move through scrollback by rows. Zero returns to the active screen.
    func scroll(_ lines: Int) {
        guard let terminal else { return }
        infraternal_terminal_scroll(terminal, lines)
        present?()
    }
}

/// A small fixed-size atlas with on-demand glyphs and platform font fallback.
@MainActor
private final class TerminalAtlas {
    /// Metal samples the glyph coverage from this grayscale texture.
    let texture: MTLTexture
    /// Fit cells to the real font height and round to physical pixels.
    let cell: SIMD2<UInt32>
    /// Retain the font and baseline for lazily populated glyph slots.
    private let font: CTFont
    private let baseline: CGFloat
    /// Cache up to 1,024 scalars. Slots stay immutable after their first upload.
    private var indices: [UInt32: Int] = [:]
    private static let columns = 32

    /// Build an empty atlas at the view's backing scale.
    init?(device: MTLDevice, scale: CGFloat) {
        font = CTFontCreateWithName("Menlo" as CFString, 14 * scale, nil)
        let line = CTLineCreateWithAttributedString(NSAttributedString(
            string: "M", attributes: [NSAttributedString.Key(kCTFontAttributeName as String): font]
        ))
        cell = SIMD2(
            UInt32(ceil(CTLineGetTypographicBounds(line, nil, nil, nil))),
            UInt32(ceil(CTFontGetAscent(font) + CTFontGetDescent(font)))
        )
        baseline = ceil(CTFontGetDescent(font))
        let spec = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .r8Unorm, width: Int(cell.x) * Self.columns,
            height: Int(cell.y) * Self.columns, mipmapped: false
        )
        spec.usage = .shaderRead
        spec.storageMode = .shared
        guard let texture = device.makeTexture(descriptor: spec) else { return nil }
        self.texture = texture
    }

    /// Return the atlas slot, rasterizing an uncached scalar once.
    func index(for code: UInt32) -> Int? {
        if let found = indices[code] { return found }
        guard let scalar = Unicode.Scalar(code), indices.count < Self.columns * Self.columns else { return indices[63] }
        let slot = indices.count
        let width = Int(cell.x), height = Int(cell.y)
        guard let bitmap = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
            bytesPerRow: width, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue),
            let pixels = bitmap.data else { return nil }
        bitmap.clear(CGRect(x: 0, y: 0, width: width, height: height))
        bitmap.setFillColor(gray: 1, alpha: 1)
        let line = CTLineCreateWithAttributedString(NSAttributedString(
            string: String(scalar), attributes: [
                NSAttributedString.Key(kCTFontAttributeName as String): font,
                NSAttributedString.Key(kCTForegroundColorFromContextAttributeName as String): true
            ]
        ))
        bitmap.textPosition = CGPoint(x: 0, y: baseline)
        CTLineDraw(line, bitmap)
        texture.replace(region: MTLRegionMake2D(slot % Self.columns * width, slot / Self.columns * height, width, height),
                        mipmapLevel: 0, withBytes: pixels, bytesPerRow: width)
        indices[code] = slot
        return slot
    }
}

/// Submits one input-triggered draw with a three-drawable layer.
@MainActor
final class TerminalMetalRenderer: NSObject, MTKViewDelegate {
    /// Per-cell quad in pixels and its atlas slot, packed as the shader expects.
    private struct Glyph {
        let position: SIMD2<Float>
        let index: UInt32
        let cursor: UInt32
    }

    /// Cached render state for the life of the view.
    private let device: MTLDevice
    private let queue: MTLCommandQueue
    private let pipeline: MTLRenderPipelineState
    private let glyphs: MTLBuffer
    private let screen: NativeTerminalScreen
    private let resize: (UInt16, UInt16, UInt16, UInt16) -> Void
    private var atlas: TerminalAtlas?
    private var scale: CGFloat = 0
    private var drawing = false
    private var dirty = true
    private var geometry: SIMD2<UInt16> = .zero

    /// Compile the small glyph pipeline once and reserve one reusable instance buffer.
    init?(screen: NativeTerminalScreen, resize: @escaping (UInt16, UInt16, UInt16, UInt16) -> Void) {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue(),
              let library = try? device.makeLibrary(source: Self.shader, options: nil),
              let glyphs = device.makeBuffer(length: MemoryLayout<Glyph>.stride * 240 * 160, options: .storageModeShared) else { return nil }
        let pipeline = MTLRenderPipelineDescriptor()
        pipeline.vertexFunction = library.makeFunction(name: "terminal_vertex")
        pipeline.fragmentFunction = library.makeFunction(name: "terminal_fragment")
        let color = pipeline.colorAttachments[0]!
        color.pixelFormat = .bgra8Unorm
        color.isBlendingEnabled = true
        color.sourceRGBBlendFactor = .sourceAlpha
        color.destinationRGBBlendFactor = .oneMinusSourceAlpha
        guard let state = try? device.makeRenderPipelineState(descriptor: pipeline) else { return nil }
        self.device = device
        self.queue = queue
        self.pipeline = state
        self.glyphs = glyphs
        self.screen = screen
        self.resize = resize
    }

    /// Set up a paused Metal view with no periodic drawing.
    func install(_ view: TerminalInputView) {
        view.device = device
        view.delegate = self
        view.isPaused = true
        view.enableSetNeedsDisplay = false
        view.clearColor = MTLClearColorMake(0.075, 0.09, 0.115, 1)
        (view.layer as? CAMetalLayer)?.maximumDrawableCount = 3
        screen.present = { [weak self, weak view] in
            guard let self, let view else { return }
            self.dirty = true
            view.draw()
        }
    }

    /// A backing size change fits the screen and requests one draw.
    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
        dirty = true
        view.draw()
    }

    /// Coalesce updates arriving while the GPU owns our instance buffer.
    func draw(in view: MTKView) {
        guard dirty, !drawing, view.window != nil, view.bounds.width > 0, view.bounds.height > 0,
              view.drawableSize.width > 0, view.drawableSize.height > 0 else { return }
        let nextScale = view.drawableSize.width / view.bounds.width
        if atlas == nil || abs(nextScale - scale) > 0.05 {
            atlas = TerminalAtlas(device: device, scale: nextScale)
            scale = nextScale
            geometry = .zero
        }
        guard let atlas else { return }
        let width = min(Int(view.drawableSize.width), Int(UInt16.max))
        let height = min(Int(view.drawableSize.height), Int(UInt16.max))
        let fit = SIMD2(UInt16(width), UInt16(height))
        let cols = UInt16(max(1, min(240, width / Int(atlas.cell.x))))
        let rows = UInt16(max(1, min(160, height / Int(atlas.cell.y))))
        if geometry != fit {
            geometry = fit
            screen.fit(cols: cols, rows: rows, cell: atlas.cell)
            resize(cols, rows, fit.x, fit.y)
        }
        guard let pass = view.currentRenderPassDescriptor, let drawable = view.currentDrawable,
              let command = queue.makeCommandBuffer(), let encoder = command.makeRenderCommandEncoder(descriptor: pass) else { return }
        let instances = glyphs.contents().bindMemory(to: Glyph.self, capacity: Int(cols) * Int(rows))
        var count = 0
        screen.viewport { cells, cursor in
            for (position, code) in cells.enumerated() {
                if (code == 0 || code == 32) && position != cursor { continue }
                let index = (code == 0 || code == 32 ? nil : atlas.index(for: code)).map(UInt32.init) ?? UInt32.max
                guard position == cursor || index != UInt32.max else { continue }
                instances[count] = Glyph(
                    position: SIMD2(Float(position % Int(cols)) * Float(atlas.cell.x), Float(position / Int(cols)) * Float(atlas.cell.y)),
                    index: index, cursor: position == cursor ? 1 : 0
                )
                count += 1
            }
        }
        if count > 0 {
            var metrics = SIMD4(Float(atlas.cell.x), Float(atlas.cell.y), Float(width), Float(height))
            encoder.setRenderPipelineState(pipeline)
            encoder.setVertexBuffer(glyphs, offset: 0, index: 0)
            encoder.setVertexBytes(&metrics, length: MemoryLayout.size(ofValue: metrics), index: 1)
            encoder.setFragmentTexture(atlas.texture, index: 0)
            encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 6, instanceCount: count)
        }
        encoder.endEncoding()
        dirty = false
        drawing = true
        command.addCompletedHandler { [weak self, weak view] _ in
            Task { @MainActor in
                guard let self else { return }
                self.drawing = false
                if self.dirty { view?.draw() }
            }
        }
        command.present(drawable)
        command.commit()
    }

    /// Maps each fitted glyph to a clipped quad. The underline marks the active cursor.
    private static let shader = """
        #include <metal_stdlib>
        using namespace metal;
        struct Glyph { float2 position; uint index; uint cursor; };
        struct Vertex { float4 position [[position]]; float2 uv; float2 cell; uint cursor [[flat]]; uint index [[flat]]; };
        constant float2 corners[] = {{0,0},{1,0},{0,1},{0,1},{1,0},{1,1}};
        vertex Vertex terminal_vertex(uint v [[vertex_id]], uint i [[instance_id]],
                                      const device Glyph *glyphs [[buffer(0)]],
                                      constant float4 &metrics [[buffer(1)]]) {
            Glyph g = glyphs[i];
            float2 pixel = g.position + corners[v] * metrics.xy;
            float2 p = pixel / metrics.zw * 2 - 1;
            float2 uv = (float2(g.index % 32, g.index / 32) + corners[v]) / 32;
            return {float4(p.x, -p.y, 0, 1), uv, corners[v], g.cursor, g.index};
        }
        fragment half4 terminal_fragment(Vertex in [[stage_in]], texture2d<half> atlas [[texture(0)]]) {
            constexpr sampler sampleAtlas(address::clamp_to_edge, filter::nearest);
            half coverage = in.index == 0xffffffff ? 0 : atlas.sample(sampleAtlas, in.uv).r;
            if (in.cursor && in.cell.y > .91) coverage = 1;
            return half4(.82h, .88h, .92h, coverage);
        }
        """
}

/// The platform-specific keyboard responder shares the terminal and its renderer.
#if os(macOS)
final class TerminalInputView: MTKView {
    /// User input and scroll are forwarded without terminal state in AppKit.
    var input: ((Data) -> Void)?
    var scroll: ((Int) -> Void)?
    override var acceptsFirstResponder: Bool { true }

    /// Clicking puts keyboard focus on the same terminal the pointer touched.
    override func mouseDown(with event: NSEvent) { window?.makeFirstResponder(self) }

    /// Map editing and movement keys; use the system interpreter for text.
    override func keyDown(with event: NSEvent) {
        let special: [UInt16: String] = [36: "\r", 48: "\t", 51: "\u{7f}", 53: "\u{1b}",
                                         123: "\u{1b}[D", 124: "\u{1b}[C", 125: "\u{1b}[B", 126: "\u{1b}[A"]
        if event.modifierFlags.contains(.command) { super.keyDown(with: event); return }
        if let value = special[event.keyCode] { send(value) }
        else if event.modifierFlags.contains(.control), let value = event.characters { send(value) }
        else { interpretKeyEvents([event]) }
    }

    /// Consume text produced by the system key interpreter.
    override func insertText(_ insertString: Any) {
        if let text = insertString as? String { send(text) }
        else if let text = insertString as? NSAttributedString { send(text.string) }
    }

    /// The usual paste action, without reading the clipboard automatically.
    @objc func paste(_ sender: Any?) {
        if let text = NSPasteboard.general.string(forType: .string) { send(text) }
    }

    /// Move the viewport by integral terminal rows.
    override func scrollWheel(with event: NSEvent) {
        let delta = event.scrollingDeltaY
        if delta != 0 { scroll?(delta > 0 ? -max(1, Int(abs(delta) / 8)) : max(1, Int(abs(delta) / 8))) }
    }

    /// Send UTF-8 from the normal responder path.
    private func send(_ text: String) { input?(Data(text.utf8)) }
}
#else
final class TerminalInputView: MTKView, UIKeyInput {
    /// User input and scroll are forwarded without terminal state in UIKit.
    var input: ((Data) -> Void)?
    var scroll: ((Int) -> Void)?
    override var canBecomeFirstResponder: Bool { true }
    var hasText: Bool { true }
    var autocorrectionType: UITextAutocorrectionType { .no }
    var autocapitalizationType: UITextAutocapitalizationType { .none }
    var smartQuotesType: UITextSmartQuotesType { .no }
    var smartDashesType: UITextSmartDashesType { .no }

    /// Install one tap for the keyboard and one pan for scrollback.
    func installInput() {
        addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(focusTerminal)))
        addGestureRecognizer(UIPanGestureRecognizer(target: self, action: #selector(scrollTerminal(_:))))
    }

    /// Present the keyboard for the touched terminal.
    @objc private func focusTerminal() { becomeFirstResponder() }

    /// Browse history without forwarding touch positions to the host.
    @objc private func scrollTerminal(_ gesture: UIPanGestureRecognizer) {
        let lines = Int(gesture.translation(in: self).y / 16)
        if lines != 0 { scroll?(-lines); gesture.setTranslation(.zero, in: self) }
    }

    /// UIKit calls this for input from the keyboard.
    func insertText(_ text: String) { input?(Data((text == "\n" ? "\r" : text).utf8)) }

    /// Backspace on the system keyboard.
    func deleteBackward() { input?(Data([127])) }

    /// Forward hardware cursor and escape keys without waiting for text input.
    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        let keys: [UIKeyboardHIDUsage: String] = [.keyboardUpArrow: "\u{1b}[A", .keyboardDownArrow: "\u{1b}[B",
            .keyboardRightArrow: "\u{1b}[C", .keyboardLeftArrow: "\u{1b}[D", .keyboardEscape: "\u{1b}"]
        let unhandled = presses.filter { press in
            guard let key = press.key else { return true }
            if let value = keys[key.keyCode] { insertText(value); return false }
            if key.modifierFlags.contains(.control), let scalar = key.charactersIgnoringModifiers.lowercased().utf8.first,
               (97...122).contains(scalar) {
                input?(Data([scalar - 96]))
                return false
            }
            return true
        }
        if !unhandled.isEmpty { super.pressesBegan(Set(unhandled), with: event) }
    }
}
#endif

/// Owns the draw resources independently of SwiftUI view updates.
@MainActor
struct NativeTerminalSurface {
    let screen: NativeTerminalScreen
    let input: (Data) -> Void
    let resize: (UInt16, UInt16, UInt16, UInt16) -> Void

    /// Create a view and wire its one renderer and responder callbacks.
    func make(_ renderer: TerminalMetalRenderer?) -> TerminalInputView {
        let view = TerminalInputView(frame: .zero, device: nil)
        renderer?.install(view)
        view.input = { bytes in screen.scroll(0); input(bytes) }
        view.scroll = screen.scroll
        #if os(iOS)
        view.installInput()
        #endif
        return view
    }
}

#if os(macOS)
extension NativeTerminalSurface: NSViewRepresentable {
    func makeCoordinator() -> TerminalMetalRenderer? { TerminalMetalRenderer(screen: screen, resize: resize) }
    func makeNSView(context: Context) -> TerminalInputView { make(context.coordinator) }
    func updateNSView(_ view: TerminalInputView, context: Context) {}
}
#else
extension NativeTerminalSurface: UIViewRepresentable {
    func makeCoordinator() -> TerminalMetalRenderer? { TerminalMetalRenderer(screen: screen, resize: resize) }
    func makeUIView(context: Context) -> TerminalInputView { make(context.coordinator) }
    func updateUIView(_ view: TerminalInputView, context: Context) {}
}
#endif
