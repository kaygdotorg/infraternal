/// One Metal terminal, drawn only after input, output, scroll, or resize.

import CoreText
import MetalKit
import QuartzCore
import SwiftUI
import infraternal_client_ffiFFI
import os

/// Owns one terminal engine and preserves its visible state across a reconnect.
@MainActor
final class NativeTerminalScreen {
    /// Point at the visible view only while it is mounted.
    var present: (() -> Void)?
    /// Engine handle held exclusively by the main thread.
    private var terminal: UnsafeMutableRawPointer?
    /// Current fitted grid in cells.
    private(set) var cols: UInt16 = 80
    /// Visible row count after fitting the view.
    private(set) var rows: UInt16 = 24
    /// One code point per visible cell, reused on every draw.
    private var cells = [UInt32](repeating: 0, count: 80 * 24)
    /// Each visible cell's foreground and background colour codes (`TerminalColours`).
    private var foreground = [UInt32](repeating: 0, count: 80 * 24)
    /// Each cell's background colour, row-major, matching `foreground`.
    private var background = [UInt32](repeating: 0, count: 80 * 24)
    /// Skip the scroll-to-bottom operation for ordinary typing.
    private var scrolled = false
    /// Timing is opt-in for paced single-key echo trials.
    private let measureEcho = ProcessInfo.processInfo.arguments.contains("--measure-native-terminal")
    /// Track an isolated printable key in memory until its echo reaches the renderer.
    private var key: (byte: UInt8, time: CFTimeInterval)?
    /// Arrival time of the echoed key, waiting for a Metal submission.
    private var echo: (key: CFTimeInterval, arrived: CFTimeInterval)?

    /// Begin with the default terminal state before the first fit.
    init() { reset() }

    deinit { if let terminal { ghostty_terminal_free(terminal) } }

    /// Replace the screen only when changing shells or signing out.
    func reset() {
        if let terminal { ghostty_terminal_free(terminal) }
        terminal = nil
        scrolled = false
        key = nil
        echo = nil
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
        if let key, data.contains(key.byte) {
            let arrived = CACurrentMediaTime()
            if arrived - key.time < 2 { echo = (key.time, arrived) }
            self.key = nil
        }
    }

    /// Sample the responder time immediately before typing goes to the Rust client.
    func markInput(_ bytes: Data) {
        guard measureEcho, bytes.count == 1, let byte = bytes.first, (32...126).contains(byte) else { return }
        let now = CACurrentMediaTime()
        guard key == nil || now - (key?.time ?? now) >= 2 else { return }
        key = (byte, now)
    }

    /// Pass one sample to the draw containing that output.
    func takeEchoTiming() -> (key: CFTimeInterval, arrived: CFTimeInterval)? {
        defer { echo = nil }
        return echo
    }

    /// Fit the engine and its backing storage to the visible viewport.
    func fit(cols: UInt16, rows: UInt16, cell: SIMD2<UInt32>) {
        guard self.cols != cols || self.rows != rows, let terminal else { return }
        guard ghostty_terminal_resize(terminal, cols, rows, cell.x, cell.y) == 0 else { return }
        self.cols = cols
        self.rows = rows
        cells = Array(repeating: 0, count: Int(cols) * Int(rows))
        foreground = cells
        background = cells
    }

    /// Read visible cells, their colour codes and an optional cursor as a single engine call.
    func viewport(_ read: ([UInt32], [UInt32], [UInt32], Int) -> Void) {
        guard let terminal else { return }
        var cursor = cells.count
        let ok = cells.withUnsafeMutableBufferPointer { glyphs in
            foreground.withUnsafeMutableBufferPointer { fg in
                background.withUnsafeMutableBufferPointer { bg in
                    infraternal_terminal_viewport(terminal, glyphs.baseAddress, fg.baseAddress, bg.baseAddress,
                                                  glyphs.count, &cursor)
                }
            }
        }
        if ok { read(cells, foreground, background, cursor) }
    }

    /// Move through scrollback by rows. Zero returns to the active screen.
    func scroll(_ lines: Int) {
        guard let terminal else { return }
        if lines == 0 && !scrolled { return }
        scrolled = lines != 0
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
    /// Ascent and descent are rounded to whole pixels.
    private let baseline: CGFloat
    /// Cache up to 1,024 scalars. Slots stay immutable after their first upload.
    private var indices: [UInt32: Int] = [:]
    /// Atlas width in tiles. The height uses the same dimension.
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
        /// Pixel coordinates of the quad.
        let position: SIMD2<Float>
        /// Atlas slot, or the sentinel for a blank cursor cell.
        let index: UInt32
        /// Draw the cursor underline over this cell.
        let cursor: UInt32
        /// Text colour, packed RGBA (`TerminalColours.packed`).
        let fg: UInt32
        /// Cell fill, packed RGBA; 0 leaves the page colour.
        let bg: UInt32
    }

    /// Cached render state for the life of the view.
    private let device: MTLDevice
    /// Serializes the terminal's draw commands.
    private let queue: MTLCommandQueue
    /// Glyph blending over the cleared background.
    private let pipeline: MTLRenderPipelineState
    /// One instance per visible glyph or cursor cell.
    private let glyphs: MTLBuffer
    /// VT state shared with the Console model.
    private let screen: NativeTerminalScreen
    /// Reports the fitted cell and pixel dimensions to Rust.
    private let resize: (UInt16, UInt16, UInt16, UInt16) -> Void
    /// Rebuilt only when the display's pixel density changes.
    private var atlas: TerminalAtlas?
    /// Backing scale used to rasterize the current atlas.
    private var scale: CGFloat = 0
    /// Avoid overwriting the shared buffer while the GPU reads it.
    private var drawing = false
    /// The engine or view changed since the last submission.
    private var dirty = true
    /// The last backing size reported to the host; pixel changes are paced in Rust.
    private var geometry: SIMD2<UInt16> = .zero
    /// The last cell grid fitted into the local terminal engine.
    private var grid: SIMD2<UInt16> = .zero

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
            grid = .zero
        }
        guard let atlas else { return }
        let width = min(Int(view.drawableSize.width), Int(UInt16.max))
        let height = min(Int(view.drawableSize.height), Int(UInt16.max))
        let fit = SIMD2(UInt16(width), UInt16(height))
        let cols = UInt16(max(1, min(240, width / Int(atlas.cell.x))))
        let rows = UInt16(max(1, min(160, height / Int(atlas.cell.y))))
        let nextGrid = SIMD2(cols, rows)
        if grid != nextGrid {
            grid = nextGrid
            screen.fit(cols: cols, rows: rows, cell: atlas.cell)
        }
        if geometry != fit {
            geometry = fit
            resize(cols, rows, fit.x, fit.y)
        }
        guard let pass = view.currentRenderPassDescriptor, let drawable = view.currentDrawable,
              let command = queue.makeCommandBuffer(), let encoder = command.makeRenderCommandEncoder(descriptor: pass) else { return }
        let instances = glyphs.contents().bindMemory(to: Glyph.self, capacity: Int(cols) * Int(rows))
        var count = 0
        let colours = (view as? TerminalInputView)?.colours ?? .fallback
        screen.viewport { cells, foreground, background, cursor in
            for (position, code) in cells.enumerated() {
                let blank = code == 0 || code == 32
                let fill = colours.background(background[position])
                // A blank cell on the page colour draws nothing; a coloured one draws its fill.
                if blank && fill == 0 && position != cursor { continue }
                let index = (blank ? nil : atlas.index(for: code)).map(UInt32.init) ?? UInt32.max
                guard position == cursor || index != UInt32.max || fill != 0 else { continue }
                instances[count] = Glyph(
                    position: SIMD2(Float(position % Int(cols)) * Float(atlas.cell.x), Float(position / Int(cols)) * Float(atlas.cell.y)),
                    index: index, cursor: position == cursor ? 1 : 0,
                    fg: position == cursor && blank ? TerminalColours.packed(colours.ink) : colours.foreground(foreground[position]),
                    bg: fill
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
        if let sample = screen.takeEchoTiming() {
            let wire = 1000 * (sample.arrived - sample.key)
            #if targetEnvironment(simulator)
            Logger(subsystem: "org.infraternal", category: "terminal-latency")
                .notice("key_to_pty_output_ms=\(wire, privacy: .public)")
            #else
            drawable.addPresentedHandler { presented in
                guard presented.presentedTime >= sample.arrived else { return }
                let total = 1000 * (presented.presentedTime - sample.key)
                Logger(subsystem: "org.infraternal", category: "terminal-latency")
                    .notice("key_to_pty_output_ms=\(wire, privacy: .public) key_to_present_ms=\(total, privacy: .public)")
            }
            #endif
        }
        command.present(drawable)
        command.commit()
    }

    /// Maps each fitted glyph to a clipped quad: its fill, then its text over it in its own
    /// colour. The underline marks the active cursor.
    private static let shader = """
        #include <metal_stdlib>
        using namespace metal;
        struct Glyph { float2 position; uint index; uint cursor; uint fg; uint bg; };
        struct Vertex { float4 position [[position]]; float2 uv; float2 cell; uint cursor [[flat]]; uint index [[flat]];
                        uint fg [[flat]]; uint bg [[flat]]; };
        constant float2 corners[] = {{0,0},{1,0},{0,1},{0,1},{1,0},{1,1}};
        vertex Vertex terminal_vertex(uint v [[vertex_id]], uint i [[instance_id]],
                                      const device Glyph *glyphs [[buffer(0)]],
                                      constant float4 &metrics [[buffer(1)]]) {
            Glyph g = glyphs[i];
            float2 pixel = g.position + corners[v] * metrics.xy;
            float2 p = pixel / metrics.zw * 2 - 1;
            float2 uv = (float2(g.index % 32, g.index / 32) + corners[v]) / 32;
            return {float4(p.x, -p.y, 0, 1), uv, corners[v], g.cursor, g.index, g.fg, g.bg};
        }
        fragment half4 terminal_fragment(Vertex in [[stage_in]], texture2d<half> atlas [[texture(0)]]) {
            constexpr sampler sampleAtlas(address::clamp_to_edge, filter::nearest);
            half4 fg = unpack_unorm4x8_to_half(in.fg);
            half4 bg = unpack_unorm4x8_to_half(in.bg);
            half coverage = in.index == 0xffffffff ? 0 : atlas.sample(sampleAtlas, in.uv).r;
            if (in.cursor && in.cell.y > .91) coverage = 1;
            coverage *= fg.a;
            // Blended over the page by alpha. With no fill the text's own colour goes out at its
            // coverage; with a fill, the cell is opaque and the text is mixed into it here.
            if (bg.a == 0) return half4(fg.rgb, coverage);
            return half4(mix(bg.rgb, fg.rgb, coverage), 1);
        }
        """
}

#if os(macOS)
/// The AppKit keyboard responder uses the shared terminal renderer.
final class TerminalInputView: MTKView {
    /// The theme's terminal colours; the page itself is the view's `clearColor`.
    var colours = TerminalColours.fallback
    /// User input and scroll are forwarded without terminal state in AppKit.
    var input: ((Data) -> Void)?
    /// Moves within the renderer's scrollback.
    var scroll: ((Int) -> Void)?
    /// Let the terminal receive hardware typing directly.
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

    /// Draws once on joining a window: the renderer skips draws while the view has none,
    /// and a terminal whose output is all in already gets nothing else to draw it.
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window != nil { draw() }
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
/// The UIKit keyboard responder uses the shared terminal renderer.
final class TerminalInputView: MTKView, UIKeyInput {
    /// The theme's terminal colours; the page itself is the view's `clearColor`.
    var colours = TerminalColours.fallback
    /// User input and scroll are forwarded without terminal state in UIKit.
    var input: ((Data) -> Void)?
    /// Moves within the renderer's scrollback.
    var scroll: ((Int) -> Void)?
    /// Let a tap bring up the system keyboard.
    override var canBecomeFirstResponder: Bool { true }
    /// The terminal keeps its own editable text and accepts backspace.
    var hasText: Bool { true }
    /// Send program input without spelling correction.
    var autocorrectionType: UITextAutocorrectionType = .no
    /// Preserve the case a person types.
    var autocapitalizationType: UITextAutocapitalizationType = .none
    /// Leave shell quotes unchanged.
    var smartQuotesType: UITextSmartQuotesType = .no
    /// Leave shell option prefixes unchanged.
    var smartDashesType: UITextSmartDashesType = .no
    /// No spelling marks: commands and paths are not words.
    var spellCheckingType: UITextSpellCheckingType = .no
    /// No word suggestions above the keyboard or inline: a terminal sends each key as typed.
    var inlinePredictionType: UITextInlinePredictionType = .no
    /// Leave spacing around pasted or deleted words unchanged.
    var smartInsertDeleteType: UITextSmartInsertDeleteType = .no
    /// Turns typed text into the bytes to send, so the app's armed modifier keys can
    /// change the next key. Nil sends the text as UTF-8.
    var encode: ((String) -> Data)?
    /// The row shown on top of the system keyboard, set by the app.
    var accessory: UIView?
    /// UIKit asks for the row each time the keyboard appears.
    override var inputAccessoryView: UIView? { accessory }

    /// Draws once on joining a window: the renderer skips draws while the view has none,
    /// and a terminal whose output is all in already gets nothing else to draw it.
    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil { draw() }
    }

    /// Install one tap for the keyboard and one pan for scrollback. The pan takes one
    /// finger only: two fingers sideways step between windows on the iPhone (#726,
    /// Q-PILL-TERM), so a two-finger touch must not also scroll.
    func installInput() {
        addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(focusTerminal)))
        let scroll = UIPanGestureRecognizer(target: self, action: #selector(scrollTerminal(_:)))
        scroll.maximumNumberOfTouches = 1
        addGestureRecognizer(scroll)
    }

    /// Present the keyboard for the touched terminal.
    @objc private func focusTerminal() { becomeFirstResponder() }

    /// Browse history without forwarding touch positions to the host.
    @objc private func scrollTerminal(_ gesture: UIPanGestureRecognizer) {
        let lines = Int(gesture.translation(in: self).y / 16)
        if lines != 0 { scroll?(-lines); gesture.setTranslation(.zero, in: self) }
    }

    /// UIKit calls this for input from the keyboard.
    func insertText(_ text: String) {
        let typed = text == "\n" ? "\r" : text
        input?(encode?(typed) ?? Data(typed.utf8))
    }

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
    /// VT state owned by the Console model.
    let screen: NativeTerminalScreen
    /// Forwards typed bytes to the shell.
    let input: (Data) -> Void
    /// Sends an updated fit to the server.
    let resize: (UInt16, UInt16, UInt16, UInt16) -> Void
    /// Lets the app add its key row and modifier handling to the new view.
    var configure: ((TerminalInputView) -> Void)? = nil

    /// Create a view and wire its one renderer and responder callbacks.
    func make(_ renderer: TerminalMetalRenderer?) -> TerminalInputView {
        let view = TerminalInputView(frame: .zero, device: nil)
        renderer?.install(view)
        view.input = { bytes in input(bytes); screen.scroll(0) }
        view.scroll = screen.scroll
        #if os(iOS)
        view.installInput()
        #endif
        configure?(view)
        return view
    }
}

#if os(macOS)
extension NativeTerminalSurface: NSViewRepresentable {
    /// Keep one renderer for the lifetime of the AppKit view.
    func makeCoordinator() -> TerminalMetalRenderer? { TerminalMetalRenderer(screen: screen, resize: resize) }
    /// Attach the shared screen to an AppKit responder.
    func makeNSView(context: Context) -> TerminalInputView { make(context.coordinator) }
    /// Output callbacks already refresh the underlying view.
    func updateNSView(_ view: TerminalInputView, context: Context) {}
}
#else
extension NativeTerminalSurface: UIViewRepresentable {
    /// Keep one renderer for the lifetime of the UIKit view.
    func makeCoordinator() -> TerminalMetalRenderer? { TerminalMetalRenderer(screen: screen, resize: resize) }
    /// Attach the shared screen to a UIKit responder.
    func makeUIView(context: Context) -> TerminalInputView { make(context.coordinator) }
    /// Output callbacks already refresh the underlying view.
    func updateUIView(_ view: TerminalInputView, context: Context) {}
}
#endif
