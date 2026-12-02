/// Role: AX window identity and aspect-preserving geometry that yields permanently to managed desktops [D208 A2,D290].
/// Coordinates: window frames are in screen points with the origin at the top left of the main
/// display (the Core Graphics and Accessibility convention). `output` sizes are encoded pixels.
import AppKit
import ApplicationServices
import Darwin

/// Read executable names, never arguments or settings. Cache across viewers;
/// manager presence latches separately in each window, including on restoration.
/// Process names are compared against `tilingManagerExecutables`. Scans at most once per second.
private enum WindowManagerPresence {
    /// Monotonic seconds of the last process scan.
    static var checkedAt = -Double.infinity
    /// Result of the last scan.
    static var present = false
    /// True if a tiling manager is running. Scans the process list at most once per second;
    /// `now` is monotonic seconds.
    static func current(at now: Double) -> Bool {
        if now - checkedAt < 1 { return present }
        checkedAt = now
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return present }
        var pids = [Int32](repeating: 0, count: Int(count) + 64)
        let found = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
        present = pids.prefix(max(0, min(Int(found), pids.count))).contains { pid in
            var name = [CChar](repeating: 0, count: 1024)
            let length = name.withUnsafeMutableBytes { proc_name(pid, $0.baseAddress, UInt32($0.count)) }
            guard length > 0 else { return false }
            return tilingManagerExecutables.contains(String(decoding: name.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self))
        }
        return present
    }
}

/// Reads one Accessibility attribute, or `nil` if the element does not have it or the call fails.
func axValue(_ element: AXUIElement, _ name: CFString) -> CFTypeRef? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name, &value) == .success else { return nil }
    return value
}

/// The on-screen frame of an Accessibility window element in points, or `nil` if unreadable.
func axFrame(_ element: AXUIElement) -> CGRect? {
    guard let p = axValue(element, kAXPositionAttribute as CFString), CFGetTypeID(p) == AXValueGetTypeID(),
          let s = axValue(element, kAXSizeAttribute as CFString), CFGetTypeID(s) == AXValueGetTypeID() else { return nil }
    var point = CGPoint.zero; var size = CGSize.zero
    guard AXValueGetValue(p as! AXValue, .cgPoint, &point), AXValueGetValue(s as! AXValue, .cgSize, &size) else { return nil }
    return CGRect(origin: point, size: size)
}

/// The one Accessibility window of `app` whose frame matches `frame` within 2 points, with its
/// messaging timeout set, or `nil`. Public AX has no guaranteed CG window-ID attribute, so an
/// ambiguous match is refused rather than risk resizing another window with the same position.
private func matchingWindow(in app: AXUIElement, frame: CGRect) -> AXUIElement? {
    let candidates = axValue(app, kAXWindowsAttribute as CFString) as? [AXUIElement] ?? []
    let matches = candidates.filter { candidate in
        guard let f = axFrame(candidate) else { return false }
        return abs(f.minX - frame.minX) < 2 && abs(f.minY - frame.minY) < 2
            && abs(f.width - frame.width) < 2 && abs(f.height - frame.height) < 2
    }
    guard matches.count == 1, let window = matches.first else { return nil }
    AXUIElementSetMessagingTimeout(window, 0.025)
    return window
}

/// Follows one application window and keeps the capture area, output size and resizing in step.
///
/// The infraternal agent may resize the real window so its shape matches the viewer, but it gives
/// up for good when a tiling manager owns the desktop, and pauses while the local user is active.
/// All methods must run on the main thread: the Accessibility observer is attached to its run
/// loop.
final class WindowGeometry {
    /// Process ID of the app that owns the window.
    let pid: Int32
    /// Window server ID of the window.
    let id: UInt32
    /// The matching Accessibility element, or `nil` when no single window matched or Accessibility was
    /// not allowed yet; then the window can be followed but never resized. Bound later by
    /// `bindAccessibilityIfGranted` once Accessibility is allowed (#615).
    private(set) var window: AXUIElement?
    /// The window's frame when we first saw it; `restore` puts it back.
    let original: CGRect
    /// The window's current frame in points.
    var actual: CGRect
    /// The window size, in points, that would fill the viewer's output at the display's density.
    var desired: CGSize
    /// Size of the encoded picture in pixels, as requested by the viewer.
    var output: CGSize
    /// Where the captured area sits inside `output`, in output pixels, after fitting.
    var content: CGRect = .zero
    /// Area captured, in screen points: the window plus overlapping popups of the same app.
    var captureRect: CGRect = .zero
    /// Accessibility observer that calls `follow` on moves, resizes and menu changes.
    private var observer: AXObserver?
    /// Why the window is or is not being resized: `following`, `refused`, `managed`, `local_input` or
    /// `closed`.
    var reason = "following"
    /// The last frame resulting from our size write. A later local move or resize takes precedence on stop.
    private var lastAppliedFrame: CGRect?
    /// Tracks whether the desktop owns this window's size.
    private var ownership = WindowResizeOwnership()
    /// Number of resize requests sent, for diagnostics.
    private var resizeRequests = 0
    /// False once the window has gone.
    private(set) var exists = true
    /// Sticky once WindowServer or the matched AX window confirms destruction.
    private(set) var closed = false
    /// A rebuilt source follows native geometry until a fresh viewer Size grants ownership.
    private var resizeEnabled: Bool
    /// Whether late Accessibility may enable resize without a fresh viewer Size.
    private var passive: Bool
    /// The observer can still mark closure while viewer geometry work is idle.
    private var followingViewer = true
    /// Monotonic seconds of the last check for a late Accessibility grant; checks are once a second.
    private var accessibilityCheckedAt = -Double.infinity
    /// Frames where clicks may go: the window and its overlapping popups. Gaps between them are excluded.
    private var interactive: [CGRect] = []
    /// Monotonic seconds when `follow` last read the window to the end; `-infinity` until it has.
    /// Pointer moves reuse that read while it is fresh (see `followIfStale`).
    private var followedAt = -Double.infinity
    /// Whether WindowServer listed the window as on screen at the last `follow`.
    private(set) var onScreen = false

    /// Starts following a window.
    ///
    /// Uses WindowServer geometry for view-only capture when Accessibility is not granted; in that
    /// mode it does not observe or resize the app. Refuses a missing window or invalid `size`.
    /// Only a live WindowServer list can confirm that this window and process are gone.
    init(id: UInt32, pid: Int32, size: [String: Any], passive: Bool) throws {
        let hasAccessibility = AXIsProcessTrusted()
        if !hasAccessibility { requestAccessibilityPermission() }
        guard let entry = windowSnapshot(applicationMetadata: false).first(where: {
            ($0["window_id"] as? UInt32) == id && ($0["owner_pid"] as? Int32) == pid
        }), let frame = entry["frame"] as? [String: Any] else {
            throw windowIsGone(id:id,pid:pid) ? HelperFailure.gone : HelperFailure.unavailable
        }
        self.pid = pid; self.id = id; original = try rect(frame); actual = original
        desired = .zero; output = .zero; resizeEnabled = !passive && hasAccessibility
        self.passive = passive
        let app = hasAccessibility ? AXUIElementCreateApplication(pid) : nil
        if let app { AXUIElementSetMessagingTimeout(app, 0.25) }
        window = app.flatMap { matchingWindow(in: $0, frame: original) }
        try setOutput(size)
        guard let app else { return }
        observe(app: app)
    }

    /// Creates the Accessibility observer that calls `follow` on the app's menus and new windows and
    /// on this window's moves and resizes, and `markClosed` when the window is destroyed, and adds it
    /// to the main run loop. Used at start with Accessibility, and after a late grant (#615).
    private func observe(app: AXUIElement) {
        var created: AXObserver?
        guard AXObserverCreate(pid, { _, _, notification, context in
            guard let context else { return }
            let geometry = Unmanaged<WindowGeometry>.fromOpaque(context).takeUnretainedValue()
            if notification as String == kAXUIElementDestroyedNotification as String {
                geometry.markClosed()
            } else {
                geometry.follow()
            }
        }, &created) == .success, let created else { return }
        observer = created
        let context = Unmanaged.passUnretained(self).toOpaque()
        for name in [kAXMenuOpenedNotification, kAXMenuClosedNotification, kAXWindowCreatedNotification] {
            _ = AXObserverAddNotification(created, app, name as CFString, context)
        }
        if let window {
            for name in [kAXMovedNotification, kAXResizedNotification, kAXUIElementDestroyedNotification] {
                _ = AXObserverAddNotification(created, window, name as CFString, context)
            }
        }
        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(created), .commonModes)
    }

    /// Binds the Accessibility window element when Accessibility was allowed after this window
    /// started without it (#615): the same unambiguous frame match as at start, against the
    /// window's current frame, then resizing follows the usual rules (a passive source still waits
    /// for a fresh viewer Size). Checks at most once a second, and only while no element is bound.
    /// The observer is set up as at start when there is none yet (J1421), or told about the window's
    /// moves and closure when it already watches the app. Called before each input and each resize.
    func bindAccessibilityIfGranted(now: Double = ProcessInfo.processInfo.systemUptime) {
        guard window == nil, !closed, now - accessibilityCheckedAt >= 1 else { return }
        accessibilityCheckedAt = now
        guard AXIsProcessTrusted() else { return }
        let app = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(app, 0.25)
        guard let match = matchingWindow(in: app, frame: actual) else { return }
        window = match
        if !passive { resizeEnabled = true }
        guard let observer else {
            observe(app: app)
            return
        }
        let context = Unmanaged.passUnretained(self).toOpaque()
        for name in [kAXMovedNotification, kAXResizedNotification, kAXUIElementDestroyedNotification] {
            _ = AXObserverAddNotification(observer, match, name as CFString, context)
        }
    }

    /// Detaches the observer from the main run loop.
    deinit {
        if let observer { CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .commonModes) }
    }

    /// Applies a new output size from the viewer and refreshes the geometry.
    ///
    /// `size` holds `canvas_width`, `canvas_height`, `backing_scale`, `width` and `height`, all
    /// finite and greater than 0; `width` and `height` are output pixels. Throws
    /// `HelperFailure.invalid` otherwise.
    func resize(_ size: [String: Any]) throws {
        // A viewer resize after a late Accessibility grant binds the window first, so it can follow (#615).
        bindAccessibilityIfGranted()
        try setOutput(size, activateResize: true)
    }

    /// Parks geometry reads and withdraws the old viewer's resize authority;
    /// resuming refreshes the window without granting a resize.
    func setViewerActive(_ active: Bool) {
        followingViewer = active
        if active { follow() }
        else { passive = true; resizeEnabled = false }
    }

    /// Configures encoder dimensions and updates the capture rectangle at the current native frame.
    private func setOutput(_ size: [String: Any], activateResize: Bool = false) throws {
        guard let cw = size["canvas_width"] as? Double, let ch = size["canvas_height"] as? Double,
              let scale = size["backing_scale"] as? Double,
              let w = size["width"] as? Double, let h = size["height"] as? Double,
              [cw,ch,scale,w,h].allSatisfy({ $0.isFinite && $0 > 0 }) else { throw HelperFailure.invalid }
        // The request describes output pixels (canvas × requested scale). AX takes
        // host points: divide by the actual display density, never an untrusted hint.
        if activateResize && window != nil { resizeEnabled = true }
        let hostScale = backingScale(actual)
        desired = CGSize(width: w / hostScale, height: h / hostScale)
        output = CGSize(width: w, height: h)
        follow()
    }

    /// Keyboard input has no coordinates. Validate the same live window/PID on
    /// every event without enumerating other windows, reading AX geometry or
    /// attempting a resize. Pointer input and AX notifications still reconcile
    /// geometry, menus and the managed-window detector through follow().
    func validateKeyboardTarget() {
        exists = windowSnapshot(applicationMetadata: false, windowID: id).contains {
            ($0["window_id"] as? UInt32) == id && ($0["owner_pid"] as? Int32) == pid
        }
        if !exists { interactive = [] }
        if closed { exists = false }
    }

    /// Like `follow`, but only when the last read is older than the window can safely go unchecked.
    ///
    /// Remote pointer moves and scrolls arrive up to 120 times a second and cannot change where the
    /// window is, so they reuse the geometry that is already known instead of reading the whole
    /// window list each time (4.8 ms with 26 windows, #146). The cache is invalidated by changes:
    /// the Accessibility observer calls `follow` on every move, resize, menu and popup of the
    /// window, and the one-second timer follows it too. A window that has no single matching
    /// Accessibility element sends no such notifications, so it is re-read after 0.1 s instead of
    /// 1 s. Clicks and keys always call `follow` or `validateKeyboardTarget` directly.
    /// - Parameter now: Monotonic seconds; defaults to the current uptime.
    func followIfStale(now: Double = ProcessInfo.processInfo.systemUptime) {
        let maxAge = window == nil ? 0.1 : 1.0
        if !closed, exists, now - followedAt < maxAge { return }
        follow()
    }

    /// The process that owns the topmost window at `point` among the windows drawn above this one, or
    /// `nil` when none of them covers it, so the point reaches this window.
    ///
    /// Asks WindowServer only for the windows above this window (0.11 ms in the J1078 probe) instead
    /// of listing every window. Windows are listed front to back, so the first one that covers the
    /// point decides; a popup of this app that sits above a foreign window therefore still counts as
    /// this app's.
    func ownerCovering(_ point: CGPoint) -> Int32? { topmostOwner(above: id, at: point) }

    /// Re-reads the window's state, decides whether to resize it and recomputes `captureRect`,
    /// `content` and the click areas. Sets `exists` to false and `reason` to `closed` when the window
    /// has gone.
    ///
    /// A resize is requested at most once per new size, never while a tiling manager is present and
    /// not within 60 seconds of local keyboard or mouse use.
    func follow() {
        if closed || !followingViewer { return }
        let snapshot = windowSnapshot(applicationMetadata: false)
        guard let selected = snapshot.first(where: { ($0["window_id"] as? UInt32) == id && ($0["owner_pid"] as? Int32) == pid }),
              let raw = selected["frame"] as? [String: Any], let cgFrame = try? rect(raw) else {
            if windowIsGone(id:id,pid:pid) { markClosed() }
            else { exists = false; interactive = []; reason = "unavailable" }
            return
        }
        if let window, (selected["on_screen"] as? Bool) == false {
            // WindowServer may retain a closed window while the capture filter owns
            // its surface. Test the exact matched AX element, not its visibility.
            var role: CFTypeRef?
            if AXUIElementCopyAttributeValue(window, kAXRoleAttribute as CFString, &role) == .invalidUIElement {
                markClosed()
                return
            }
        }
        exists = true
        onScreen = (selected["on_screen"] as? Bool) != false
        followedAt = ProcessInfo.processInfo.systemUptime
        if let window, let f = axFrame(window) { actual = f } else { actual = cgFrame }
        let density = backingScale(actual)
        desired = CGSize(width:output.width/density,height:output.height/density)
        let now = ProcessInfo.processInfo.systemUptime
        ownership.detectManager(WindowManagerPresence.current(at: now))
        ownership.observe(actual.size, at: now)
        if !resizeEnabled { reason = "native" }
        else if ownership.managed { reason = "managed" }
        else if localIdleSeconds() < 60 { reason = "local_input" }
        else if let window {
            var settable = DarwinBoolean(false)
            let canSet = AXUIElementIsAttributeSettable(window, kAXSizeAttribute as CFString, &settable) == .success && settable.boolValue
            if canSet && ownership.attempt(desired, actual: actual.size, at: now) {
                var size = desired
                if let value = AXValueCreate(.cgSize, &size),
                   requestSize(window, value) == .success {
                    if let f = axFrame(window) {
                        if !sameWindowFrame(actual, f) { lastAppliedFrame = f }
                        actual = f
                        // Apps can constrain a successful AX resize. Later notifications must
                        // compare with what was applied, so Stop still restores that change.
                        ownership.applied(f.size)
                    }
                }
            }
            reason = canSet && abs(actual.width - desired.width) < 1 && abs(actual.height - desired.height) < 1 ? "following" : "refused"
        } else { reason = "refused" }
        // Include complete same-process auxiliary windows when they overlap the selected
        // window; the capture filter still enforces ownership independently.
        captureRect = actual; interactive = [actual]
        for entry in snapshot where (entry["owner_pid"] as? Int32) == pid && (entry["window_id"] as? UInt32) != id && (entry["on_screen"] as? Bool) == true {
            if let raw = entry["frame"] as? [String: Any], let frame = try? rect(raw), frame.intersects(actual) {
                captureRect = captureRect.union(frame); interactive.append(frame)
            }
        }
        let ratio = min(output.width / captureRect.width, output.height / captureRect.height)
        let size = CGSize(width: captureRect.width * ratio, height: captureRect.height * ratio)
        content = CGRect(x: (output.width - size.width)/2, y: (output.height - size.height)/2, width: size.width, height: size.height)
    }

    /// Retires the exact matched target. Hide and minimize never call this.
    private func markClosed() {
        closed = true; exists = false; interactive = []; reason = "closed"
    }

    /// Undoes our most recent geometry change while the Mac still has the frame we applied.
    ///
    /// Read AX again at teardown because a user can move, resize or close a window before the
    /// observer runs. Preserving that edit and leaving managed windows alone both count as success.
    /// Returns `false` if we tried to restore our frame but the app refused.
    func restore() -> Bool {
        ownership.detectManager(WindowManagerPresence.current(at: ProcessInfo.processInfo.systemUptime))
        guard !closed, !ownership.managed, let window, let applied = lastAppliedFrame,
              let current = axFrame(window), sameWindowFrame(current, applied) else { return true }
        lastAppliedFrame = nil
        var size = original.size; var point = original.origin
        guard let s = AXValueCreate(.cgSize, &size), let p = AXValueCreate(.cgPoint, &point) else { return false }
        let resized = AXUIElementSetAttributeValue(window, kAXSizeAttribute as CFString, s) == .success
        let moved = AXUIElementSetAttributeValue(window, kAXPositionAttribute as CFString, p) == .success
        guard let f = axFrame(window) else { return false }
        return resized && moved && sameWindowFrame(f, original)
    }

    /// The window's state as a JSON-ready dictionary (rectangles, reason, output size, IDs, scale).
    func json() -> [String: Any] {
        ["original": rectJSON(original), "actual": rectJSON(actual), "capture_rect": rectJSON(captureRect), "content_rect": rectJSON(content),
         "reason": reason, "width": output.width, "height": output.height, "window_id": id, "owner_pid": pid, "source_backing_scale": backingScale(actual), "managed": ownership.managed, "resize_requests": resizeRequests]
    }

    /// Sends one size change through Accessibility and counts it.
    private func requestSize(_ window: AXUIElement, _ value: AXValue) -> AXError {
        resizeRequests += 1
        return AXUIElementSetAttributeValue(window, kAXSizeAttribute as CFString, value)
    }

    /// Converts a point in the encoded picture (output pixels) to screen points.
    ///
    /// Returns `nil` when the window is gone, the point is in the letterbox bars, or it is in a gap
    /// between the window and its popups, where a click could reach another app.
    func point(x: Double, y: Double) -> CGPoint? {
        guard exists, let point = mappedPoint(x:x,y:y,source:captureRect,output:output) else { return nil }
        // The bounding rectangle includes gaps between menus and the main window.
        // A click in such a gap could reach a different app behind the filtered image.
        return interactive.contains(where: { $0.contains(point) }) ? point : nil
    }
}
