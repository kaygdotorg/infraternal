/// Role: hardware-local input wins; tagged private-state remote input and visible control indicator [D208 A3].
/// Remote events are posted from a private event source and tagged with `remoteTag`, so they can be
/// told apart from the person sitting at the Mac. Any local keyboard or mouse use pauses remote
/// input for two seconds and releases whatever remote keys and buttons were held.
import AppKit
import ApplicationServices

/// Opt-in timing output, enabled by the `INFRATERNAL_DESKTOP_MEASURE` environment variable.
private let measureInput = ProcessInfo.processInfo.environment["INFRATERNAL_DESKTOP_MEASURE"] != nil
/// Marker stored in the user-data field of every remote event: the ASCII bytes of `infrater`.
private let remoteTag: Int64 = 0x696e667261746572
// Releases restart the local pause even when the preceding press was long ago.
/// Event kinds that count as local activity when asking the system how long ago the last one was.
private let inputTypes: [CGEventType] = [.mouseMoved, .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp,
    .leftMouseDragged, .rightMouseDragged, .otherMouseDragged, .scrollWheel, .keyDown, .keyUp, .flagsChanged]

/// Watches real keyboard and mouse activity through event monitors and keeps a `LocalInputPause`.
///
/// Events tagged with `remoteTag` are ignored. One clock is shared by all control connections so
/// the idle time survives reconnects.
private final class LocalInputClock {
    /// The idle state, seeded from the system's own idle counters so a fresh clock is not wrongly idle.
    private var pause = LocalInputPause(lastLocal: ProcessInfo.processInfo.systemUptime - (inputTypes.map { CGEventSource.secondsSinceLastEventType(.hidSystemState,eventType:$0) }.min() ?? 0))
    /// Called on every local input event; used to release held remote input.
    var onLocal: (() -> Void)?
    /// Monitor for events sent to other apps.
    private var global: Any?
    /// Monitor for events sent to this process.
    private var local: Any?
    /// Starts both event monitors.
    init() {
        let mask: NSEvent.EventTypeMask = [.mouseMoved,.leftMouseDown,.leftMouseUp,.rightMouseDown,.rightMouseUp,.otherMouseDown,.otherMouseUp,.leftMouseDragged,.rightMouseDragged,.otherMouseDragged,.scrollWheel,.keyDown,.keyUp,.flagsChanged]
        global = NSEvent.addGlobalMonitorForEvents(matching:mask) { [weak self] event in self?.observe(event) }
        local = NSEvent.addLocalMonitorForEvents(matching:mask) { [weak self] event in self?.observe(event); return event }
    }
    /// Counts a local event, ignoring ones tagged as remote, and notifies `onLocal`.
    private func observe(_ event: NSEvent) {
        // Posting private-source events still changes the HID idle clock. Filter the
        // explicit tag instead, and retain this clock across control connections.
        if pause.observe(at: ProcessInfo.processInfo.systemUptime, remote: event.cgEvent?.getIntegerValueField(.eventSourceUserData) == remoteTag) { onLocal?() }
    }
    /// Seconds since the last local input.
    var idle: Double { pause.idle(at: ProcessInfo.processInfo.systemUptime) }
    /// Removes both event monitors.
    deinit { if let global { NSEvent.removeMonitor(global) }; if let local { NSEvent.removeMonitor(local) } }
}
/// The shared clock; created by the first `RemoteControl`, except in the `--encoder` process.
private var clock: LocalInputClock?
/// Seconds since the person at the Mac last used the keyboard or mouse.
///
/// Uses the shared clock when one exists, otherwise asks the system directly.
func localIdleSeconds() -> Double {
    if let clock { return clock.idle }
    return inputTypes.map { CGEventSource.secondsSinceLastEventType(.hidSystemState,eventType:$0) }.min() ?? 0
}

/// Lets a remote viewer type, click and scroll on the Mac, and shows a visible indicator while it does.
///
/// Use from the main thread. Control is refused while the local user is active, and requires
/// Accessibility and post-event permissions.
final class RemoteControl {
    /// The always-on-top panel saying the Mac is controlled.
    private var indicator: NSPanel?
    /// Private event source: remote events do not alter the system's idle clock or the state of real keys.
    private let source = CGEventSource(stateID: .privateState)
    /// Remote keys currently held down.
    private var keys: Set<CGKeyCode> = []
    /// Remote mouse buttons currently held down (0 left, 1 right, 2 other).
    private var buttons: Set<UInt32> = []
    /// Where the last remote pointer event landed, in screen points; used to release buttons there.
    private var lastPoint = CGPoint.zero
    /// The app that receives remote keyboard events, which are sent to its process directly.
    private var owner: NSRunningApplication?
    /// Monotonic seconds when the target window was last confirmed raised and not minimized. Pointer
    /// moves skip those Accessibility round trips to the target app while this is fresh and the app
    /// is still active.
    private var frontConfirmedAt = -Double.infinity

    /// Creates the shared local-input clock unless this is the separate encoder process.
    init() { if clock == nil && !CommandLine.arguments.contains("--encoder") { clock = LocalInputClock() } }

    /// True while the control indicator is on screen.
    var controlVisible: Bool { indicator?.isVisible == true }

    /// Shows the control indicator (a small non-activating panel at the top right of the main
    /// display) and arms held-input release. Does nothing if already visible. Throws
    /// `HelperFailure.unavailable` if there is no screen or the panel cannot be shown.
    func begin() throws {
        if controlVisible { return }
        guard let screen = NSScreen.main ?? NSScreen.screens.first else { throw HelperFailure.unavailable }
        // A status item can be omitted when the menu bar is full. A nonactivating
        // panel makes control visible without stealing the target's keyboard focus.
        let frame = NSRect(x:screen.visibleFrame.maxX-260,y:screen.visibleFrame.maxY-44,width:248,height:32)
        let panel = NSPanel(contentRect:frame,styleMask:[.borderless,.nonactivatingPanel],backing:.buffered,defer:false)
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces,.fullScreenAuxiliary,.stationary]
        panel.hidesOnDeactivate = false
        panel.ignoresMouseEvents = true
        panel.isReleasedWhenClosed = false
        panel.backgroundColor = .windowBackgroundColor
        let label = NSTextField(labelWithString:"Controlled from infraternal")
        label.frame = NSRect(x:8,y:7,width:232,height:18)
        label.alignment = .center
        label.font = .systemFont(ofSize:13,weight:.medium)
        panel.contentView?.addSubview(label)
        panel.orderFrontRegardless()
        panel.displayIfNeeded()
        guard panel.isVisible else { panel.close(); throw HelperFailure.unavailable }
        indicator = panel
        clock?.onLocal = { [weak self] in self?.releaseHeld() }
    }

    // Reading priority never acquires control, posts an event or starts a timer.
    /// Reports `pause_remaining_ms` (0 to 2000), `control_visible`, and `accessibility`: whether
    /// remote input is allowed now (Accessibility plus event posting, read without a prompt), so a
    /// window refused for want of it learns the grant without opening a new stream (#615). Only
    /// reads state; never takes control or posts events.
    func status() -> [String: Any] {
        ["pause_remaining_ms": min(2000, max(0, 2-localIdleSeconds())*1000),
         "control_visible": indicator?.isVisible == true,
         "accessibility": canControlDesktop()]
    }

    /// Maps the wire modifier bits (1 shift, 2 control, 4 option, 8 command) to event flags.
    private func flags(_ bits: UInt8) -> CGEventFlags {
        var value: CGEventFlags = []
        if bits & 1 != 0 { value.insert(.maskShift) }; if bits & 2 != 0 { value.insert(.maskControl) }
        if bits & 4 != 0 { value.insert(.maskAlternate) }; if bits & 8 != 0 { value.insert(.maskCommand) }
        return value
    }

    /// Tags and posts one event with the given modifiers.
    ///
    /// Keyboard events go straight to the target app's process; pointer events go through the system
    /// event tap, which is only safe after the caller has checked what window is under the pointer.
    private func post(_ event: CGEvent, modifiers: UInt8) {
        event.flags = flags(modifiers)
        event.setIntegerValueField(.eventSourceUserData, value: remoteTag)
        if measureInput {
            FileHandle.standardError.write(Data("METRIC native_input_post at_ns=\(nanos(mach_absolute_time())) type=\(event.type.rawValue)\n".utf8))
        }
        // Keyboard delivery is process-specific. Pointer delivery uses the HID tap
        // only after the topmost window owner at that point has been checked.
        if let owner, event.type == .keyDown || event.type == .keyUp || event.type == .flagsChanged {
            if !owner.isTerminated { event.postToPid(owner.processIdentifier) }
        } else { event.post(tap: .cghidEventTap) }
    }

    /// Performs one remote input and returns a result dictionary.
    ///
    /// `input` has a `type`: `text` (`scalar`, a Unicode value), `key` (`keycode` 0...127 and `down`),
    /// `mouse` (`x`, `y`, `button` 0...2, `state` 0 move, 1 down, 2 up) or `scroll` (`x`, `y`, `dx`,
    /// `dy`), plus optional `modifiers` bits. `x` and `y` are in the encoded picture; they are
    /// mapped through `geometry` (window mode) or `screen` and `output` (whole-screen mode).
    ///
    /// Returns `["accepted": true]`, or `accepted: false` with a `reason`: `local_input` (the user is
    /// active; includes `pause_remaining_ms`), `letterbox` (outside the picture) or `occluded`
    /// (another app's window is on top). The first denied request asks macOS for the missing
    /// Accessibility or event-posting grant, then returns a named `HelperFailure.permission`.
    /// Throws `HelperFailure.permission` without the needed
    /// permissions, `HelperFailure.invalid` for malformed input and `HelperFailure.unavailable` if
    /// the target cannot be activated within half a second.
    func inject(_ input: [String: Any], geometry: WindowGeometry?, screen: CGRect?, output: CGSize) throws -> [String: Any] {
        guard AXIsProcessTrusted() else {
            requestAccessibilityPermission()
            throw HelperFailure.permission(DesktopPermission.accessibility.rawValue)
        }
        guard CGPreflightPostEventAccess() || CGRequestPostEventAccess() else {
            throw HelperFailure.permission(DesktopPermission.accessibility.rawValue)
        }
        guard let source else { throw HelperFailure.unavailable }
        // A window that started before Accessibility was allowed gets its AX element now (#615).
        geometry?.bindAccessibilityIfGranted()
        let idle = localIdleSeconds()
        guard idle >= 2 else { releaseHeld(); return ["accepted": false, "reason": "local_input", "pause_remaining_ms": (2-idle)*1000] }
        guard let type = input["type"] as? String else { throw HelperFailure.invalid }
        // Moves and scrolls (up to 120 a second) cannot change the window, so they take the
        // cheap paths below. Clicks and keys always re-check everything (#146).
        let isMove = type == "scroll" || (type == "mouse" && input["state"] as? UInt8 == 0)
        if type == "text" || type == "key" { geometry?.validateKeyboardTarget() }
        else if isMove { geometry?.followIfStale() }
        else { geometry?.follow() }
        guard geometry?.exists != false else { throw HelperFailure.unavailable }
        if let geometry, let app = NSRunningApplication(processIdentifier: geometry.pid) {
            if !app.isActive {
                guard app.activate(options: []) else { throw HelperFailure.unavailable }
                let deadline = ProcessInfo.processInfo.systemUptime+0.5
                while !app.isActive && ProcessInfo.processInfo.systemUptime < deadline {
                    _ = RunLoop.main.run(mode:.default,before:Date(timeIntervalSinceNow:0.005))
                }
                guard app.isActive else { throw HelperFailure.unavailable }
            }
            owner = app
            let uptime = ProcessInfo.processInfo.systemUptime
            let frontIsFresh = isMove && uptime - frontConfirmedAt < 0.5
            if !frontIsFresh, let window = geometry.window {
                frontConfirmedAt = uptime
                if axValue(window,kAXMinimizedAttribute as CFString) as? Bool == true {
                    _ = AXUIElementSetAttributeValue(window,kAXMinimizedAttribute as CFString,kCFBooleanFalse)
                }
                if axValue(window,kAXMainAttribute as CFString) as? Bool != true { _ = AXUIElementPerformAction(window,kAXRaiseAction as CFString) }
            }
        }
        guard localIdleSeconds() >= 2 else { releaseHeld(); return ["accepted":false,"reason":"local_input","pause_remaining_ms":max(0,2-localIdleSeconds())*1000] }
        let mods = input["modifiers"] as? UInt8 ?? 0
        try begin()
        if geometry == nil { owner = NSWorkspace.shared.frontmostApplication }
        if type == "text" {
            guard let scalar = input["scalar"] as? UInt32, let value = UnicodeScalar(scalar), scalar >= 32, !(127...159).contains(scalar) else { throw HelperFailure.invalid }
            let units = Array(String(value).utf16)
            // Committed Unicode text follows the viewer's layout; shortcuts use physical keys.
            // Posting both halves as one event preserves supplementary Unicode characters.
            for down in [true, false] {
                guard let event = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: down) else { throw HelperFailure.unavailable }
                units.withUnsafeBufferPointer { event.keyboardSetUnicodeString(stringLength: units.count, unicodeString: $0.baseAddress!) }
                post(event, modifiers: 0)
            }
        } else if type == "key" {
            guard let key = input["keycode"] as? UInt16, key <= 127, let down = input["down"] as? Bool,
                  let event = CGEvent(keyboardEventSource: source, virtualKey: key, keyDown: down) else { throw HelperFailure.invalid }
            if (54...62).contains(key) && key != 57 { event.type = .flagsChanged }
            post(event, modifiers: mods)
            if down { keys.insert(key) } else { keys.remove(key) }
        } else {
            guard let x = input["x"] as? Double, let y = input["y"] as? Double else { throw HelperFailure.invalid }
            let point: CGPoint?
            if let geometry { point = geometry.point(x:x,y:y) }
            else if let screen {
                point = mappedPoint(x:x,y:y,source:screen,output:output)
            } else { point = nil }
            guard let point else { return ["accepted": false, "reason": "letterbox"] }
            if let geometry {
                // Only the windows above the target can hide it: one small query, not the whole list.
                // An off-screen target, or a foreign window covering the point, refuses the event.
                if !geometry.onScreen { geometry.follow() }   // activation may just have brought it back
                guard geometry.onScreen, [nil, geometry.pid].contains(geometry.ownerCovering(point)) else { return ["accepted":false,"reason":"occluded"] }
            }
            lastPoint = point
            if type == "mouse" {
                guard let button = input["button"] as? UInt32, button <= 2, let state = input["state"] as? UInt8, state <= 2,
                      let mouseButton = CGMouseButton(rawValue:button) else { throw HelperFailure.invalid }
                let down: [CGEventType] = [.leftMouseDown,.rightMouseDown,.otherMouseDown]
                let up: [CGEventType] = [.leftMouseUp,.rightMouseUp,.otherMouseUp]
                let drag: [CGEventType] = [.leftMouseDragged,.rightMouseDragged,.otherMouseDragged]
                let eventType = state == 1 ? down[Int(button)] : state == 2 ? up[Int(button)] : buttons.contains(button) ? drag[Int(button)] : .mouseMoved
                guard let event = CGEvent(mouseEventSource: source, mouseType:eventType, mouseCursorPosition:point, mouseButton:mouseButton) else { throw HelperFailure.unavailable }
                post(event, modifiers:mods)
                if state == 1 { buttons.insert(button) } else if state == 2 { buttons.remove(button) }
            } else if type == "scroll" {
                guard let dx = input["dx"] as? Int32, let dy = input["dy"] as? Int32,
                      let event = CGEvent(scrollWheelEvent2Source:source, units:.pixel, wheelCount:2, wheel1:dy, wheel2:dx, wheel3:0) else { throw HelperFailure.invalid }
                event.location = point; post(event, modifiers:mods)
            } else { throw HelperFailure.invalid }
        }
        return ["accepted": true]
    }

    /// Lifts every remote key and button still held, so a dropped connection cannot leave a modifier
    /// stuck or a drag in progress.
    private func releaseHeld() {
        // Release held remote keys/buttons on disconnect, even during a local-input pause,
        // to prevent sticky modifiers or drags. These tagged releases are cleanup, not new control.
        for key in keys { if let e = CGEvent(keyboardEventSource:source,virtualKey:key,keyDown:false) { if (54...62).contains(key) && key != 57 { e.type = .flagsChanged }; post(e,modifiers:0) } }
        for button in buttons {
            let types: [CGEventType] = [.leftMouseUp,.rightMouseUp,.otherMouseUp]
            if let b = CGMouseButton(rawValue:button), let e = CGEvent(mouseEventSource:source,mouseType:types[Int(button)],mouseCursorPosition:lastPoint,mouseButton:b) { post(e,modifiers:0) }
        }
        keys.removeAll(); buttons.removeAll()
    }

    // Controller handover cleans held input even during a local-input pause;
    // capture and the local-activity monitor remain active for the new owner.
    /// Hands over control: releases held input and forgets the target app. The indicator and the
    /// local-activity monitor stay.
    func release() {
        releaseHeld(); owner = nil
    }

    /// Turns control on (releasing anything held first) or off (`stop`).
    func setActive(_ active: Bool) throws {
        if active { releaseHeld(); owner = nil; try begin() } else { stop() }
    }

    /// Releases held input and removes the indicator.
    func stop() {
        clock?.onLocal = nil
        releaseHeld(); owner = nil
        indicator?.orderOut(nil); indicator?.close(); indicator = nil
    }
}
