/// The Mac's key sink for auto-type: it posts a run's keys to the one process
/// the press was made over (#888, plan slice S5).
///
/// Each key is a key down and a key up from a private event source, with the
/// flags set explicitly (empty, or Shift alone) and sent with `postToPid`, so
/// no other app and no global shortcut sees them. The strokes come from
/// ``AutoTypeKeyEvents``; see `Core/AutoTypeKeyCodes.swift` for the routes.
///
/// `postToPid` returns nothing, so this sink cannot see a dropped key. Its
/// "refused" answer covers only what it can check: the permission (checked
/// when the sink is made, before every run); that the process is still the
/// same one running the same program (``MacProcessMark``, read per key: its
/// kernel start time catches a pid reused by a new process, and its
/// executable path catches the process replacing its program with exec,
/// which keeps the pid and the start time; a process whose mark cannot be
/// read is refused);
/// and, on the key-code route, that the keyboard layout's input source is
/// still the one the run's map was built from. Whether a key arrived is only
/// ever proven by the probe, never assumed.
///
/// The per-key mark check is what the plan's per-group re-resolution of the
/// target's code identity stands on in this slice: a pid that still has the
/// mark it had when the sink was made is the same process running the same
/// program, so the identity checked at the press still holds. A new process
/// under the pid, or an exec into another program, fails it.
///
/// No character is ever logged. On the Unicode route a character's UTF-16
/// units live only in a two-unit stack buffer that is zeroed before the call
/// returns; no stroke or array ever holds the character.

import ApplicationServices
import CoreGraphics
import Darwin

/// Posts auto-type keys to one process.
final class MacAutoTypeKeySink: AutoTypeKeySink {
    /// The private event source, so the person's own held keys never mix in.
    private let source: CGEventSource
    /// The process pressed over.
    private let pid: Int32
    /// That process's mark, to tell it from a later process or program under the same pid.
    private let mark: MacProcessMark
    /// How characters become events.
    private let route: AutoTypeKeyRoute
    /// The layout at the start of the run, for the key-code route.
    private let layout: MacAutoTypeLayoutSnapshot?

    /// A sink for `pid` on `route`, or nil when a run may not start: the
    /// permission is missing, the process is gone or its mark cannot be read,
    /// the private event source cannot be made, or (key-code route) the layout
    /// cannot be read. `pressed` is the mark taken at the press
    /// (``MacAutoTypePress/mark``); a process that no longer holds it is
    /// refused, which closes the window between the press and this sink (an
    /// exec while the person picks an entry). It has no default: nil is only
    /// for a caller with no press, the Debug probe, and the mark is then read now.
    @MainActor
    init?(pid: Int32, route: AutoTypeKeyRoute, pressed: MacProcessMark?) {
        guard MacAutoTypePermission.current().granted, pid > 0, let mark = pressed ?? MacProcessMark.of(pid),
              mark.held(by: pid), let source = CGEventSource(stateID: .privateState) else { return nil }
        let layout = route == .keyCode ? MacAutoTypeLayout.current() : nil
        if route == .keyCode, layout == nil { return nil }
        self.source = source
        self.pid = pid
        self.mark = mark
        self.route = route
        self.layout = layout
    }

    /// See ``AutoTypeKeySink/post(_:to:)``. Main actor only: the input source
    /// calls are main-thread only, and the protocol requires it.
    @MainActor
    func post(_ key: AutoTypeKey, to target: Int32) -> Bool {
        guard target == pid, mark.held(by: pid) else { return false }
        if let layout, MacAutoTypeLayout.currentSourceID() != layout.sourceID { return false }
        guard let stroke = AutoTypeKeyEvents.stroke(for: key, route: route, layout: layout?.map) else { return false }
        // Both events are made before either is posted, so a failure never
        // leaves a key (or Shift) held down in the target.
        guard let down = CGEvent(keyboardEventSource: source, virtualKey: stroke.code, keyDown: true),
              let up = CGEvent(keyboardEventSource: source, virtualKey: stroke.code, keyDown: false) else {
            return false
        }
        for made in [down, up] {
            made.flags = stroke.shift ? .maskShift : []
            if let layout {
                made.setIntegerValueField(.keyboardEventKeyboardType, value: Int64(layout.map.keyboardType))
            }
            if route == .unicode, case let .scalar(scalar, _) = key { Self.setText(scalar, on: made) }
            made.postToPid(target)
        }
        return true
    }

    /// See ``AutoTypeKeySink/accepts(_:)``: on the key-code route, only what the
    /// layout read at the start of the run makes.
    func accepts(_ scalar: Unicode.Scalar) -> Bool {
        AutoTypeKeyEvents.canType(CollectionOfOne(scalar), route: route, layout: layout?.map)
    }

    /// See ``AutoTypeKeySink/acceptsEverything``: only the Unicode route.
    var acceptsEverything: Bool { route == .unicode }

    /// Sets `scalar` as the event's text through a two-unit stack buffer that is
    /// zeroed afterwards, so no heap copy of a secret's character is made here.
    private static func setText(_ scalar: Unicode.Scalar, on event: CGEvent) {
        withUnsafeTemporaryAllocation(of: UniChar.self, capacity: 2) { units in
            let value = scalar.value
            let count: Int
            if value < 0x10000 {
                units[0] = UniChar(value)
                count = 1
            } else {
                let above = value - 0x10000
                units[0] = UniChar(0xD800 + (above >> 10))
                units[1] = UniChar(0xDC00 + (above & 0x3FF))
                count = 2
            }
            if let base = units.baseAddress {
                event.keyboardSetUnicodeString(stringLength: count, unicodeString: base)
                _ = memset_s(base, 2 * MemoryLayout<UniChar>.stride, 0, 2 * MemoryLayout<UniChar>.stride)
            }
        }
    }
}

/// What names one process running one program, from public calls only: its
/// kernel start time (a reused pid comes with a later one) and the path of its
/// executable (exec keeps the pid and the start time, but exec into another
/// program changes the path).
///
/// The kernel also keeps a pid version that exec moves, but the call that
/// reads it has no public header in the SDK; declaring its struct and flavor
/// by hand would depend on an unpublished layout that could change without
/// notice, so it is not used. What the path cannot see: a re-exec of the same
/// path after the file there was replaced. The code identity re-check per
/// guarded group, wired with the press in S9, covers that case.
struct MacProcessMark: Equatable {
    /// Seconds part of the start time.
    let seconds: UInt64
    /// Microseconds part of the start time.
    let microseconds: UInt64
    /// The executable's path as the kernel reports it, in its own bytes.
    let executable: [UInt8]

    /// The buffer size `proc_pidpath` takes at most (and accepts): the
    /// header's PROC_PIDPATHINFO_MAXSIZE, which is `4 * MAXPATHLEN`. Swift
    /// cannot import that macro (it is an expression), so it is rebuilt here.
    private static let pathCapacity = 4 * Int(MAXPATHLEN)

    /// The mark of `pid`, or nil when the process is gone or either part
    /// cannot be read. Read once, when the mark is taken.
    static func of(_ pid: Int32) -> MacProcessMark? {
        guard let start = startTime(pid) else { return nil }
        let path = withPath(pid) { Array($0) }
        guard let path else { return nil }
        return MacProcessMark(seconds: start.seconds, microseconds: start.microseconds, executable: path)
    }

    /// Whether `pid` still has this mark. Two system calls and an in-place
    /// compare, no heap copy, because it runs before every key (the Debug
    /// probe times it). Anything unreadable answers false.
    func held(by pid: Int32) -> Bool {
        guard let start = Self.startTime(pid), start.seconds == seconds, start.microseconds == microseconds else {
            return false
        }
        return Self.withPath(pid) { $0.elementsEqual(executable) } ?? false
    }

    /// The kernel start time of `pid`, or nil when it cannot be read.
    private static func startTime(_ pid: Int32) -> (seconds: UInt64, microseconds: UInt64)? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size, bsd.pbi_pid == UInt32(pid) else {
            return nil
        }
        return (bsd.pbi_start_tvsec, bsd.pbi_start_tvusec)
    }

    /// Calls `body` with the executable path of `pid` in a temporary buffer,
    /// or returns nil when it cannot be read.
    private static func withPath<Answer>(_ pid: Int32, _ body: (UnsafeBufferPointer<UInt8>) -> Answer) -> Answer? {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: pathCapacity) { buffer in
            let length = proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count))
            guard length > 0, let base = buffer.baseAddress else { return nil }
            return body(UnsafeBufferPointer(start: base, count: Int(length)))
        }
    }
}

/// The run's real waits: a pause or key delay the sequence asked for, or a poll
/// while focus comes back or settles. Each is capped by the sequence limits or
/// ``AutoTypeRunTiming``.
struct MacAutoTypeClock: AutoTypeRunClock {
    /// See ``AutoTypeRunClock/wait(milliseconds:)``.
    func wait(milliseconds: Int) async {
        // sleep: the run's waits are real by design; every one is capped.
        try? await Task.sleep(nanoseconds: UInt64(max(milliseconds, 0)) * 1_000_000)
    }
}

/// The in-process check and request of ``AutoTypePermission``.
enum MacAutoTypePermission {
    /// The permission as this process holds it now.
    static func current() -> AutoTypePermission {
        AutoTypePermission(accessibility: AXIsProcessTrusted(), postEvents: CGPreflightPostEventAccess())
    }

    /// Asks macOS for both parts: the Accessibility prompt, and the request to
    /// post events. Call only when the person turns auto-type on, never at
    /// launch (owner question 3's default; the Shortcuts page in plan slice S6
    /// is the caller).
    static func request() {
        let prompt = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        _ = AXIsProcessTrustedWithOptions([prompt: true] as CFDictionary)
        _ = CGRequestPostEventAccess()
    }
}
