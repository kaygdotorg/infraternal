/// Auto-type's global shortcuts on the Mac: registering them with the system,
/// taking the press snapshot when one fires, and recording new keys on the
/// Shortcuts page (#888, plan slice S6).
///
/// Each active row is registered with `RegisterEventHotKey`, exclusive, so
/// keys another app already registered fail with "held elsewhere" instead of
/// both apps firing. The system delivers the press to the application event
/// target, which runs on the main thread. The handler's first act is the press
/// snapshot (focus, then the process mark, then the code identity), before the
/// card or anything else of ours can move focus; only then is the action
/// handed on.
///
/// A registered shortcut hears only its own chord; nothing here watches other
/// keys. The recorder sees keys only while the Shortcuts page records and our
/// own window has them (a local monitor, never a global one).

import AppKit
import Carbon

/// What was written down the moment a shortcut fired.
struct MacAutoTypePress {
    /// Which action fired.
    let action: AutoTypeAction
    /// Focus at the press: process, window, element, role, title.
    let focus: AutoTypeFocus
    /// The pressed process's mark, so the run can tell it is still the same
    /// process and program; nil when it could not be read, or focus moved to
    /// another process during the snapshot (a run then refuses).
    let mark: MacProcessMark?
    /// The pressed process's checked code identity.
    let identity: AutoTypeAppIdentity
    /// Nanoseconds from the press event's own time stamp to the snapshot being
    /// complete, for the probe's timing.
    let snapshotNanoseconds: UInt64
}

/// The system objects behind a registrar: its registered shortcuts and its
/// press handler. Kept in a box of their own so they are released with the
/// registrar, from its deinit, which cannot reach main-actor state. Touched
/// only on the main thread (registration, the handler, and the registrar's
/// release), which is why it is unchecked Sendable.
private final class MacHotKeyRegistrations: @unchecked Sendable {
    /// The registered shortcuts, by action.
    var refs: [AutoTypeAction: EventHotKeyRef] = [:]
    /// The press handler on the application event target.
    var handler: EventHandlerRef?

    /// Unregisters every shortcut.
    func unregisterAll() {
        for ref in refs.values { UnregisterEventHotKey(ref) }
        refs = [:]
    }

    /// Removes the press handler, so nothing points at a registrar that is gone.
    func removeHandler() {
        if let handler { RemoveEventHandler(handler) }
        handler = nil
    }

    /// Releases everything with its registrar. The registrar must be released
    /// on the main thread, where presses are dispatched; a release anywhere
    /// else fails here loudly instead of racing a press.
    deinit {
        dispatchPrecondition(condition: .onQueue(.main))
        unregisterAll()
        removeHandler()
    }
}

/// Registers auto-type's shortcuts and reports their presses. The system's
/// handler holds an unretained pointer to the registrar, so the handler is
/// installed only while something is registered and removed when the set goes
/// empty or the registrar is released; and a press is taken only for a
/// shortcut this registrar holds, so another registrar's press passes on.
@MainActor
final class MacAutoTypeHotKeys {
    /// The tag every registration carries, so a press from another source is ignored.
    private static let signature: OSType = 0x6966_7441
    /// The last registrar number handed out; see ``tag``.
    private static var lastTag: UInt32 = 0
    /// This registrar's own number, in the high bits of every registration id,
    /// so two registrars in one process never take each other's presses.
    private let tag: UInt32
    /// The registered shortcuts and the handler.
    private let registrations = MacHotKeyRegistrations()
    /// Reads focus for the snapshot.
    private let reader = MacAutoTypeFocusReader()
    /// Resolves the pressed process's code identity.
    private let identities = AutoTypeCodeIdentityResolver(resolver: CodeIdentityResolver<MacCodeSigning>.system)
    /// Called with each press, after its snapshot.
    var onPress: (MacAutoTypePress) -> Void = { _ in }

    /// A registrar with no shortcuts yet.
    init() {
        Self.lastTag += 1
        tag = Self.lastTag
    }

    /// Registers exactly `shortcuts`, unregistering every other, and answers
    /// which could not be registered. An empty set unregisters all and removes
    /// the handler.
    func apply(_ shortcuts: [AutoTypeAction: AutoTypeShortcut]) -> [AutoTypeAction: AutoTypeHotKeyFailure] {
        registrations.unregisterAll()
        guard !shortcuts.isEmpty else {
            registrations.removeHandler()
            return [:]
        }
        installHandler()
        guard registrations.handler != nil else {
            return Dictionary(uniqueKeysWithValues: shortcuts.keys.map { ($0, .refused) })
        }
        var failures: [AutoTypeAction: AutoTypeHotKeyFailure] = [:]
        for (action, shortcut) in shortcuts {
            var ref: EventHotKeyRef?
            let id = EventHotKeyID(signature: Self.signature, id: tag << 8 | Self.number(of: action))
            let status = RegisterEventHotKey(UInt32(shortcut.keyCode), Self.carbonModifiers(shortcut.modifiers), id,
                                             GetApplicationEventTarget(), OptionBits(kEventHotKeyExclusive), &ref)
            if status == noErr, let ref {
                registrations.refs[action] = ref
            } else {
                failures[action] = status == OSStatus(eventHotKeyExistsErr) ? .heldElsewhere : .refused
            }
        }
        if registrations.refs.isEmpty { registrations.removeHandler() }
        return failures
    }

    /// Installs the press handler once.
    private func installHandler() {
        guard registrations.handler == nil else { return }
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let me = Unmanaged.passUnretained(self).toOpaque()
        let installed = InstallEventHandler(GetApplicationEventTarget(), { _, event, context in
            guard let event, let context else { return OSStatus(eventNotHandledErr) }
            var id = EventHotKeyID()
            let status = GetEventParameter(event, EventParamName(kEventParamDirectObject),
                                           EventParamType(typeEventHotKeyID), nil,
                                           MemoryLayout<EventHotKeyID>.size, nil, &id)
            guard status == noErr, id.signature == MacAutoTypeHotKeys.signature else {
                return OSStatus(eventNotHandledErr)
            }
            let delivered = GetEventTime(event)
            let keys = Unmanaged<MacAutoTypeHotKeys>.fromOpaque(context).takeUnretainedValue()
            // The application event target's handlers run on the main thread.
            let taken = MainActor.assumeIsolated { keys.pressed(id.id, delivered: delivered) }
            return taken ? noErr : OSStatus(eventNotHandledErr)
        }, 1, &spec, me, &registrations.handler)
        // A handler that failed to install would leave registrations whose
        // presses do nothing; forget it so apply reports every row refused.
        if installed != noErr { registrations.handler = nil }
    }

    /// Takes the snapshot for the press of registration `number`, then reports
    /// it. Returns false for a number this registrar does not hold.
    private func pressed(_ number: UInt32, delivered: EventTime) -> Bool {
        guard number >> 8 == tag,
              let action = AutoTypeAction.allCases.first(where: { Self.number(of: $0) == number & 0xFF }),
              registrations.refs[action] != nil else { return false }
        // Nothing of ours has run yet. The pid and its mark first, so an exec
        // during the slower reads below cannot change what the mark names;
        // then the rest of focus, then the code identity.
        let pid = reader.focusedPid()
        let mark = pid > 0 ? MacProcessMark.of(pid) : nil
        let focus = reader.focus()
        let identity = identities.identity(ofProcess: focus.pid)
        let took = max(GetCurrentEventTime() - delivered, 0)
        onPress(MacAutoTypePress(action: action, focus: focus, mark: focus.pid == pid ? mark : nil,
                                 identity: identity, snapshotNanoseconds: UInt64(took * 1_000_000_000)))
        return true
    }

    /// The registration number of `action`: its place in the list, from 1.
    private static func number(of action: AutoTypeAction) -> UInt32 {
        UInt32((AutoTypeAction.allCases.firstIndex(of: action) ?? 0) + 1)
    }

    /// `modifiers` in the form the registration takes.
    private static func carbonModifiers(_ modifiers: AutoTypeModifiers) -> UInt32 {
        var bits = 0
        if modifiers.contains(.command) { bits |= cmdKey }
        if modifiers.contains(.control) { bits |= controlKey }
        if modifiers.contains(.option) { bits |= optionKey }
        if modifiers.contains(.shift) { bits |= shiftKey }
        return UInt32(bits)
    }
}

/// What the person pressed while a row records.
enum MacAutoTypeRecorded: Equatable {
    /// A combination to propose for the row.
    case shortcut(AutoTypeShortcut)
    /// Escape alone: keep the old keys.
    case cancel
    /// Delete alone: clear the keys.
    case clear
}

/// Records new keys for the Shortcuts page: while it runs, every key down in
/// our own app goes to it and nowhere else. Leaving the app while recording
/// counts as Escape, so the shortcuts (unregistered while a row records) come
/// back at once instead of when the person returns.
@MainActor
final class MacAutoTypeShortcutRecorder {
    /// Posted when this app comes to the front, so the page reads the
    /// permission again (the person may have just allowed it in System Settings).
    static let appBecameActive = NSApplication.didBecomeActiveNotification
    /// The local key monitor while recording.
    private var monitor: Any?
    /// The observer that cancels recording when this app stops being active.
    private var resign: NSObjectProtocol?

    /// A recorder that is not recording. Nonisolated, so a view can make one
    /// as a stored property's initial value.
    nonisolated init() {}

    /// Starts recording; `got` receives each press until ``stop()``.
    func start(_ got: @escaping (MacAutoTypeRecorded) -> Void) {
        stop()
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            got(Self.recorded(keyCode: event.keyCode, flags: event.modifierFlags))
            return nil
        }
        resign = NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification,
                                                        object: nil, queue: .main) { _ in got(.cancel) }
    }

    /// Stops recording.
    func stop() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        if let resign { NotificationCenter.default.removeObserver(resign) }
        resign = nil
    }

    /// What a key down means while recording. Pure, so the monitor's handler
    /// can call it whatever its isolation.
    private nonisolated static func recorded(keyCode: UInt16, flags: NSEvent.ModifierFlags) -> MacAutoTypeRecorded {
        var modifiers: AutoTypeModifiers = []
        if flags.contains(.control) { modifiers.insert(.control) }
        if flags.contains(.option) { modifiers.insert(.option) }
        if flags.contains(.shift) { modifiers.insert(.shift) }
        if flags.contains(.command) { modifiers.insert(.command) }
        if modifiers.isEmpty, keyCode == 0x35 { return .cancel }
        if modifiers.isEmpty, keyCode == 0x33 || keyCode == 0x75 { return .clear }
        return .shortcut(AutoTypeShortcut(keyCode: keyCode, modifiers: modifiers))
    }
}
