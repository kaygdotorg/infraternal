/// What a press of the auto-type shortcut must ask before the card lists
/// anything, and how long an answer holds (#888, plan slice S4, "Unlock gate per
/// device").
///
/// The rules are the design paper's (`docs/design/secrets-auto-type.md`, "Does a
/// press ask for the passkey or Touch ID?") over the presets paper's clocks
/// (`docs/design/secrets-unlock-presets.md`). Two rules come before the preset
/// and no preset relaxes them:
/// - a vault whose device switch "Ask every time" is on asks on every press;
/// - a vault with a second password needs that password typed again once its
///   fixed clock ends; Touch ID or the passkey never stands in for it, and a
///   press never slides that clock.
///
/// Then the preset table: Careful asks on every press; Relaxed and Balanced open
/// the card at once while the app is unlocked; a locked app asks first in every
/// preset. They differ only in their clocks.
///
/// The preset is this device's own (D503). It is read through
/// ``AutoTypePresetStore``; a preset that is missing, unreadable or fails to load
/// counts as **Careful**, the strictest, never as the default. The "Ask every
/// time" switches are device state in the same record, never vault data, so a
/// hostile server or a collaborator editing the vault cannot turn one off.
///
/// Everything here is pure: the clock's "now" is passed in, so tests need no
/// waiting.

import Foundation

/// A vault, named by its id. The card and the gate keep ids, never contents.
struct AutoTypeVaultID: Hashable, Sendable {
    /// The vault's id.
    let raw: String
}

/// This device's preset (D503).
enum AutoTypePreset: Hashable, Sendable, CaseIterable {
    /// The loosest: long clocks.
    case relaxed
    /// The default after sign-in.
    case balanced
    /// The strictest: Touch ID or the passkey on every press, nothing kept.
    case careful

    /// How long the app stays unlocked without use, in seconds (paper table).
    var appCloseAfter: TimeInterval {
        switch self {
        case .relaxed: 60 * 60
        case .balanced: 15 * 60
        case .careful: 2 * 60
        }
    }

    /// How long a typed second password holds, in seconds, from the moment it was
    /// typed; zero means it is never kept (the presets paper's clock C).
    var secondPasswordHolds: TimeInterval {
        switch self {
        case .relaxed: 15 * 60
        case .balanced: 5 * 60
        case .careful: 0
        }
    }
}

/// The device record the gate reads: the preset and the vaults whose "Ask every
/// time" switch is on. Read and written as one record, so the two never disagree.
struct AutoTypeDeviceSettings: Equatable, Sendable {
    /// This device's preset.
    var preset: AutoTypePreset
    /// The vaults that ask on every press, whatever the preset.
    var askEveryTime: Set<AutoTypeVaultID>
}

/// What the preset store answered.
enum AutoTypePresetRead: Equatable, Sendable {
    /// The record as stored.
    case found(AutoTypeDeviceSettings)
    /// No record exists.
    case missing
    /// A record exists but does not parse.
    case corrupt
    /// The store could not be read (a keychain or file error other than not found).
    case failed
}

/// Where this device keeps its preset record. The real store lives in the Mac
/// Secrets work and is wired in plan slice S9; until then a fake stands in.
@MainActor
protocol AutoTypePresetStore {
    /// Reads the record.
    func read() -> AutoTypePresetRead
}

/// The settings a read gives the gate.
extension AutoTypePresetRead {
    /// The settings the gate uses. Anything but a found record means Careful,
    /// which asks on every press, so no switch needs to be known.
    var settings: AutoTypeDeviceSettings {
        if case let .found(settings) = self { return settings }
        return AutoTypeDeviceSettings(preset: .careful, askEveryTime: [])
    }
}

/// How this Mac can ask a person to unlock.
enum AutoTypeUnlockRoute: Hashable, Sendable {
    /// Touch ID.
    case touchID
    /// The passkey, for a Mac without Touch ID.
    case passkey
    /// Neither is available: a gate that must ask refuses.
    case none
}

/// Why the gate asks.
enum AutoTypeAskReason: Hashable, Sendable {
    /// The app is locked.
    case locked
    /// Careful asks on every press.
    case careful
    /// The vault's "Ask every time" switch is on.
    case askEveryTime
}

/// What the gate decided for one press.
enum AutoTypeGateDecision: Hashable, Sendable {
    /// The card lists entries at once.
    case open
    /// Touch ID or the passkey first, for `reason`.
    case ask(AutoTypeUnlockRoute, AutoTypeAskReason)
    /// The vault's second password must be typed again first.
    case secondPassword
    /// The gate must ask but this Mac has no way to: nothing is listed.
    case refused
}

/// The clocks a press is judged against, as times the caller keeps.
struct AutoTypeHolds: Equatable, Sendable {
    /// When the app was last used, or nil when it is locked.
    var lastUse: Date?
    /// When each vault's second password was last typed.
    var secondPasswordTyped: [AutoTypeVaultID: Date] = [:]
}

/// The gate's rules.
enum AutoTypeGate {
    /// What a press at `now` must ask for `vault`.
    ///
    /// Order matters and follows the paper: an app that is locked or has closed
    /// asks first; then a vault's second password, which no unlock replaces; then
    /// Careful, and "Ask every time", which ask on every press. A gate that must
    /// ask with no route refuses.
    ///
    /// `typedThisPress` says the second password was typed during this press. It
    /// counts for this press only, so Careful, which never keeps the second
    /// password, still lets a vault open: "never kept" means asked on every press,
    /// not never usable. The caller drops it when the press ends.
    static func decide(
        vault: AutoTypeVaultID, hasSecondPassword: Bool, settings: AutoTypeDeviceSettings,
        holds: AutoTypeHolds, route: AutoTypeUnlockRoute, now: Date, typedThisPress: Bool = false
    ) -> AutoTypeGateDecision {
        let preset = settings.preset
        func ask(_ reason: AutoTypeAskReason) -> AutoTypeGateDecision {
            route == .none ? .refused : .ask(route, reason)
        }
        guard appUnlocked(holds, preset: preset, now: now) else { return ask(.locked) }
        if hasSecondPassword, !typedThisPress, !secondPasswordHolds(vault, holds, preset: preset, now: now) {
            return .secondPassword
        }
        if preset == .careful { return ask(.careful) }
        if settings.askEveryTime.contains(vault) { return ask(.askEveryTime) }
        return .open
    }

    /// Whether the app is still unlocked at `now`: used within the preset's
    /// close time. A clock that runs backwards counts as closed.
    static func appUnlocked(_ holds: AutoTypeHolds, preset: AutoTypePreset, now: Date) -> Bool {
        guard let last = holds.lastUse else { return false }
        let idle = now.timeIntervalSince(last)
        return idle >= 0 && idle < preset.appCloseAfter
    }

    /// Whether `vault`'s second password still holds at `now`. It runs from the
    /// moment it was typed, never from a press, and Careful never keeps it.
    static func secondPasswordHolds(
        _ vault: AutoTypeVaultID, _ holds: AutoTypeHolds, preset: AutoTypePreset, now: Date
    ) -> Bool {
        guard preset.secondPasswordHolds > 0, let typed = holds.secondPasswordTyped[vault] else { return false }
        let age = now.timeIntervalSince(typed)
        return age >= 0 && age < preset.secondPasswordHolds
    }

    /// The holds after a press at `now` that went through: the press counts as a
    /// use and slides the app's clock; the second-password clock never moves.
    static func afterPress(_ holds: AutoTypeHolds, now: Date) -> AutoTypeHolds {
        var next = holds
        if next.lastUse != nil { next.lastUse = now }
        return next
    }

    /// The holds after the preset changed from `old` to `new`. Any change closes
    /// the card and wipes a run (the caller does that). A tighter preset also
    /// closes the opened vaults: the app locks and every typed second password is
    /// dropped, so the next press asks under the new preset's rules.
    static func afterPresetChange(_ holds: AutoTypeHolds, from old: AutoTypePreset, to new: AutoTypePreset) -> AutoTypeHolds {
        guard new.secondPasswordHolds < old.secondPasswordHolds || new.appCloseAfter < old.appCloseAfter else {
            return holds
        }
        return AutoTypeHolds(lastUse: nil, secondPasswordTyped: [:])
    }
}
