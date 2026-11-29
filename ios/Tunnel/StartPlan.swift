/// Decides what one tunnel start does with the saved join (#580).

import Foundation

/// What the extension does when the system starts it.
enum StartPlan: Equatable {
    /// Bring the saved join back. With none saved, the resume reports that.
    case resume
    /// Prepare for a new join: erase whatever an earlier one left behind.
    case joinFresh
    /// Run only so the app can ask for the erase.
    case forget

    /// The plan for a start with the app's options, where `savedHere` says that a
    /// join is saved for this VPN profile, or cannot be read.
    ///
    /// A saved join is reused even when the app asks to join, as after it lost its
    /// own record: a second join would add a second device. Without one, a new
    /// join must not meet an old mesh key, which the server would refuse as
    /// another device's.
    static func of(join: Bool, forget: Bool, savedHere: Bool) -> StartPlan {
        if forget { return .forget }
        return join && !savedHere ? .joinFresh : .resume
    }
}
