/// Says where a join stopped after its approval (#580, #669).

import Foundation

/// The words the extension shows and logs when a join fails.
///
/// They name the step, an HTTP status or an error's case or number. They never
/// carry an error's own text, a reply, the invitation, a code or a key.
enum JoinStop {
    /// What the join was doing.
    enum Step: String {
        /// Building the certificate request from the approved invitation.
        case request = "preparing the join request"
        /// Sending that request to the server and reading its reply.
        case server = "asking the server to enroll this device"
        /// Checking the certificate in the reply.
        case certificate = "checking the certificate from the server"
        /// Starting the mesh engine in the extension.
        case mesh = "starting the mesh engine"
        /// Opening the device link and waiting for its first policy.
        case link = "opening the device link"
        /// Connecting the system's packet flow.
        case packets = "starting the packet flow"
    }

    /// The server answered the certificate request with something else than success.
    static func refused(status: Int) -> String {
        "The server refused the join (HTTP \(status))."
    }

    /// A step failed with `error`.
    static func failed(at step: Step, by error: Error) -> String {
        "The join stopped while \(step.rawValue) (\(name(of: error)))."
    }

    /// A short name for an error that leaves out anything it carries.
    private static func name(of error: Error) -> String {
        if let error = error as? URLError { return "network error \(error.code.rawValue)" }
        let mirror = Mirror(reflecting: error)
        // A case without values prints as its own name.
        if mirror.displayStyle == .enum, mirror.children.isEmpty {
            return "\(type(of: error)).\(error)"
        }
        return "\(type(of: error)), code \((error as NSError).code)"
    }
}
