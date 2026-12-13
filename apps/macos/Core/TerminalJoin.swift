/// Hands a join to Terminal while the app can't show a join link itself (#876, D532).
///
/// A new device joins by a link an administrator approves. Until the app shows that
/// link, the bundled command answers `__app join` with the stop `terminal_join`, and
/// the app opens Terminal running `infraternal up <server>` instead. That command
/// prints the link and waits there.
///
/// Terminal gets a small script to open as a document. Opening a document needs no
/// Apple Events, so the app asks for no permission to control another app. The
/// script removes itself as it starts and then becomes the command, so nothing of it
/// stays behind and closing the window ends the join.

import Foundation

/// The script Terminal runs for a join.
enum TerminalJoin {
    /// The words of the join: the bundled `command`, `up` and the checked server origin.
    /// The app uses its own copy of the command, so the join works before the command
    /// link is on the person's PATH.
    static func arguments(command: URL, server: String) -> [String] {
        [command.path, "up", server]
    }

    /// The script text for `arguments`. Each word is quoted on its own, so a path or
    /// an address can never become shell syntax. `$0` is the script's own path when
    /// Terminal runs it, so the script deletes itself and its private folder before
    /// it runs anything else.
    static func script(_ arguments: [String]) -> String {
        "#!/bin/sh\n"
            + "rm -f -- \"$0\"\n"
            + "rmdir -- \"${0%/*}\" 2>/dev/null\n"
            + "exec " + arguments.map(HelperInstall.quoted).joined(separator: " ") + "\n"
    }
}
