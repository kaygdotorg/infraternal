//! What `server init` says about the kind of server before it changes anything (#1123).
//!
//! `server init` makes one of two servers. The system server (`--system`, root) is the one
//! devices use: it runs under its own account (D436), ends TLS with the person's certificate
//! behind port 443, and sets the server's own computer up as a device (D512). A per-user server
//! (`--user`, D18's per-user install, D395's per-user folders) runs only for the person who
//! made it: no certificate, no port 443, no device for the computer. It is a test server.
//!
//! With neither flag, init used to make a per-user server without a word, and a person
//! following the release on a fresh computer ended up with a server no device could join
//! (kayg, 2026-12-16). The owner's ruling (orch, 2026-12-16, #1123): with neither flag, init
//! refuses before it changes anything, for root too, names both choices and prints the
//! guide's `--system` command; `--user` still makes the test server and says what it lacks.
//!
//! The `--system` command printed is the one in `docs/user/10-start/10-install.md`, run with
//! this program when only root can change it. Otherwise root would refuse to run it as a
//! service (`install::check_root_service_program`), so the text says that first and prints
//! the installer, which puts the release in `/opt/infraternal`, a folder only root can change.

use std::path::Path;

/// Where the installer puts the release by default, and so the program the guide runs.
const RELEASE_PROGRAM: &str = "/opt/infraternal/infraternal";

/// The guide's `server init --system` options after the program, one per line as the guide
/// shows them, each line but the last ending in ` \` so the block pastes as one command.
const SYSTEM_OPTIONS: &str = " server init --system \\
  --public-origin https://<domain> \\
  --tls-cert <certificate.pem> --tls-key <key.pem> \\
  --host-firewall-allow '*,*,tcp,22' \\
  --host-firewall-allow '*,*,tcp,443'";

/// The guide's download command, which checks the signed release and puts it in
/// `/opt/infraternal` (docs/user/10-start/10-install.md, section 1).
const INSTALLER_RUN: &str = concat!(
    crate::printed_curl::curl_https!(),
    " https://infraternal.com/install.sh | sh"
);

/// `program` as one shell word a person can paste, or `None` when its path holds anything
/// but letters, digits and `/._+-`. A path is printed only after it passed a trust check
/// (root-only here, `up`'s own for init's closing `up` command), but a quote, a space or a
/// control character in it would still need quoting rules the person must trust, so those
/// paths are never printed: callers name a path that needs none instead.
pub(crate) fn plain_word(program: &Path) -> Option<&str> {
    program.to_str().filter(|text| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._+-".contains(&byte))
    })
}

/// How to make the system server from here: the `--system` command, indented two spaces
/// with its option lines four, between blank lines, after "Run:".
///
/// `root_only` is this program's path when only root can change it and every folder above it
/// (the check `server init --system` makes before it writes a unit), else `None`: then the
/// text first says why this copy won't do and prints the installer, and the command runs the
/// release the installer puts in `/opt/infraternal`.
fn system_steps(root_only: Option<&Path>) -> String {
    let options = SYSTEM_OPTIONS.replace("\n  ", "\n    ");
    match root_only.and_then(plain_word) {
        Some(program) => format!("Run:\n\n  sudo {program}{options}\n"),
        None => format!(
            "This copy of infraternal is in a folder that an account other than root can change, so root won't run it as a service. Put the release in /opt/infraternal, a folder only root can change, with the installer, which checks the signed release and asks for your administrator password:\n\n  {INSTALLER_RUN}\n\nThen run:\n\n  sudo {RELEASE_PROGRAM}{options}\n"
        ),
    }
}

/// The headline of the refusal when neither `--system` nor `--user` was given.
pub(crate) const NO_SCOPE_HEADLINE: &str =
    "Choose the kind of server: --system or --user. Nothing was changed.";

/// What `server init` prints under [`NO_SCOPE_HEADLINE`]: both kinds of server, what each
/// gives, and the steps to the system server ([`system_steps`]).
pub(crate) fn no_scope(root_only: Option<&Path>) -> String {
    format!(
        "A system server is the one devices use. It runs under its own account, answers on port 443 with your certificate, and sets this computer up as a device too. It needs root. {}\nA per-user test server runs only for you: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. To make one, run server init again with --user.",
        system_steps(root_only)
    )
}

/// The note `server init --user` prints before it asks to start the service: what the
/// per-user test server lacks, and the steps to the system server instead.
pub(crate) fn user_note(root_only: Option<&Path>) -> String {
    format!(
        "This makes a per-user test server: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. The server devices use is a system server. {}",
        system_steps(root_only)
    )
}

#[cfg(test)]
mod tests {
    //! The exact scope texts (#1123), and that the printed command is the guide's.

    use super::{RELEASE_PROGRAM, SYSTEM_OPTIONS, no_scope, user_note};
    use std::path::Path;

    /// The system command for a root-only program, as the guide prints it.
    const ROOT_ONLY_COMMAND: &str = "  sudo /opt/infraternal/infraternal server init --system \\
    --public-origin https://<domain> \\
    --tls-cert <certificate.pem> --tls-key <key.pem> \\
    --host-firewall-allow '*,*,tcp,22' \\
    --host-firewall-allow '*,*,tcp,443'";

    /// The installer line as printed.
    const INSTALLER: &str = "  curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh | sh";

    /// The command printed is the guide's, byte for byte, so the two cannot drift.
    #[test]
    fn the_system_command_is_the_guides() {
        let guide = include_str!("../../../docs/user/10-start/10-install.md");
        assert!(
            guide.contains(&format!("sudo {RELEASE_PROGRAM}{SYSTEM_OPTIONS}\n```")),
            "the install guide's server init block changed"
        );
        assert!(guide.contains(INSTALLER.trim_start()));
    }

    /// Run from a program only root can change, the refusal names both kinds and prints the
    /// `--system` command with that program's path.
    #[test]
    fn no_scope_from_a_root_only_program_prints_its_command() {
        assert_eq!(
            no_scope(Some(Path::new("/opt/infraternal/infraternal"))),
            format!(
                "A system server is the one devices use. It runs under its own account, answers on port 443 with your certificate, and sets this computer up as a device too. It needs root. Run:\n\n{ROOT_ONLY_COMMAND}\n\nA per-user test server runs only for you: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. To make one, run server init again with --user."
            )
        );
    }

    /// Run from a program another account can change (a download in a home folder), the
    /// refusal says so first, prints the installer, then the command from /opt/infraternal.
    #[test]
    fn no_scope_from_a_home_folder_prints_the_installer_first() {
        assert_eq!(
            no_scope(None),
            format!(
                "A system server is the one devices use. It runs under its own account, answers on port 443 with your certificate, and sets this computer up as a device too. It needs root. This copy of infraternal is in a folder that an account other than root can change, so root won't run it as a service. Put the release in /opt/infraternal, a folder only root can change, with the installer, which checks the signed release and asks for your administrator password:\n\n{INSTALLER}\n\nThen run:\n\n{ROOT_ONLY_COMMAND}\n\nA per-user test server runs only for you: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. To make one, run server init again with --user."
            )
        );
    }

    /// A root-only program whose path a shell would need quoting for takes the installer's
    /// path instead of a quoted one.
    #[test]
    fn a_path_needing_quotes_is_never_printed() {
        for path in [
            "/opt/my infraternal/infraternal",
            "/opt/a'b/infraternal",
            "/opt/a\nb",
        ] {
            let text = no_scope(Some(Path::new(path)));
            assert!(!text.contains(path), "{text}");
            assert!(text.contains(INSTALLER), "{text}");
        }
        let text = no_scope(Some(Path::new("/srv/infra-1.2_x/infraternal")));
        assert!(
            text.contains("  sudo /srv/infra-1.2_x/infraternal server init --system \\\n"),
            "{text}"
        );
    }

    /// `--user` says what the test server lacks and how to make the system server.
    #[test]
    fn the_user_note_names_what_the_test_server_lacks() {
        assert_eq!(
            user_note(Some(Path::new("/opt/infraternal/infraternal"))),
            format!(
                "This makes a per-user test server: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. The server devices use is a system server. Run:\n\n{ROOT_ONLY_COMMAND}\n"
            )
        );
        let note = user_note(None);
        assert!(
            note.starts_with("This makes a per-user test server: it has no certificate, doesn't answer on port 443, and doesn't set this computer up as a device. The server devices use is a system server. This copy of infraternal is in a folder that an account other than root can change"),
            "{note}"
        );
        assert!(note.contains(INSTALLER), "{note}");
    }
}
