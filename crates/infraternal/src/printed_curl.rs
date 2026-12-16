//! The download words every command `up` and `server init` print for a person start with
//! (#1080, #1123).
//!
//! `up` never runs `curl` itself here: it prints commands a person pastes into a shell when
//! the install needs a fresh, checked copy of infraternal. Those commands download the
//! installer from the public site, and the installer then checks the signed release. The
//! download must not be steerable onto anything but HTTPS, or a network attacker who answers
//! one plain-HTTP redirect chooses the script the person runs.
//!
//! Every printed download line is built here, at compile time, so the Linux and Mac copies
//! cannot drift. The site, the install wizard and the installer's usage lines use the same
//! words (`CURL_HTTPS` in `apps/tracer/install-release.ts`), and a test there reads this file
//! to keep the two the same.

/// The words every printed download starts with, as a string literal so `concat!` can build
/// whole command lines from it at compile time:
/// - `-q` first, so no `.curlrc` can add options; `-fsSL` fails on an HTTP error, shows errors
///   but nothing else, and follows redirects;
/// - `--proto '=https'` allows only HTTPS for the address itself, and
///   `--proto-redir '=https'` only HTTPS for any redirect. curl's default lets a redirect go
///   to plain HTTP or FTP. `--proto` alone also binds redirects, since `--proto-redir` can
///   never widen it, but both are spelled out so neither silently depends on the other;
/// - `--tlsv1.2` refuses TLS older than 1.2, which curl only makes the floor by itself from
///   8.16 on.
///
/// `'=https'` is quoted: zsh reads a bare word that starts with `=` as a command lookup and
/// fails with `zsh: https not found`.
macro_rules! curl_https {
    () => {
        "curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2"
    };
}
/// Other modules build printed commands from these words by name (the guide command `server
/// init` prints when it is run without a scope), and tests check printed lines against them.
/// Builds without the server plugin have neither user, so the export would go unused there.
#[cfg(any(test, feature = "plugin-server"))]
pub(crate) use curl_https;

/// The printed command that saves the documented installer into the person's fresh folder
/// `$fresh`. It saves to a file rather than piping into `sh`: a failed `curl | sh` hands `sh`
/// nothing, which exits 0 and lets the commands after it run. Linux's `FRESH_COPY_COMMANDS`
/// and the Mac's `REINSTALL_COMMANDS` both print this line, so only builds with `up` have it.
#[cfg(all(machine_up, any(target_os = "linux", target_os = "macos")))]
pub(crate) const INSTALLER_DOWNLOAD: &str = concat!(
    curl_https!(),
    r#" https://infraternal.com/install.sh -o "$fresh/install.sh""#
);

/// Pins the printed download words in full.
#[cfg(test)]
mod tests {
    /// The download words, pinned in full (#1080). Every other test names `curl_https!` or
    /// [`super::INSTALLER_DOWNLOAD`], so this is the one place a dropped or changed flag shows.
    #[test]
    fn printed_downloads_force_https_and_tls_1_2() {
        assert_eq!(
            curl_https!(),
            "curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2"
        );
        #[cfg(all(machine_up, any(target_os = "linux", target_os = "macos")))]
        assert_eq!(
            super::INSTALLER_DOWNLOAD,
            r#"curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh -o "$fresh/install.sh""#
        );
    }
}
