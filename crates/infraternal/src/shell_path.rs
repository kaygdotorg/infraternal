//! Selects the user's shell startup file and a safe PATH entry for macOS user installs.
//!
//! The installer edits files only for shells whose startup rules it knows. For another
//! shell, it prints one POSIX-style line for the person to add by hand and leaves files alone.

use std::{
    ffi::OsStr,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

/// A supported login shell, or a shell that needs a manual PATH update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoginShell {
    /// Interactive zsh reads `.zshrc` from `ZDOTDIR` or the account home.
    Zsh,
    /// Login bash reads the first existing profile file in its documented order.
    Bash,
    /// Fish reads `config.fish` below its XDG configuration directory.
    Fish,
    /// A shell this installer does not edit.
    Unknown,
}

impl LoginShell {
    /// Detect `$SHELL` first, then use the shell saved in the account record.
    #[must_use]
    pub(crate) fn detect(environment: Option<&OsStr>, account: Option<&OsStr>) -> Self {
        let shell = environment
            .filter(|shell| !shell.is_empty())
            .or_else(|| account.filter(|shell| !shell.is_empty()));
        match shell
            .and_then(|path| Path::new(path).file_name())
            .and_then(OsStr::to_str)
        {
            Some("zsh") => Self::Zsh,
            Some("bash") => Self::Bash,
            Some("fish") => Self::Fish,
            _ => Self::Unknown,
        }
    }

    /// Return the user-facing shell name when this installer knows its startup rules.
    #[must_use]
    pub(crate) const fn prompt_name(self) -> Option<&'static str> {
        match self {
            Self::Zsh => Some("zsh"),
            Self::Bash => Some("bash"),
            Self::Fish => Some("fish"),
            Self::Unknown => None,
        }
    }

    /// Return the startup file that new login-shell sessions read, or none for an unknown shell.
    #[must_use]
    pub(crate) fn startup_file(
        self,
        home: &Path,
        zdotdir: Option<&OsStr>,
        xdg_config_home: Option<&OsStr>,
    ) -> Option<PathBuf> {
        match self {
            Self::Zsh => Some(
                absolute_directory(zdotdir)
                    .unwrap_or_else(|| home.to_owned())
                    .join(".zshrc"),
            ),
            Self::Bash => Some(bash_login_file(home)),
            Self::Fish => {
                let config_home =
                    absolute_directory(xdg_config_home).unwrap_or_else(|| home.join(".config"));
                Some(config_home.join("fish/config.fish"))
            }
            Self::Unknown => None,
        }
    }

    /// Return one shell-safe PATH assignment for a known shell or manual POSIX guidance.
    ///
    /// The unknown-shell form is printed only. Callers must not write it to a file.
    ///
    /// # Errors
    /// Returns an error if the path is not UTF-8 or contains a PATH separator or newline.
    pub(crate) fn path_line(self, directory: &Path) -> io::Result<String> {
        let directory = directory
            .to_str()
            .filter(|path| !path.contains(['\n', '\r', ':']))
            .ok_or(ErrorKind::InvalidInput)?;
        let line = match self {
            Self::Fish => format!("set -gx PATH {} $PATH", fish_quote(directory)),
            Self::Zsh | Self::Bash | Self::Unknown => {
                format!("export PATH={}:\"$PATH\"", posix_quote(directory))
            }
        };
        Ok(line)
    }
}

/// Use a configured directory only when it is absolute and non-empty.
fn absolute_directory(value: Option<&OsStr>) -> Option<PathBuf> {
    value
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Choose the first existing bash login profile, or the standard file to create.
fn bash_login_file(home: &Path) -> PathBuf {
    [".bash_profile", ".bash_login", ".profile"]
        .into_iter()
        .map(|name| home.join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| home.join(".bash_profile"))
}

/// Quote a value for a POSIX shell assignment.
fn posix_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Quote a value inside a fish single-quoted string.
fn fish_quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

#[cfg(test)]
mod tests {
    //! Checks shell detection, startup files, and the line offered to each shell.

    use std::path::Path;

    use super::LoginShell;

    /// zsh follows `ZDOTDIR` and uses the shared POSIX PATH assignment.
    #[test]
    fn zsh_uses_zdotdir_and_its_name_in_the_prompt() {
        let shell = LoginShell::detect(Some(Path::new("/bin/zsh").as_os_str()), None);
        assert_eq!(shell, LoginShell::Zsh);
        assert_eq!(shell.prompt_name(), Some("zsh"));
        assert_eq!(
            shell.startup_file(
                Path::new("/Users/kayg"),
                Some(Path::new("/Users/kayg/dotfiles").as_os_str()),
                None,
            ),
            Some(Path::new("/Users/kayg/dotfiles/.zshrc").to_owned())
        );
        assert_eq!(
            shell
                .path_line(Path::new(
                    "/Users/kayg/Library/Application Support/infraternal/bin"
                ))
                .expect("valid zsh path should produce a PATH assignment"),
            "export PATH='/Users/kayg/Library/Application Support/infraternal/bin':\"$PATH\""
        );
    }

    /// bash uses a login profile and keeps its shell name in the question.
    #[test]
    fn bash_uses_a_login_profile_and_its_name_in_the_prompt() {
        let shell = LoginShell::detect(Some(Path::new("/bin/bash").as_os_str()), None);
        assert_eq!(shell, LoginShell::Bash);
        assert_eq!(shell.prompt_name(), Some("bash"));
        assert_eq!(
            shell.startup_file(Path::new("/Users/kayg"), None, None),
            Some(Path::new("/Users/kayg/.bash_profile").to_owned())
        );
        assert_eq!(
            shell
                .path_line(Path::new("/Users/kayg/bin"))
                .expect("valid bash path should produce a PATH assignment"),
            "export PATH='/Users/kayg/bin':\"$PATH\""
        );
    }

    /// fish uses its XDG configuration file and fish PATH syntax.
    #[test]
    fn fish_uses_its_xdg_config_and_path_syntax() {
        let shell = LoginShell::detect(Some(Path::new("/opt/homebrew/bin/fish").as_os_str()), None);
        assert_eq!(shell, LoginShell::Fish);
        assert_eq!(shell.prompt_name(), Some("fish"));
        assert_eq!(
            shell.startup_file(
                Path::new("/Users/kayg"),
                None,
                Some(Path::new("/Users/kayg/config").as_os_str()),
            ),
            Some(Path::new("/Users/kayg/config/fish/config.fish").to_owned())
        );
        assert_eq!(
            shell
                .path_line(Path::new(
                    "/Users/kayg/Library/Application Support/infraternal/bin"
                ))
                .expect("valid fish path should produce a PATH assignment"),
            "set -gx PATH '/Users/kayg/Library/Application Support/infraternal/bin' $PATH"
        );
    }

    /// Missing `$SHELL` falls back to the account shell; unknown shells get no file path.
    #[test]
    fn account_shell_is_the_fallback_and_unknown_shell_stays_manual() {
        assert_eq!(
            LoginShell::detect(None, Some(Path::new("/bin/fish").as_os_str())),
            LoginShell::Fish
        );
        assert_eq!(
            LoginShell::detect(
                Some(Path::new("/bin/bash").as_os_str()),
                Some(Path::new("/bin/zsh").as_os_str()),
            ),
            LoginShell::Bash
        );
        let shell = LoginShell::detect(Some(Path::new("/bin/custom-shell").as_os_str()), None);
        assert_eq!(shell, LoginShell::Unknown);
        assert_eq!(shell.prompt_name(), None);
        assert_eq!(
            shell.startup_file(Path::new("/Users/kayg"), None, None),
            None
        );
        assert_eq!(
            shell
                .path_line(Path::new("/Users/kayg/bin"))
                .expect("valid manual path should produce a PATH assignment"),
            "export PATH='/Users/kayg/bin':\"$PATH\""
        );
    }

    /// Do not generate an assignment for a path that changes PATH parsing.
    #[test]
    fn paths_with_a_separator_or_newline_are_rejected() {
        assert!(
            LoginShell::Bash
                .path_line(Path::new("/Users/name:backup/bin"))
                .is_err()
        );
        assert!(
            LoginShell::Fish
                .path_line(Path::new("/Users/name\nbackup/bin"))
                .is_err()
        );
    }
}
