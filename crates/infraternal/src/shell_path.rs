//! Puts the installed `infraternal` command on the user's PATH for macOS user installs.
//!
//! The order follows the standard locations first, so most people need no file edits:
//!
//! 1. A user command directory that is **already on PATH** (`$XDG_BIN_HOME`, then
//!    `~/.local/bin`, then `~/bin`) gets a symbolic link to the installed binary
//!    ([`link_directory`], [`link_command`]). A link, not a copy, so updates that replace the
//!    binary in place reach it.
//! 2. Otherwise the shell's own startup file (`$ZDOTDIR/.zshrc`, a bash login profile, or
//!    `$XDG_CONFIG_HOME/fish/config.fish`) gets one PATH line, but only when
//!    [`inspect_startup_file`] finds it writable. A startup file that is a link to the person's
//!    own writable file (a dotfiles checkout) is edited at its target.
//! 3. When the file can't be edited (a link into a read-only store, another account's file,
//!    a special file), the installer says which file and why, and prints the exact line.
//!
//! An unknown shell only ever gets the printed POSIX line; no file is touched.
//!
//! Security: nothing here follows a link into a file owned by another account, writes to a
//! special file, or replaces an existing `infraternal` in a command directory that isn't a link
//! to this install.

use std::{
    ffi::OsStr,
    fmt, fs,
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// The command name placed in a user command directory.
const COMMAND: &str = "infraternal";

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

/// The standard per-user command directories, in the order they are preferred.
///
/// `$XDG_BIN_HOME` comes first when it is absolute, then `~/.local/bin` (the XDG documented
/// default) and `~/bin`. Duplicates are dropped.
#[must_use]
pub(crate) fn user_bin_directories(home: &Path, xdg_bin_home: Option<&OsStr>) -> Vec<PathBuf> {
    let mut directories = Vec::with_capacity(3);
    for directory in absolute_directory(xdg_bin_home)
        .into_iter()
        .chain([home.join(".local/bin"), home.join("bin")])
    {
        if !directories.contains(&directory) {
            directories.push(directory);
        }
    }
    directories
}

/// A user command directory on PATH that can hold the `infraternal` link.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CommandLink {
    /// The directory has no `infraternal` yet; [`link_command`] creates this link.
    Missing(PathBuf),
    /// The directory already links `infraternal` to this install; nothing to do.
    Present(PathBuf),
}

/// Pick the first standard command directory that is on `search_path` and safe to link into.
///
/// A directory qualifies when it appears in `search_path` exactly, is a directory owned by
/// `uid` that neither group nor others can write, and its `infraternal` entry is either
/// missing or already a link to `binary`. Any other existing `infraternal` there belongs to
/// someone else's setup and is never replaced, so that directory is skipped.
#[must_use]
pub(crate) fn link_directory(
    candidates: &[PathBuf],
    search_path: Option<&OsStr>,
    uid: u32,
    binary: &Path,
) -> Option<CommandLink> {
    let search_path = search_path?;
    let entries: Vec<PathBuf> = std::env::split_paths(search_path)
        .map(|entry| entry.components().collect())
        .collect();
    candidates.iter().find_map(|directory| {
        let normal: PathBuf = directory.components().collect();
        if !entries.contains(&normal) {
            return None;
        }
        let metadata = fs::metadata(directory).ok()?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return None;
        }
        let link = directory.join(COMMAND);
        match fs::symlink_metadata(&link) {
            Err(error) if error.kind() == ErrorKind::NotFound => Some(CommandLink::Missing(link)),
            Ok(found) if found.file_type().is_symlink() && links_to(&link, binary) => {
                Some(CommandLink::Present(link))
            }
            _ => None,
        }
    })
}

/// Whether `link` is a symbolic link whose recorded target is exactly `binary`.
#[must_use]
pub(crate) fn links_to(link: &Path, binary: &Path) -> bool {
    fs::read_link(link).is_ok_and(|target| target == binary)
}

/// Create `link` pointing at `binary`. An existing link to `binary` counts as done.
///
/// # Errors
/// Returns the creation error, or `AlreadyExists` when another file took the name.
pub(crate) fn link_command(link: &Path, binary: &Path) -> io::Result<()> {
    match std::os::unix::fs::symlink(binary, link) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists && links_to(link, binary) => Ok(()),
        result => result,
    }
}

/// Every standard command-directory link that points at `binary`, for uninstall.
#[must_use]
pub(crate) fn command_links(candidates: &[PathBuf], binary: &Path) -> Vec<PathBuf> {
    candidates
        .iter()
        .map(|directory| directory.join(COMMAND))
        .filter(|link| {
            fs::symlink_metadata(link).is_ok_and(|found| found.file_type().is_symlink())
                && links_to(link, binary)
        })
        .collect()
}

/// Remove one command-directory link, only while it is still a link to `binary`.
///
/// # Errors
/// Returns the unlink error; a link already gone or now pointing elsewhere is left alone.
pub(crate) fn remove_command_link(link: &Path, binary: &Path) -> io::Result<()> {
    if !links_to(link, binary) {
        return Ok(());
    }
    match fs::remove_file(link) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// A startup file the installer may append to.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Writable {
    /// The file the shell reads, as the person knows it.
    pub(crate) file: PathBuf,
    /// The regular file that receives the line: `file` itself, or the target of its link.
    pub(crate) target: PathBuf,
}

/// Why the installer leaves a startup file alone and prints the line instead.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Blocked {
    /// The file links to a file this account can't write, such as a read-only store.
    ManagedLink,
    /// The file links to a file owned by another account.
    ForeignLink,
    /// The file links to nothing.
    BrokenLink,
    /// The file exists but this account can't write it.
    ReadOnly,
    /// The file belongs to another account.
    OtherOwner,
    /// The path is a folder, device, socket or other special file.
    NotRegular,
    /// The file is missing and its folder doesn't exist or can't be written.
    NoFolder,
}

impl fmt::Display for Blocked {
    /// Plain words that finish "<file> …", for the person at the terminal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ManagedLink => "is managed by another tool (it links to a read-only file)",
            Self::ForeignLink => "links to a file owned by another account",
            Self::BrokenLink => "links to a file that doesn't exist",
            Self::ReadOnly => "is read-only",
            Self::OtherOwner => "belongs to another account",
            Self::NotRegular => "isn't a regular file",
            Self::NoFolder => "doesn't exist, and its folder can't be written",
        })
    }
}

/// Decide, before asking, whether `file` can take the PATH line for account `uid`.
///
/// A link is followed only to a regular file owned by `uid` that `uid` can write. A missing
/// file is fine when its folder exists, belongs to `uid` and is writable; it is created then.
///
/// # Errors
/// Returns the reason in [`Blocked`] when the file must be edited by hand.
pub(crate) fn inspect_startup_file(file: &Path, uid: u32) -> Result<Writable, Blocked> {
    let writable = |target: PathBuf| Writable {
        file: file.to_owned(),
        target,
    };
    let metadata = match fs::symlink_metadata(file) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let folder = file.parent().ok_or(Blocked::NoFolder)?;
            return match fs::metadata(folder) {
                Ok(found) if found.is_dir() && found.uid() == uid && can_write(folder, &found) => {
                    Ok(writable(file.to_owned()))
                }
                _ => Err(Blocked::NoFolder),
            };
        }
        Err(_) => return Err(Blocked::NotRegular),
    };
    if metadata.file_type().is_symlink() {
        let target = fs::canonicalize(file).map_err(|_| Blocked::BrokenLink)?;
        let found = fs::metadata(&target).map_err(|_| Blocked::BrokenLink)?;
        if !found.is_file() {
            return Err(Blocked::NotRegular);
        }
        if found.uid() != uid {
            // A file in a read-only store is owned by its builder, not by another person.
            return Err(if can_write(&target, &found) {
                Blocked::ForeignLink
            } else {
                Blocked::ManagedLink
            });
        }
        if !can_write(&target, &found) {
            return Err(Blocked::ManagedLink);
        }
        return Ok(writable(target));
    }
    if !metadata.is_file() {
        return Err(Blocked::NotRegular);
    }
    if metadata.uid() != uid {
        return Err(Blocked::OtherOwner);
    }
    if !can_write(file, &metadata) {
        return Err(Blocked::ReadOnly);
    }
    Ok(writable(file.to_owned()))
}

/// The owner-write bit and the kernel's own answer (a read-only mount, an immutable flag).
///
/// Both must agree, so a test run as root still sees a `0444` file as read-only.
fn can_write(path: &Path, metadata: &fs::Metadata) -> bool {
    metadata.mode() & 0o200 != 0
        && nix::unistd::access(path, nix::unistd::AccessFlags::W_OK).is_ok()
}

/// Append `line` to the inspected startup file once, re-checking it after opening.
///
/// The target is opened without following a final link and must still be a regular file
/// owned by `uid`, so a swap after [`inspect_startup_file`] can't redirect the write.
///
/// # Errors
/// Returns the open, check, read or write error.
pub(crate) fn append_path_line(startup: &Writable, line: &str, uid: u32) -> io::Result<()> {
    /// Bound the read before scanning for the existing entry.
    const LIMIT: usize = 1024 * 1024;
    let file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&startup.target)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != uid {
        return Err(ErrorKind::PermissionDenied.into());
    }
    file.lock()?;
    let mut previous = String::new();
    (&file)
        .take(LIMIT as u64 + 1)
        .read_to_string(&mut previous)?;
    if previous.len() > LIMIT {
        return Err(ErrorKind::InvalidData.into());
    }
    if !previous.lines().any(|existing| existing == line) {
        writeln!(&file, "\n{line}")?;
    }
    Ok(())
}

/// Show a path from the environment on a terminal with control and format characters escaped.
#[must_use]
pub(crate) fn display_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut safe = String::with_capacity(text.len());
    for character in text.chars() {
        let format = matches!(
            character,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        );
        if character.is_control() || format {
            safe.extend(character.escape_unicode());
        } else {
            safe.push(character);
        }
    }
    safe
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

    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    use super::{
        Blocked, CommandLink, LoginShell, append_path_line, command_links, display_path,
        inspect_startup_file, link_command, link_directory, remove_command_link,
        user_bin_directories,
    };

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

    /// A throwaway home folder for one test, removed when the test ends.
    struct Home(PathBuf);

    impl Home {
        /// Create a private, empty folder below the test temporary directory.
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "shell-path-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&path)
                .expect("test home should be created");
            Self(path)
        }

        /// A private folder below the home, created with its parents.
        fn folder(&self, relative: &str) -> PathBuf {
            let folder = self.0.join(relative);
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&folder)
                .expect("test folder should be created");
            folder
        }
    }

    impl Drop for Home {
        /// Restore write access so read-only fixtures can be deleted, then delete the home.
        fn drop(&mut self) {
            for entry in walk(&self.0) {
                let _ = fs::set_permissions(&entry, fs::Permissions::from_mode(0o700));
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Every real file and folder below `root`, without following links.
    fn walk(root: &Path) -> Vec<PathBuf> {
        let mut found = vec![root.to_owned()];
        let mut index = 0;
        while index < found.len() {
            if fs::symlink_metadata(&found[index]).is_ok_and(|metadata| metadata.is_dir())
                && let Ok(entries) = fs::read_dir(&found[index])
            {
                found.extend(entries.flatten().map(|entry| entry.path()));
            }
            index += 1;
        }
        found
    }

    /// The account running the tests owns every fixture.
    fn uid() -> u32 {
        nix::unistd::Uid::current().as_raw()
    }

    /// The installed binary path the links and lines point at.
    fn binary(home: &Home) -> PathBuf {
        home.0
            .join("Library/Application Support/infraternal/bin/infraternal")
    }

    /// zsh with `ZDOTDIR` set reads and edits `$ZDOTDIR/.zshrc`, never `~/.zshrc`.
    #[test]
    fn zdotdir_startup_file_is_inspected_and_edited() {
        let home = Home::new("zdotdir");
        let zdotdir = home.folder(".config/zsh");
        fs::write(home.0.join(".zshrc"), "# not read when ZDOTDIR is set\n")
            .expect("decoy should be written");
        let file = LoginShell::Zsh
            .startup_file(&home.0, Some(zdotdir.as_os_str()), None)
            .expect("zsh has a startup file");
        assert_eq!(file, zdotdir.join(".zshrc"));
        let startup = inspect_startup_file(&file, uid())
            .expect("a missing rc in a private folder is writable");
        let line = LoginShell::Zsh
            .path_line(binary(&home).parent().expect("binary has a folder"))
            .expect("line");
        append_path_line(&startup, &line, uid()).expect("append");
        append_path_line(&startup, &line, uid()).expect("second append is a no-op");
        let written = fs::read_to_string(&file).expect("rc should exist");
        assert_eq!(written.matches(&line).count(), 1);
        assert_eq!(
            fs::read_to_string(home.0.join(".zshrc")).expect("decoy"),
            "# not read when ZDOTDIR is set\n"
        );
    }

    /// A startup file that links into a read-only file is never edited and says why.
    #[test]
    fn symlinked_read_only_rc_is_reported_as_managed() {
        let home = Home::new("managed");
        let store = home.folder("store");
        let target = store.join("zshrc");
        fs::write(&target, "# generated\n").expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).expect("chmod");
        let zdotdir = home.folder(".config/zsh");
        let file = zdotdir.join(".zshrc");
        std::os::unix::fs::symlink(&target, &file).expect("link");
        assert_eq!(
            inspect_startup_file(&file, uid()),
            Err(Blocked::ManagedLink)
        );
        assert_eq!(
            Blocked::ManagedLink.to_string(),
            "is managed by another tool (it links to a read-only file)"
        );
        assert_eq!(
            fs::read_to_string(&target).expect("target"),
            "# generated\n"
        );
    }

    /// A link to the person's own writable dotfiles is edited at its target.
    #[test]
    fn symlinked_own_rc_is_edited_at_its_target() {
        let home = Home::new("dotfiles");
        let target = home.folder("dotfiles/zsh").join(".zshrc");
        fs::write(&target, "# mine\n").expect("target");
        let file = home.0.join(".zshrc");
        std::os::unix::fs::symlink(&target, &file).expect("link");
        let startup = inspect_startup_file(&file, uid()).expect("own writable link target");
        assert_eq!(
            startup.target,
            fs::canonicalize(&target).expect("canonical")
        );
        append_path_line(&startup, "export PATH='/x':\"$PATH\"", uid()).expect("append");
        assert!(
            fs::symlink_metadata(&file)
                .expect("link")
                .file_type()
                .is_symlink(),
            "the link itself must stay a link"
        );
        assert!(
            fs::read_to_string(&target)
                .expect("target")
                .contains("'/x'")
        );
    }

    /// Broken links, folders and read-only files are reported, not edited.
    #[test]
    fn broken_link_folder_and_read_only_file_are_blocked() {
        let home = Home::new("blocked");
        let broken = home.0.join(".zshrc");
        std::os::unix::fs::symlink(home.0.join("gone"), &broken).expect("link");
        assert_eq!(
            inspect_startup_file(&broken, uid()),
            Err(Blocked::BrokenLink)
        );
        let folder = home.folder(".bash_profile");
        assert_eq!(
            inspect_startup_file(&folder, uid()),
            Err(Blocked::NotRegular)
        );
        let read_only = home.0.join(".profile");
        fs::write(&read_only, "").expect("file");
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o444)).expect("chmod");
        assert_eq!(
            inspect_startup_file(&read_only, uid()),
            Err(Blocked::ReadOnly)
        );
    }

    /// A missing rc is created when its folder exists, and blocked when it doesn't.
    #[test]
    fn missing_rc_needs_an_existing_folder() {
        let home = Home::new("missing");
        let bash = LoginShell::Bash
            .startup_file(&home.0, None, None)
            .expect("bash file");
        assert_eq!(bash, home.0.join(".bash_profile"));
        let startup = inspect_startup_file(&bash, uid()).expect("home is writable");
        append_path_line(&startup, "export PATH='/y':\"$PATH\"", uid()).expect("create");
        assert_eq!(fs::metadata(&bash).expect("created").mode() & 0o777, 0o600);
        let fish = LoginShell::Fish
            .startup_file(&home.0, None, None)
            .expect("fish file");
        assert_eq!(fish, home.0.join(".config/fish/config.fish"));
        assert_eq!(inspect_startup_file(&fish, uid()), Err(Blocked::NoFolder));
        home.folder(".config/fish");
        let startup = inspect_startup_file(&fish, uid()).expect("fish folder exists now");
        let line = LoginShell::Fish.path_line(Path::new("/z")).expect("line");
        append_path_line(&startup, &line, uid()).expect("append");
        assert!(
            fs::read_to_string(&fish)
                .expect("fish")
                .contains("set -gx PATH '/z' $PATH")
        );
    }

    /// bash prefers an existing `.profile` over creating `.bash_profile`, and a symlinked
    /// read-only `config.fish` is blocked the same way as zsh's.
    #[test]
    fn bash_and_fish_follow_the_same_rules() {
        let home = Home::new("bash-fish");
        fs::write(home.0.join(".profile"), "").expect("profile");
        assert_eq!(
            LoginShell::Bash.startup_file(&home.0, None, None),
            Some(home.0.join(".profile"))
        );
        let store = home.folder("store");
        let target = store.join("config.fish");
        fs::write(&target, "").expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).expect("chmod");
        let config = home.folder("xdg");
        let fish_folder = home.folder("xdg/fish");
        std::os::unix::fs::symlink(&target, fish_folder.join("config.fish")).expect("link");
        let fish = LoginShell::Fish
            .startup_file(&home.0, None, Some(config.as_os_str()))
            .expect("fish file");
        assert_eq!(
            inspect_startup_file(&fish, uid()),
            Err(Blocked::ManagedLink)
        );
    }

    /// `~/.local/bin` on PATH gets the link; nothing else is needed.
    #[test]
    fn local_bin_on_path_is_preferred_and_linked() {
        let home = Home::new("local-bin");
        let local = home.folder(".local/bin");
        home.folder("bin");
        let binary = binary(&home);
        let candidates = user_bin_directories(&home.0, None);
        assert_eq!(candidates, vec![local.clone(), home.0.join("bin")]);
        // A trailing slash on the PATH entry still names the same directory.
        let search = std::env::join_paths([
            PathBuf::from("/usr/bin"),
            PathBuf::from(format!("{}/", local.display())),
        ])
        .expect("PATH");
        let Some(CommandLink::Missing(link)) =
            link_directory(&candidates, Some(&search), uid(), &binary)
        else {
            panic!("~/.local/bin on PATH should be chosen");
        };
        assert_eq!(link, local.join("infraternal"));
        link_command(&link, &binary).expect("link");
        link_command(&link, &binary).expect("linking again is done");
        assert_eq!(
            link_directory(&candidates, Some(&search), uid(), &binary),
            Some(CommandLink::Present(link.clone()))
        );
        assert_eq!(command_links(&candidates, &binary), vec![link.clone()]);
        remove_command_link(&link, &binary).expect("remove");
        assert!(fs::symlink_metadata(&link).is_err());
    }

    /// `$XDG_BIN_HOME` wins; a directory off PATH, group-writable, or holding another
    /// `infraternal` is skipped, and that other file is never replaced.
    #[test]
    fn link_directory_respects_xdg_and_never_replaces_other_files() {
        let home = Home::new("xdg-bin");
        let xdg = home.folder("xdg-bin");
        let local = home.folder(".local/bin");
        let own = home.folder("bin");
        let binary = binary(&home);
        let candidates = user_bin_directories(&home.0, Some(xdg.as_os_str()));
        assert_eq!(candidates[0], xdg);
        let all = std::env::join_paths([&xdg, &local, &own]).expect("PATH");
        assert_eq!(
            link_directory(&candidates, Some(&all), uid(), &binary),
            Some(CommandLink::Missing(xdg.join("infraternal")))
        );
        fs::set_permissions(&xdg, fs::Permissions::from_mode(0o770)).expect("chmod");
        fs::write(local.join("infraternal"), "someone else's").expect("other");
        assert_eq!(
            link_directory(&candidates, Some(&all), uid(), &binary),
            Some(CommandLink::Missing(own.join("infraternal")))
        );
        let off_path = std::env::join_paths(["/usr/bin"]).expect("PATH");
        assert_eq!(
            link_directory(&candidates, Some(&off_path), uid(), &binary),
            None
        );
        assert_eq!(
            fs::read_to_string(local.join("infraternal")).expect("other"),
            "someone else's"
        );
        assert!(remove_command_link(&local.join("infraternal"), &binary).is_ok());
        assert!(
            local.join("infraternal").exists(),
            "a foreign file is never removed"
        );
    }

    /// Paths from the environment can't move the cursor or reorder text.
    #[test]
    fn displayed_paths_escape_controls_and_bidi() {
        assert_eq!(
            display_path(Path::new("/Users/a\u{1b}[2J\u{202e}b")),
            "/Users/a\\u{1b}[2J\\u{202e}b"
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
