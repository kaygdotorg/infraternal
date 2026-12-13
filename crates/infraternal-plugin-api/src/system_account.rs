//! Creates and checks the dedicated system accounts that infraternal's services run as (P8,
//! D436, #281, #892).
//!
//! Each account and its private group share one ID, chosen by us from [`ID_RANGE`] and handed
//! explicitly to the host's account tools, which record it in `/etc/passwd` and `/etc/group`.
//! Those entries are the record of the choice. Every account infraternal creates goes through
//! [`ensure_account`], so they all get the same audited choice and the same collision checks.
//!
//! The account tools' own system allocation is never used: it takes the highest free ID at or
//! below `SYS_UID_MAX`, which is 999 on a stock host. Common container images (postgres, redis
//! and many others) also run as 999, and without a user namespace their processes and
//! bind-mounted files have that host UID. A conventional fixed ID such as the 65532 `nonroot` user
//! has the same problem. The range sits where no convention allocates: above `login.defs`'
//! `UID_MAX` (60000) and systemd-homed's 60001–60513, below systemd's dynamic users (61184+), and
//! below the 65536 boundary that subordinate ID ranges usually start beyond.
//!
//! A candidate ID is free when no passwd entry has it as UID or primary GID, no group has it, no
//! `/etc/subuid` or `/etc/subgid` range covers it, and no running process uses it. Our own
//! accounts are passwd and group entries like any other, so two of them never get the same ID.
//! The resolved identity is refused when:
//!
//! - it is outside the range, root, or its UID and GID differ (an account left by an older build
//!   or created by hand is not adopted);
//! - another passwd entry has the same UID or uses the GID as its primary group;
//! - another group entry has the same GID, or the group lists members;
//! - the system's user directory names a different account or group for the ID.
//!
//! A caller that starts processes as the account also calls [`verify_unshared`] before every
//! start, which refuses when anything other than the caller's own children runs with the IDs.
//! Files are not scanned: a full file-system walk costs seconds to minutes on a large host. So
//! the range choice lowers, but cannot rule out, the chance that some file on the host is
//! already owned by the ID.
//!
//! Use it like this: call `ensure_account(PROXY_ACCOUNT)` (or another name constant from this
//! module) as root, and run the service as the returned `(uid, gid)`. The first call in a
//! process may create the account; later calls answer from a per-account cache.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    ops::RangeInclusive,
    process::Command,
    sync::Mutex,
};

/// Name of the account and private group the rootful reverse proxy child runs as.
pub const PROXY_ACCOUNT: &str = "infraternal-proxy";

/// Name of the account and private group the system-scope server runs as when it is not root
/// (D436). Nothing creates it yet; the installer will, through [`ensure_account`].
pub const SERVER_ACCOUNT: &str = "infraternal-server";

/// Name of the account and private group the app file server runs as (D436). It is kept apart
/// from [`SERVER_ACCOUNT`] so the server cannot write the files it serves. Nothing creates it
/// yet; the installer will, through [`ensure_account`].
pub const WEB_ACCOUNT: &str = "infraternal-web";

/// IDs our system accounts may take; the lowest free one is chosen. See the module doc.
pub const ID_RANGE: RangeInclusive<u32> = 60_514..=60_999;

/// Every name we accept must start with this, so we never create or adopt someone else's account.
const NAME_PREFIX: &str = "infraternal-";

/// The longest name the host's account tools accept on every system we support.
const NAME_MAX: usize = 32;

/// The `(uid, gid)` each account resolved to in this process, by account name.
///
/// An entry is added only after the account passed every check, so a hit needs no re-check.
static RESOLVED: Mutex<BTreeMap<String, (u32, u32)>> = Mutex::new(BTreeMap::new());

/// Serializes first-use creation within this process; another process may still race us,
/// which [`ensure_account`] resolves by looking the account up again.
static CREATION: Mutex<()> = Mutex::new(());

/// Looks up the named system account, creating it with a free ID from [`ID_RANGE`] when it is
/// missing, and returns its `(uid, gid)` once it passed every check in the module doc.
///
/// Creating needs root. The answer is cached per account name for the life of the process.
///
/// # Errors
/// Returns `InvalidInput` for a name that [`validate_name`] refuses, `PermissionDenied` when the
/// account exists but collides with another identity or sits outside the range, `AddrInUse`
/// when the range has no free ID, and the account tools' or database read errors otherwise.
pub fn ensure_account(name: &str) -> io::Result<(u32, u32)> {
    validate_name(name)?;
    if let Some(ids) = cached(name)? {
        return Ok(ids);
    }
    let _creation = CREATION
        .lock()
        .map_err(|_| io::Error::other(format!("{name} account creation is unavailable")))?;
    // Another thread may have finished while we waited for the creation lock.
    if let Some(ids) = cached(name)? {
        return Ok(ids);
    }
    let ids = if let Some(ids) = lookup(name)? {
        ids
    } else {
        let id = choose_id(
            name,
            &IdDatabases::read()?,
            &ids_in_use()?,
            &SystemDirectory,
        )?;
        let created = create_account(name, id);
        // A concurrent creator (another agent process) may have won; its account is as good,
        // and it passes the same checks below.
        match (lookup(name)?, created) {
            (Some(ids), _) => ids,
            (None, Err(error)) => return Err(error),
            (None, Ok(())) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the {name} account was not created"),
                ));
            }
        }
    };
    check_in_range(name, ids.0, ids.1)?;
    let databases = IdDatabases::read()?;
    check_unique(
        name,
        &databases.passwd,
        &databases.groups,
        ids.0,
        ids.1,
        &SystemDirectory,
    )?;
    let mut resolved = RESOLVED
        .lock()
        .map_err(|_| io::Error::other(format!("the {name} account cache is unavailable")))?;
    Ok(*resolved.entry(name.to_owned()).or_insert(ids))
}

/// Refuses when any running process other than this one and its own children uses `user` or
/// `group`, the IDs of the named account. Call it before every start of a process that runs as
/// the account, with the IDs [`ensure_account`] returned.
///
/// # Errors
/// Returns `PermissionDenied` naming the account on a collision, or a `/proc` read error.
pub fn verify_unshared(name: &str, user: u32, group: u32) -> io::Result<()> {
    let own = std::process::id();
    for entry in fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|file| file.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == own {
            continue;
        }
        // A process can exit between listing and reading; that is not a collision.
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        // Our own children run as the account by design; nothing else can become our child.
        if status_parent(&status) == Some(own) {
            continue;
        }
        if status_uses_ids(&status, user, group) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "another process runs as the {name} account; refusing to share its identity"
                ),
            ));
        }
    }
    Ok(())
}

/// Checks that `name` is one of our account names: `infraternal-` followed by lowercase ASCII
/// letters, digits and single inner hyphens, at most 32 bytes in all.
///
/// The prefix keeps us from creating or adopting an account that belongs to someone else. The
/// character set is what every host's account tools accept, and since a name never starts with
/// `-` the tools can never read it as an option.
///
/// # Errors
/// Returns `InvalidInput` explaining which rule the name breaks.
pub fn validate_name(name: &str) -> io::Result<()> {
    let refuse = |why: &str| -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a valid infraternal system account name: {why}"),
        ))
    };
    let Some(rest) = name.strip_prefix(NAME_PREFIX) else {
        return refuse("it must start with \"infraternal-\"");
    };
    if name.len() > NAME_MAX {
        return refuse("it is longer than 32 bytes");
    }
    if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
        return refuse("the part after \"infraternal-\" must be words joined by single hyphens");
    }
    if !rest
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return refuse("it may only hold lowercase letters, digits and hyphens");
    }
    Ok(())
}

/// The cached IDs for `name`, if this process already resolved it.
fn cached(name: &str) -> io::Result<Option<(u32, u32)>> {
    let resolved = RESOLVED
        .lock()
        .map_err(|_| io::Error::other(format!("the {name} account cache is unavailable")))?;
    Ok(resolved.get(name).copied())
}

/// The account databases an ID choice consults. Missing subordinate ID files mean no ranges.
struct IdDatabases {
    /// `/etc/passwd`.
    passwd: String,
    /// `/etc/group`.
    groups: String,
    /// `/etc/subuid`, or empty when the host has none.
    subuid: String,
    /// `/etc/subgid`, or empty when the host has none.
    subgid: String,
}

impl IdDatabases {
    /// Reads the four databases from the host.
    fn read() -> io::Result<Self> {
        let optional = |path: &str| match fs::read_to_string(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        };
        Ok(Self {
            passwd: fs::read_to_string("/etc/passwd")?,
            groups: fs::read_to_string("/etc/group")?,
            subuid: optional("/etc/subuid")?,
            subgid: optional("/etc/subgid")?,
        })
    }
}

/// The system's user and group lookup (NSS), which also answers for accounts that live in a
/// directory service (LDAP, SSSD) and so never appear in `/etc/passwd` or `/etc/group`.
trait Directory {
    /// The name of the user with this UID, if any. An error means the lookup could not answer.
    fn user(&self, uid: u32) -> io::Result<Option<String>>;
    /// The name of the group with this GID, if any.
    fn group(&self, gid: u32) -> io::Result<Option<String>>;
}

/// The host's real [`Directory`], through the C library's lookups.
struct SystemDirectory;

impl Directory for SystemDirectory {
    fn user(&self, uid: u32) -> io::Result<Option<String>> {
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
            .map(|user| user.map(|user| user.name))
            .map_err(io::Error::from)
    }

    fn group(&self, gid: u32) -> io::Result<Option<String>> {
        nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid))
            .map(|group| group.map(|group| group.name))
            .map_err(io::Error::from)
    }
}

/// The lowest ID in the range that no account, group, subordinate range or process uses.
///
/// `name` is the account the ID is for; it only appears in the error. The files are read
/// directly for the primary-group and subordinate ranges that lookups do not expose; the
/// `directory` lookup adds accounts the files do not list. A lookup that fails counts as taken:
/// an ID is never given away on a guess.
fn choose_id(
    name: &str,
    databases: &IdDatabases,
    in_use: &BTreeSet<u32>,
    directory: &dyn Directory,
) -> io::Result<u32> {
    let taken = |id: u32| {
        // passwd: UID (field 2) and primary GID (field 3); group: GID (field 2).
        field_ids(&databases.passwd, 2).any(|(_, entry)| entry == id)
            || field_ids(&databases.passwd, 3).any(|(_, entry)| entry == id)
            || field_ids(&databases.groups, 2).any(|(_, entry)| entry == id)
            || subordinate_covers(&databases.subuid, id)
            || subordinate_covers(&databases.subgid, id)
            || in_use.contains(&id)
            || directory.user(id).map_or(true, |name| name.is_some())
            || directory.group(id).map_or(true, |name| name.is_some())
    };
    ID_RANGE.clone().find(|id| !taken(*id)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "no free ID for the {name} account in {}-{}; free one in that range",
                ID_RANGE.start(),
                ID_RANGE.end()
            ),
        )
    })
}

/// Refuses an existing account whose IDs differ or fall outside [`ID_RANGE`].
fn check_in_range(name: &str, user: u32, group: u32) -> io::Result<()> {
    if user == group && ID_RANGE.contains(&user) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "the {name} account has UID {user} and GID {group}, outside the reserved range \
             {}-{}; remove the account and its group so infraternal can recreate it",
            ID_RANGE.start(),
            ID_RANGE.end()
        ),
    ))
}

/// Every UID and GID (real, effective, saved, file system, supplementary) of running processes.
fn ids_in_use() -> io::Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for entry in fs::read_dir("/proc")? {
        let name = entry?.file_name();
        if name
            .to_str()
            .is_none_or(|name| name.parse::<u32>().is_err())
        {
            continue;
        }
        // A process can exit between listing and reading.
        let Ok(status) = fs::read_to_string(format!("/proc/{}/status", name.to_string_lossy()))
        else {
            continue;
        };
        for line in status.lines() {
            if let Some(("Uid" | "Gid" | "Groups", values)) = line.split_once(':') {
                ids.extend(
                    values
                        .split_whitespace()
                        .filter_map(|value| value.parse::<u32>().ok()),
                );
            }
        }
    }
    Ok(ids)
}

/// Whether any `name:start:count` line of a subordinate ID file covers `id`. A malformed line
/// covers nothing.
fn subordinate_covers(ranges: &str, id: u32) -> bool {
    ranges.lines().any(|line| {
        let mut fields = line.split(':').skip(1).map(str::parse::<u64>);
        matches!(
            (fields.next(), fields.next()),
            (Some(Ok(start)), Some(Ok(count))) if (start..start.saturating_add(count)).contains(&u64::from(id))
        )
    })
}

/// `(name, id)` for every entry of a passwd or group file whose 0-based `field` is a number.
/// Comment lines and entries with a non-numeric field are skipped.
fn field_ids(database: &str, field: usize) -> impl Iterator<Item = (&str, u32)> {
    database
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(move |line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            Some((name, fields.nth(field - 1)?.parse().ok()?))
        })
}

/// The named account's `(uid, gid)` through the system lookup, `None` when neither the account
/// nor its group exists. Half an identity, or an account whose primary group is not its own
/// group, is refused.
fn lookup(name: &str) -> io::Result<Option<(u32, u32)>> {
    let user = nix::unistd::User::from_name(name).map_err(io::Error::from)?;
    let group = nix::unistd::Group::from_name(name).map_err(io::Error::from)?;
    match (user, group) {
        (Some(user), Some(group)) => {
            if user.gid != group.gid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("the {name} account's primary group is not its own group"),
                ));
            }
            Ok(Some((user.uid.as_raw(), group.gid.as_raw())))
        }
        (None, None) => Ok(None),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the {name} account and group exist only partly; refusing to guess"),
        )),
    }
}

/// Records the named account and its private group with `id` as both UID and GID.
///
/// The host's own tools record the account with the ID we chose; they never pick one. They are
/// run from fixed root-owned paths, never found through `PATH`, with a cleared environment and
/// no inherited input or output.
fn create_account(name: &str, id: u32) -> io::Result<()> {
    let id = id.to_string();
    let id = id.as_str();
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin"]
        .into_iter()
        .find(|path| fs::metadata(path).is_ok())
        .unwrap_or("/bin/false");
    let failed = || io::Error::other(format!("creating the {name} account failed"));
    let run = |program: &str, args: &[&str]| -> io::Result<bool> {
        if fs::metadata(program).is_err() {
            return Ok(false);
        }
        let status = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if status.success() {
            Ok(true)
        } else {
            Err(failed())
        }
    };
    // The group is created first so the account can name it; a failed account creation removes
    // the group again, leaving no half-created identity behind.
    for (groupadd, useradd, groupdel) in [
        (
            "/usr/sbin/groupadd",
            "/usr/sbin/useradd",
            "/usr/sbin/groupdel",
        ),
        ("/sbin/groupadd", "/sbin/useradd", "/sbin/groupdel"),
    ] {
        if run(groupadd, &["--system", "--gid", id, name])? {
            let args = [
                "--system",
                "--uid",
                id,
                "--gid",
                id,
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                nologin,
                name,
            ];
            if matches!(run(useradd, &args), Ok(true)) {
                return Ok(());
            }
            let _ = run(groupdel, &[name]);
            return Err(failed());
        }
    }
    // BusyBox systems (Alpine) ship adduser/addgroup instead.
    for (addgroup, adduser, delgroup) in [
        (
            "/usr/sbin/addgroup",
            "/usr/sbin/adduser",
            "/usr/sbin/delgroup",
        ),
        ("/bin/addgroup", "/bin/adduser", "/bin/delgroup"),
    ] {
        if run(addgroup, &["-S", "-g", id, name])? {
            let args = [
                "-S",
                "-D",
                "-H",
                "-u",
                id,
                "-h",
                "/nonexistent",
                "-s",
                nologin,
                "-G",
                name,
                name,
            ];
            if matches!(run(adduser, &args), Ok(true)) {
                return Ok(());
            }
            let _ = run(delgroup, &[name]);
            return Err(failed());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no account tool is available to create the {name} account"),
    ))
}

/// Refuses when the named account's `user`/`group` IDs are shared with any other identity,
/// when they are root, or when its group has members. See the module doc for the full list.
fn check_unique(
    name: &str,
    passwd: &str,
    groups: &str,
    user: u32,
    group: u32,
    directory: &dyn Directory,
) -> io::Result<()> {
    /// Whether an entry not named `name` holds `id`.
    fn shares<'a>(mut entries: impl Iterator<Item = (&'a str, u32)>, id: u32, name: &str) -> bool {
        entries.any(|(entry_name, entry)| entry == id && entry_name != name)
    }
    // The name the system resolves for our IDs must be ours alone, also when the other owner
    // is in a directory service. A failed lookup refuses.
    let foreign = |found: io::Result<Option<String>>| {
        found.map_or(true, |found| found.is_some_and(|found| found != name))
    };
    if foreign(directory.user(user)) || foreign(directory.group(group)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the {name} account's ID is shared with an account or group of the system's \
                 user directory"
            ),
        ));
    }
    // Another member, by list or by primary group, could reach files the account keeps
    // group-readable for its service (the proxy's 0750 directory and 0640 config, for example).
    let has_members = groups
        .lines()
        .filter(|line| line.split(':').next() == Some(name))
        .any(|line| {
            line.split(':')
                .nth(3)
                .is_some_and(|members| !members.trim().is_empty())
        });
    if user == 0
        || group == 0
        || shares(field_ids(passwd, 2), user, name)
        || shares(field_ids(passwd, 3), group, name)
        || shares(field_ids(groups, 2), group, name)
        || has_members
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the {name} account's ID is shared with another account or group, or its group \
                 has members"
            ),
        ));
    }
    Ok(())
}

/// The parent PID from a `/proc/<pid>/status` text.
fn status_parent(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|value| value.trim().parse().ok())
}

/// Whether a `/proc/<pid>/status` text shows `user` among its UIDs or `group` among its GIDs or
/// supplementary groups.
fn status_uses_ids(status: &str, user: u32, group: u32) -> bool {
    status.lines().any(|line| {
        let (field, wanted) = match line.split_once(':') {
            Some(("Uid", values)) => (values, user),
            Some(("Gid" | "Groups", values)) => (values, group),
            _ => return false,
        };
        field
            .split_whitespace()
            .any(|value| value.parse::<u32>() == Ok(wanted))
    })
}

/// Unit tests for the pure ID choice and collision checks; nothing here touches the host's
/// account databases or needs root.
#[cfg(test)]
mod tests {
    use super::*;

    /// A fake lookup: the listed IDs belong to directory-service accounts and groups.
    #[derive(Default)]
    struct FakeDirectory {
        /// Directory users by UID.
        users: Vec<(u32, &'static str)>,
        /// Directory groups by GID.
        groups: Vec<(u32, &'static str)>,
        /// Every lookup fails, as when the directory service is unreachable.
        broken: bool,
    }

    impl Directory for FakeDirectory {
        fn user(&self, uid: u32) -> io::Result<Option<String>> {
            if self.broken {
                return Err(io::Error::other("directory unreachable"));
            }
            Ok(self
                .users
                .iter()
                .find(|(id, _)| *id == uid)
                .map(|(_, n)| (*n).to_owned()))
        }

        fn group(&self, gid: u32) -> io::Result<Option<String>> {
            if self.broken {
                return Err(io::Error::other("directory unreachable"));
            }
            Ok(self
                .groups
                .iter()
                .find(|(id, _)| *id == gid)
                .map(|(_, n)| (*n).to_owned()))
        }
    }

    /// IDs known only to the directory service are skipped, and an unreachable directory
    /// never hands out or accepts an ID.
    #[test]
    fn ids_held_by_a_directory_service_are_never_chosen_or_shared() {
        let databases = IdDatabases {
            passwd: String::new(),
            groups: String::new(),
            subuid: String::new(),
            subgid: String::new(),
        };
        let none = BTreeSet::new();
        let directory = FakeDirectory {
            users: vec![(60_514, "ldap-alice")],
            groups: vec![(60_515, "ldap-staff")],
            broken: false,
        };
        assert_eq!(
            choose_id(PROXY_ACCOUNT, &databases, &none, &directory).expect("a free ID"),
            60_516,
            "a UID or a GID known only to the directory is skipped"
        );
        let unreachable = FakeDirectory {
            broken: true,
            ..FakeDirectory::default()
        };
        assert!(
            choose_id(PROXY_ACCOUNT, &databases, &none, &unreachable).is_err(),
            "a lookup that cannot answer never hands out an ID"
        );

        let passwd = "infraternal-proxy:x:60514:60514::/nonexistent:/usr/sbin/nologin\n";
        let groups = "infraternal-proxy:x:60514:\n";
        let ours = FakeDirectory {
            users: vec![(60_514, PROXY_ACCOUNT)],
            groups: vec![(60_514, PROXY_ACCOUNT)],
            broken: false,
        };
        check_unique(PROXY_ACCOUNT, passwd, groups, 60_514, 60_514, &ours)
            .expect("our own account is fine");
        assert!(check_unique(PROXY_ACCOUNT, passwd, groups, 60_514, 60_514, &directory).is_err());
        let shared_group = FakeDirectory {
            groups: vec![(60_514, "ldap-staff")],
            ..FakeDirectory::default()
        };
        assert!(
            check_unique(PROXY_ACCOUNT, passwd, groups, 60_514, 60_514, &shared_group).is_err()
        );
        assert!(check_unique(PROXY_ACCOUNT, passwd, groups, 60_514, 60_514, &unreachable).is_err());
    }

    /// A UID or GID that another passwd or group entry also holds, or root, is refused.
    #[test]
    fn a_proxy_id_shared_with_another_account_or_group_is_refused() {
        let passwd = "root:x:0:0::/root:/bin/sh\ninfraternal-proxy:x:60514:60514::/nonexistent:/usr/sbin/nologin\n";
        let groups = "root:x:0:\ninfraternal-proxy:x:60514:\n";
        let none = FakeDirectory::default();
        check_unique(PROXY_ACCOUNT, passwd, groups, 60_514, 60_514, &none)
            .expect("a dedicated identity");
        let nonroot = format!("{passwd}nonroot:x:60514:65532::/home/nonroot:/bin/sh\n");
        assert!(check_unique(PROXY_ACCOUNT, &nonroot, groups, 60_514, 60_514, &none).is_err());
        let shared_group = format!("{groups}docker:x:60514:\n");
        assert!(check_unique(PROXY_ACCOUNT, passwd, &shared_group, 60_514, 60_514, &none).is_err());
        assert!(check_unique(PROXY_ACCOUNT, passwd, groups, 0, 60_514, &none).is_err());
    }

    /// A group with listed members, or one that is someone else's primary group, is refused.
    #[test]
    fn a_proxy_group_that_other_users_belong_to_is_refused() {
        let passwd = "infraternal-proxy:x:60514:60514::/nonexistent:/usr/sbin/nologin\n";
        let groups = "infraternal-proxy:x:60514:\n";
        let listed = "infraternal-proxy:x:60514:alice\n";
        let none = FakeDirectory::default();
        assert!(
            check_unique(PROXY_ACCOUNT, passwd, listed, 60_514, 60_514, &none).is_err(),
            "a listed member could read the proxy's group-readable config"
        );
        let primary = format!("{passwd}alice:x:1000:60514::/home/alice:/bin/sh\n");
        assert!(
            check_unique(PROXY_ACCOUNT, &primary, groups, 60_514, 60_514, &none).is_err(),
            "a user whose primary group is the proxy group is a member too"
        );
    }

    /// The choice skips every ID used by an account, group, subordinate range or process, and
    /// an exhausted range names the range in its error.
    #[test]
    fn the_proxy_id_is_chosen_from_its_range_past_every_used_id() {
        let databases = IdDatabases {
            // 999 is where the account tools' own system allocation lands.
            passwd: "postgres:x:999:999::/var/lib/postgresql:/bin/sh\n\
                     taken:x:60514:100::/:/bin/sh\nprimary:x:1001:60515::/:/bin/sh\n"
                .to_owned(),
            groups: "postgres:x:999:\ntaken:x:60516:\n".to_owned(),
            subuid: "alice:60517:1\nmalformed\n".to_owned(),
            subgid: "alice:60518:1\n".to_owned(),
        };
        let processes = [999, 60_519].into_iter().collect();
        assert_eq!(
            choose_id(
                PROXY_ACCOUNT,
                &databases,
                &processes,
                &FakeDirectory::default()
            )
            .expect("a free ID"),
            60_520
        );

        let full = ID_RANGE.collect();
        let error = choose_id(PROXY_ACCOUNT, &databases, &full, &FakeDirectory::default())
            .expect_err("an exhausted range is refused");
        assert!(error.to_string().contains("60514-60999"), "{error}");
    }

    /// An existing account outside the range, or with differing UID and GID, is not adopted.
    #[test]
    fn an_account_outside_the_proxy_range_is_not_adopted() {
        check_in_range(PROXY_ACCOUNT, 60_514, 60_514).expect("an ID from the range");
        for (user, group) in [(999, 999), (999, 987), (60_514, 60_515), (65_532, 65_532)] {
            let error = check_in_range(PROXY_ACCOUNT, user, group).expect_err("not adopted");
            assert!(error.to_string().contains("remove the account"), "{error}");
        }
    }

    /// A process holding the IDs as any UID, GID or supplementary group is a collision.
    #[test]
    fn a_process_running_with_the_proxy_ids_is_a_collision() {
        let status = |uid: &str, gid: &str, groups: &str| {
            format!("Name:\tsleep\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups}\n")
        };
        assert!(!status_uses_ids(
            &status("1000 1000 1000 1000", "1000 1000 1000 1000", "27 1000"),
            998,
            998
        ));
        assert!(status_uses_ids(
            &status("1000 998 1000 1000", "1000 1000 1000 1000", ""),
            998,
            998
        ));
        assert!(status_uses_ids(
            &status("1000 1000 1000 1000", "1000 1000 1000 1000", "27 998"),
            998,
            998
        ));
    }

    /// The passwd and group lines the host's tools write for one of our accounts at `id`.
    fn recorded(databases: &mut IdDatabases, name: &str, id: u32) {
        use std::fmt::Write as _;
        let _ = writeln!(
            databases.passwd,
            "{name}:x:{id}:{id}::/nonexistent:/usr/sbin/nologin"
        );
        let _ = writeln!(databases.groups, "{name}:x:{id}:");
    }

    /// Databases of a stock host: root and a 999 system account, no subordinate ranges.
    fn stock_host() -> IdDatabases {
        IdDatabases {
            passwd: "root:x:0:0::/root:/bin/sh\npostgres:x:999:999::/var/lib/postgresql:/bin/sh\n"
                .to_owned(),
            groups: "root:x:0:\npostgres:x:999:\n".to_owned(),
            subuid: String::new(),
            subgid: String::new(),
        }
    }

    /// Creating the proxy, server and web accounts one after another gives each its own ID:
    /// every account already recorded is skipped, and each then passes the uniqueness check
    /// with the others present.
    #[test]
    fn server_web_ids_two_accounts_pick_distinct_ids() {
        let mut databases = stock_host();
        let none = BTreeSet::new();
        let directory = FakeDirectory::default();
        let mut chosen = Vec::new();
        for name in [PROXY_ACCOUNT, SERVER_ACCOUNT, WEB_ACCOUNT] {
            let id = choose_id(name, &databases, &none, &directory).expect("a free ID");
            recorded(&mut databases, name, id);
            chosen.push((name, id));
        }
        assert_eq!(
            chosen,
            [
                (PROXY_ACCOUNT, 60_514),
                (SERVER_ACCOUNT, 60_515),
                (WEB_ACCOUNT, 60_516)
            ]
        );
        for (name, id) in chosen {
            check_in_range(name, id, id).expect("in the range");
            check_unique(
                name,
                &databases.passwd,
                &databases.groups,
                id,
                id,
                &directory,
            )
            .expect("each account's ID is its own");
        }
    }

    /// An ID held by another of our accounts or by a running process is skipped when choosing,
    /// and an account that claims another of our accounts' ID is refused.
    #[test]
    fn server_web_ids_skip_ids_of_our_other_accounts_and_processes() {
        let mut databases = stock_host();
        recorded(&mut databases, PROXY_ACCOUNT, 60_514);
        let processes: BTreeSet<u32> = [60_515].into_iter().collect();
        let directory = FakeDirectory::default();
        assert_eq!(
            choose_id(SERVER_ACCOUNT, &databases, &processes, &directory).expect("a free ID"),
            60_516,
            "the proxy's ID and the process's ID are both skipped"
        );

        // A server account recorded by hand with the proxy's ID is not adopted, and neither is
        // the proxy once the server shares its ID.
        let mut shared = databases;
        recorded(&mut shared, SERVER_ACCOUNT, 60_514);
        for name in [SERVER_ACCOUNT, PROXY_ACCOUNT] {
            let error = check_unique(
                name,
                &shared.passwd,
                &shared.groups,
                60_514,
                60_514,
                &directory,
            )
            .expect_err("two of our accounts never share an ID");
            assert!(error.to_string().contains(name), "{error}");
        }
        // The directory naming the proxy for the server's ID is a collision too.
        let directory = FakeDirectory {
            users: vec![(60_514, PROXY_ACCOUNT)],
            groups: vec![(60_514, PROXY_ACCOUNT)],
            broken: false,
        };
        assert!(
            check_unique(WEB_ACCOUNT, "", "", 60_514, 60_514, &directory).is_err(),
            "the directory says the ID belongs to another of our accounts"
        );

        let full = ID_RANGE.collect();
        let error = choose_id(WEB_ACCOUNT, &stock_host(), &full, &FakeDirectory::default())
            .expect_err("an exhausted range is refused");
        assert!(error.to_string().contains(WEB_ACCOUNT), "{error}");
    }

    /// Only our own well-formed names are accepted, and `ensure_account` refuses a bad name
    /// before it reads a database or runs a command.
    #[test]
    fn server_web_ids_names_are_validated() {
        for name in [
            PROXY_ACCOUNT,
            SERVER_ACCOUNT,
            WEB_ACCOUNT,
            "infraternal-a1-b2",
        ] {
            validate_name(name).expect("one of our names");
        }
        let too_long = format!("infraternal-{}", "a".repeat(21));
        assert_eq!(too_long.len(), 33);
        for name in [
            "",
            "root",
            "nobody",
            "infraternal",
            "infraternal-",
            "infraternal--server",
            "infraternal-server-",
            "infraternal-Server",
            "infraternal-web files",
            "infraternal-web:x",
            "infraternal-w\u{e9}b",
            "-infraternal-server",
            "xinfraternal-server",
            too_long.as_str(),
        ] {
            let error = validate_name(name).expect_err("not one of our names");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
            let error = ensure_account(name).expect_err("refused before any lookup");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        validate_name(&format!("infraternal-{}", "a".repeat(20))).expect("32 bytes is allowed");
    }

    /// As real root, the server and web accounts are created with distinct IDs from the range,
    /// and a second call answers the same IDs from the cache.
    #[test]
    #[ignore = "needs real root: creates the infraternal-server and infraternal-web accounts in /etc/passwd and /etc/group; run only in a disposable VM"]
    fn server_web_ids_real_root_creates_distinct_accounts() {
        assert!(nix::unistd::Uid::effective().is_root(), "run as root");
        let server = ensure_account(SERVER_ACCOUNT).expect("server account");
        let web = ensure_account(WEB_ACCOUNT).expect("web account");
        for (name, (user, group)) in [(SERVER_ACCOUNT, server), (WEB_ACCOUNT, web)] {
            assert_eq!(user, group, "{name}");
            assert!(ID_RANGE.contains(&user), "{name}: {user}");
            let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(user))
                .expect("read account database")
                .expect("account exists");
            assert_eq!(account.name, name);
            verify_unshared(name, user, group).expect("nothing else runs as the account");
        }
        assert_ne!(server.0, web.0, "two accounts never share an ID");
        assert_eq!(ensure_account(SERVER_ACCOUNT).expect("cached"), server);
        assert_eq!(ensure_account(WEB_ACCOUNT).expect("cached"), web);
    }

    /// The parent PID is read from the status text so our own children can be told apart.
    #[test]
    fn the_agents_own_children_are_not_a_collision() {
        assert_eq!(
            status_parent("Name:\tsleep\nPPid:\t4242\nUid:\t998\t998\t998\t998\n"),
            Some(4242)
        );
        assert_eq!(status_parent("Name:\tsleep\n"), None);
    }
}
