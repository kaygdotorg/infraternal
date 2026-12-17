//! `up` beside a system server: the shared base entries and the CLI link (#901 G1, #892).
//!
//! On the computer a system server runs on, `/var/lib/infraternal` already holds the server's
//! folders, and the release helper owns `/usr/local/bin/infraternal`. These tests pin exactly
//! what `up` accepts there (docs/design/server-own-device.md §4.2) and that it never takes the
//! release helper's link over.
#![allow(clippy::unwrap_used)]
#[cfg(any(
    feature = "release",
    all(feature = "remote", feature = "plugin-server")
))]
use super::super::RELEASE_CLI_IMAGE;
use super::*;

/// The server account's IDs in the table tests, from the system account range.
const SERVER: (u32, u32) = (60_514, 60_515);

/// The server's firewall policy file in the base.
const POLICY: &str = "host-firewall-server.json";

/// Root and a server account, as on a system server.
const OWNERS: BaseOwners = BaseOwners {
    root: 0,
    server: Some(SERVER),
};

/// Root alone: the server account does not exist.
const NO_SERVER: BaseOwners = BaseOwners {
    root: 0,
    server: None,
};

/// Every entry a system server or a pending join leaves is allowed only with its own owner,
/// group, kind and mode; a stranger or a loosened entry refuses.
#[test]
fn base_entries_follow_the_system_server_layout() {
    use EntryKind::{Directory, File, Other};
    let (server, group) = SERVER;
    let rows: &[(&str, EntryKind, u32, u32, u32, BaseOwners, bool)] = &[
        // server/: the server's data, root's or the server account's, private.
        ("server", Directory, server, group, 0o700, OWNERS, true),
        ("server", Directory, 0, 0, 0o700, OWNERS, true),
        ("server", Directory, server, group, 0o750, OWNERS, false),
        ("server", Directory, server, group, 0o701, OWNERS, false),
        ("server", Directory, server, group, 0o500, OWNERS, false),
        ("server", Directory, server, group, 0o4700, OWNERS, false),
        ("server", Directory, 1000, 1000, 0o700, OWNERS, false),
        ("server", Directory, server, group, 0o700, NO_SERVER, false),
        ("server", File, server, group, 0o600, OWNERS, false),
        ("server", Other, 0, 0, 0o700, OWNERS, false),
        // releases/: root's, nobody else writes.
        ("releases", Directory, 0, 0, 0o755, OWNERS, true),
        ("releases", Directory, 0, 0, 0o775, OWNERS, false),
        ("releases", Directory, 0, 0, 0o757, OWNERS, false),
        ("releases", Directory, 0, 0, 0o700, OWNERS, false),
        ("releases", Directory, 0, 0, 0o555, OWNERS, false),
        ("releases", Directory, server, group, 0o755, OWNERS, false),
        ("releases", Other, 0, 0, 0o755, OWNERS, false),
        // tls/: root's, in the server's group, group may read, others nothing.
        ("tls", Directory, 0, group, 0o750, OWNERS, true),
        ("tls", Directory, 0, 0, 0o750, OWNERS, false),
        ("tls", Directory, 0, group, 0o770, OWNERS, false),
        ("tls", Directory, 0, group, 0o751, OWNERS, false),
        ("tls", Directory, 0, group, 0o700, OWNERS, false),
        ("tls", Directory, 0, group, 0o2750, OWNERS, false),
        ("tls", Directory, server, group, 0o750, OWNERS, false),
        ("tls", Directory, 0, group, 0o750, NO_SERVER, false),
        // The server's firewall policy: a private root file.
        (POLICY, File, 0, 0, 0o600, OWNERS, true),
        (POLICY, File, 0, 0, 0o644, OWNERS, false),
        (POLICY, File, 0, 0, 0o400, OWNERS, false),
        (POLICY, File, server, group, 0o600, OWNERS, false),
        (POLICY, Directory, 0, 0, 0o700, OWNERS, false),
        // join/: a pending join link's private root folder.
        ("join", Directory, 0, 0, 0o700, OWNERS, true),
        ("join", Directory, 0, 0, 0o750, OWNERS, false),
        ("join", Directory, 0, 0, 0o500, OWNERS, false),
        ("join", Directory, server, group, 0o700, OWNERS, false),
        ("join", Other, 0, 0, 0o700, OWNERS, false),
        // Anything else is a stranger, including a migration's leftovers (none exist, #892).
        ("agent", Directory, 0, 0, 0o700, OWNERS, false),
        ("bin", Directory, 0, 0, 0o755, OWNERS, false),
        (".unpriv-migration.lock", File, 0, 0, 0o600, OWNERS, false),
        ("web", Directory, 0, 0, 0o755, OWNERS, false),
    ];
    for &(name, kind, uid, gid, mode, owners, allowed) in rows {
        assert_eq!(
            base_entry_allowed(name.as_bytes(), kind, uid, gid, mode, true, owners),
            allowed,
            "{name} {kind:?} uid {uid} gid {gid} mode {mode:o} server {:?}",
            owners.server
        );
        // The same entry mounted from another filesystem never passes.
        assert!(
            !base_entry_allowed(name.as_bytes(), kind, uid, gid, mode, false, owners),
            "{name} {kind:?} on another device"
        );
    }
}

/// Every entry the server's install makes, with its exact owner and mode, passes only on the
/// base's own filesystem: the same entry from another device refuses, so a mount can't put
/// another filesystem's folder in the base (#901).
#[test]
fn a_base_entry_from_another_device_refuses() {
    use EntryKind::{Directory, File};
    let (server, group) = SERVER;
    for (name, kind, uid, gid, mode) in [
        ("server", Directory, server, group, 0o700),
        ("releases", Directory, 0, 0, 0o755),
        ("tls", Directory, 0, group, 0o750),
        (POLICY, File, 0, 0, 0o600),
        ("join", Directory, 0, 0, 0o700),
    ] {
        assert!(
            base_entry_allowed(name.as_bytes(), kind, uid, gid, mode, true, OWNERS),
            "{name} on the base's device"
        );
        assert!(
            !base_entry_allowed(name.as_bytes(), kind, uid, gid, mode, false, OWNERS),
            "{name} on another device"
        );
    }
}

/// The scan for an install `up` didn't make skips exactly the names the base check accepts:
/// one list, [`SERVER_BASE_ENTRIES`], names every entry the table above lets in, and nothing
/// else. Two lists drifted once, and every system server read its own `releases/` and `tls/`
/// as foreign (#1060).
#[test]
fn the_skipped_names_are_exactly_the_allowed_server_entries() {
    use EntryKind::{Directory, File};
    let (server, group) = SERVER;
    let allowed: std::collections::BTreeSet<&str> = [
        ("server", Directory, server, group, 0o700),
        ("releases", Directory, 0, 0, 0o755),
        ("tls", Directory, 0, group, 0o750),
        (POLICY, File, 0, 0, 0o600),
        ("server-install.json", File, 0, 0, 0o600),
        ("join", Directory, 0, 0, 0o700),
    ]
    .into_iter()
    .filter(|&(name, kind, uid, gid, mode)| {
        base_entry_allowed(name.as_bytes(), kind, uid, gid, mode, true, OWNERS)
    })
    .map(|(name, ..)| name)
    .collect();
    let listed: std::collections::BTreeSet<&str> = SERVER_BASE_ENTRIES.into_iter().collect();
    assert_eq!(listed, allowed);
}

/// Each installer path this test names (by hand: the constants `server init --system` writes
/// in `/var/lib/infraternal` today, from `install_units`, `tls_sync` and the mesh firewall
/// policy) starts with a name the list holds (#1060). The values come from the installer's
/// constants, so a moved path is checked; a new install path is not, until it is added here.
#[cfg(feature = "plugin-server")]
#[test]
fn every_entry_server_init_writes_in_the_base_is_listed() {
    use crate::install::units;
    let written = [
        units::SERVER_DATA,
        units::ROOT_IMAGE,
        units::INSTALLED_RECORD,
        units::CURRENT_WEB,
        units::TLS_DIR,
        units::RELEASE_REQUEST,
        crate::tls_sync::DEFAULT_DESTINATION,
        infraternal_plugin_mesh::host_firewall::SERVER_POLICY_PATH,
    ];
    for path in written {
        let inside = std::path::Path::new(path)
            .strip_prefix(units::BASE)
            .unwrap_or_else(|_| panic!("{path} is outside {}", units::BASE));
        let first = inside.iter().next().unwrap().to_str().unwrap();
        assert!(
            SERVER_BASE_ENTRIES.contains(&first),
            "{path}: {first} is not listed"
        );
    }
    // The record `uninstall --server` reads, which init writes in the base itself (#1064).
    #[cfg(all(
        feature = "plugin-server",
        feature = "release",
        machine_up,
        target_os = "linux"
    ))]
    assert!(SERVER_BASE_ENTRIES.contains(&crate::install::uninstall::RECORD_NAME));
}

/// The base check reads the device from each entry itself: a real private `join` folder
/// passes on the base's own device and refuses for any other one, so the flag the table tests
/// set by hand is the one production derives (#901).
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn a_real_base_entry_is_judged_on_its_own_device() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    let join = fixture.0.join("join");
    fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
    fs::set_permissions(&join, fs::Permissions::from_mode(0o700)).unwrap();
    let owners = BaseOwners {
        root: nix::unistd::geteuid().as_raw(),
        server: None,
    };
    let metadata = fs::symlink_metadata(&join).unwrap();
    assert!(base_entry_fits(b"join", &metadata, metadata.dev(), owners));
    assert!(!base_entry_fits(
        b"join",
        &metadata,
        metadata.dev() ^ 1,
        owners
    ));
}

/// The whole layout `server init --system` leaves passes the filesystem walk, and one extra
/// entry beside it refuses.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn a_system_server_base_passes_and_a_stranger_beside_it_refuses() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    let base = fixture.0.join("var/lib/infraternal");
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    for (name, mode) in [
        ("server", 0o700),
        ("releases", 0o755),
        ("tls", 0o750),
        ("join", 0o700),
    ] {
        fs::DirBuilder::new()
            .mode(mode)
            .create(base.join(name))
            .unwrap();
        fs::set_permissions(base.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    let policy = base.join("host-firewall-server.json");
    fs::write(&policy, b"{}").unwrap();
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();

    // The fixture's files all belong to this test's user, so it plays root; the server
    // account shares its group, which is what `tls/` needs.
    let me = nix::unistd::geteuid().as_raw();
    let group = nix::unistd::getegid().as_raw();
    let owners = BaseOwners {
        root: me,
        server: Some((me.wrapping_add(1), group)),
    };
    let recovery = journal::inspect(&fixture.0, me).unwrap();
    assert!(shared_base_with(&fixture.0, &base, owners, &recovery).unwrap());

    let without_server = BaseOwners {
        root: me,
        server: None,
    };
    assert!(!shared_base_with(&fixture.0, &base, without_server, &recovery).unwrap());

    fs::write(base.join("stranger"), b"").unwrap();
    assert!(!shared_base_with(&fixture.0, &base, owners, &recovery).unwrap());
}

/// The release helper's link passes the preflight only while its image is proven (slice a's
/// [`known_path_link`], one rule with the printed commands); a link anywhere else, or to an
/// image that isn't there, still refuses.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn preflight_accepts_the_release_cli_link_only() {
    for (target, image, allowed) in [
        (RELEASE_CLI_IMAGE, true, true),
        (RELEASE_CLI_IMAGE, false, false),
        (SERVICE_BINARY, false, true),
        (
            "/usr/local/lib/infraternal/infraternal.previous",
            true,
            false,
        ),
        ("/opt/infraternal/infraternal", true, false),
        ("infraternal", true, false),
    ] {
        let fixture = crate::restart_binary::fixture::Directory::new();
        if image {
            place_release_image(&fixture.0);
        }
        let commands = fixture.0.join("usr/local/bin");
        fs::create_dir_all(&commands).unwrap();
        std::os::unix::fs::symlink(target, commands.join("infraternal")).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        assert_eq!(
            preflight(&fixture.0, owner).is_ok(),
            allowed,
            "link to {target}, image placed {image}"
        );
    }
}

/// A PATH link whose target only reads like a known image, with a trailing slash or a `.`
/// component, can't be run, so the real preflight refuses it and the own-device step names
/// it to move, even with the proven image in place.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn preflight_refuses_a_link_that_only_reads_like_a_known_image() {
    let slashed = format!("{RELEASE_CLI_IMAGE}/");
    let dotted =
        RELEASE_CLI_IMAGE.replace("/infraternal/infraternal", "/infraternal/./infraternal");
    let service = format!("{SERVICE_BINARY}/");
    for target in [slashed.as_str(), dotted.as_str(), service.as_str()] {
        let fixture = crate::restart_binary::fixture::Directory::new();
        place_release_image(&fixture.0);
        let commands = fixture.0.join("usr/local/bin");
        fs::create_dir_all(&commands).unwrap();
        std::os::unix::fs::symlink(target, commands.join("infraternal")).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        assert!(
            preflight(&fixture.0, owner).is_err(),
            "link to {target} passed"
        );
        assert_eq!(
            manual::foreign_paths(&fixture.0, owner, &journal::Snapshot::default()).unwrap(),
            manual::Found::Move(vec!["usr/local/bin/infraternal".to_owned()]),
            "link to {target}"
        );
    }
}

/// `up` installs beside the release helper's link without touching it, and keeps it out of
/// its journal, so `up --uninstall` (which removes only journaled entries) leaves it.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn install_leaves_the_release_cli_link_alone_and_out_of_the_journal() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    place_release_image(&fixture.0);
    let commands = fixture.0.join("usr/local/bin");
    fs::create_dir_all(&commands).unwrap();
    let link = commands.join("infraternal");
    std::os::unix::fs::symlink(RELEASE_CLI_IMAGE, &link).unwrap();
    let before = fs::symlink_metadata(&link).unwrap();

    let source = fixture.0.join("running-infraternal");
    fs::write(&source, b"running version bytes").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    let systemctl = fixture.0.join("systemctl");
    crate::test_executable::write(
        &systemctl,
        "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
        0o755,
    );
    let owner = nix::unistd::geteuid().as_raw();
    super::super::install_system_service(&fixture.0, &source, &systemctl, owner).unwrap();

    let after = fs::symlink_metadata(&link).unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), Path::new(RELEASE_CLI_IMAGE));
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    let snapshot = journal::inspect(&fixture.0, owner).unwrap();
    assert!(snapshot.committed);
    assert!(snapshot.created.iter().all(|entry| entry.path != link));
    assert!(
        snapshot
            .created
            .iter()
            .any(|entry| entry.path == fixture.0.join("var/lib/infraternal/bin/infraternal"))
    );
}

/// A shell left by an earlier install keeps its socket in the agent's runtime: `up` refuses
/// until it is gone, and an empty folder is fine.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn preflight_refuses_while_an_earlier_shell_holds_a_session_socket() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    let sessions = fixture.0.join("run/infraternal/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    preflight(&fixture.0, owner).unwrap();

    let socket = std::os::unix::net::UnixListener::bind(sessions.join("old.sock")).unwrap();
    let Err(error) = preflight(&fixture.0, owner) else {
        panic!("an earlier shell's session socket must refuse the preflight");
    };
    assert_eq!(error.to_string(), LEGACY_SHELL);
    drop(socket);
    fs::remove_file(sessions.join("old.sock")).unwrap();
    preflight(&fixture.0, owner).unwrap();
}

/// The literal `up` accepts is the path the release plugin publishes.
#[cfg(feature = "release")]
#[test]
fn the_release_cli_image_is_the_release_plugins_path() {
    use infraternal_plugin_release::cli_link::{ACTIVE_NAME, SYSTEM_LIB_DIR, SYSTEM_PATH_LINK};
    assert_eq!(
        Path::new(SYSTEM_LIB_DIR).join(ACTIVE_NAME),
        Path::new(RELEASE_CLI_IMAGE)
    );
    assert_eq!(SYSTEM_PATH_LINK, PATH_BINARY);
}

/// What a system `server init` puts on the PATH (#1062, D532) is a command `up` keeps: init
/// publishes a copy of its binary in the release layout and links the PATH command to it with
/// the exact absolute link, so `known_path_link` keeps it, the own-device step finds nothing to
/// move or name, and the preflight passes. The scratch root stands in for `/`.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[cfg(feature = "release")]
#[test]
fn the_command_init_publishes_is_kept_by_up_and_names_nothing() {
    use crate::install::cli;
    let fixture = crate::restart_binary::fixture::Directory::new();
    let root = &fixture.0;
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
    let binary = root.join("opt/infraternal/infraternal");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::write(&binary, b"server release").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let owner = nix::unistd::geteuid().as_raw();

    cli::publish(
        &binary,
        &cli::Layout { root, owner },
        &cli::Steps {
            label: &|_: &fs::File| Ok(()),
            labelled: &|_: &fs::File| Ok(true),
            sync: &infraternal_plugin_release::cli_swap::sync_folder,
        },
    )
    .unwrap();

    let link = root.join(PATH_BINARY.trim_start_matches('/'));
    assert_eq!(
        fs::read_link(&link).unwrap(),
        Path::new(RELEASE_CLI_IMAGE),
        "init links the copy up keeps"
    );
    let metadata = fs::symlink_metadata(&link).unwrap();
    assert!(known_path_link(root, &link, &metadata, owner).unwrap());
    assert_eq!(
        manual::foreign_paths(root, owner, &journal::Snapshot::default()).unwrap(),
        manual::Found::Move(Vec::new())
    );
    preflight(root, owner).unwrap();
}

/// A PATH command linked straight to an unpacked release (what init made before #1062) is
/// still an install `up` didn't make, even with a proven server copy beside it: the copy is
/// kept only through its own exact link.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[test]
fn a_direct_link_to_the_unpacked_release_is_still_foreign() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    place_release_image(&fixture.0);
    let commands = fixture.0.join("usr/local/bin");
    fs::create_dir_all(&commands).unwrap();
    let link = commands.join("infraternal");
    std::os::unix::fs::symlink("/opt/infraternal/infraternal", &link).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    let metadata = fs::symlink_metadata(&link).unwrap();
    assert!(!known_path_link(&fixture.0, &link, &metadata, owner).unwrap());
    assert_eq!(
        manual::foreign_paths(&fixture.0, owner, &journal::Snapshot::default()).unwrap(),
        manual::Found::Move(vec!["usr/local/bin/infraternal".to_owned()])
    );
}
