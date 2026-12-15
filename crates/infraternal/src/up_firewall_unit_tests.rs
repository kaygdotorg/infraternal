//! `up` on the system server's own device: the server's host firewall unit (#1063, D532).
//!
//! `server init --system` writes `infraternal-firewall.service` running `__host-firewall-apply`
//! from the server's CLI copy. These tests pin that `up` keeps exactly that unit (one rule,
//! [`server_firewall_unit`], for the scan and the firewall step) and that every way a unit can
//! differ from it is still an install `up` didn't make. Each scratch root stands in for `/`.
#![allow(
    clippy::unwrap_used,
    reason = "unit tests unwrap fixture setup and assertions"
)]
use super::*;

/// The unit file under a scratch root.
fn unit_path(root: &Path) -> PathBuf {
    root.join("etc/systemd/system").join(HOST_FIREWALL_SERVICE)
}

/// The exact unit `server init` writes, from the shared renderer.
fn server_unit_text() -> String {
    crate::host_firewall_unit::server_unit(super::super::RELEASE_CLI_IMAGE).unwrap()
}

/// Write `bytes` as the firewall unit under `root`, `0644`, owned by the test account.
fn write_unit(root: &Path, bytes: &[u8]) {
    let path = unit_path(root);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// A scratch root as `server init --system` leaves it: the proven CLI copy and its unit.
fn server_root() -> super::j218_review::Fixture {
    let fixture = super::j218_review::Fixture::new();
    place_release_image(&fixture.0);
    write_unit(&fixture.0, server_unit_text().as_bytes());
    fixture
}

/// The test account, standing in for root.
fn owner() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// The unit `server init` writes, beside its proven copy, is the server's own.
#[test]
fn the_server_init_unit_with_its_proven_copy_is_the_servers() {
    let fixture = server_root();
    assert!(server_firewall_unit(&fixture.0, owner()).unwrap());
}

/// Any byte different is not the server's unit: one more or one less, another program, `up`'s
/// own unit, no marker, or one more command line.
#[test]
fn a_unit_that_differs_by_any_byte_is_not_the_servers() {
    let text = server_unit_text();
    let marker = infraternal_plugin_mesh::host_firewall::HOST_FIREWALL_UNIT_MARKER;
    let variants = [
        format!("{text}\n"),
        text[..text.len() - 1].to_owned(),
        crate::host_firewall_unit::server_unit(SERVICE_BINARY).unwrap(),
        crate::host_firewall_unit::server_unit("/opt/infraternal/infraternal").unwrap(),
        super::super::host_firewall_systemd_unit(),
        text.replacen(&format!("{marker}\n"), "", 1),
        text.replacen("[Service]\n", "[Service]\nExecStartPre=/bin/true\n", 1),
        text.replacen(
            " __host-firewall-apply",
            " __host-firewall-apply --again",
            1,
        ),
    ];
    let fixture = server_root();
    for variant in variants {
        assert_ne!(variant, text);
        write_unit(&fixture.0, variant.as_bytes());
        assert!(
            !server_firewall_unit(&fixture.0, owner()).unwrap(),
            "{variant:?}"
        );
    }
}

/// A link at the unit's path is never followed, even to a file with the server's exact bytes.
#[test]
fn a_linked_unit_is_not_the_servers() {
    let fixture = server_root();
    let elsewhere = fixture.0.join("elsewhere.service");
    fs::write(&elsewhere, server_unit_text()).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o644)).unwrap();
    let path = unit_path(&fixture.0);
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(!server_firewall_unit(&fixture.0, owner()).unwrap());
}

/// A folder at the unit's path is not a unit file.
#[test]
fn a_unit_that_is_not_a_regular_file_is_not_the_servers() {
    let fixture = server_root();
    let path = unit_path(&fixture.0);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!server_firewall_unit(&fixture.0, owner()).unwrap());
}

/// A unit another account owns is not the server's (checked on the file half, where the
/// owner is the only difference).
#[test]
fn a_unit_another_account_owns_is_not_the_servers() {
    let fixture = server_root();
    assert!(server_firewall_unit_file(&fixture.0, owner()).unwrap());
    assert!(!server_firewall_unit_file(&fixture.0, owner().wrapping_add(1)).unwrap());
}

/// A unit its group can write is not the server's.
#[test]
fn a_group_writable_unit_is_not_the_servers() {
    let fixture = server_root();
    fs::set_permissions(unit_path(&fixture.0), fs::Permissions::from_mode(0o664)).unwrap();
    assert!(!server_firewall_unit(&fixture.0, owner()).unwrap());
}

/// A unit other accounts can write is not the server's.
#[test]
fn an_other_writable_unit_is_not_the_servers() {
    let fixture = server_root();
    fs::set_permissions(unit_path(&fixture.0), fs::Permissions::from_mode(0o646)).unwrap();
    assert!(!server_firewall_unit(&fixture.0, owner()).unwrap());
}

/// The exact unit with a copy that isn't there, or one others can change, is not the server's.
#[test]
fn an_unproven_copy_is_not_the_servers() {
    let missing = super::j218_review::Fixture::new();
    write_unit(&missing.0, server_unit_text().as_bytes());
    assert!(!server_firewall_unit(&missing.0, owner()).unwrap());

    let loose = server_root();
    let image = loose
        .0
        .join(super::super::RELEASE_CLI_IMAGE.trim_start_matches('/'));
    fs::set_permissions(&image, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(!server_firewall_unit(&loose.0, owner()).unwrap());
}

/// A drop-in for the unit, in any folder the service manager reads drop-ins from, can change
/// what it runs, so the unit is then not the server's. The folders are listed here on their
/// own (from the manager's unit search path), not taken from the production list, and include
/// the local unit folder and the three generator folders.
#[test]
fn a_drop_in_in_any_unit_folder_makes_it_not_the_servers() {
    let fixture = server_root();
    let drop_in = format!("{HOST_FIREWALL_SERVICE}.d");
    for folder in [
        "usr/local/lib/systemd/system",
        "run/systemd/generator.early",
        "run/systemd/generator",
        "run/systemd/generator.late",
        "etc/systemd/system.attached",
        "run/systemd/system.attached",
        "etc/systemd/system",
        "run/systemd/transient",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ] {
        let path = fixture.0.join(folder).join(&drop_in);
        fs::create_dir_all(&path).unwrap();
        assert!(
            !server_firewall_unit(&fixture.0, owner()).unwrap(),
            "{folder}"
        );
        fs::remove_dir(&path).unwrap();
        assert!(
            server_firewall_unit(&fixture.0, owner()).unwrap(),
            "{folder}"
        );
    }
}

/// The service scan skips the server's own unit without asking the manager about it, and still
/// names a unit that differs by one byte.
#[test]
fn the_scan_skips_the_servers_unit_and_names_any_other() {
    let fixture = server_root();
    let calls = fixture.0.join("calls");
    let manager = fixture.0.join("systemctl");
    crate::test_executable::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in *infraternal-firewall*) printf 'LoadState=loaded\\nExecStart={{ path=/usr/local/lib/infraternal/infraternal ; argv[]=/usr/local/lib/infraternal/infraternal __host-firewall-apply ; }}\\n' ;; esac\n",
            calls.display()
        ),
        0o700,
    );
    let none = journal::Snapshot::default();
    inspect::installed_services(&fixture.0, owner(), &manager, &none).unwrap();
    let asked = fs::read_to_string(&calls).unwrap_or_default();
    assert!(!asked.contains(HOST_FIREWALL_SERVICE), "{asked}");

    write_unit(&fixture.0, format!("{}\n", server_unit_text()).as_bytes());
    let error = inspect::installed_services(&fixture.0, owner(), &manager, &none).unwrap_err();
    assert!(error.to_string().contains(HOST_FIREWALL_SERVICE), "{error}");
}

/// `up`'s firewall step keeps the server's unit (same file, same bytes, not journaled) and
/// still saves the agent's policy; its rollback removes that policy and leaves the unit.
#[test]
fn up_keeps_the_servers_unit_and_saves_the_agent_policy() {
    let fixture = server_root();
    let path = unit_path(&fixture.0);
    let before = fs::symlink_metadata(&path).unwrap();
    let mut install = Install::begin(&fixture.0, owner(), Path::new("/bin/false"))
        .unwrap()
        .with_host_firewall_policy(Policy::default())
        .unwrap();
    install.install_host_firewall().unwrap();
    assert_eq!(
        install.firewall_proof_unit(),
        super::effective_unit::Unit::ServerFirewall,
        "the manager's answer is checked against the server's command"
    );

    let policy = fixture
        .0
        .join("var/lib/infraternal/host-firewall-agent.json");
    assert!(policy.is_file(), "the agent's policy is saved");
    let after = fs::symlink_metadata(&path).unwrap();
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(fs::read(&path).unwrap(), server_unit_text().as_bytes());
    // The install still holds the journal's lock, so it is read through the install itself.
    let snapshot = install.journal.current_snapshot().unwrap();
    assert!(snapshot.created.iter().all(|entry| entry.path != path));
    assert!(snapshot.replaced.iter().all(|entry| entry.path != path));
    assert!(install.created.iter().all(|entry| entry.path != path));
    assert!(install.replaced.iter().all(|entry| entry.path != path));

    drop(install);
    assert_eq!(fs::read(&path).unwrap(), server_unit_text().as_bytes());
    assert!(!policy.exists(), "rollback removes only what up made");
}

/// Without a unit there, `up` writes its own, and the manager's answer is checked against
/// `up`'s command.
#[test]
fn up_proves_its_own_unit_when_it_wrote_it() {
    let fixture = super::j218_review::Fixture::new();
    place_release_image(&fixture.0);
    let mut install = Install::begin(&fixture.0, owner(), Path::new("/bin/false"))
        .unwrap()
        .with_host_firewall_policy(Policy::default())
        .unwrap();
    install.install_host_firewall().unwrap();
    assert_eq!(
        install.firewall_proof_unit(),
        super::effective_unit::Unit::Firewall
    );
}

/// The whole activation goes past the scan and the firewall step with the server's unit in
/// place and restarts the unit, so it loads the agent's policy: the stand-in manager fails that
/// restart to prove it was asked for, and the rollback leaves the server's unit as it was.
/// The kept unit is never enabled again: `enable` reloads the manager, which would come
/// between the proof and the restart.
#[cfg(feature = "plugin-mesh")]
#[test]
fn up_restarts_the_servers_unit_and_leaves_it_on_rollback() {
    let fixture = server_root();
    let path = unit_path(&fixture.0);
    let manager = fixture.0.join("systemctl");
    let calls = fixture.0.join("calls");
    crate::test_executable::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n 'restart infraternal-firewall.service') exit 1 ;;\n 'show --property=Result --property=ExecMainStatus infraternal-firewall.service') printf 'ExecMainStatus=1\\nResult=exit-code\\n' ;;\n 'is-active infraternal-agent.service') echo active ;;\nesac\n",
            calls.display()
        ),
        0o700,
    );
    crate::test_executable::write(
        &fixture.0.join("journalctl"),
        "#!/bin/sh\nprintf 'apply stand-in\\n'\n",
        0o700,
    );
    let source = fixture.0.join("test-binary");
    fs::write(&source, b"fixture executable").unwrap();
    let install = Install::begin(&fixture.0, owner(), &manager)
        .unwrap()
        .with_host_firewall_policy(Policy::default())
        .unwrap();
    let error = install.activate(&source).unwrap_err().to_string();
    assert!(
        error.starts_with("infraternal-firewall.service did not start"),
        "{error}"
    );
    assert_eq!(fs::read(&path).unwrap(), server_unit_text().as_bytes());
    assert!(!fixture.0.join("var/lib/infraternal/agent").exists());
    let asked = fs::read_to_string(&calls).unwrap();
    assert!(
        asked
            .lines()
            .any(|call| call == "restart infraternal-firewall.service"),
        "{asked}"
    );
    assert!(
        !asked
            .lines()
            .any(|call| call.starts_with("enable") && call.contains(HOST_FIREWALL_SERVICE)),
        "{asked}"
    );
}
