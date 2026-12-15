//! Unit checks for the unit rewrite of `infraternal server update adopt` (#211 S6).
//!
//! The whole command (root, a real unit, a running server, the warm restart) is proved in
//! the root microVM (`scripts/update-proof-vm`, the `adopt` proof); these cover the text.
use super::*;

/// The operator-written production unit before S6, as on 2026-11-22 (paths illustrative).
const OPERATOR_UNIT: &str = "[Unit]\nDescription=infraternal server\nAfter=network-online.target\n\n[Service]\nEnvironment=RUST_LOG=info\nExecStart=/opt/infraternal/0123abcd/infraternal server --listen 172.18.0.1:7011 --data /var/lib/infraternal --public-origin https://infraternal.kayg.org --web-root /opt/infraternal/0123abcd/web --behind-proxy --trusted-proxy 172.18.0.2\nRestart=always\nLimitMEMLOCK=infinity\n\n[Install]\nWantedBy=multi-user.target\n";

/// The `ExecStart` words of `exec`.
fn words(exec: &str) -> Vec<String> {
    infraternal_status::exec_words(exec).unwrap()
}

/// Adopting publishes the installed image as the CLI copy through `cli_swap`, and a conforming
/// identical copy is left untouched (#1062).
#[test]
fn adopt_publishes_the_cli_copy_through_the_shared_steps() {
    use std::os::unix::fs::MetadataExt as _;
    let root = std::env::temp_dir().join(format!("adopt-cli-{}", uuid::Uuid::new_v4().simple()));
    let paths = cli_link::CliPaths {
        lib_dir: root.join("lib"),
        path_link: root.join("bin/infraternal"),
    };
    let image = root.join("image");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&image, b"server image").unwrap();

    publish_cli_copy(&image, &paths).unwrap();
    assert_eq!(std::fs::read(&paths.path_link).unwrap(), b"server image");
    let inode = std::fs::symlink_metadata(paths.active()).unwrap().ino();
    publish_cli_copy(&image, &paths).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(paths.active()).unwrap().ino(),
        inode,
        "a conforming identical copy was changed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Adopting replaces trailing-slash, `./` and relative links to the copy with the exact
/// absolute link, and a link another account owns is never treated as current (#1062).
#[test]
fn adopt_replaces_noncanonical_links_and_another_owners_link() {
    use std::os::unix::fs::MetadataExt as _;
    let root = std::env::temp_dir().join(format!("adopt-links-{}", uuid::Uuid::new_v4().simple()));
    let paths = cli_link::CliPaths {
        lib_dir: root.join("lib"),
        path_link: root.join("bin/infraternal"),
    };
    let image = root.join("image");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&image, b"server image").unwrap();
    publish_cli_copy(&image, &paths).unwrap();

    let targets = [
        format!("{}/", paths.active().display()),
        format!("{}/./infraternal", paths.lib_dir.display()),
        "../lib/infraternal".to_owned(),
    ];
    for target in targets {
        std::fs::remove_file(&paths.path_link).unwrap();
        std::os::unix::fs::symlink(&target, &paths.path_link).unwrap();
        let before = std::fs::symlink_metadata(&paths.path_link).unwrap();
        publish_cli_copy(&image, &paths).unwrap();
        assert_eq!(
            std::fs::read_link(&paths.path_link).unwrap(),
            paths.active(),
            "{target}"
        );
        assert_ne!(
            std::fs::symlink_metadata(&paths.path_link).unwrap().ino(),
            before.ino(),
            "{target}"
        );
    }
    let other_owner = nix::unistd::geteuid().as_raw().wrapping_add(1);
    assert!(matches!(
        cli_link::check_link_owned_by(&paths, other_owner).unwrap(),
        cli_link::LinkStatus::Ours(_)
    ));
    let _ = std::fs::remove_dir_all(&root);
}

/// The production unit becomes the boot pointer with every flag but `--web-root`, and a second rewrite is a no-op.
#[test]
fn the_rewrite_starts_the_boot_pointer_and_keeps_every_other_flag() {
    let exec = single_exec(OPERATOR_UNIT).unwrap();
    let pointer = Path::new("/var/lib/infraternal/updates/current/infraternal");
    let with_web = rewrite_exec(&words(&exec), pointer, true).unwrap();
    assert_eq!(
        with_web,
        "\"/var/lib/infraternal/updates/current/infraternal\" \"server\" \"--listen\" \"172.18.0.1:7011\" \"--data\" \"/var/lib/infraternal\" \"--public-origin\" \"https://infraternal.kayg.org\" \"--behind-proxy\" \"--trusted-proxy\" \"172.18.0.2\""
    );
    // A release without its own web build keeps the operator's web folder.
    let without_web = rewrite_exec(&words(&exec), pointer, false).unwrap();
    assert!(without_web.contains("\"--web-root\" \"/opt/infraternal/0123abcd/web\""));
    // The `=` spelling is dropped too.
    let joined = rewrite_exec(&words("/x server --web-root=/w --data /d"), pointer, true).unwrap();
    assert!(!joined.contains("web-root"), "{joined}");
    // Rewriting the result again is a no-op: a second adopt finds nothing to change.
    assert_eq!(
        rewrite_exec(&words(&with_web), pointer, true).unwrap(),
        with_web
    );
}

/// Only the `ExecStart` line differs after the rewrite; every other line stays byte for byte.
#[test]
fn only_the_exec_start_line_changes() {
    let rewritten = replace_exec(OPERATOR_UNIT, "\"/p\" \"server\"");
    let before: Vec<_> = OPERATOR_UNIT.lines().collect();
    let after: Vec<_> = rewritten.lines().collect();
    assert_eq!(before.len(), after.len());
    let changed: Vec<_> = before
        .iter()
        .zip(&after)
        .filter(|(old, new)| old != new)
        .map(|(_, new)| *new)
        .collect();
    assert_eq!(changed, ["ExecStart=\"/p\" \"server\""]);
    assert!(rewritten.ends_with("WantedBy=multi-user.target\n"));
}

/// Missing, repeated, prefixed and continued `ExecStart` lines are refused.
#[test]
fn units_whose_start_cannot_be_rewritten_exactly_are_refused() {
    assert!(single_exec("[Service]\nRestart=always\n").is_err());
    assert!(single_exec("[Service]\nExecStart=/a server\nExecStart=/b server\n").is_err());
    assert!(single_exec("[Service]\nExecStart=-/a server\n").is_err());
    assert!(single_exec("[Service]\nExecStart=/a server \\\n  --data /d\n").is_err());
    assert_eq!(
        single_exec("[Service]\n  ExecStart=/a server --data /d \n").unwrap(),
        "/a server --data /d"
    );
}

/// `--data value` and `--data=value` both name the data folder.
#[test]
fn the_data_folder_is_read_in_both_spellings() {
    assert_eq!(
        option(&words("/a server --data /srv/x"), "--data"),
        Some(PathBuf::from("/srv/x"))
    );
    assert_eq!(
        option(&words("/a server --data=/srv/y"), "--data"),
        Some(PathBuf::from("/srv/y"))
    );
    assert_eq!(option(&words("/a server"), "--data"), None);
}

/// `adopt`, the boot pointer that `server init --system` writes into the unit and
/// `restart --binary` all name the release's server image, the one the updater stages,
/// never an `infraternal-<arch>-musl` add-host payload (J1134). The latter two keep their
/// own copy of the name because they build without the release plugin.
#[test]
fn every_server_image_name_is_the_one_the_updater_stages() {
    use std::os::unix::fs::DirBuilderExt;
    assert_eq!(crate::restart_binary::artifact_name(), update::SERVER_IMAGE);
    let data = std::env::temp_dir().join(format!("adopt-names-{}", uuid::Uuid::new_v4()));
    let release = data.join("updates/releases/edge-20261122T000000Z");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&release)
        .unwrap();
    std::fs::write(release.join(update::SERVER_IMAGE), b"server").unwrap();
    std::os::unix::fs::symlink(
        "releases/edge-20261122T000000Z",
        data.join("updates/current"),
    )
    .unwrap();
    let pointer = crate::install::boot_pointer(&data);
    assert_eq!(
        pointer.as_deref().and_then(Path::file_name),
        update::server_image().map(std::ffi::OsStr::new)
    );
    std::fs::remove_dir_all(&data).unwrap();
}

/// `server update adopt --dry-run` prints the `SELinux` commands only on `SELinux` hosts (#211).
#[test]
fn adopt_plan_lines_include_selinux_commands_only_when_planned() {
    let data = Path::new("/var/lib/infraternal");
    let exec = single_exec(OPERATOR_UNIT).unwrap();
    let unit = UnitFile {
        path: PathBuf::from("/etc/systemd/system/infraternal-server.service"),
        text: OPERATOR_UNIT.to_owned(),
        exec_start: exec.clone(),
        words: words(&exec),
        user: None,
    };
    let pointer = data.join("updates/current/infraternal");
    let target_exec = rewrite_exec(&unit.words, &pointer, true).unwrap();
    let plan = adopt::Plan {
        version: "edge-20261124T000000Z".to_owned(),
        web: true,
        installed: false,
        current: None,
    };
    let image = data.join("updates/releases/edge-20261124T000000Z/infraternal");
    let backup = data.join("unit-backups/infraternal-server.service.20261124-000000");
    let places = Places {
        data,
        release: Path::new("/root/releases/edge-20261124T000000Z"),
        backup: &backup,
        image: &image,
    };

    let without_selinux = plan_lines(&plan, &unit, &target_exec, true, &places, 42, None);
    assert!(
        !without_selinux
            .iter()
            .any(|line| line.contains("semanage") || line.contains("restorecon"))
    );

    let add_plan = crate::selinux::plan_for_tests(data, true);
    let with_add = plan_lines(
        &plan,
        &unit,
        &target_exec,
        true,
        &places,
        42,
        Some(&add_plan),
    );
    assert!(with_add.iter().any(|line| {
        line == "Would run semanage fcontext -a -t bin_t \"/var/lib/infraternal/updates(/.*)?\""
    }));
    assert!(
        with_add
            .iter()
            .any(|line| line == "Would run restorecon -R /var/lib/infraternal/updates")
    );

    let existing_plan = crate::selinux::plan_for_tests(data, false);
    let with_existing = plan_lines(
        &plan,
        &unit,
        &target_exec,
        true,
        &places,
        42,
        Some(&existing_plan),
    );
    assert!(!with_existing.iter().any(|line| line.contains("semanage")));
    assert!(
        with_existing
            .iter()
            .any(|line| line == "Would run restorecon -R /var/lib/infraternal/updates")
    );
}

/// A unit at the system path running `user`, for the account checks.
fn unpriv_unit(user: Option<&str>) -> UnitFile {
    UnitFile {
        path: PathBuf::from("/etc/systemd/system/infraternal-server.service"),
        text: String::new(),
        exec_start: String::new(),
        words: Vec::new(),
        user: user.map(str::to_owned),
    }
}

/// The unprivileged system server is adopted only when its unit runs as the account that owns
/// the data folder (D436, plan r4 G10); a root server is adopted as before.
#[test]
fn unpriv_server_account_must_own_the_data() {
    let owner = 60_600;
    let found = |name: &str| (name == "infraternal-server").then_some(owner);
    let server = unpriv_unit(Some("infraternal-server"));
    assert_eq!(service_account(&server, true, owner, found).unwrap(), owner);
    assert_eq!(
        service_account(&unpriv_unit(Some("60600")), true, owner, |_| None).unwrap(),
        owner
    );
    // Another account, or one that does not exist.
    assert!(service_account(&unpriv_unit(Some("nobody")), true, owner, found).is_err());
    assert!(service_account(&server, true, owner, |_| Some(1)).is_err());
    assert!(service_account(&server, true, owner, |_| None).is_err());
    // A root unit on data another account owns, and an account unit on root's data.
    assert!(service_account(&unpriv_unit(None), true, owner, found).is_err());
    assert!(service_account(&unpriv_unit(Some("root")), true, owner, found).is_err());
    assert!(service_account(&server, false, 0, found).is_err());
    // The root server keeps its old rule.
    assert_eq!(
        service_account(&unpriv_unit(None), false, 0, found).unwrap(),
        0
    );
    assert_eq!(
        service_account(&unpriv_unit(Some("0")), false, 0, found).unwrap(),
        0
    );
}

/// The last `User=` wins and an empty one means root, as systemd reads them.
#[test]
fn unpriv_unit_user_is_the_last_assignment() {
    assert_eq!(unit_user(OPERATOR_UNIT), None);
    assert_eq!(
        unit_user("[Service]\nUser=infraternal-server\n").as_deref(),
        Some("infraternal-server")
    );
    assert_eq!(unit_user("[Service]\nUser=a\nUser=\n"), None);
    assert_eq!(
        unit_user("[Service]\nUser=a\n  User= b \n").as_deref(),
        Some("b")
    );
}

/// The process check reads the effective uid, the second `Uid:` number.
#[test]
fn unpriv_effective_uid_is_read_from_proc_status() {
    let status = "Name:\tinfraternal\nUid:\t0\t60600\t60600\t60600\nGid:\t0\n";
    assert_eq!(effective_uid(status), Some(60_600));
    assert_eq!(effective_uid("Name:\tx\n"), None);
}

/// What adopting the unprivileged server does, from root's record and the unit (plan r7 J4).
#[test]
fn unpriv_root_state_from_the_record() {
    let image = Some(crate::install::units::ROOT_IMAGE);
    let (old, new) = ("edge-20261210T000000Z", "edge-20261211T000000Z");
    assert_eq!(root_state(image, new, Some(new), new), RootState::Adopted);
    // A rollback flipped the link to the running release but not the record yet.
    assert_eq!(
        root_state(image, old, Some(old), new),
        RootState::HalfFlipped
    );
    // The record and link name a release the server does not run.
    assert_eq!(
        root_state(image, old, Some(new), new),
        RootState::OtherVersion(new.to_owned())
    );
    // A unit that starts another binary is never adopted here, half-flipped or not.
    for program in [None, Some("/opt/infraternal/infraternal")] {
        assert_eq!(
            root_state(program, new, Some(new), new),
            RootState::OtherProgram
        );
        assert_eq!(
            root_state(program, old, Some(old), new),
            RootState::OtherProgram
        );
    }
}

/// `unit_text` as found on disk, with its `ExecStart` parsed, for the unit-text checks.
fn root_unit(unit_text: &str) -> UnitFile {
    let exec = single_exec(unit_text).unwrap();
    UnitFile {
        path: PathBuf::from("/etc/systemd/system/infraternal-server.service"),
        text: unit_text.to_owned(),
        words: words(&exec),
        exec_start: exec,
        user: None,
    }
}

/// A root unit an older build adopted (it already starts the boot pointer) but without the
/// root-server guard's exit line gets that line and nothing else (#892 P3-1): otherwise a
/// start the guard refuses loops until systemd's start limit.
#[test]
fn adopt_adds_the_guard_line_when_exec_start_already_matches() {
    let pointer = Path::new("/var/lib/infraternal/updates/current/infraternal");
    let target = rewrite_exec(&words(&single_exec(OPERATOR_UNIT).unwrap()), pointer, true).unwrap();
    let adopted_before = replace_exec(OPERATOR_UNIT, &target);
    assert!(!adopted_before.contains(crate::install::ROOT_GUARD_UNIT_LINE));
    let unit = root_unit(&adopted_before);
    assert_eq!(unit.exec_start, target);

    let text = adopted_unit_text(&unit, &target).expect("the guard line is missing");
    assert_eq!(text, crate::install::with_root_guard_exit(&adopted_before));
    let added: Vec<_> = text
        .lines()
        .filter(|line| !adopted_before.lines().any(|old| old == *line))
        .collect();
    assert_eq!(added, [crate::install::ROOT_GUARD_UNIT_LINE]);

    let backup = Path::new("/var/lib/infraternal/unit-backups/infraternal-server.service.x");
    let lines = unit_plan_lines(&unit, &target, true, backup);
    assert!(lines.iter().any(|line| line.starts_with("Would back up ")));
    assert!(lines.iter().any(|line| {
        line.starts_with(&format!(
            "Would add {}",
            crate::install::ROOT_GUARD_UNIT_LINE
        ))
    }));
    assert!(
        !lines.iter().any(|line| line.contains("ExecStart")),
        "{lines:?}"
    );
    assert_eq!(lines.last().unwrap(), "Would run systemctl daemon-reload");
}

/// A unit that already starts the boot pointer and has the guard line is left alone: adopt
/// writes nothing, and a unit it rewrote needs nothing on the next run (#892 P3-1).
#[test]
fn adopt_writes_nothing_when_the_guard_line_is_already_there() {
    let pointer = Path::new("/var/lib/infraternal/updates/current/infraternal");
    let target = rewrite_exec(&words(&single_exec(OPERATOR_UNIT).unwrap()), pointer, true).unwrap();
    let done = crate::install::with_root_guard_exit(&replace_exec(OPERATOR_UNIT, &target));
    let unit = root_unit(&done);
    assert_eq!(adopted_unit_text(&unit, &target), None);
    let backup = Path::new("/b");
    assert_eq!(
        unit_plan_lines(&unit, &target, false, backup),
        [format!(
            "Would leave {} as it is (it already starts the boot pointer)",
            unit.path.display()
        )]
    );

    // The first adoption of the operator unit changes both lines, and its result is stable.
    let operator = root_unit(OPERATOR_UNIT);
    let first = adopted_unit_text(&operator, &target).expect("ExecStart changes");
    assert_eq!(first, done);
    assert_eq!(adopted_unit_text(&root_unit(&first), &target), None);
}
