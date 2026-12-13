//! Unit checks for the unprivileged system server's unit set (`install::hardened_unit_*`,
//! D436, #892).
//!
//! The text is compared byte for byte where an operator or the server depends on it (the
//! server unit, its sockets), and line by line elsewhere. The real-root proof (accounts,
//! socket activation, the hardening in effect) runs in the disposable VM of slice M.
use super::*;

/// The release image every unit runs once releases are seeded.
const IMAGE: &str = "/var/lib/infraternal/releases/current/infraternal";

/// A plan with every optional unit: remote listener, relay on 443, the releases' web build,
/// the helper and the TLS copy.
fn full_plan() -> Plan {
    let words = [
        "server",
        "--listen",
        "0.0.0.0:443",
        "--data",
        SERVER_DATA,
        "--public-origin",
        "https://a.example",
        "--web-root",
        WEB_HTTP_PATH,
        "--tls-cert",
        "/var/lib/infraternal/tls/cert.pem",
        "--tls-key",
        "/var/lib/infraternal/tls/key.pem",
        "--remote-listen",
        "0.0.0.0:7443",
    ];
    Plan {
        program: PathBuf::from(IMAGE),
        server_words: words.iter().map(OsString::from).collect(),
        listen: "0.0.0.0:443".parse().unwrap(),
        remote_listen: Some("0.0.0.0:7443".parse().unwrap()),
        relay_port: Some(443),
        web: Some(Web::Releases),
        helper: true,
        tls: Some((
            PathBuf::from("/etc/acme/live/a/fullchain.pem"),
            PathBuf::from("/etc/acme/live/a/privkey.pem"),
        )),
        reload: true,
    }
}

/// The smallest plan: one listener, nothing optional.
fn bare_plan() -> Plan {
    Plan {
        program: PathBuf::from("/opt/infraternal/infraternal"),
        server_words: ["server", "--listen", "[::]:8443", "--data", SERVER_DATA]
            .iter()
            .map(OsString::from)
            .collect(),
        listen: "[::]:8443".parse().unwrap(),
        remote_listen: None,
        relay_port: None,
        web: None,
        helper: false,
        tls: None,
        reload: false,
    }
}

/// The text of the unit named `name` in `units`.
fn text<'a>(units: &'a [Unit], name: &str) -> &'a str {
    &units
        .iter()
        .find(|unit| unit.name == name)
        .unwrap_or_else(|| panic!("{name} was not rendered"))
        .text
}

/// The names `render` returned, in order.
fn names(units: &[Unit]) -> Vec<&'static str> {
    units.iter().map(|unit| unit.name).collect()
}

/// The server unit, golden: its account, sockets, hardening, writable path and limits.
#[test]
fn hardened_unit_golden_server_service() {
    let units = render(&full_plan()).unwrap();
    let expected = format!(
        "{MARKER}
[Unit]
Description=infraternal server (infraternal-server)
After=network-online.target
Wants=network-online.target
Requires=infraternal-server-https.socket infraternal-server-remote-tcp.socket infraternal-server-remote-udp.socket
After=infraternal-server-https.socket infraternal-server-remote-tcp.socket infraternal-server-remote-udp.socket
Wants=infraternal-server-relay-udp.socket
After=infraternal-server-relay-udp.socket
Wants=infraternal-web.socket
After=infraternal-web.socket

[Service]
Type=simple
User=infraternal-server
Group=infraternal-server
Sockets=infraternal-server-https.socket infraternal-server-remote-tcp.socket infraternal-server-remote-udp.socket infraternal-server-relay-udp.socket
Environment=INFRATERNAL_SERVER_SERVICE_SCOPE=system
Environment=INFRATERNAL_SOCKET_ACTIVATED=1
ExecStart=\"{IMAGE}\" \"server\" \"--listen\" \"0.0.0.0:443\" \"--data\" \"/var/lib/infraternal/server\" \"--public-origin\" \"https://a.example\" \"--web-root\" \"/run/infraternal-web/http.sock\" \"--tls-cert\" \"/var/lib/infraternal/tls/cert.pem\" \"--tls-key\" \"/var/lib/infraternal/tls/key.pem\" \"--remote-listen\" \"0.0.0.0:7443\"
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
KillMode=process
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
LimitCORE=0
ReadWritePaths=/var/lib/infraternal/server
RuntimeDirectory=infraternal-server
RuntimeDirectoryMode=0700
LimitMEMLOCK=8M

[Install]
WantedBy=multi-user.target
"
    );
    assert_eq!(text(&units, SERVER_SERVICE), expected);
}

/// The socket units, golden: one name each, `FreeBind=yes`, and the relay on the
/// unspecified IPv4 address with its port (plan r9 R9-2).
#[test]
fn hardened_unit_golden_sockets() {
    let units = render(&full_plan()).unwrap();
    let socket = |name: &str, kind: &str, address: &str| {
        format!(
            "{MARKER}\n[Unit]\nDescription=infraternal server socket ({name})\n\n[Socket]\n\
             {kind}={address}\nFileDescriptorName={name}\nFreeBind=yes\n\
             Service=infraternal-server.service\n\n[Install]\nWantedBy=sockets.target\n"
        )
    };
    assert_eq!(
        text(&units, HTTPS_SOCKET),
        socket("https", "ListenStream", "0.0.0.0:443")
    );
    assert_eq!(
        text(&units, REMOTE_TCP_SOCKET),
        socket("remote-tcp", "ListenStream", "0.0.0.0:7443")
    );
    assert_eq!(
        text(&units, REMOTE_UDP_SOCKET),
        socket("remote-udp", "ListenDatagram", "0.0.0.0:7443")
    );
    assert_eq!(
        text(&units, RELAY_SOCKET),
        socket("relay-udp", "ListenDatagram", "0.0.0.0:443")
    );
    // The names are the ones the server's adopt step knows.
    for (name, unit) in [
        (infraternal_shim::listen_fds::Name::Https, HTTPS_SOCKET),
        (
            infraternal_shim::listen_fds::Name::RemoteTcp,
            REMOTE_TCP_SOCKET,
        ),
        (
            infraternal_shim::listen_fds::Name::RemoteUdp,
            REMOTE_UDP_SOCKET,
        ),
    ] {
        assert!(
            text(&units, unit).contains(&format!("FileDescriptorName={}\n", name.as_str())),
            "{unit}"
        );
    }
}

/// Every address the server is given is spelled exactly as its socket unit binds it, IPv6
/// included, because the adopt step compares them exactly.
#[test]
fn hardened_unit_addresses_match_the_server_options() {
    for plan in [full_plan(), bare_plan()] {
        let units = render(&plan).unwrap();
        let words = plan
            .server_words
            .iter()
            .map(|word| word.to_str().unwrap())
            .collect::<Vec<_>>();
        let after = |flag: &str| {
            words
                .iter()
                .position(|word| *word == flag)
                .map(|index| words[index + 1])
        };
        let https = text(&units, HTTPS_SOCKET);
        assert!(
            https.contains(&format!("ListenStream={}\n", after("--listen").unwrap())),
            "{https}"
        );
        if let Some(remote) = after("--remote-listen") {
            assert!(text(&units, REMOTE_TCP_SOCKET).contains(&format!("ListenStream={remote}\n")));
            assert!(
                text(&units, REMOTE_UDP_SOCKET).contains(&format!("ListenDatagram={remote}\n"))
            );
        }
    }
    assert!(
        text(&render(&bare_plan()).unwrap(), HTTPS_SOCKET).contains("ListenStream=[::]:8443\n")
    );
}

/// With the relay off (`--no-relay`, or no remote listener) there is no relay socket and
/// the server neither wants nor lists one; the core sockets stay required.
#[test]
fn hardened_unit_relay_off_leaves_no_relay_socket() {
    let mut plan = full_plan();
    plan.relay_port = None;
    let units = render(&plan).unwrap();
    assert!(!names(&units).contains(&RELAY_SOCKET));
    let server = text(&units, SERVER_SERVICE);
    assert!(!server.contains(RELAY_SOCKET), "{server}");
    assert!(server.contains(&format!("Requires={HTTPS_SOCKET} {REMOTE_TCP_SOCKET}")));
    // The relay socket is only ever wanted, never required: a taken port must not stop the
    // server (plan r9 R9-1).
    let on = render(&full_plan()).unwrap();
    let server = text(&on, SERVER_SERVICE);
    assert!(server.contains(&format!("Wants={RELAY_SOCKET}\n")));
    assert!(
        !server
            .lines()
            .any(|line| line.starts_with("Requires=") && line.contains(RELAY_SOCKET))
    );
}

/// A moved relay port changes only the relay socket's address line, and the earlier file is
/// ours, so a re-run replaces it without `--force` (plan r9 R9-3).
#[test]
fn hardened_unit_port_change_rewrites_only_the_relay_address() {
    let before = render(&full_plan()).unwrap();
    let mut plan = full_plan();
    plan.relay_port = Some(8443);
    let after = render(&plan).unwrap();
    let old = text(&before, RELAY_SOCKET);
    let new = text(&after, RELAY_SOCKET);
    let changed = old
        .lines()
        .zip(new.lines())
        .filter(|(old, new)| old != new)
        .map(|(_, new)| new)
        .collect::<Vec<_>>();
    assert_eq!(changed, ["ListenDatagram=0.0.0.0:8443"]);
    assert!(replaceable(Some(old.as_bytes()), new.as_bytes()));
    for name in UNITS.iter().filter(|name| **name != RELAY_SOCKET) {
        if let (Some(old), Some(new)) = (
            before.iter().find(|unit| unit.name == *name),
            after.iter().find(|unit| unit.name == *name),
        ) {
            assert_eq!(old, new, "{name} changed with the relay port");
        }
    }
}

/// A moved relay port restarts the relay socket and the server: the server holds the old
/// port's descriptor and hands it to the embedded infraternal agent until it restarts. Core
/// sockets restart the server through `Requires=` already, so they add nothing, and the
/// server is named once, after the sockets.
#[test]
fn hardened_unit_relay_port_change_restarts_the_server() {
    assert_eq!(restarts(&[RELAY_SOCKET]), [RELAY_SOCKET, SERVER_SERVICE]);
    assert_eq!(
        restarts(&[HTTPS_SOCKET, RELAY_SOCKET]),
        [HTTPS_SOCKET, RELAY_SOCKET, SERVER_SERVICE]
    );
    assert_eq!(restarts(&[HTTPS_SOCKET]), [HTTPS_SOCKET]);
    assert_eq!(
        restarts(&[REMOTE_TCP_SOCKET, REMOTE_UDP_SOCKET]),
        [REMOTE_TCP_SOCKET, REMOTE_UDP_SOCKET]
    );
    assert_eq!(restarts(&[]), Vec::<&str>::new());
    // The changed set a moved relay port produces, fed through the same rule.
    let before = render(&full_plan()).unwrap();
    let mut plan = full_plan();
    plan.relay_port = Some(8443);
    let after = render(&plan).unwrap();
    let changed = after
        .iter()
        .filter(|unit| unit.name.ends_with(".socket"))
        .filter(|unit| {
            before
                .iter()
                .any(|old| old.name == unit.name && old != *unit)
        })
        .map(|unit| unit.name)
        .collect::<Vec<_>>();
    assert_eq!(restarts(&changed), [RELAY_SOCKET, SERVER_SERVICE]);
}

/// The optional units follow the plan, and every rendered unit is one of [`UNITS`], in its
/// order, with the marker on its first line.
#[test]
fn hardened_unit_optional_units_follow_the_plan() {
    let full = render(&full_plan()).unwrap();
    assert_eq!(names(&full), UNITS.to_vec());
    let bare = render(&bare_plan()).unwrap();
    assert_eq!(names(&bare), [HTTPS_SOCKET, SERVER_SERVICE]);
    for unit in full.iter().chain(&bare) {
        assert!(ours(unit.text.as_bytes()), "{}", unit.name);
    }
    let server = text(&bare, SERVER_SERVICE);
    assert!(!server.contains("ExecReload"), "{server}");
    assert!(!server.contains(WEB_SOCKET), "{server}");
    assert!(
        server.contains(&format!("Sockets={HTTPS_SOCKET}\n")),
        "{server}"
    );
}

/// The server unit sets every hardening line of the plan, no capabilities, and never
/// `StateDirectory=` or `Delegate=`.
#[test]
fn hardened_unit_server_has_no_privilege() {
    let units = render(&full_plan()).unwrap();
    let server = text(&units, SERVER_SERVICE);
    let lines = server.lines().collect::<Vec<_>>();
    for line in [
        "User=infraternal-server",
        "Group=infraternal-server",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "UMask=0077",
        "ReadWritePaths=/var/lib/infraternal/server",
        "RuntimeDirectory=infraternal-server",
        "LimitMEMLOCK=8M",
        "LimitCORE=0",
        "Environment=INFRATERNAL_SOCKET_ACTIVATED=1",
        // The embedded infraternal agent's network watcher needs a netlink route socket.
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    ] {
        assert!(lines.contains(&line), "missing {line}");
    }
    for forbidden in [
        "StateDirectory",
        "Delegate",
        "SystemCallFilter",
        "AmbientCapabilities=C",
    ] {
        assert!(!server.contains(forbidden), "{forbidden}");
    }
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("ReadWritePaths="))
            .count(),
        1
    );
}

/// The app file server runs `__web-files` as `infraternal-web`, `Type=notify`, on local
/// sockets only; its reload socket is root's, its HTTP socket the server's group's.
#[test]
fn hardened_unit_web_server_and_its_sockets() {
    let units = render(&full_plan()).unwrap();
    let web = text(&units, WEB_SERVICE);
    for line in [
        "Type=notify".to_owned(),
        "User=infraternal-web".to_owned(),
        "Group=infraternal-web".to_owned(),
        "RestrictAddressFamilies=AF_UNIX".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        format!("ExecStart=\"{IMAGE}\" \"__web-files\""),
        format!("Requires={WEB_SOCKET} {WEB_RELOAD_SOCKET}"),
        format!("Sockets={WEB_SOCKET} {WEB_RELOAD_SOCKET}"),
    ] {
        assert!(
            web.lines().any(|found| found == line),
            "missing {line} in {web}"
        );
    }
    assert!(!web.contains("ReadWritePaths"), "{web}");
    assert!(!web.contains("SystemCallFilter"), "{web}");
    let http = text(&units, WEB_SOCKET);
    for line in [
        "ListenStream=/run/infraternal-web/http.sock",
        "FileDescriptorName=http",
        "SocketUser=infraternal-web",
        "SocketGroup=infraternal-server",
        "SocketMode=0660",
    ] {
        assert!(http.lines().any(|found| found == line), "missing {line}");
    }
    let reload = text(&units, WEB_RELOAD_SOCKET);
    for line in [
        "ListenStream=/run/infraternal-web/reload.sock",
        "FileDescriptorName=reload",
        "SocketUser=root",
        "SocketGroup=root",
        "SocketMode=0600",
    ] {
        assert!(reload.lines().any(|found| found == line), "missing {line}");
    }
    // Dev and unsigned builds serve one fixed folder.
    let mut plan = full_plan();
    plan.web = Some(Web::Fixed(PathBuf::from("/opt/infraternal/web")));
    let fixed = render(&plan).unwrap();
    assert!(text(&fixed, WEB_SERVICE).contains(&format!(
        "ExecStart=\"{IMAGE}\" \"__web-files\" \"--web-root\" \"/opt/infraternal/web\"\n"
    )));
}

/// A rerun reads the fixed web folder back from the app file server's unit, because the
/// server unit only names the socket; the releases' unit and a hand-written one give none.
#[test]
fn hardened_unit_fixed_web_folder_reads_back() {
    let mut plan = full_plan();
    plan.web = Some(Web::Fixed(PathBuf::from("/opt/infraternal/web")));
    let fixed = render(&plan).unwrap();
    assert_eq!(
        fixed_web_folder(text(&fixed, WEB_SERVICE)),
        Some(PathBuf::from("/opt/infraternal/web"))
    );
    assert!(text(&fixed, SERVER_SERVICE).contains(WEB_HTTP_PATH));
    let releases = render(&full_plan()).unwrap();
    assert_eq!(fixed_web_folder(text(&releases, WEB_SERVICE)), None);
    let by_hand = text(&fixed, WEB_SERVICE).replacen(MARKER, "# written by hand", 1);
    assert_eq!(fixed_web_folder(&by_hand), None);
}

/// The root units: the helper starts on the request file with a finite start limit, and the
/// TLS copy watches both source files.
#[test]
fn hardened_unit_root_helpers() {
    let units = render(&full_plan()).unwrap();
    let path = text(&units, RELEASE_PATH);
    assert!(path.contains("PathExists=/var/lib/infraternal/server/updates/request\n"));
    assert!(path.contains(&format!("Unit={RELEASE_SERVICE}\n")));
    let helper = text(&units, RELEASE_SERVICE);
    assert!(helper.contains("StartLimitIntervalSec=60\nStartLimitBurst=12\n"));
    assert!(helper.contains(&format!("ExecStart=\"{IMAGE}\" __release-install\n")));
    assert!(!helper.contains("User="), "the helper runs as root");
    let watch = text(&units, TLS_PATH);
    assert!(watch.contains(
        "PathChanged=/etc/acme/live/a/fullchain.pem\nPathChanged=/etc/acme/live/a/privkey.pem\n"
    ));
    let copy = text(&units, TLS_SERVICE);
    assert!(copy.contains(&format!(
        "ExecStart=\"{IMAGE}\" \"__server-tls-sync\" \"--cert\" \
         \"/etc/acme/live/a/fullchain.pem\" \"--key\" \"/etc/acme/live/a/privkey.pem\" \
         \"--user\" \"infraternal-server\" \"--group\" \"infraternal-server\"\n"
    )));
}

/// Values that systemd would split, unescape or expand are refused, never written.
#[test]
fn hardened_unit_refuses_values_systemd_would_change() {
    let mut plan = full_plan();
    plan.tls = Some((
        PathBuf::from("/etc/acme/live/my site/fullchain.pem"),
        PathBuf::from("/etc/acme/live/a/privkey.pem"),
    ));
    assert!(matches!(render(&plan), Err(InstallError::Hardened(_))));
    let mut plan = full_plan();
    plan.program = PathBuf::from("/opt/100%/infraternal");
    assert!(matches!(render(&plan), Err(InstallError::Hardened(_))));
    let mut plan = full_plan();
    plan.web = Some(Web::Fixed(PathBuf::from("/srv/%h/web")));
    assert!(matches!(render(&plan), Err(InstallError::Hardened(_))));
    let mut plan = full_plan();
    plan.tls = Some((
        PathBuf::from("/etc/a\\x20b/cert.pem"),
        PathBuf::from("/etc/b/key.pem"),
    ));
    assert!(matches!(render(&plan), Err(InstallError::Hardened(_))));
}

/// The data folder: created when missing, adopted when root made it empty, kept when the
/// server owns it, and never taken over with a root server's data or another account's.
#[test]
fn hardened_unit_folder_steps() {
    let (root, server, other) = (0, 60_600, 1000);
    assert_eq!(folder_step(None, root, server), FolderStep::Create);
    assert_eq!(
        folder_step(Some((root, true)), root, server),
        FolderStep::Adopt
    );
    assert_eq!(
        folder_step(Some((server, false)), root, server),
        FolderStep::Keep
    );
    assert_eq!(
        folder_step(Some((server, true)), root, server),
        FolderStep::Keep
    );
    assert_eq!(
        folder_step(Some((root, false)), root, server),
        FolderStep::RootData
    );
    assert_eq!(
        folder_step(Some((other, true)), root, server),
        FolderStep::Foreign(other)
    );
    // An account that does not exist yet never matches an owner.
    assert_eq!(
        folder_step(Some((root, false)), root, u32::MAX),
        FolderStep::RootData
    );
}

/// Only a missing file, the same bytes, or an earlier output of `server init` is replaced
/// without `--force`; a hand-written unit of the same name is not.
#[test]
fn hardened_unit_replaces_only_its_own_files() {
    let unit = format!("{MARKER}\n[Unit]\nDescription=new\n");
    assert!(replaceable(None, unit.as_bytes()));
    assert!(replaceable(Some(unit.as_bytes()), unit.as_bytes()));
    let older = format!("{MARKER}\n[Unit]\nDescription=old\n");
    assert!(replaceable(Some(older.as_bytes()), unit.as_bytes()));
    let hand = b"[Unit]\nDescription=infraternal server\n[Service]\nExecStart=/opt/x server\n";
    assert!(!replaceable(Some(hand), unit.as_bytes()));
    let late_marker = format!("# mine\n{MARKER}\n");
    assert!(!ours(late_marker.as_bytes()));
}

/// The record counts as seeded only when root's `installed.json` is a plain file and the
/// `current` image resolves to a file, both owned by the expected account.
#[test]
fn hardened_unit_root_record_seeding() {
    let folder = std::env::temp_dir().join(format!("d436-record-{}", uuid::Uuid::new_v4()));
    let releases = folder.join("releases");
    let release = releases.join("edge-20261211T000000Z");
    std::fs::create_dir_all(release.join("web")).unwrap();
    let me = nix::unistd::geteuid().as_raw();
    let record = RootRecord {
        record: releases.join("installed.json"),
        image: releases.join("current/infraternal"),
        web: releases.join("current/web"),
        owner: me,
    };
    assert!(!record.seeded(), "nothing there yet");
    std::fs::write(&record.record, b"{}").unwrap();
    assert!(!record.seeded(), "no current image");
    std::os::unix::fs::symlink("edge-20261211T000000Z", releases.join("current")).unwrap();
    std::fs::write(release.join("infraternal"), b"image").unwrap();
    assert!(record.seeded());
    assert!(record.current_web());
    let other = RootRecord {
        owner: me.wrapping_add(1),
        ..record.clone()
    };
    assert!(!other.seeded(), "files of another account do not count");
    std::fs::remove_file(&record.record).unwrap();
    std::os::unix::fs::symlink(release.join("infraternal"), &record.record).unwrap();
    assert!(!record.seeded(), "a linked record does not count");
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The names and paths this module writes are the ones their programs use, so a rename on
/// either side fails here instead of on a host.
#[test]
fn hardened_unit_names_match_their_programs() {
    assert_eq!(TLS_SYNC_COMMAND, crate::tls_sync::COMMAND);
    assert_eq!(TLS_DIR, crate::tls_sync::DEFAULT_DESTINATION);
    assert_eq!(TLS_CERT_NAME, crate::tls_sync::CERTIFICATE_NAME);
    assert_eq!(TLS_KEY_NAME, crate::tls_sync::KEY_NAME);
    assert_eq!(
        SERVER_DATA,
        infraternal_server::system_scope::SYSTEM_SERVER_DATA
    );
    assert_eq!(SERVER_DATA, crate::install_paths::LINUX_COMBINED_SERVER);
    assert_eq!(
        SERVER_ACCOUNT,
        infraternal_plugin_api::system_account::SERVER_ACCOUNT
    );
    assert_eq!(
        WEB_ACCOUNT,
        infraternal_plugin_api::system_account::WEB_ACCOUNT
    );
    assert_eq!(
        tls_copies(),
        (
            PathBuf::from("/var/lib/infraternal/tls/cert.pem"),
            PathBuf::from("/var/lib/infraternal/tls/key.pem")
        )
    );
}

/// The release-only names, checked where the release feature builds them.
#[cfg(feature = "release")]
#[test]
fn hardened_unit_release_names_match_their_programs() {
    assert_eq!(RELEASE_INSTALL_COMMAND, crate::release_install::COMMAND);
    assert_eq!(WEB_FILES_COMMAND, infraternal_server::web_files::COMMAND);
    assert_eq!(WEB_ACCOUNT, infraternal_server::web_files::ACCOUNT);
    assert_eq!(WEB_SERVICE, infraternal_server::web_files::SERVICE);
    assert_eq!(WEB_HTTP_PATH, infraternal_server::web_files::HTTP_SOCKET);
    assert_eq!(
        WEB_RELOAD_PATH,
        infraternal_server::web_files::RELOAD_SOCKET
    );
    assert!(
        text(&render(&full_plan()).unwrap(), WEB_SOCKET).contains(&format!(
            "FileDescriptorName={}\n",
            infraternal_server::web_files::HTTP_NAME
        ))
    );
    assert!(
        text(&render(&full_plan()).unwrap(), WEB_RELOAD_SOCKET).contains(&format!(
            "FileDescriptorName={}\n",
            infraternal_server::web_files::RELOAD_NAME
        ))
    );
}

/// `systemd-analyze verify` accepts every unit of the full and the bare set, written to a
/// scratch folder, with this test binary standing in for the release image.
///
/// Run it on the build runner, where systemd is installed:
/// `cargo test -p infraternal hardened_unit_systemd_analyze_verify -- --ignored`.
#[test]
#[ignore = "needs systemd-analyze from a systemd host; the build runner runs it"]
fn hardened_unit_systemd_analyze_verify() {
    let program = std::env::current_exe().unwrap();
    for (tag, mut plan) in [("full", full_plan()), ("bare", bare_plan())] {
        plan.program.clone_from(&program);
        let folder =
            std::env::temp_dir().join(format!("d436-verify-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let units = render(&plan).unwrap();
        let mut files = Vec::new();
        for unit in &units {
            let path = folder.join(unit.name);
            std::fs::write(&path, &unit.text).unwrap();
            files.push(path);
        }
        let output = std::process::Command::new("systemd-analyze")
            .arg("verify")
            .arg("--man=no")
            .args(&files)
            .output()
            .expect("systemd-analyze runs");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{tag}: {errors}");
        println!(
            "{tag}: systemd-analyze verify passed {} units\n{errors}",
            files.len()
        );
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
