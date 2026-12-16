//! The hardened system unit set of the unprivileged server (D436, #892).
//!
//! `server init --system` on Linux, with the system data folder
//! `/var/lib/infraternal/server`, writes these units instead of one root server unit:
//!
//! | unit | runs as | what it does |
//! |---|---|---|
//! | `infraternal-server.service` | `infraternal-server` | the server, hardened, no capabilities |
//! | `infraternal-server-https.socket` | root (systemd) | binds `--listen`, name `https` |
//! | `infraternal-server-remote-tcp.socket` | root (systemd) | binds `--remote-listen` (TCP), name `remote-tcp` |
//! | `infraternal-server-remote-udp.socket` | root (systemd) | binds `--remote-listen` (UDP), name `remote-udp` |
//! | `infraternal-server-relay-udp.socket` | root (systemd) | binds `0.0.0.0:<relay port>`, name `relay-udp`, only while the relay is on |
//! | `infraternal-web.service` | `infraternal-web` | the app file server, `__web-files` |
//! | `infraternal-web.socket` | root (systemd) | `/run/infraternal-web/http.sock`, name `http`, for the server's group |
//! | `infraternal-web-reload.socket` | root (systemd) | `/run/infraternal-web/reload.sock`, name `reload`, root only |
//! | `infraternal-release-install.path` + `.service` | root | runs `__release-install` when the server writes a request |
//! | `infraternal-server-tls.path` + `.service` | root | runs `__server-tls-sync` when the operator's cert or key changes |
//!
//! [`render`] turns a [`Plan`] into the exact bytes of each file, so the text is tested
//! without systemd or root. The installer in `install.rs` decides the plan, writes the files,
//! removes the optional units the plan no longer has, and starts what it wrote.
//!
//! **Invariants.**
//! - Every address the server is given (`--listen`, `--remote-listen`) is printed with the same
//!   `Display` as the socket unit's `ListenStream=`/`ListenDatagram=`. The server's adopt step
//!   (`infraternal_shim::listen_fds`) compares addresses exactly, so one spelling serves both.
//! - The relay socket always listens on `0.0.0.0:<port>`, because the embedded infraternal
//!   agent's relay binds the unspecified IPv4 address and has no address option (plan r9 R9-2).
//! - Values outside `ExecStart=` are written unquoted, so a path or address with white space,
//!   a control character or `%` (systemd's specifier sign) is refused, never escaped.
//! - Every file starts with [`MARKER`]. The installer replaces or removes only files that carry
//!   it (or a byte-identical file), so a unit written by hand is never touched without `--force`.

use super::InstallError;
use std::{
    ffi::{OsStr, OsString},
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// The first line of every unit in the set. It says who wrote the file, and lets a re-run
/// recognise its own earlier output.
pub(crate) const MARKER: &str =
    "# Written by infraternal server init (D436). Run server init again to change it.";

/// Where system unit files live.
pub(crate) const UNIT_DIR: &str = "/etc/systemd/system";

/// The shared system base, root 0711: traverse only (plan r2 layout).
pub(crate) const BASE: &str = "/var/lib/infraternal";

/// The server's data folder, owned by `infraternal-server` 0700. Its only writable path.
pub(crate) const SERVER_DATA: &str = "/var/lib/infraternal/server";

/// The root release folder's `current` image: what every unit runs once releases are seeded.
pub(crate) const ROOT_IMAGE: &str = "/var/lib/infraternal/releases/current/infraternal";

/// Root's record of the installed releases. Its presence means the helper was seeded.
pub(crate) const INSTALLED_RECORD: &str = "/var/lib/infraternal/releases/installed.json";

/// The web build of the current root release.
pub(crate) const CURRENT_WEB: &str = "/var/lib/infraternal/releases/current/web";

/// Where `__server-tls-sync` puts the copies the server reads.
pub(crate) const TLS_DIR: &str = "/var/lib/infraternal/tls";

/// The server's request file, watched by the release helper's `.path` unit.
pub(crate) const RELEASE_REQUEST: &str = "/var/lib/infraternal/server/updates/request";

/// The server's account and group.
pub(crate) const SERVER_ACCOUNT: &str = "infraternal-server";

/// The app file server's account and group.
pub(crate) const WEB_ACCOUNT: &str = "infraternal-web";

/// The server unit's name without its suffix. The set is built around this one name; the
/// TLS copy and the socket units name it too.
pub(crate) const SERVER_NAME: &str = "infraternal-server";

/// The server service.
pub(crate) const SERVER_SERVICE: &str = "infraternal-server.service";

/// The socket the web and API listener comes from (`FileDescriptorName=https`).
pub(crate) const HTTPS_SOCKET: &str = "infraternal-server-https.socket";

/// The remote listener's TCP socket (`FileDescriptorName=remote-tcp`).
pub(crate) const REMOTE_TCP_SOCKET: &str = "infraternal-server-remote-tcp.socket";

/// The remote listener's UDP socket (`FileDescriptorName=remote-udp`).
pub(crate) const REMOTE_UDP_SOCKET: &str = "infraternal-server-remote-udp.socket";

/// The relay's UDP socket (`FileDescriptorName=relay-udp`), only while the relay is on.
pub(crate) const RELAY_SOCKET: &str = "infraternal-server-relay-udp.socket";

/// The app file server.
pub(crate) const WEB_SERVICE: &str = "infraternal-web.service";

/// The app file server's HTTP socket (`FileDescriptorName=http`).
pub(crate) const WEB_SOCKET: &str = "infraternal-web.socket";

/// The app file server's root-only reload socket (`FileDescriptorName=reload`).
pub(crate) const WEB_RELOAD_SOCKET: &str = "infraternal-web-reload.socket";

/// The root release helper.
pub(crate) const RELEASE_SERVICE: &str = "infraternal-release-install.service";

/// What starts the root release helper.
pub(crate) const RELEASE_PATH: &str = "infraternal-release-install.path";

/// The root TLS copy.
pub(crate) const TLS_SERVICE: &str = "infraternal-server-tls.service";

/// What starts the root TLS copy.
pub(crate) const TLS_PATH: &str = "infraternal-server-tls.path";

/// Every unit of the set, in the order they are written. The installer removes the optional
/// ones a plan no longer has.
pub(crate) const UNITS: [&str; 12] = [
    HTTPS_SOCKET,
    REMOTE_TCP_SOCKET,
    REMOTE_UDP_SOCKET,
    RELAY_SOCKET,
    WEB_SOCKET,
    WEB_RELOAD_SOCKET,
    WEB_SERVICE,
    TLS_PATH,
    TLS_SERVICE,
    RELEASE_PATH,
    RELEASE_SERVICE,
    SERVER_SERVICE,
];

/// The app file server's hidden command (`infraternal_server::web_files::COMMAND`).
pub(crate) const WEB_FILES_COMMAND: &str = "__web-files";

/// The root release helper's hidden command (`release_install::COMMAND`).
pub(crate) const RELEASE_INSTALL_COMMAND: &str = "__release-install";

/// The root TLS copy's hidden command (`tls_sync::COMMAND`).
pub(crate) const TLS_SYNC_COMMAND: &str = "__server-tls-sync";

/// The app file server's HTTP socket path (`infraternal_server::web_files::HTTP_SOCKET`). The
/// server is given it as `--web-root`, which makes it forward web requests there.
pub(crate) const WEB_HTTP_PATH: &str = "/run/infraternal-web/http.sock";

/// The app file server's reload socket path (`infraternal_server::web_files::RELOAD_SOCKET`).
pub(crate) const WEB_RELOAD_PATH: &str = "/run/infraternal-web/reload.sock";

/// The certificate copy's file name in [`TLS_DIR`] (`tls_sync::CERTIFICATE_NAME`).
pub(crate) const TLS_CERT_NAME: &str = "cert.pem";

/// The key copy's file name in [`TLS_DIR`] (`tls_sync::KEY_NAME`).
pub(crate) const TLS_KEY_NAME: &str = "key.pem";

/// The address families the server may open: local sockets, IP, and netlink.
///
/// Netlink is needed by the embedded infraternal agent's network watcher, which listens on a
/// `NETLINK_ROUTE` socket for link and address changes (`infraternal-agent`'s
/// `network_watch.rs`). Plan r2 §5 left it out, which made that socket fail at start. Allowing
/// it gives nothing more: without `CAP_NET_ADMIN` the account can read routes and links but
/// never change them.
const SERVER_FAMILIES: &str = "AF_UNIX AF_INET AF_INET6 AF_NETLINK";

/// The app file server only ever talks over its two local sockets and systemd's notify socket.
const WEB_FAMILIES: &str = "AF_UNIX";

/// Which web build the app file server serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Web {
    /// The `current` and `trial` releases root's `installed.json` names (`__web-files` with no
    /// arguments).
    Releases,
    /// One fixed, root-owned folder, for dev and unsigned builds (`--web-root <folder>`).
    Fixed(PathBuf),
}

/// Everything the unit text depends on, decided by the installer.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    /// The binary every unit runs: [`ROOT_IMAGE`] once releases are seeded, otherwise the
    /// published command copy, `/usr/local/lib/infraternal/infraternal` (#1065), or the
    /// root-owned running binary in a build without the release layout.
    pub(crate) program: PathBuf,
    /// The server's words after the program, starting with `server`, exactly as `ExecStart`
    /// passes them (already pointing `--web-root` and the TLS files at the set's paths).
    pub(crate) server_words: Vec<OsString>,
    /// The web and API listener (`--listen`).
    pub(crate) listen: SocketAddr,
    /// The remote listener (`--remote-listen`), if any.
    pub(crate) remote_listen: Option<SocketAddr>,
    /// The relay's UDP port while the relay is on.
    pub(crate) relay_port: Option<u16>,
    /// The web build the app file server serves, or `None` for no app file server.
    pub(crate) web: Option<Web>,
    /// Whether root's release folder is seeded, so the release helper is installed.
    pub(crate) helper: bool,
    /// The operator's certificate and key that the TLS copy watches, if the server serves TLS.
    pub(crate) tls: Option<(PathBuf, PathBuf)>,
    /// Whether the server unit gets `ExecReload=` (the warm reload exists in remote builds).
    pub(crate) reload: bool,
}

/// One unit file: its name in [`UNIT_DIR`] and its whole text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Unit {
    /// The file name, one of [`UNITS`].
    pub(crate) name: &'static str,
    /// The file's bytes.
    pub(crate) text: String,
}

/// Where root's release record lives, and who must own it: tells whether the release helper
/// was seeded. [`RootRecord::system`] is the real one; tests point it at a scratch folder and
/// their own uid.
#[derive(Clone, Debug)]
pub(crate) struct RootRecord {
    /// `installed.json`.
    pub(crate) record: PathBuf,
    /// The `current` release's image.
    pub(crate) image: PathBuf,
    /// The `current` release's web build.
    pub(crate) web: PathBuf,
    /// The account that must own the record and the image: root.
    pub(crate) owner: u32,
}

impl RootRecord {
    /// The system paths, owned by root.
    pub(crate) fn system() -> Self {
        Self {
            record: PathBuf::from(INSTALLED_RECORD),
            image: PathBuf::from(ROOT_IMAGE),
            web: PathBuf::from(CURRENT_WEB),
            owner: 0,
        }
    }

    /// Whether the helper was seeded: the record is a regular file (never a link) and the
    /// `current` image resolves to a regular file, both owned by [`RootRecord::owner`]. The
    /// helper itself checks every folder on the way again before it trusts either.
    pub(crate) fn seeded(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(&self.record)
            .is_ok_and(|metadata| metadata.is_file() && metadata.uid() == self.owner)
            && std::fs::metadata(&self.image)
                .is_ok_and(|metadata| metadata.is_file() && metadata.uid() == self.owner)
    }

    /// Whether the `current` release carries a web build for the app file server.
    pub(crate) fn current_web(&self) -> bool {
        std::fs::metadata(&self.web).is_ok_and(|metadata| metadata.is_dir())
    }

    /// What the record says now, as the unit set reads it ([`Release`]).
    pub(crate) fn release(&self) -> Release {
        let seeded = self.seeded();
        Release {
            seeded,
            web: seeded && self.current_web(),
        }
    }
}

/// What root's release folder holds, or will hold once `server init` seeds it: the two facts
/// the unit set depends on (#1079).
///
/// A rerun reads it from the record ([`RootRecord::release`]). A first signed install reads it
/// from the release it is about to seed, so its check for hand-written units covers the
/// release helper's and the app file server's names before anything changes, not only after
/// seeding, when accounts, the base and the data folder have already changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Release {
    /// Root's release folder is seeded: every unit runs [`ROOT_IMAGE`] and the release helper
    /// is installed.
    pub(crate) seeded: bool,
    /// The `current` release carries a web build, served by the app file server
    /// ([`Web::Releases`]). Only meaningful when `seeded`.
    pub(crate) web: bool,
}

/// The server's `--tls-cert` and `--tls-key` in the set: the copies in [`TLS_DIR`].
pub(crate) fn tls_copies() -> (PathBuf, PathBuf) {
    let folder = Path::new(TLS_DIR);
    (folder.join(TLS_CERT_NAME), folder.join(TLS_KEY_NAME))
}

/// Render every unit `plan` needs, in [`UNITS`] order. The optional ones it leaves out are
/// the ones the installer removes.
///
/// # Errors
/// [`InstallError::Hardened`] when a path or address cannot be written into a unit as is.
pub(crate) fn render(plan: &Plan) -> Result<Vec<Unit>, InstallError> {
    let program = exec_word(plan.program.as_os_str())?;
    let mut units = vec![socket_unit(
        HTTPS_SOCKET,
        "https",
        "ListenStream",
        &address(plan.listen)?,
    )];
    if let Some(remote) = plan.remote_listen {
        let remote = address(remote)?;
        units.push(socket_unit(
            REMOTE_TCP_SOCKET,
            "remote-tcp",
            "ListenStream",
            &remote,
        ));
        units.push(socket_unit(
            REMOTE_UDP_SOCKET,
            "remote-udp",
            "ListenDatagram",
            &remote,
        ));
    }
    if let Some(port) = plan.relay_port {
        units.push(socket_unit(
            RELAY_SOCKET,
            "relay-udp",
            "ListenDatagram",
            &format!("0.0.0.0:{port}"),
        ));
    }
    if let Some(web) = &plan.web {
        units.push(web_socket(
            WEB_SOCKET,
            "http",
            WEB_HTTP_PATH,
            WEB_ACCOUNT,
            SERVER_ACCOUNT,
            "0660",
        ));
        units.push(web_socket(
            WEB_RELOAD_SOCKET,
            "reload",
            WEB_RELOAD_PATH,
            "root",
            "root",
            "0600",
        ));
        units.push(web_service(web, &program)?);
    }
    if let Some((certificate, key)) = &plan.tls {
        units.push(tls_path(certificate, key)?);
        units.push(tls_service(certificate, key, &program)?);
    }
    if plan.helper {
        units.push(release_path());
        units.push(release_service(&program));
    }
    units.push(server_service(plan, &program)?);
    Ok(units)
}

/// The server's socket units in `plan`, in the order `Sockets=` lists them: the three core
/// names first (each one the server needs), then the optional relay.
fn server_sockets(plan: &Plan) -> (Vec<&'static str>, Option<&'static str>) {
    let mut core = vec![HTTPS_SOCKET];
    if plan.remote_listen.is_some() {
        core.extend([REMOTE_TCP_SOCKET, REMOTE_UDP_SOCKET]);
    }
    (core, plan.relay_port.map(|_| RELAY_SOCKET))
}

/// The hardening every service of the set that runs as its own account shares (D436):
/// no privilege gain, a read-only system, no devices, kernel or clock access, no namespaces,
/// only the given address families, no capabilities, private files and no core dumps.
fn hardening(families: &str) -> String {
    format!(
        "NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n\
         PrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\nProtectControlGroups=yes\nProtectClock=yes\n\
         ProtectHostname=yes\nRestrictSUIDSGID=yes\nRestrictNamespaces=yes\n\
         RestrictAddressFamilies={families}\nLockPersonality=yes\n\
         SystemCallArchitectures=native\nCapabilityBoundingSet=\nAmbientCapabilities=\n\
         UMask=0077\nLimitCORE=0\n"
    )
}

/// `infraternal-server.service`: the server as `infraternal-server`, on the passed sockets.
///
/// The three core sockets are `Requires=`: without them the server cannot serve, and
/// `INFRATERNAL_SOCKET_ACTIVATED=1` makes a missing one an error rather than a bind it cannot
/// make. The relay socket is only `Wants=`: a taken UDP port never stops the server, the relay
/// just stays off (plan r9 R9-1). There is no `StateDirectory=` and no `Delegate=`: the data folder is made by the installer and is the only writable path.
fn server_service(plan: &Plan, program: &str) -> Result<Unit, InstallError> {
    // Writing into a `String` cannot fail, so the `fmt::Result`s below are ignored.
    use std::fmt::Write as _;
    let mut words = vec![program.to_owned()];
    for word in &plan.server_words {
        words.push(exec_word(word)?);
    }
    let (core, relay) = server_sockets(plan);
    let core = core.join(" ");
    let mut unit = format!(
        "{MARKER}\n[Unit]\nDescription=infraternal server ({SERVER_NAME})\n\
         After=network-online.target\nWants=network-online.target\n\
         Requires={core}\nAfter={core}\n"
    );
    if let Some(relay) = relay {
        let _ = write!(unit, "Wants={relay}\nAfter={relay}\n");
    }
    if plan.web.is_some() {
        let _ = write!(unit, "Wants={WEB_SOCKET}\nAfter={WEB_SOCKET}\n");
    }
    let sockets = relay.map_or_else(|| core.clone(), |relay| format!("{core} {relay}"));
    let reload = if plan.reload {
        "ExecReload=/bin/kill -HUP $MAINPID\n"
    } else {
        ""
    };
    let _ = write!(
        unit,
        "\n[Service]\nType=simple\nUser={SERVER_ACCOUNT}\nGroup={SERVER_ACCOUNT}\n\
         Sockets={sockets}\nEnvironment=INFRATERNAL_SERVER_SERVICE_SCOPE=system\n\
         Environment=INFRATERNAL_SOCKET_ACTIVATED=1\nExecStart={}\n{reload}\
         Restart=on-failure\nRestartSec=2\nKillMode=process\n{}\
         ReadWritePaths={SERVER_DATA}\nRuntimeDirectory={SERVER_ACCOUNT}\n\
         RuntimeDirectoryMode=0700\nLimitMEMLOCK=8M\n\n[Install]\nWantedBy=multi-user.target\n",
        words.join(" "),
        hardening(SERVER_FAMILIES),
    );
    Ok(Unit {
        name: SERVER_SERVICE,
        text: unit,
    })
}

/// One of the server's socket units: `kind` is `ListenStream` or `ListenDatagram`, `name` the
/// `FileDescriptorName=` the server looks for. `FreeBind=yes` lets it bind an address the
/// device does not have yet at boot, and the server's check still sees that address.
fn socket_unit(unit: &'static str, name: &str, kind: &str, address: &str) -> Unit {
    Unit {
        name: unit,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal server socket ({name})\n\n[Socket]\n\
             {kind}={address}\nFileDescriptorName={name}\nFreeBind=yes\n\
             Service={SERVER_SERVICE}\n\n[Install]\nWantedBy=sockets.target\n"
        ),
    }
}

/// One of the app file server's local sockets: `http` for the server's group, `reload` for
/// root only (plan r5 H2). The folder above them is world-searchable; the sockets' own modes
/// decide who may connect.
fn web_socket(
    unit: &'static str,
    name: &str,
    path: &str,
    user: &str,
    group: &str,
    mode: &str,
) -> Unit {
    Unit {
        name: unit,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal app file server socket ({name})\n\n\
             [Socket]\nListenStream={path}\nFileDescriptorName={name}\nSocketUser={user}\n\
             SocketGroup={group}\nSocketMode={mode}\nDirectoryMode=0755\n\
             Service={WEB_SERVICE}\n\n[Install]\nWantedBy=sockets.target\n"
        ),
    }
}

/// `infraternal-web.service`: the app file server as `infraternal-web`, `Type=notify`, with
/// no writable path and local sockets only. It adds no `SystemCallFilter=`: it takes its
/// sockets with `pidfd_open` and `pidfd_getfd`, which a filter would have to allow.
fn web_service(web: &Web, program: &str) -> Result<Unit, InstallError> {
    let mut words = vec![
        program.to_owned(),
        exec_word(OsStr::new(WEB_FILES_COMMAND))?,
    ];
    if let Web::Fixed(folder) = web {
        words.push(exec_word(OsStr::new("--web-root"))?);
        words.push(exec_word(folder.as_os_str())?);
    }
    Ok(Unit {
        name: WEB_SERVICE,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal app file server\n\
             Requires={WEB_SOCKET} {WEB_RELOAD_SOCKET}\nAfter={WEB_SOCKET} {WEB_RELOAD_SOCKET}\n\n\
             [Service]\nType=notify\nUser={WEB_ACCOUNT}\nGroup={WEB_ACCOUNT}\n\
             Sockets={WEB_SOCKET} {WEB_RELOAD_SOCKET}\nExecStart={}\nRestart=on-failure\n\
             RestartSec=2\n{}\n[Install]\nWantedBy=multi-user.target\n",
            words.join(" "),
            hardening(WEB_FAMILIES),
        ),
    })
}

/// `infraternal-release-install.path`: starts the helper whenever the server's request file
/// exists. The helper removes the request before it answers, so the unit does not loop.
fn release_path() -> Unit {
    Unit {
        name: RELEASE_PATH,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal release helper trigger\n\n[Path]\n\
             PathExists={RELEASE_REQUEST}\nUnit={RELEASE_SERVICE}\n\n[Install]\n\
             WantedBy=multi-user.target\n"
        ),
    }
}

/// `infraternal-release-install.service`: the root helper, one request per run. The start
/// limit counts only real crash loops: a refused request sleeps inside the helper and exits
/// 0 (plan r5 H5).
fn release_service(program: &str) -> Unit {
    Unit {
        name: RELEASE_SERVICE,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal release helper\n\
             StartLimitIntervalSec=60\nStartLimitBurst=12\n\n[Service]\nType=oneshot\n\
             ExecStart={program} {RELEASE_INSTALL_COMMAND}\n"
        ),
    }
}

/// `infraternal-server-tls.path`: starts the copy when the operator's certificate or key
/// changes, for example when an ACME client renews them.
fn tls_path(certificate: &Path, key: &Path) -> Result<Unit, InstallError> {
    Ok(Unit {
        name: TLS_PATH,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal HTTPS certificate watch\n\n[Path]\n\
             PathChanged={}\nPathChanged={}\nUnit={TLS_SERVICE}\n\n[Install]\n\
             WantedBy=multi-user.target\n",
            plain(certificate.as_os_str())?,
            plain(key.as_os_str())?,
        ),
    })
}

/// `infraternal-server-tls.service`: the root copy of the operator's certificate and key into
/// [`TLS_DIR`], then a reload of a running server.
fn tls_service(certificate: &Path, key: &Path, program: &str) -> Result<Unit, InstallError> {
    let words = [
        program.to_owned(),
        exec_word(OsStr::new(TLS_SYNC_COMMAND))?,
        exec_word(OsStr::new("--cert"))?,
        exec_word(certificate.as_os_str())?,
        exec_word(OsStr::new("--key"))?,
        exec_word(key.as_os_str())?,
        exec_word(OsStr::new("--user"))?,
        exec_word(OsStr::new(SERVER_ACCOUNT))?,
        exec_word(OsStr::new("--group"))?,
        exec_word(OsStr::new(SERVER_ACCOUNT))?,
    ];
    Ok(Unit {
        name: TLS_SERVICE,
        text: format!(
            "{MARKER}\n[Unit]\nDescription=infraternal HTTPS certificate copy\n\n\
             [Service]\nType=oneshot\nExecStart={}\n",
            words.join(" ")
        ),
    })
}

/// One quoted `ExecStart` word, as `server init` writes them; `%` is refused because systemd
/// would read it as a specifier.
fn exec_word(word: &OsStr) -> Result<String, InstallError> {
    if word.as_encoded_bytes().contains(&b'%') {
        return Err(InstallError::Hardened(format!(
            "{} holds a % sign, which systemd reads as a specifier; use a path without it",
            word.to_string_lossy()
        )));
    }
    super::quote_systemd(word).map_err(|_| {
        InstallError::Hardened(format!(
            "{} cannot be written into a unit; use a path without control characters",
            word.to_string_lossy()
        ))
    })
}

/// A value written unquoted into a unit line. Only printable text is accepted: no white
/// space, no control character, no `\\` (an escape) and no `%` (a specifier).
fn plain(value: &OsStr) -> Result<String, InstallError> {
    match value.to_str() {
        Some(text)
            if !text.is_empty()
                && text.chars().all(|character| {
                    !character.is_control()
                        && !character.is_whitespace()
                        && !matches!(character, '%' | '\\')
                }) =>
        {
            Ok(text.to_owned())
        }
        _ => Err(InstallError::Hardened(format!(
            "{} cannot be written into a unit as is; use a path without spaces, control \
             characters, backslashes or % signs",
            value.to_string_lossy()
        ))),
    }
}

/// An address as both the server's option and the socket unit print it.
fn address(address: SocketAddr) -> Result<String, InstallError> {
    plain(OsStr::new(&address.to_string()))
}

/// The units a re-run restarts, given the socket units it rewrote that existed before.
///
/// Each changed socket is restarted, so systemd binds its new address. A changed core socket
/// also restarts the server through `Requires=`. The relay socket is only `Wants=`, so its
/// restart does not reach the server, and the server would keep serving the relay on the
/// descriptor of the old port until its next restart: the embedded infraternal agent got a
/// copy of that descriptor at start (plan r8 R8-1). So when the relay socket is among them,
/// the server is restarted as well. The result keeps the sockets first, then the server.
pub(crate) fn restarts(changed_sockets: &[&'static str]) -> Vec<&'static str> {
    let mut restart = changed_sockets.to_vec();
    if restart.contains(&RELAY_SOCKET) && !restart.contains(&SERVER_SERVICE) {
        restart.push(SERVER_SERVICE);
    }
    restart
}

/// What the installer does with the server's data folder before the units start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FolderStep {
    /// It is missing: create it 0700, owned by the server account.
    Create,
    /// Root owns it and it is empty (made by an earlier step of this install): give it to the
    /// server account.
    Adopt,
    /// The server account owns it already (a re-run): keep it, mode 0700.
    Keep,
    /// Root owns it and it holds files: a root server's data. Refused; the server is installed
    /// fresh only.
    RootData,
    /// Some other account owns it; nothing is changed.
    Foreign(u32),
}

/// Decide [`FolderStep`] from what is there: `found` is the folder's owner and whether it is
/// empty, or `None` when it is missing. `root` and `server` are the two accounts that may own
/// it; tests pass their own.
pub(crate) fn folder_step(found: Option<(u32, bool)>, root: u32, server: u32) -> FolderStep {
    match found {
        None => FolderStep::Create,
        Some((owner, _)) if owner == server => FolderStep::Keep,
        Some((owner, true)) if owner == root => FolderStep::Adopt,
        Some((owner, false)) if owner == root => FolderStep::RootData,
        Some((owner, _)) => FolderStep::Foreign(owner),
    }
}

/// Whether the file at `existing` may be replaced by a unit of the set without `--force`:
/// it is missing, byte-identical, or an earlier output of `server init` ([`MARKER`]).
pub(crate) fn replaceable(existing: Option<&[u8]>, unit: &[u8]) -> bool {
    existing.is_none_or(|bytes| bytes == unit || ours(bytes))
}

/// Whether `bytes` is a unit file this set wrote: its first line is [`MARKER`].
pub(crate) fn ours(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| *byte == b'\n')
        .next()
        .is_some_and(|line| line == MARKER.as_bytes())
}

/// The fixed web folder an earlier `server init` wrote into [`WEB_SERVICE`]'s `ExecStart=`
/// (`--web-root <folder>`, [`Web::Fixed`]), or `None` when the app file server serves the
/// releases, or when the text is not ours or cannot be read back.
///
/// A rerun needs this because the server unit only records the app file server's socket
/// ([`WEB_HTTP_PATH`]) as its `--web-root`. Without it, the folder a dev build serves would be
/// lost on the next `server init --system`.
pub(crate) fn fixed_web_folder(text: &str) -> Option<PathBuf> {
    if !ours(text.as_bytes()) {
        return None;
    }
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))?;
    let words = infraternal_status::exec_words(line)?;
    let at = words.iter().position(|word| word == "--web-root")?;
    words
        .get(at + 1)
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
}

/// Unit checks for the set's text (`install::hardened_unit_*`).
#[cfg(test)]
#[path = "install_units_tests.rs"]
mod tests;
