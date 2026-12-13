//! Checks the app file server as a normal user: slots from root's record, the folder ownership rules, path escapes,
//! reloads over the reload socket, and the checks on passed sockets. Every rule that says "root" here takes the test's
//! own uid instead, so it runs without privileges.

use super::*;
use axum::http::Request as HttpRequest;
use http_body_util::BodyExt as _;
use infraternal_plugin_release::installed::{INSTALLED_FILE, Installed, write_json};
use std::{
    fs::Permissions,
    os::{fd::AsRawFd as _, unix::fs::PermissionsExt as _},
};

/// The committed release in every fixture.
const CURRENT: &str = "edge-20261201T000000Z";
/// The release under trial, when a fixture has one.
const TRIAL: &str = "edge-20261202T000000Z";

/// A scratch folder, removed when dropped. Its path is short because a Unix socket path holds at most 108 bytes.
struct Scratch(PathBuf);

impl Scratch {
    /// Makes an empty 0755 folder under the temporary folder.
    fn new() -> Self {
        let name = uuid::Uuid::new_v4().simple().to_string();
        let path = std::env::temp_dir().join(format!("wf-{}", &name[..12]));
        folder(&path);
        Self(path)
    }
}

impl Drop for Scratch {
    /// Removes the folder and everything in it.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The test's own uid, standing in for root.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Makes `path` a folder with mode 0755, whatever the umask.
fn folder(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

/// Writes release `version`'s web build; its `main.js` says which release it is.
fn release(releases: &Path, version: &str) {
    folder(&releases.join(version));
    let web = releases.join(version).join(WEB_DIR);
    folder(&web);
    std::fs::write(web.join("index.html"), format!("<html>{version}</html>")).unwrap();
    std::fs::write(web.join("main.js"), format!("release {version}")).unwrap();
}

/// Writes `installed.json` naming `current` and `trial`.
fn record(releases: &Path, current: &str, trial: Option<&str>) {
    let dir = File::open(releases).unwrap();
    let installed = Installed {
        current: current.to_owned(),
        previous: None,
        trial: trial.map(ToOwned::to_owned),
        channel: "edge".to_owned(),
    };
    write_json(&dir, INSTALLED_FILE, &installed).unwrap();
}

/// A release folder with [`CURRENT`] and [`TRIAL`] unpacked and a record naming `current` and, when `trial`, the
/// trial.
fn releases(scratch: &Scratch, trial: bool) -> PathBuf {
    let releases = scratch.0.join("releases");
    folder(&releases);
    release(&releases, CURRENT);
    release(&releases, TRIAL);
    record(&releases, CURRENT, trial.then_some(TRIAL));
    releases
}

/// The source for `releases`, trusting the test's own uid.
fn source(releases: &Path) -> Source {
    Source::Releases {
        dir: releases.to_owned(),
        owner: me(),
    }
}

/// Sends `GET path` with an optional slot header and returns the status and the body text.
async fn get(app: &Router, path: &str, slot: Option<&str>) -> (StatusCode, String) {
    let mut request = HttpRequest::builder().uri(path);
    if let Some(slot) = slot {
        request = request.header(SLOT_HEADER, slot);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Each slot answers from its own release; no header means `current`.
#[tokio::test]
async fn web_files_serves_each_slot_from_its_release() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, true);
    let files = Arc::new(Files::new(source(&releases)).unwrap());
    assert_eq!(files.slots().versions(), (CURRENT, Some(TRIAL)));
    let app = Files::app(files);
    let current = format!("release {CURRENT}");
    let trial = format!("release {TRIAL}");
    assert_eq!(
        get(&app, "/main.js", None).await,
        (StatusCode::OK, current.clone())
    );
    assert_eq!(
        get(&app, "/main.js", Some("current")).await,
        (StatusCode::OK, current)
    );
    assert_eq!(
        get(&app, "/main.js", Some("trial")).await,
        (StatusCode::OK, trial)
    );
}

/// A slot root's record leaves empty is a `503`, never another release's files; an unknown slot name is a `400`.
#[tokio::test]
async fn web_files_refuses_slots_outside_the_record() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let app = Files::app(Arc::new(Files::new(source(&releases)).unwrap()));
    assert_eq!(
        get(&app, "/main.js", Some("trial")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for slot in ["previous", "../edge-20261202T000000Z", "Current", ""] {
        assert_eq!(
            get(&app, "/main.js", Some(slot)).await.0,
            StatusCode::BAD_REQUEST,
            "{slot}"
        );
    }
}

/// A path cannot climb out of the web build to root's record or to another release.
#[tokio::test]
async fn web_files_refuses_path_escapes() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let app = Files::app(Arc::new(Files::new(source(&releases)).unwrap()));
    for path in [
        "/../../installed.json",
        "/%2e%2e/%2e%2e/installed.json",
        "/..%2f..%2finstalled.json",
        "/../../edge-20261202T000000Z/web/main.js",
    ] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!body.contains("channel"), "{path}: {body}");
        assert!(!body.contains(TRIAL), "{path}: {body}");
    }
}

/// Every folder on the way must be a real folder of the expected owner that no group or other can write, and the
/// record must belong to that owner too.
#[test]
fn web_files_refuses_unsafe_folders_and_records() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    assert!(Files::new(source(&releases)).is_ok());

    let foreign = Source::Releases {
        dir: releases.clone(),
        owner: me() + 1,
    };
    assert!(Files::new(foreign).is_err(), "another owner's folders");

    let web = releases.join(CURRENT).join(WEB_DIR);
    std::fs::set_permissions(&web, Permissions::from_mode(0o775)).unwrap();
    let error = Files::new(source(&releases)).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    std::fs::set_permissions(&web, Permissions::from_mode(0o755)).unwrap();

    std::fs::set_permissions(&releases, Permissions::from_mode(0o757)).unwrap();
    assert!(
        Files::new(source(&releases)).is_err(),
        "world-writable release folder"
    );
    std::fs::set_permissions(&releases, Permissions::from_mode(0o755)).unwrap();

    // A release folder that is a link to a build elsewhere.
    let elsewhere = scratch.0.join("elsewhere");
    folder(&elsewhere);
    folder(&elsewhere.join(WEB_DIR));
    std::fs::rename(releases.join(CURRENT), scratch.0.join("moved")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, releases.join(CURRENT)).unwrap();
    assert!(Files::new(source(&releases)).is_err(), "a linked release");
    std::fs::remove_file(releases.join(CURRENT)).unwrap();
    std::fs::rename(scratch.0.join("moved"), releases.join(CURRENT)).unwrap();

    // A record that is missing.
    std::fs::remove_file(releases.join(INSTALLED_FILE)).unwrap();
    let error = Files::new(source(&releases)).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
}

/// A fixed `--web-root` build serves as `current` under the same folder rules.
#[tokio::test]
async fn web_files_serves_a_fixed_root() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let root = releases.join(CURRENT).join(WEB_DIR);
    let fixed = Source::Fixed {
        root: root.clone(),
        owner: me(),
    };
    let app = Files::app(Arc::new(Files::new(fixed).unwrap()));
    assert_eq!(
        get(&app, "/main.js", None).await,
        (StatusCode::OK, format!("release {CURRENT}"))
    );
    assert_eq!(
        get(&app, "/main.js", Some("trial")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    std::fs::set_permissions(&root, Permissions::from_mode(0o777)).unwrap();
    let loose = Source::Fixed { root, owner: me() };
    assert!(Files::new(loose).is_err());
}

/// A reload swaps in the slots the record names now; a reload that fails keeps the slots that were serving.
#[tokio::test]
async fn web_files_reload_swaps_slots_and_keeps_them_on_failure() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let files = Arc::new(Files::new(source(&releases)).unwrap());
    let app = Files::app(Arc::clone(&files));

    record(&releases, CURRENT, Some(TRIAL));
    files.reload().unwrap();
    assert_eq!(files.slots().versions(), (CURRENT, Some(TRIAL)));
    assert_eq!(
        get(&app, "/main.js", Some("trial")).await,
        (StatusCode::OK, format!("release {TRIAL}"))
    );

    // The commit: the trial becomes current, and the old current's router is not needed any more.
    record(&releases, TRIAL, None);
    files.reload().unwrap();
    assert_eq!(files.slots().versions(), (TRIAL, None));
    assert_eq!(
        get(&app, "/main.js", None).await,
        (StatusCode::OK, format!("release {TRIAL}"))
    );

    // A record naming a release that is not on disk is refused as a whole.
    record(&releases, TRIAL, Some("edge-20261203T000000Z"));
    assert!(files.reload().is_err());
    assert_eq!(files.slots().versions(), (TRIAL, None));
    assert_eq!(
        get(&app, "/main.js", None).await,
        (StatusCode::OK, format!("release {TRIAL}"))
    );
}

/// A reload keeps the loaded router (and its fingerprint) of a version that stays in a slot.
#[test]
fn web_files_reload_reuses_a_loaded_release() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let first = load(&source(&releases), None).unwrap();
    record(&releases, CURRENT, Some(TRIAL));
    let second = load(&source(&releases), Some(&first)).unwrap();
    assert_eq!(second.versions(), (CURRENT, Some(TRIAL)));
    assert!(second.find(CURRENT).is_some());
    assert!(second.find(TRIAL).is_some());
    assert!(second.find("edge-20261203T000000Z").is_none());
}

/// Starts a reload loop on a socket in `scratch` that admits `admin`, and returns the socket's path.
fn reload_socket(scratch: &Scratch, files: &Arc<Files>, admin: u32) -> PathBuf {
    let path = scratch.0.join(format!("reload-{admin}.sock"));
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(reload_loop(listener, Arc::clone(files), admin));
    path
}

/// Root's reload request makes the file server read the record again and answers once the new slots serve; any
/// other caller, and any other request, is refused and changes nothing.
#[tokio::test]
async fn web_files_reload_socket_admits_only_the_admin() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let files = Arc::new(Files::new(source(&releases)).unwrap());
    let admitted = reload_socket(&scratch, &files, me());
    let refused = reload_socket(&scratch, &files, me() + 1);
    record(&releases, CURRENT, Some(TRIAL));

    let error = tokio::task::spawn_blocking(move || request_reload(&refused, RELOAD_WAIT))
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("only root"), "{error}");
    assert_eq!(files.slots().versions(), (CURRENT, None));

    let wrong = admitted.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let mut stream = StdUnixStream::connect(wrong).unwrap();
        stream.write_all(b"RELOAD now\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    })
    .await
    .unwrap();
    assert_eq!(answer, "ERR unknown request\n");
    assert_eq!(files.slots().versions(), (CURRENT, None));

    tokio::task::spawn_blocking(move || request_reload(&admitted, RELOAD_WAIT))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(files.slots().versions(), (CURRENT, Some(TRIAL)));
}

/// A reload the file server cannot do comes back as an error with its reason, so the helper can warn.
#[tokio::test]
async fn web_files_reload_socket_reports_a_failed_reload() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let files = Arc::new(Files::new(source(&releases)).unwrap());
    let socket = reload_socket(&scratch, &files, me());
    record(&releases, "edge-20261203T000000Z", None);
    let error = tokio::task::spawn_blocking(move || request_reload(&socket, RELOAD_WAIT))
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("does not exist"), "{error}");
    assert_eq!(files.slots().versions(), (CURRENT, None));
}

/// Only a stopped file server is skipped; every other state, and a state that could not be read, reloads.
#[test]
fn web_files_should_reload_unless_stopped() {
    for stopped in ["inactive", "failed", "deactivating"] {
        assert!(!should_reload(Some(stopped)), "{stopped}");
    }
    for running in ["active", "activating", "reloading", "refreshing", ""] {
        assert!(should_reload(Some(running)), "{running}");
    }
    assert!(should_reload(None));
}

/// `LISTEN_PID` and `LISTEN_FDS` must name this process and exactly two descriptors from 3.
#[test]
fn web_files_passed_numbers_checks_pid_and_count() {
    assert_eq!(passed_numbers(Some("42"), Some("2"), 42), Ok(vec![3, 4]));
    assert!(passed_numbers(None, None, 42).is_err());
    assert!(passed_numbers(Some("42"), None, 42).is_err());
    assert!(passed_numbers(Some("43"), Some("2"), 42).is_err());
    assert!(passed_numbers(Some("x"), Some("2"), 42).is_err());
    assert!(passed_numbers(Some("42"), Some("two"), 42).is_err());
    for count in ["0", "1", "3", "-2"] {
        assert!(
            passed_numbers(Some("42"), Some(count), 42).is_err(),
            "{count}"
        );
    }
}

/// Two listeners bound in `scratch` at `http.sock` and `reload.sock`.
fn listeners(scratch: &Scratch) -> (StdUnixListener, StdUnixListener, PathBuf, PathBuf) {
    let http_path = scratch.0.join("http.sock");
    let reload_path = scratch.0.join("reload.sock");
    let http = StdUnixListener::bind(&http_path).unwrap();
    let reload = StdUnixListener::bind(&reload_path).unwrap();
    (http, reload, http_path, reload_path)
}

/// Passed sockets are taken by name and must be listening Unix stream sockets bound to their own paths.
#[test]
fn web_files_claim_checks_names_and_sockets() {
    let scratch = Scratch::new();
    let (http, reload, http_path, reload_path) = listeners(&scratch);
    let numbers = [http.as_raw_fd(), reload.as_raw_fd()];

    let passed = claim(Some("http:reload"), &numbers, &http_path, &reload_path).unwrap();
    assert_eq!(
        passed.http.local_addr().unwrap().as_pathname(),
        Some(http_path.as_path())
    );
    assert_eq!(
        passed.reload.local_addr().unwrap().as_pathname(),
        Some(reload_path.as_path())
    );
    let reversed = [reload.as_raw_fd(), http.as_raw_fd()];
    assert!(claim(Some("reload:http"), &reversed, &http_path, &reload_path).is_ok());

    let refusal = |names: Option<&str>, numbers: &[RawFd]| {
        claim(names, numbers, &http_path, &reload_path)
            .err()
            .unwrap()
    };
    assert!(refusal(None, &numbers).contains("LISTEN_FDNAMES"));
    assert!(refusal(Some("http"), &numbers).contains("names"));
    assert!(refusal(Some("http:other"), &numbers).contains("unknown name"));
    assert!(refusal(Some("http:http"), &numbers).contains("two passed"));
    assert!(refusal(Some("reload:http"), &numbers).contains("not bound to"));
}

/// A descriptor that is not a listening stream socket is refused, as is one that is not open.
#[test]
fn web_files_claim_refuses_other_sockets() {
    let scratch = Scratch::new();
    let (http, _reload, http_path, reload_path) = listeners(&scratch);

    let (connected, _peer) = StdUnixStream::pair().unwrap();
    let error = claim(
        Some("http:reload"),
        &[http.as_raw_fd(), connected.as_raw_fd()],
        &http_path,
        &reload_path,
    )
    .err()
    .unwrap();
    assert!(error.contains("not listening"), "{error}");

    let datagram = UnixDatagram::bind(scratch.0.join("datagram.sock")).unwrap();
    let error = claim(
        Some("http:reload"),
        &[http.as_raw_fd(), datagram.as_raw_fd()],
        &http_path,
        &reload_path,
    )
    .err()
    .unwrap();
    assert!(error.contains("not a stream socket"), "{error}");

    let file = File::open(&scratch.0).unwrap();
    let error = claim(
        Some("http:reload"),
        &[http.as_raw_fd(), file.as_raw_fd()],
        &http_path,
        &reload_path,
    )
    .err()
    .unwrap();
    assert!(error.contains("\"reload\" socket was refused"), "{error}");
}

/// The whole file server on claimed sockets: HTTP answers from the current slot, and a reload over the reload socket
/// switches what the trial slot serves.
#[tokio::test]
async fn web_files_serve_answers_http_and_reloads() {
    let scratch = Scratch::new();
    let releases = releases(&scratch, false);
    let (http, reload, http_path, reload_path) = listeners(&scratch);
    let passed = claim(
        Some("http:reload"),
        &[http.as_raw_fd(), reload.as_raw_fd()],
        &http_path,
        &reload_path,
    )
    .unwrap();
    let files = Arc::new(Files::new(source(&releases)).unwrap());
    tokio::spawn(serve(passed, Arc::clone(&files), me()));

    let fetch = |slot: &'static str| {
        let path = http_path.clone();
        tokio::task::spawn_blocking(move || {
            let mut stream = StdUnixStream::connect(path).unwrap();
            write!(
                stream,
                "GET /main.js HTTP/1.1\r\nHost: localhost\r\n{SLOT_HEADER}: {slot}\r\n\
                 Connection: close\r\n\r\n"
            )
            .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        })
    };
    let answer = fetch("current").await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with(&format!("release {CURRENT}")), "{answer}");
    let answer = fetch("trial").await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");

    record(&releases, CURRENT, Some(TRIAL));
    tokio::task::spawn_blocking(move || request_reload(&reload_path, RELOAD_WAIT))
        .await
        .unwrap()
        .unwrap();
    let answer = fetch("trial").await.unwrap();
    assert!(answer.ends_with(&format!("release {TRIAL}")), "{answer}");
}
