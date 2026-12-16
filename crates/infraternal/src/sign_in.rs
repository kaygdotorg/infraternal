//! Runs passkey-approved CLI device sign-in and stores each API credential privately [D303, D311].

/// Shared invalid/expired API-key remedy. Takes no secret, so callers cannot echo one.
// Remote CLI actions do not consume stored sign-in keys yet (#303).
#[allow(dead_code)]
pub(crate) fn invalid_api_key_diagnostic() -> (&'static str, crate::cli::output::Exit) {
    (
        "Signed out: your key expired or was revoked. Run `infraternal sign-in <server>`.",
        crate::cli::output::Exit::NotAllowed,
    )
}

/// Tests for credential storage, exit codes and the failure mapping.
#[cfg(test)]
mod tests {
    use super::{
        ApiCredentialError, Failure, StoredCredential, read_api_credential_from, store_credential,
    };
    use serde_json::Value;
    use std::{
        fs,
        path::PathBuf,
        sync::{
            Arc, Barrier,
            atomic::{AtomicU64, Ordering},
        },
        thread,
    };
    use zeroize::Zeroizing;

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    /// A network failure names the server that failed; other failures keep their sentence (#802).
    #[test]
    fn network_failures_name_the_server() {
        let origin = "https://infra.example.org";
        assert_eq!(
            super::named_failure(Failure::Connect, origin).as_deref(),
            Some("Could not connect to https://infra.example.org.")
        );
        assert!(
            super::named_failure(Failure::Dns, origin)
                .is_some_and(|message| message.contains(origin))
        );
        assert!(
            super::named_failure(Failure::Tls, origin)
                .is_some_and(|message| message.contains(origin))
        );
        assert_eq!(super::named_failure(Failure::Expired, origin), None);
    }

    /// `uninstall` sees which servers hold keys and removes only the credential file (#802).
    #[test]
    fn stored_sign_ins_are_listed_by_server_and_removed() {
        use std::os::unix::fs::DirBuilderExt;
        let directory =
            std::env::temp_dir().join(format!("sign-ins-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        assert!(super::stored_sign_ins_in(&directory).unwrap().is_none());
        for server in [
            "https://b.example",
            "https://a.example",
            "https://b.example/",
        ] {
            super::store_credential(
                &directory,
                super::StoredCredential {
                    server: server.to_owned(),
                    device: "test".to_owned(),
                    scopes: vec!["status:read".to_owned()],
                    api_key: zeroize::Zeroizing::new("not-a-real-key".to_owned()),
                },
            )
            .unwrap();
        }
        std::fs::write(directory.join("pins"), b"kept").unwrap();
        let stored = super::stored_sign_ins_in(&directory).unwrap().unwrap();
        assert_eq!(stored.servers, ["https://a.example", "https://b.example"]);
        assert_eq!(stored.path, directory.join("credentials.json"));
        super::remove_stored_sign_ins_in(&directory).unwrap();
        assert!(!stored.path.exists());
        assert!(
            directory.join("pins").exists(),
            "the folder's other files stay"
        );
        assert!(super::stored_sign_ins_in(&directory).unwrap().is_none());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The device is named after the machine, not "CLI device", even when `$HOSTNAME` is unset (#802).
    #[test]
    fn the_device_name_is_the_machine_host_name() {
        let kernel = nix::unistd::gethostname().expect("host name");
        let expected = super::device_label(&kernel.to_string_lossy());
        assert_ne!(expected, "CLI device", "this machine has a host name");
        assert_eq!(super::local_device_name(), expected);
        assert_eq!(
            super::device_label("Kays-MacBook Air.local"),
            "Kays-MacBook-Air.local"
        );
        assert_eq!(super::device_label("..--"), "CLI device");
    }

    /// A changed list appears verbatim in the unsupported-scope hint.
    #[test]
    fn the_scope_hint_uses_the_supplied_scopes() {
        assert_eq!(
            super::scope_hint(&["fixture:read", "fixture:write"]),
            "Choose a supported scope: fixture:read or fixture:write."
        );
    }

    #[test]
    fn stored_key_selection_requires_one_server_or_an_explicit_origin() {
        let directory = TemporaryDirectory::new();
        store_credential(
            &directory.0,
            StoredCredential {
                server: "https://one.example.test".to_owned(),
                device: "one".to_owned(),
                scopes: vec!["hosts:read".to_owned()],
                api_key: Zeroizing::new("first-key-never-report".to_owned()),
            },
        )
        .expect("store first test credential");
        store_credential(
            &directory.0,
            StoredCredential {
                server: "https://two.example.test".to_owned(),
                device: "two".to_owned(),
                scopes: vec!["hosts:write".to_owned()],
                api_key: Zeroizing::new("second-key-never-report".to_owned()),
            },
        )
        .expect("store second test credential");

        assert!(matches!(
            read_api_credential_from(&directory.0, None),
            Err(ApiCredentialError::Ambiguous)
        ));
        let selected = read_api_credential_from(&directory.0, Some("https://one.example.test/"))
            .expect("select explicit server credential");
        assert_eq!(selected.server, "https://one.example.test");
        assert_eq!(selected.scopes, ["hosts:read"]);
        assert_eq!(selected.api_key.as_str(), "first-key-never-report");
    }

    #[test]
    fn missing_and_ambiguous_credential_errors_contain_no_key_material() {
        let directory = TemporaryDirectory::new();
        assert!(matches!(
            read_api_credential_from(&directory.0, None),
            Err(ApiCredentialError::Missing)
        ));
        let error = ApiCredentialError::Missing;
        let rendered = format!("{error:?}");
        assert!(!rendered.contains("key"));
    }

    struct TemporaryDirectory(PathBuf);

    impl TemporaryDirectory {
        fn new() -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "infraternal-sign-in-test-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create temporary test directory");
            Self(path)
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn credential(server: &str) -> StoredCredential {
        StoredCredential {
            server: server.to_owned(),
            device: "test-device".to_owned(),
            scopes: vec!["hosts:read".to_owned()],
            api_key: Zeroizing::new("fixture-value-not-a-bearer-token".to_owned()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn credential_store_and_file_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = TemporaryDirectory::new();
        let directory = temporary.0.join("config").join("infraternal");
        let path = store_credential(&directory, credential("https://mesh.example.org"))
            .expect("store credential");

        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let stored: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(stored["version"], 1);
        assert_eq!(
            stored["credentials"][0]["server"],
            "https://mesh.example.org"
        );
        assert_eq!(
            stored["credentials"][0]["api_key"],
            "fixture-value-not-a-bearer-token"
        );
        assert!(stored.get("poll_token").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn credential_store_refuses_a_symlink_destination() {
        use std::os::unix::fs::symlink;

        let temporary = TemporaryDirectory::new();
        let directory = temporary.0.join("infraternal");
        fs::create_dir(&directory).unwrap();
        let target = temporary.0.join("outside.json");
        fs::write(&target, b"unchanged").unwrap();
        symlink(&target, directory.join("credentials.json")).unwrap();

        assert!(store_credential(&directory, credential("https://mesh.example.org")).is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn credential_read_refuses_a_private_directory_replaced_after_locking() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temporary = TemporaryDirectory::new();
        let directory = temporary.0.join("infraternal");
        fs::create_dir(&directory).unwrap();
        let locked_directory = super::lock_private_directory(&directory).unwrap();

        let replacement = temporary.0.join("replacement");
        fs::create_dir(&replacement).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700)).unwrap();
        let replacement_contents = br#"{"version":1,"credentials":[]}"#;
        let replacement_file = replacement.join("credentials.json");
        fs::write(&replacement_file, replacement_contents).unwrap();
        let original = temporary.0.join("original");
        fs::rename(&directory, original).unwrap();
        symlink(&replacement, &directory).unwrap();

        assert!(
            super::read_credential_file(&locked_directory).is_err(),
            "credential reads must stay bound to the directory inode that was locked"
        );
        assert!(
            super::replace_file_atomically(&locked_directory, b"redirected").is_err(),
            "credential replacement must stay bound to the directory inode that was locked"
        );
        assert_eq!(
            fs::read(&replacement_file).unwrap().as_slice(),
            replacement_contents,
            "credential writes must not be redirected into a replacement directory"
        );
    }

    #[test]
    fn credential_store_keeps_credentials_for_other_servers() {
        let temporary = TemporaryDirectory::new();
        let directory = temporary.0.join("infraternal");
        store_credential(&directory, credential("https://one.example.org")).unwrap();
        let path = store_credential(&directory, credential("https://two.example.org")).unwrap();

        let stored: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let servers = stored["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|credential| credential["server"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            servers,
            ["https://one.example.org", "https://two.example.org"]
        );
    }

    #[test]
    fn simultaneous_credential_stores_preserve_each_server() {
        let temporary = TemporaryDirectory::new();
        let directory = temporary.0.join("infraternal");
        let writers = 16;
        let barrier = Arc::new(Barrier::new(writers));
        let tasks = (0..writers)
            .map(|index| {
                let barrier = Arc::clone(&barrier);
                let directory = directory.clone();
                thread::spawn(move || {
                    barrier.wait();
                    let server = format!("https://mesh-{index}.example.org");
                    store_credential(&directory, credential(&server)).expect("store credential");
                    server
                })
            })
            .collect::<Vec<_>>();
        let expected = tasks
            .into_iter()
            .map(|task| task.join().expect("credential writer thread"))
            .collect::<std::collections::BTreeSet<_>>();

        let path = directory.join("credentials.json");
        let stored: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let actual = stored["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|credential| credential["server"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn invalid_api_key_diagnostic_names_fix_and_exits_not_allowed() {
        let (message, exit) = super::invalid_api_key_diagnostic();
        assert_eq!(
            message,
            "Signed out: your key expired or was revoked. Run `infraternal sign-in <server>`."
        );
        assert_eq!(message.lines().count(), 1);
        assert_eq!(exit.code(), 3);
    }

    #[test]
    fn failure_exit_codes_follow_d303() {
        assert_eq!(super::exit_for_failure(Failure::InvalidServer).code(), 2);
        assert_eq!(super::exit_for_failure(Failure::Refused).code(), 3);
        assert_eq!(super::exit_for_failure(Failure::MissingEndpoint).code(), 4);
        assert_eq!(super::exit_for_failure(Failure::Expired).code(), 4);
        for failure in [
            Failure::Dns,
            Failure::Connect,
            Failure::Tls,
            Failure::ServerUnavailable,
        ] {
            assert_eq!(super::exit_for_failure(failure).code(), 5, "{failure:?}");
        }
        for failure in [
            Failure::Throttled,
            Failure::BadResponse,
            Failure::Runtime,
            Failure::InsecureStorage,
            Failure::LocalStorage,
        ] {
            assert_eq!(super::exit_for_failure(failure).code(), 1, "{failure:?}");
        }
        for failure in [
            Failure::InsecureStorageAfterApproval,
            Failure::StorageAfterApproval,
        ] {
            assert_eq!(super::exit_for_failure(failure).code(), 6, "{failure:?}");
        }
    }

    /// An uncertain redemption exits with the partial code (6).
    #[test]
    fn uncertain_device_redemption_uses_the_partial_exit_code() {
        assert_eq!(
            super::exit_for_failure(Failure::RedemptionUncertain).code(),
            6
        );
    }

    #[test]
    fn redemption_timeout_exit_depends_on_whether_request_started() {
        for (request_started, expected_code) in [(false, 5), (true, 6)] {
            assert_eq!(
                super::exit_for_failure(super::map_redemption_network_failure(
                    super::NetworkFailure::Timeout { request_started }
                ))
                .code(),
                expected_code
            );
        }
    }

    #[test]
    fn ambiguous_redemption_transport_and_server_failures_are_partial() {
        for failure in [
            super::NetworkFailure::Dns,
            super::NetworkFailure::Connect,
            super::NetworkFailure::Tls,
        ] {
            assert_eq!(
                super::exit_for_failure(super::map_redemption_network_failure(failure)).code(),
                5
            );
        }
        for failure in [
            super::NetworkFailure::Request,
            super::NetworkFailure::ResponseBody,
        ] {
            assert_eq!(
                super::exit_for_failure(super::map_redemption_network_failure(failure)).code(),
                6
            );
        }
        for status in [
            super::StatusCode::OK,
            super::StatusCode::CREATED,
            super::StatusCode::INTERNAL_SERVER_ERROR,
            super::StatusCode::BAD_GATEWAY,
            super::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(
                super::exit_for_failure(super::map_redemption_http_failure(status)).code(),
                6
            );
        }
        assert_eq!(
            super::exit_for_failure(super::map_redemption_http_failure(
                super::StatusCode::BAD_REQUEST
            ))
            .code(),
            1
        );
    }
}

use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use hyper::StatusCode;
use infraternal_sign_in::{
    CheckFailure, DeviceApproval, DeviceRedeemRequest, DeviceStartRequest, Redemption,
    approval_link, interpret_redemption, parse_start_response, requested_scopes, server_url,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use crate::cli::output::{CommandResult, CommandState, Exit, emit, print_progress};

const MAX_RESPONSE_BYTES: usize = 8 * 1024;
const MAX_CREDENTIAL_FILE_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_secs(10);
const CREDENTIAL_FILE_NAME: &str = "credentials.json";
static TEMPORARY_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCredential {
    server: String,
    device: String,
    scopes: Vec<String>,
    api_key: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFile {
    version: u32,
    credentials: Vec<StoredCredential>,
}

/// Error classes for choosing one already-approved server credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApiCredentialError {
    Missing,
    Ambiguous,
    InvalidServer,
    UnsafeStorage,
}

/// Selected private credential; its key is zeroized and deliberately has no `Debug` output.
pub(crate) struct ApiCredential {
    pub(crate) server: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) api_key: Zeroizing<String>,
}

/// Read one server key through the same locked, private file boundary used by sign-in.
pub(crate) fn load_api_credential(
    server: Option<&str>,
) -> Result<ApiCredential, ApiCredentialError> {
    let directory = credential_directory().map_err(|_| ApiCredentialError::UnsafeStorage)?;
    read_api_credential_from(&directory, server)
}

fn read_api_credential_from(
    directory: &Path,
    server: Option<&str>,
) -> Result<ApiCredential, ApiCredentialError> {
    let locked =
        lock_private_directory(directory).map_err(|_| ApiCredentialError::UnsafeStorage)?;
    let file = read_credential_file(&locked).map_err(|_| ApiCredentialError::UnsafeStorage)?;
    let selected = if let Some(server) = server {
        let expected = server_url(server).map_err(|_| ApiCredentialError::InvalidServer)?;
        let expected_origin = expected.origin().ascii_serialization();
        file.credentials
            .iter()
            .rev()
            .find(|credential| {
                server_url(&credential.server).is_ok_and(|candidate| {
                    candidate.origin().ascii_serialization() == expected_origin
                })
            })
            .ok_or(ApiCredentialError::Missing)?
    } else {
        let mut origins = file
            .credentials
            .iter()
            .filter_map(|credential| server_url(&credential.server).ok())
            .map(|credential| credential.origin().ascii_serialization())
            .collect::<Vec<_>>();
        origins.sort_unstable();
        origins.dedup();
        match origins.as_slice() {
            [] => return Err(ApiCredentialError::Missing),
            [_] => file
                .credentials
                .iter()
                .rev()
                .find(|credential| {
                    server_url(&credential.server).is_ok_and(|candidate| {
                        candidate.origin().ascii_serialization() == origins[0]
                    })
                })
                .ok_or(ApiCredentialError::Missing)?,
            _ => return Err(ApiCredentialError::Ambiguous),
        }
    };
    let parsed = server_url(&selected.server).map_err(|_| ApiCredentialError::UnsafeStorage)?;
    Ok(ApiCredential {
        server: parsed.origin().ascii_serialization(),
        scopes: selected.scopes.clone(),
        api_key: Zeroizing::new(selected.api_key.as_str().to_owned()),
    })
}

#[derive(Clone, Copy)]
enum NetworkFailure {
    Dns,
    Connect,
    Tls,
    Response,
    Request,
    ResponseBody,
    Timeout { request_started: bool },
}

impl From<crate::remote::ClientFailure> for NetworkFailure {
    fn from(failure: crate::remote::ClientFailure) -> Self {
        match failure {
            crate::remote::ClientFailure::Dns(..) => Self::Dns,
            crate::remote::ClientFailure::Connect(..)
            | crate::remote::ClientFailure::SocketOption(..) => Self::Connect,
            crate::remote::ClientFailure::TlsConfiguration
            | crate::remote::ClientFailure::TlsHandshake(_) => Self::Tls,
            crate::remote::ClientFailure::HttpHandshake => Self::Response,
            crate::remote::ClientFailure::Request => Self::Request,
            crate::remote::ClientFailure::ResponseBody => Self::ResponseBody,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    InvalidServer,
    InvalidScope,
    Dns,
    Connect,
    Tls,
    Throttled,
    Expired,
    Refused,
    MissingEndpoint,
    ServerUnavailable,
    BadResponse,
    Runtime,
    InsecureStorage,
    LocalStorage,
    InsecureStorageAfterApproval,
    StorageAfterApproval,
    RedemptionUncertain,
}

impl From<CheckFailure> for Failure {
    fn from(failure: CheckFailure) -> Self {
        match failure {
            CheckFailure::InvalidServer => Self::InvalidServer,
            CheckFailure::InvalidScope => Self::InvalidScope,
            // A machine-join refusal cannot come out of a sign-in; if it ever did, it is a reply we cannot use.
            CheckFailure::BadResponse | CheckFailure::InvalidMachine => Self::BadResponse,
            CheckFailure::RedemptionUncertain => Self::RedemptionUncertain,
        }
    }
}

/// Starts one CLI device approval and saves the redeemed key only after private storage is ready.
pub(crate) fn run(server_input: &str, requested: &[&str], json_output: bool) -> ExitCode {
    let scopes = match requested_scopes(requested) {
        Ok(scopes) => scopes,
        Err(failure) => return fail(json_output, failure.into()),
    };
    let server = match server_url(server_input) {
        Ok(server) => server,
        Err(failure) => return fail(json_output, failure.into()),
    };
    let Ok(directory) = credential_directory() else {
        return fail(json_output, Failure::InsecureStorage);
    };
    if let Err(error) = prepare_store(&directory) {
        return fail(json_output, storage_failure(error.kind(), false));
    }
    let device = local_device_name();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return fail(json_output, Failure::Runtime);
    };
    let origin = server.origin().ascii_serialization();
    match crate::block_on(
        &runtime,
        run_flow(&server, &directory, &origin, &device, &scopes, json_output),
    ) {
        Ok(()) => emit(
            CommandResult::new(
                "sign-in",
                CommandState::Ready,
                "This device is signed in; its credential was saved privately.",
                json!({
                    "server": origin,
                    "device": device,
                    "scopes": scopes,
                    "stored": true,
                }),
            )
            .with_text_message(format!("Signed in to {origin}."))
            .with_body(format!("Device  {device}\nAccess  {}", scopes.join(", "))),
            json_output,
            Exit::Ok,
        ),
        Err(failure) => fail_at(json_output, failure, Some(&origin)),
    }
}

/// Starts the approval, shows the link, waits for the tap and stores the redeemed key.
async fn run_flow(
    server: &Url,
    directory: &Path,
    origin: &str,
    device: &str,
    scopes: &[String],
    json_output: bool,
) -> Result<(), Failure> {
    let approval = start_approval(server, device, scopes).await?;
    let link = approval_link(server, &approval.user_code);
    let progress = CommandResult::new(
        "sign-in",
        CommandState::Pending,
        "Approve this device sign-in with your passkey.",
        json!({
            "server": origin,
            "device": device,
            "scopes": scopes,
            "user_code": approval.user_code,
            "verification_url": link,
            "expires_in_seconds": approval.lifetime.as_secs(),
        }),
    )
    .with_text_message("Open the link to approve sign-in with your passkey.")
    // The link is the call to action, so it gets its own card; the details below it are
    // plain aligned rows that the person compares with what the approval page shows.
    .with_link_card(link.as_str())
    .with_body(format!(
        "Code    {}\nDevice  {device}\nAccess  {}",
        approval.user_code,
        scopes.join(", "),
    ))
    .with_next_step("Keep this command running while you review and approve the device.")
    .with_text_next(vec![
        "Keep this terminal open until sign-in finishes.".to_owned(),
    ]);
    // Progress does not mark the command's final result, so Ctrl-C can still emit D303's 130 result.
    print_progress(&progress, json_output, false);

    let api_key = redeem_after_approval(server, &approval).await?;
    let credential = StoredCredential {
        server: origin.to_owned(),
        device: device.to_owned(),
        scopes: scopes.to_vec(),
        api_key,
    };
    store_credential(directory, credential)
        .map(|_| ())
        .map_err(|error| storage_failure(error.kind(), true))
}

/// The name this device shows on the approval page and in `keys list`: the machine's host name.
///
/// It comes from the kernel (`gethostname`), the same source `infraternal up` uses. Shells do
/// not export `$HOSTNAME` (zsh, the macOS default, never sets it), so reading the variable
/// named almost every device "CLI device" (#802).
fn local_device_name() -> String {
    let name =
        nix::unistd::gethostname().map_or_default(|name| name.to_string_lossy().into_owned());
    device_label(&name)
}

/// Keep at most 64 characters of `[A-Za-z0-9._-]` from `name`, with "CLI device" when nothing is left.
fn device_label(name: &str) -> String {
    let name = name
        .chars()
        .take(64)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    let name = name
        .trim_matches(|character| character == '-' || character == '.')
        .to_owned();
    if name.is_empty() {
        "CLI device".to_owned()
    } else {
        name
    }
}

/// The private per-user configuration root shared by the CLI's device keys and host pins.
pub(crate) fn credential_directory() -> io::Result<PathBuf> {
    let base = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|home| home.join(".config"))
        })
        .ok_or_else(permission_denied)?;
    Ok(base.join("infraternal"))
}

/// The CLI sign-in keys this account keeps, as `infraternal uninstall --agent` reviews them (#802).
/// It names servers only; no key is copied out of the store.
#[cfg(any(machine_up, test))]
pub(crate) struct StoredSignIns {
    /// The credential file that holds the keys.
    pub(crate) path: PathBuf,
    /// The origin of every server with a stored key, sorted, each once.
    pub(crate) servers: Vec<String>,
}

/// Find this account's stored sign-in keys; `None` when there is no credential file.
#[cfg(machine_up)]
pub(crate) fn stored_sign_ins() -> io::Result<Option<StoredSignIns>> {
    stored_sign_ins_in(&credential_directory()?)
}

/// [`stored_sign_ins`] for the store in `directory`, read through the same locked, private
/// boundary as sign-in. A missing folder or file is not created.
#[cfg(any(machine_up, test))]
pub(crate) fn stored_sign_ins_in(directory: &Path) -> io::Result<Option<StoredSignIns>> {
    match fs::symlink_metadata(directory.join(CREDENTIAL_FILE_NAME)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let locked = lock_private_directory(directory)?;
    let file = read_credential_file(&locked)?;
    let mut servers = file
        .credentials
        .iter()
        .filter_map(|credential| server_url(&credential.server).ok())
        .map(|server| server.origin().ascii_serialization())
        .collect::<Vec<_>>();
    servers.sort_unstable();
    servers.dedup();
    Ok(Some(StoredSignIns {
        path: directory.join(CREDENTIAL_FILE_NAME),
        servers,
    }))
}

/// Delete this account's credential file, and with it every stored sign-in key.
///
/// The keys stay valid on their servers until they are revoked there; the caller says so.
/// Only the file goes: its folder also holds host pins.
#[cfg(machine_up)]
pub(crate) fn remove_stored_sign_ins() -> io::Result<()> {
    remove_stored_sign_ins_in(&credential_directory()?)
}

/// [`remove_stored_sign_ins`] for the store in `directory`, under the sign-in lock, so a
/// concurrent sign-in either finishes first or writes a fresh file afterwards.
#[cfg(any(machine_up, test))]
pub(crate) fn remove_stored_sign_ins_in(directory: &Path) -> io::Result<()> {
    let locked = lock_private_directory(directory)?;
    match nix::unistd::unlinkat(
        &*locked.lock,
        CREDENTIAL_FILE_NAME,
        nix::unistd::UnlinkatFlags::NoRemoveDir,
    ) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => {}
        Err(error) => return Err(error.into()),
    }
    locked.lock.sync_all()
}

fn prepare_store(directory: &Path) -> io::Result<()> {
    let locked_directory = lock_private_directory(directory)?;
    let _ = read_credential_file(&locked_directory)?;
    Ok(())
}

/// Add one signed-in key to the private credential file in `directory`, replacing the file
/// atomically under the directory lock, and return the file's path.
fn store_credential(directory: &Path, credential: StoredCredential) -> io::Result<PathBuf> {
    // Keep the lock across read, replacement and directory sync so concurrent
    // sign-ins cannot overwrite one another's credentials.
    let locked_directory = lock_private_directory(directory)?;
    let mut file = read_credential_file(&locked_directory)?;
    file.credentials.push(credential);
    let encoded = Zeroizing::new(serde_json::to_vec(&file).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "credential data could not be encoded",
        )
    })?);
    let path = directory.join(CREDENTIAL_FILE_NAME);
    replace_file_atomically(&locked_directory, &encoded)?;
    Ok(path)
}

/// Point every saved key for the origin `old` at the origin `new`, after a checked and confirmed
/// move (D478, `cli::server_move`). One atomic replace under the directory lock, like a sign-in.
/// Returns how many entries changed.
pub(crate) fn replace_saved_server(old: &str, new: &str) -> io::Result<usize> {
    let directory = credential_directory()?;
    let locked_directory = lock_private_directory(&directory)?;
    let mut file = read_credential_file(&locked_directory)?;
    let mut changed = 0;
    for credential in &mut file.credentials {
        if server_url(&credential.server).is_ok_and(|url| url.origin().ascii_serialization() == old)
        {
            new.clone_into(&mut credential.server);
            changed += 1;
        }
    }
    if changed == 0 {
        return Ok(0);
    }
    let encoded = Zeroizing::new(serde_json::to_vec(&file).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "credential data could not be encoded",
        )
    })?);
    replace_file_atomically(&locked_directory, &encoded)?;
    Ok(changed)
}

/// Holds the locked directory inode so every credential operation can stay relative to it.
struct LockedCredentialDirectory {
    path: PathBuf,
    lock: nix::fcntl::Flock<File>,
}

impl LockedCredentialDirectory {
    /// Refuses a replaced pathname while data operations remain anchored to the held descriptor.
    fn verify_path_identity(&self) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY);
        let current = options.open(&self.path)?;
        let current = current.metadata()?;
        let locked = self.lock.metadata()?;
        if !private_directory_metadata(&current)
            || !private_directory_metadata(&locked)
            || current.dev() != locked.dev()
            || current.ino() != locked.ino()
        {
            return Err(permission_denied());
        }
        Ok(())
    }
}

fn private_directory_metadata(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.is_dir()
        && owned_by_current_user(metadata)
        && metadata.permissions().mode() & 0o777 == 0o700
}

fn lock_private_directory(directory: &Path) -> io::Result<LockedCredentialDirectory> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fs::create_dir_all(directory)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY);
    let file = options.open(directory)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || !owned_by_current_user(&metadata) {
        return Err(permission_denied());
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, error)| error)?;
    let locked_directory = LockedCredentialDirectory {
        path: directory.to_owned(),
        lock,
    };
    locked_directory.verify_path_identity()?;
    Ok(locked_directory)
}

fn owned_by_current_user(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.uid() == nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn read_credential_file(directory: &LockedCredentialDirectory) -> io::Result<CredentialFile> {
    use std::os::unix::fs::PermissionsExt;

    directory.verify_path_identity()?;
    let fd = match nix::fcntl::openat(
        &*directory.lock,
        CREDENTIAL_FILE_NAME,
        nix::fcntl::OFlag::O_RDONLY
            | nix::fcntl::OFlag::O_NOFOLLOW
            | nix::fcntl::OFlag::O_NONBLOCK
            | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) => {
            directory.verify_path_identity()?;
            return Ok(CredentialFile {
                version: 1,
                credentials: Vec::new(),
            });
        }
        Err(error) => return Err(error.into()),
    };
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() || !owned_by_current_user(&metadata) {
        return Err(permission_denied());
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
        return Err(permission_denied());
    }
    if metadata.len() > MAX_CREDENTIAL_FILE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential file is too large",
        ));
    }
    let initial_capacity = usize::try_from(metadata.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential file is too large"))?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(initial_capacity));
    file.take((MAX_CREDENTIAL_FILE_BYTES + 1) as u64)
        .read_to_end(&mut encoded)?;
    if encoded.len() > MAX_CREDENTIAL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential file is too large",
        ));
    }
    let file: CredentialFile = serde_json::from_slice(&encoded)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential file is invalid"))?;
    if file.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential file version is unsupported",
        ));
    }
    directory.verify_path_identity()?;
    Ok(file)
}

fn replace_file_atomically(directory: &LockedCredentialDirectory, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    directory.verify_path_identity()?;
    for _ in 0..32 {
        let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = format!(".credentials-{}-{sequence}.tmp", std::process::id());
        let fd = match nix::fcntl::openat(
            &*directory.lock,
            temporary.as_str(),
            nix::fcntl::OFlag::O_WRONLY
                | nix::fcntl::OFlag::O_CREAT
                | nix::fcntl::OFlag::O_EXCL
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        ) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::EEXIST) => continue,
            Err(error) => return Err(error.into()),
        };
        let mut file = File::from(fd);
        let result = (|| {
            let metadata = file.metadata()?;
            if !metadata.is_file() || !owned_by_current_user(&metadata) {
                return Err(permission_denied());
            }
            if metadata.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(permission_denied());
            }
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            directory.verify_path_identity()?;
            nix::fcntl::renameat(
                &*directory.lock,
                temporary.as_str(),
                &*directory.lock,
                CREDENTIAL_FILE_NAME,
            )
            .map_err(io::Error::from)?;
            directory.lock.sync_all()?;
            directory.verify_path_identity()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = nix::unistd::unlinkat(
                &*directory.lock,
                temporary.as_str(),
                nix::unistd::UnlinkatFlags::NoRemoveDir,
            );
        }
        return result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique credential file",
    ))
}

fn permission_denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "credential storage is not private",
    )
}

fn storage_failure(kind: io::ErrorKind, after_approval: bool) -> Failure {
    let unsafe_store = matches!(
        kind,
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::InvalidData
            | io::ErrorKind::Unsupported
    );
    match (after_approval, unsafe_store) {
        (false, true) => Failure::InsecureStorage,
        (false, false) => Failure::LocalStorage,
        (true, true) => Failure::InsecureStorageAfterApproval,
        (true, false) => Failure::StorageAfterApproval,
    }
}

/// Asks the server to start an approval and checks the reply with the shared crate.
async fn start_approval(
    server: &Url,
    device: &str,
    scopes: &[String],
) -> Result<DeviceApproval, Failure> {
    let encoded = Zeroizing::new(
        serde_json::to_vec(&DeviceStartRequest { device, scopes })
            .map_err(|_| Failure::BadResponse)?,
    );
    let response = post_json_with_timeout(server, "/auth/device-start", &encoded)
        .await
        .map_err(map_network_failure)?;
    if response.status != StatusCode::OK {
        return Err(map_http_failure(response.status));
    }
    parse_start_response(&response.body).map_err(Failure::from)
}

/// Polls until the owner approves, the approval expires or the server refuses.
async fn redeem_after_approval(
    server: &Url,
    approval: &DeviceApproval,
) -> Result<Zeroizing<String>, Failure> {
    let deadline = Instant::now() + approval.lifetime;
    let mut delay = POLL_INTERVAL;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::Expired);
        }
        tokio::time::sleep(delay.min(remaining)).await;
        if Instant::now() >= deadline {
            return Err(Failure::Expired);
        }
        match redeem_once(server, &approval.poll_token).await? {
            Redemption::Pending => delay = POLL_INTERVAL,
            Redemption::RetryAfter(retry_after) => {
                delay = retry_after
                    .unwrap_or(POLL_INTERVAL)
                    .max(Duration::from_secs(1));
            }
            Redemption::Credential(api_key) => return Ok(api_key),
            // The code came from a `StatusCode`, so it always converts back.
            Redemption::Other(code) => {
                return Err(map_redemption_http_failure(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
                ));
            }
        }
    }
}

/// One redeem poll: the shared crate reads the reply, and other statuses become failures here.
async fn redeem_once(server: &Url, poll_token: &str) -> Result<Redemption, Failure> {
    let encoded = Zeroizing::new(
        serde_json::to_vec(&DeviceRedeemRequest { token: poll_token })
            .map_err(|_| Failure::BadResponse)?,
    );
    let response = post_json_with_timeout(server, "/auth/device-redeem", &encoded)
        .await
        .map_err(map_redemption_network_failure)?;
    Ok(interpret_redemption(
        response.status.as_u16(),
        &response.body,
        response.retry_after,
    )?)
}

fn map_redemption_network_failure(failure: NetworkFailure) -> Failure {
    match failure {
        NetworkFailure::Request
        | NetworkFailure::ResponseBody
        | NetworkFailure::Timeout {
            request_started: true,
        } => Failure::RedemptionUncertain,
        failure => map_network_failure(failure),
    }
}

/// Bound a sign-in request and distinguish timeouts after sending the body.
async fn post_json_with_timeout(
    server: &Url,
    path: &'static str,
    body: &[u8],
) -> Result<crate::remote::ClientResponse, NetworkFailure> {
    let mut request_started = false;
    match tokio::time::timeout(
        REQUEST_TIMEOUT,
        crate::remote::post_json(
            server,
            path,
            bytes::Bytes::copy_from_slice(body),
            None,
            MAX_RESPONSE_BYTES,
            &mut request_started,
            None,
        ),
    )
    .await
    {
        Ok(response) => response.map_err(NetworkFailure::from),
        Err(_) => Err(NetworkFailure::Timeout { request_started }),
    }
}

fn map_network_failure(failure: NetworkFailure) -> Failure {
    match failure {
        NetworkFailure::Dns => Failure::Dns,
        NetworkFailure::Tls => Failure::Tls,
        NetworkFailure::Response | NetworkFailure::ResponseBody => Failure::BadResponse,
        NetworkFailure::Connect | NetworkFailure::Request | NetworkFailure::Timeout { .. } => {
            Failure::Connect
        }
    }
}

fn map_http_failure(status: StatusCode) -> Failure {
    match status {
        StatusCode::TOO_MANY_REQUESTS => Failure::Throttled,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Failure::Refused,
        StatusCode::NOT_FOUND => Failure::MissingEndpoint,
        status if status.is_server_error() => Failure::ServerUnavailable,
        _ => Failure::BadResponse,
    }
}

fn map_redemption_http_failure(status: StatusCode) -> Failure {
    if status.is_server_error() || status.is_success() {
        Failure::RedemptionUncertain
    } else {
        map_http_failure(status)
    }
}

fn exit_for_failure(failure: Failure) -> Exit {
    match failure {
        Failure::InvalidServer | Failure::InvalidScope => Exit::Usage,
        Failure::Dns | Failure::Connect | Failure::Tls | Failure::ServerUnavailable => {
            Exit::Unreachable
        }
        Failure::Refused => Exit::NotAllowed,
        Failure::Expired | Failure::MissingEndpoint => Exit::NotFound,
        Failure::Throttled
        | Failure::BadResponse
        | Failure::Runtime
        | Failure::InsecureStorage
        | Failure::LocalStorage => Exit::Failed,
        Failure::InsecureStorageAfterApproval
        | Failure::StorageAfterApproval
        | Failure::RedemptionUncertain => Exit::Partial,
    }
}

/// The sentence that names every scope a sign-in can add, read from the one list the server and
/// the browser's approval page also use, so it cannot fall behind them.
fn scope_hint(scopes: &[&str]) -> String {
    match scopes {
        [] => String::new(),
        [scope] => format!("Choose a supported scope: {scope}."),
        [rest @ .., last] => format!("Choose a supported scope: {} or {last}.", rest.join(", ")),
    }
}

/// Give sign-in failures a recovery step and preserve the machine result.
fn fail(json_output: bool, failure: Failure) -> ExitCode {
    fail_at(json_output, failure, None)
}

/// [`fail`], naming the server at `origin` when the failure is about reaching it.
fn fail_at(json_output: bool, failure: Failure, origin: Option<&str>) -> ExitCode {
    let hint: String;
    let (state, message, next) = match failure {
        Failure::InvalidServer => (
            CommandState::Refused,
            "Use an HTTPS server origin, such as https://infra.example.org.",
            "Remove any path, credentials, query or fragment from the server address.",
        ),
        Failure::InvalidScope => {
            hint = scope_hint(&infraternal_sign_in::ADDITIONAL_SCOPES);
            (
                CommandState::Refused,
                "That API-key scope is not supported.",
                hint.as_str(),
            )
        }
        Failure::Dns => (
            CommandState::Unknown,
            "Could not find this server's address.",
            "Check the server hostname and try again.",
        ),
        Failure::Connect => (
            CommandState::Unknown,
            "Could not connect to this server.",
            "Confirm the server is running and reachable over HTTPS, then try again.",
        ),
        Failure::Tls => (
            CommandState::Refused,
            "Could not verify this server's HTTPS certificate.",
            "Install a valid certificate for this server and try again.",
        ),
        Failure::Throttled => (
            CommandState::Refused,
            "The server is limiting sign-in requests.",
            "Wait before starting another sign-in, then try again.",
        ),
        Failure::Expired => (
            CommandState::Refused,
            "This sign-in code expired before approval.",
            "Run infraternal sign-in <server> again and approve the new code within 10 minutes.",
        ),
        Failure::Refused => (
            CommandState::Refused,
            "The server refused this sign-in.",
            "Start a new sign-in and approve it with the server's passkey before it expires.",
        ),
        Failure::MissingEndpoint => (
            CommandState::Unavailable,
            "This server does not support device sign-in.",
            "Upgrade the server to a version that supports device sign-in, then try again.",
        ),
        Failure::ServerUnavailable => (
            CommandState::Unknown,
            "The server could not complete this sign-in request.",
            "Check the server status and try again.",
        ),
        Failure::BadResponse => (
            CommandState::Failed,
            "The server returned a response this command could not use.",
            "Check that the server is up to date, then try again.",
        ),
        Failure::Runtime => (
            CommandState::Failed,
            "Could not start the sign-in request.",
            "Restart the CLI and try again.",
        ),
        Failure::InsecureStorage => (
            CommandState::Failed,
            "Cannot store credentials securely on this device.",
            "Use a regular config directory owned by you with private permissions, then retry.",
        ),
        Failure::LocalStorage => (
            CommandState::Failed,
            "Could not prepare private credential storage.",
            "Check that your infraternal config directory is writable, then retry.",
        ),
        Failure::InsecureStorageAfterApproval => (
            CommandState::Failed,
            "The server approved this device, but its credential could not be saved privately.",
            "The server key remains active. Ask the account owner to revoke this device, fix the private config directory, then run sign-in again.",
        ),
        Failure::StorageAfterApproval => (
            CommandState::Failed,
            "The server approved this device, but its credential could not be saved.",
            "The server key remains active. Ask the account owner to revoke this device, check the config directory's space and permissions, then run sign-in again.",
        ),
        Failure::RedemptionUncertain => (
            CommandState::Unknown,
            "The server may have approved this device, but the CLI could not confirm receipt of its credential.",
            "Check the server's device keys and revoke a matching key before retrying sign-in.",
        ),
    };
    let named = origin.and_then(|origin| named_failure(failure, origin));
    let message = named.as_deref().unwrap_or(message);
    let mut result = CommandResult::new("sign-in", state, message, json!({})).with_next_step(next);
    if failure == Failure::InvalidServer {
        result = result
            .with_text_message("Enter the server's HTTPS address.")
            .with_text_next(vec![
                "Use the address from your browser without anything after the hostname and optional port."
                    .to_owned(),
            ]);
    }
    emit(result, json_output, exit_for_failure(failure))
}

/// The failure sentence with the server's origin in place of "this server" (#802, D311), so a
/// person with more than one server knows which one could not be reached. `None` keeps the
/// generic sentence.
fn named_failure(failure: Failure, origin: &str) -> Option<String> {
    match failure {
        Failure::Dns => Some(format!("Could not find the address of {origin}.")),
        Failure::Connect => Some(format!("Could not connect to {origin}.")),
        Failure::Tls => Some(format!(
            "Could not verify the HTTPS certificate of {origin}."
        )),
        _ => None,
    }
}

/// Pack two QR rows into each terminal line, with a four-module quiet zone.
#[cfg(any(machine_up, feature = "plugin-server"))]
pub(crate) fn terminal_qr(link: &str) -> Option<String> {
    let qr = qrcodegen::QrCode::encode_text(link, qrcodegen::QrCodeEcc::Low).ok()?;
    let size = qr.size();
    let mut rendered = String::new();
    for y in (-4..size + 4).step_by(2) {
        for x in -4..size + 4 {
            rendered.push(match (qr.get_module(x, y), qr.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        rendered.push('\n');
    }
    Some(rendered)
}
