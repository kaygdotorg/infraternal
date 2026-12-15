//! Implements the operator-only private-stdin join adapter and local identity publication; no capability is accepted in argv [132][133], #78.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hyper::{StatusCode, header};
use infraternal_agent::{
    remote_client::{self, RemoteIdentity},
    remote_tls::Identity,
};
use infraternal_link::public_https;
use infraternal_plugin_remote::enrollment::{
    JOIN_REASON_HEADER, JoinInvitation, JoinRefusalReason, JoinRequest, JoinResponse, Mode,
};
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    x509::{X509, X509NameBuilder, X509Req, X509StoreContext, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

/// The host identity as stored on disk: its ID, account and certificate material.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdentity {
    host_id: uuid::Uuid,
    execution_uid: u32,
    /// The server's direct QUIC listener from the invitation, dialled before
    /// the HTTPS origin (#146). Dropped from legacy 7443 identities, which had
    /// no public origin to fall back to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<std::net::SocketAddr>,
    server_name: String,
    /// Public application origin used for enrollment and the server link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin: Option<String>,
    /// Optional independently pinned public HTTPS issuer/leaf.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    https_der: Option<String>,
    /// Public HTTPS uses operating-system trust roots.
    #[serde(default)]
    https_system_roots: bool,
    ca_der: String,
    certificate_der: String,
    /// The active private key (PKCS#8, base64). Held in a buffer wiped on drop,
    /// like the rotation candidate's, so the copy serde makes on every load and
    /// the one a rotation replaces are not left in freed memory (#559 L1).
    key_der: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_rotation: Option<StoredRotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_identity_rotation:
        Option<infraternal_plugin_remote::identity_rotation::CompletedRotation>,
}

/// A pending host identity rotation as stored on disk: the challenge, the candidate private key and, once issued, its
/// certificate. The key is held in a buffer that is wiped on drop.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRotation {
    challenge: infraternal_plugin_remote::identity_rotation::Challenge,
    candidate_key_der: Zeroizing<String>,
    certificate_der: Option<String>,
}

/// A fixed-capacity serializer target for identity documents containing private material.
struct IdentityJsonWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for IdentityJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(end) = self.0.len().checked_add(bytes.len()) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if end > 8192 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize identity state into wipe-on-drop storage without an intermediate JSON vector.
fn serialize_identity_document(stored: &StoredIdentity) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut writer = IdentityJsonWriter(Zeroizing::new(Vec::with_capacity(8192)));
    serde_json::to_writer(&mut writer, stored).map_err(|_| refused())?;
    Ok(writer.0)
}

/// Encode directly into the zeroizing base64 string retained in the identity model.
fn encode_candidate_key(key_pkcs8: &[u8]) -> Zeroizing<String> {
    let capacity = key_pkcs8.len().saturating_add(2) / 3 * 4;
    let mut encoded = Zeroizing::new(String::with_capacity(capacity));
    B64.encode_string(key_pkcs8, &mut encoded);
    encoded
}

/// Decode into a zeroizing allocation sized to avoid a secret-bearing reallocation.
fn decode_candidate_key(encoded: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    if encoded.len() > 2048 {
        return Err(refused());
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(encoded.len()));
    B64.decode_vec(encoded, &mut decoded)
        .map_err(|_| refused())?;
    Ok(decoded)
}

/// Public startup refusal for a key that cannot prove its enrolled identity.
const IDENTITY_MISMATCH: &str =
    "This host's saved private key does not match its enrollment certificate.";

/// Public refusal for identity or key files that others can read. No path: it is public text.
const SHARED_FILE: &str = "A saved identity or key file is readable by other users, so the infraternal agent refuses to use it. Make the files private (`chmod 600`) and their directory `chmod 700`, then try again.";

/// Advice for an invocation that mixed managed and standalone paths.
#[cfg(target_os = "linux")]
const MANAGED_PATHS: &str = "The managed infraternal agent needs its installed identity and session directories together. Start it with its installed service.";

/// Why `agent join` refused its directories before it contacted the server.
#[cfg(target_os = "linux")]
const JOIN_PATHS: &str = "This --data or --state directory is reserved for the infraternal agent that SSH setup installs, so this host wasn't joined.";

/// The next step after [`JOIN_PATHS`]; the default directories are never reserved.
#[cfg(target_os = "linux")]
const JOIN_PATHS_RECOVERY: &str =
    "Choose another directory, or leave out --data and --state, then run agent join again.";

/// Why a Linux account with no local entry is refused (owner decision, 2026-11-29, #625).
#[cfg(target_os = "linux")]
const NO_LOCAL_ACCOUNT: &str = "This account isn't in the local user database (/etc/passwd), so the infraternal agent can't run as it.";

/// The next step after [`NO_LOCAL_ACCOUNT`].
#[cfg(target_os = "linux")]
const NO_LOCAL_ACCOUNT_RECOVERY: &str =
    "Use an account that's listed in /etc/passwd, then run the command again.";

/// Advice when an explicitly chosen standalone runtime fails its local privacy checks.
#[cfg(target_os = "linux")]
const UNSAFE_RUNTIME: &str = "Use an absolute --state path without symlinks or dot components. Choose a location under directories owned by root or this account and writable only by their owners. The runtime and its sessions directory must belong to this account and have mode 0700.";

const PENDING_JOIN_KEY: &str = "join-key.pk8";

/// Why a join step failed, in the classes a caller acts on.
///
/// The class travels inside the `io::Error` as its source, so the command can pick the exit
/// code (D303) from the type. Matching on message text would silently stop working the day a
/// message is reworded. `Display` is the public sentence: it names no path, address or secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    /// The invitation or the answer was not accepted; the reason is deliberately not detailed.
    Refused,
    /// A join refusal carrying a stable, content-free reason code from the server or local checks (#669).
    JoinRefused(JoinRefusalReason),
    /// The server's name could not be resolved.
    Dns(&'static str),
    /// The server could not be reached.
    Connect,
    /// The server's certificate did not verify.
    Tls,
    /// The app listener or its proxy did not complete the expected upgrade.
    Upgrade,
    /// The server answered, but its device connections are not set up yet.
    ServerNotReady,
    /// The upgraded route did not answer the infraternal agent link (leg-B TLS inside the WebSocket).
    AgentLink,
    /// The saved private key differs from the key certified at enrollment.
    IdentityMismatch,
    /// A saved identity or key file (or its directory) can be read by the group or by everyone.
    ///
    /// Named on its own because the fix is one `chmod`, and "operation failed" sent a person
    /// who copied the files to another machine (mode 0644) hunting through network settings (#554).
    SharedFile,
    /// The command mixed a managed SSH installation path with a different runtime layout.
    #[cfg(target_os = "linux")]
    ManagedPaths,
    /// `agent join` named a directory reserved for the SSH-managed installation,
    /// so it stopped before enrolling the machine.
    #[cfg(target_os = "linux")]
    JoinPaths,
    /// The account running the command has no entry in the local user database.
    #[cfg(target_os = "linux")]
    NoLocalAccount,
    /// The explicit standalone runtime path failed its local privacy checks.
    #[cfg(target_os = "linux")]
    UnsafeRuntime,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Refused => "remote infraternal agent operation refused",
            Self::JoinRefused(reason) => reason.plain_message(),
            Self::Dns(sentence) => sentence,
            Self::Connect => "The infraternal agent on this host cannot reach the server over HTTPS. Allow outbound TCP 443 to the server's public origin, then try again.",
            Self::Tls => "The infraternal agent on this host could not verify the server's HTTPS certificate. Check the public certificate chain and server name, then try again.",
            Self::Upgrade => "The infraternal agent on this host reached the server over HTTPS, but the server or proxy did not accept the HTTP/1.1 WebSocket upgrade at /remote/agent. Check that the TLS proxy forwards WebSocket upgrades on this path, then try again.",
            Self::IdentityMismatch => IDENTITY_MISMATCH,
            Self::SharedFile => SHARED_FILE,
            #[cfg(target_os = "linux")]
            Self::ManagedPaths => MANAGED_PATHS,
            #[cfg(target_os = "linux")]
            Self::JoinPaths => JOIN_PATHS,
            #[cfg(target_os = "linux")]
            Self::NoLocalAccount => NO_LOCAL_ACCOUNT,
            #[cfg(target_os = "linux")]
            Self::UnsafeRuntime => UNSAFE_RUNTIME,
            Self::ServerNotReady => "The server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then try again.",
            Self::AgentLink => "The server opened the WebSocket at /remote/agent, but no infraternal agent link answered inside it. Deploy a server build that matches this infraternal agent and try again.",
        })
    }
}

impl std::error::Error for Failure {}

impl Failure {
    /// The class an error carries, if it was built by this module.
    pub(crate) fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }

    fn error(self, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, self)
    }
}

/// The plain, detail-free refusal: the reason is deliberately not reported.
fn refused() -> io::Error {
    Failure::Refused.error(io::ErrorKind::PermissionDenied)
}

/// A join refusal carrying a stable, content-free reason code (#669).
fn join_refused(reason: JoinRefusalReason) -> io::Error {
    Failure::JoinRefused(reason).error(io::ErrorKind::PermissionDenied)
}

/// The refusal for a file or directory that is not private to its owner.
fn shared_file() -> io::Error {
    Failure::SharedFile.error(io::ErrorKind::PermissionDenied)
}

/// Pick the refusal for a checked file: the group/world-readable case gets its own sentence,
/// but only when the file is otherwise ours, so a foreign file is still plainly refused.
fn unsafe_file(owned: bool, mode: u32) -> io::Error {
    if owned && mode & 0o077 != 0 {
        shared_file()
    } else {
        refused()
    }
}

/// Where `agent join` and `agent run` keep the identity when no `--data` is given.
///
/// On Linux it is `$XDG_DATA_HOME/infraternal/agent` (`~/.local/share/...`). On macOS it is
/// the folder `infraternal up` installs into, so a plain `infraternal agent run` on a joined Mac
/// finds the identity its launchd agent uses: `~/Library/Application Support/infraternal/agent`
/// for a person, `/var/lib/infraternal/agent` for root (the `up --system` install). Before
/// #802 a Mac used the Linux folder, which never holds an identity there. The person's folder
/// sits under the account's registered home, not `$HOME`: `up` installs there and `status`
/// looks there, so an unset or overridden `$HOME` cannot point `agent run` somewhere else.
pub(crate) fn default_data() -> io::Result<PathBuf> {
    #[cfg(all(target_os = "macos", feature = "plugin-mesh"))]
    {
        if nix::unistd::Uid::effective().is_root() {
            return Ok(PathBuf::from("/var/lib/infraternal/agent"));
        }
        let home = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
            .ok()
            .flatten()
            .map(|account| account.dir)
            .filter(|path| path.is_absolute())
            .ok_or_else(refused)?;
        Ok(infraternal_plugin_mesh::macos_user_mode::user_install_base(&home).join("agent"))
    }
    #[cfg(not(all(target_os = "macos", feature = "plugin-mesh")))]
    default_xdg_data()
}

/// The Linux default for [`default_data`]: `$XDG_DATA_HOME/infraternal/agent`.
#[cfg(not(all(target_os = "macos", feature = "plugin-mesh")))]
fn default_xdg_data() -> io::Result<PathBuf> {
    let root = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .ok_or_else(refused)?;
    Ok(root.join("infraternal/agent"))
}

/// Enroll this machine for `agent join`, storing the identity under `data`.
///
/// `state` is the command's `--state`. On Linux, directories that a later
/// `agent run` would refuse as the SSH installer's are refused here, before the
/// server is contacted, so no machine is enrolled that can't come online.
pub(crate) async fn join(
    url: &str,
    data: &Path,
    state: Option<&Path>,
    input: &[u8],
) -> io::Result<()> {
    join_with_key_inner(url, data, input, None, |host_id, uid| {
        #[cfg(target_os = "linux")]
        {
            let home = account_home(nix::unistd::Uid::from_raw(uid))?;
            check_join_paths(data, state, host_id, uid, &home)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (state, host_id, uid);
            Ok(())
        }
    })
    .await
}

/// Enroll the exact key whose public fingerprint was approved before system elevation.
pub(crate) async fn join_with_key(
    url: &str,
    data: &Path,
    invitation: &[u8],
    key_pkcs8: &[u8],
) -> io::Result<()> {
    join_with_key_inner(url, data, invitation, Some(key_pkcs8), |_, _| Ok(())).await
}

/// Join a server with a join key and store the resulting identity under `data`.
///
/// `admit` gets the invited host ID and this account's uid. It runs once the
/// invitation is accepted for this account, before anything is created on disk
/// or sent to the server, and its error ends the join.
async fn join_with_key_inner(
    url: &str,
    data: &Path,
    input: &[u8],
    key_pkcs8: Option<&[u8]>,
    admit: impl FnOnce(uuid::Uuid, u32) -> io::Result<()>,
) -> io::Result<()> {
    if input.len() > 8192 {
        return Err(join_refused(JoinRefusalReason::InvitationMismatch));
    }
    if key_pkcs8.is_some_and(|bytes| bytes.is_empty() || bytes.len() > 4096) {
        return Err(join_refused(JoinRefusalReason::HandoffInvalid));
    }
    let invitation: JoinInvitation = serde_json::from_slice(input)
        .map_err(|_| join_refused(JoinRefusalReason::InvitationMismatch))?;
    let (public_origin, server_name) = invitation_origin(&invitation)?;
    if !invitation.public_origin.is_empty() && join_origin(url)? != public_origin {
        return Err(join_refused(JoinRefusalReason::InvitationMismatch));
    }
    let uid = nix::unistd::Uid::effective().as_raw();
    // A `device` invitation is for a phone's own client, never for this command:
    // it carries no uid, so the uid checks below would not describe it.
    if invitation.mode == Mode::Device
        || uid != invitation.execution_uid
        || (invitation.mode == Mode::Rootless) == (uid == 0)
    {
        return Err(join_refused(JoinRefusalReason::InvitationMismatch));
    }
    admit(invitation.host_id, uid)?;
    // The host key is immutable (#78): SSH setup copies an enrolled identity
    // into its transaction before joining, and a published-setup Retry joins
    // the same host again (#87, #230). Re-enroll that host's own key only when
    // the invitation names the server that enrolled it (host id, uid, server
    // name, and a CA that is the stored one or issued the stored certificate).
    // These are public fields an invitation can copy, so this check alone does
    // not stop the CSR from reaching a server the invitation points at. The
    // real guard is the response check below: the issued certificate must be
    // for this key and chain to the invited root, and the stored identity is
    // replaced only after that.
    let previous = enrolled_key(data, &invitation, uid, &server_name)?;
    let supplied_key = key_pkcs8
        .map(|bytes| {
            PKey::private_key_from_pkcs8(bytes)
                .map_err(|_| join_refused(JoinRefusalReason::HandoffInvalid))
        })
        .transpose()?;
    let (key, snapshot) = match (previous, supplied_key) {
        (Some((key, snapshot)), Some(supplied)) if key.public_eq(&supplied) => {
            (key, Some(snapshot))
        }
        (Some(_), Some(_)) => {
            return Err(join_refused(JoinRefusalReason::ExistingIdentityMismatch));
        }
        (Some((key, snapshot)), None) => (key, Some(snapshot)),
        (None, Some(key)) => (key, None),
        (None, None) => (prepared_key(data)?, None),
    };
    let request = JoinRequest {
        host_id: invitation.host_id,
        mode: invitation.mode,
        token: invitation.token,
        csr_der: join_csr_der(&key)?,
    };
    let root = X509::from_der(
        &B64.decode(&invitation.ca_der)
            .map_err(|_| join_refused(JoinRefusalReason::InvitationMismatch))?,
    )
    .map_err(|_| join_refused(JoinRefusalReason::InvitationMismatch))?;
    let https = invitation
        .https_der
        .as_ref()
        .map(|der| {
            B64.decode(der)
                .map_err(|_| join_refused(JoinRefusalReason::InvitationMismatch))
                .and_then(|der| {
                    X509::from_der(&der)
                        .map_err(|_| join_refused(JoinRefusalReason::InvitationMismatch))
                })
        })
        .transpose()?;
    if invitation.https_system_roots && https.is_some() {
        return Err(join_refused(JoinRefusalReason::InvitationMismatch));
    }
    let https_root = if invitation.https_system_roots {
        None
    } else {
        Some(https.as_ref().unwrap_or(&root))
    };
    preflight(&public_origin, https_root, invitation.https_system_roots).await?;
    let response = tokio::time::timeout(Duration::from_secs(10), redeem(url, https_root, &request))
        .await
        .map_err(|_| join_refused(JoinRefusalReason::RequestTimeout))??;
    if response.execution_uid != uid {
        return Err(join_refused(JoinRefusalReason::UidMismatch));
    }
    let certificate = X509::from_der(
        &B64.decode(&response.certificate_der)
            .map_err(|_| join_refused(JoinRefusalReason::InvalidServerReply))?,
    )
    .map_err(|_| join_refused(JoinRefusalReason::InvalidServerReply))?;
    if !certificate
        .public_key()
        .map_err(|_| join_refused(JoinRefusalReason::CertificateKeyMismatch))?
        .public_eq(&key)
    {
        return Err(join_refused(JoinRefusalReason::CertificateKeyMismatch));
    }
    verify_client_certificate(&certificate, root).map_err(join_refused)?;
    let stored = StoredIdentity {
        host_id: invitation.host_id,
        execution_uid: uid,
        endpoint: invitation.endpoint,
        server_name,
        public_origin: Some(public_origin),
        https_der: invitation.https_der,
        https_system_roots: invitation.https_system_roots,
        ca_der: invitation.ca_der,
        certificate_der: response.certificate_der,
        key_der: encode_candidate_key(&Zeroizing::new(
            key.private_key_to_pkcs8().map_err(|_| refused())?,
        )),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let bytes = serialize_identity_document(&stored)?;
    match snapshot {
        Some(snapshot) => replace(data, &bytes, Some(&snapshot))?,
        None => publish(data, &bytes)?,
    }
    retire_pending_key(data)
}

/// Verify the public route before creating the private key the SSH setup session will bind.
pub(crate) async fn prepare_join_key(origin: &str, data: &Path) -> io::Result<[u8; 32]> {
    preflight(origin, None, true).await?;
    prepared_key_digest(data)
}

/// Verify that the server's public `/remote/agent` route is ready for device connections,
/// without touching local state or asking for privileges (#1078).
#[cfg(machine_up)]
pub(crate) async fn preflight_machine_join(origin: &str) -> io::Result<()> {
    preflight(origin, None, true).await
}

/// Verify the server route and generate the new approval key without touching local state.
#[cfg(machine_up)]
pub(crate) async fn prepare_machine_join_key(
    origin: &str,
) -> io::Result<(Zeroizing<Vec<u8>>, [u8; 32])> {
    preflight(origin, None, true).await?;
    let key = PKey::generate_ed25519().map_err(|_| local_state(io::ErrorKind::Other))?;
    let pkcs8 = Zeroizing::new(
        key.private_key_to_pkcs8()
            .map_err(|_| local_state(io::ErrorKind::Other))?,
    );
    let digest = key_digest_from_pkcs8(&pkcs8)?;
    Ok((pkcs8, digest))
}

fn join_csr_der(key: &PKey<openssl::pkey::Private>) -> io::Result<String> {
    let mut csr = X509Req::builder().map_err(|_| refused())?;
    csr.set_subject_name(&X509NameBuilder::new().map_err(|_| refused())?.build())
        .map_err(|_| refused())?;
    csr.set_pubkey(key).map_err(|_| refused())?;
    csr.sign(key, MessageDigest::null())
        .map_err(|_| refused())?;
    Ok(B64.encode(csr.build().to_der().map_err(|_| refused())?))
}

/// Builds the error for local host state that could not be accessed.
fn local_state(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "local host state could not be accessed")
}

fn prepared_key_digest(data: &Path) -> io::Result<[u8; 32]> {
    let key = prepared_key(data)?;
    let public = key.raw_public_key().map_err(|_| refused())?;
    Ok(openssl::sha::sha256(&public))
}

/// Derive the approved key's public digest from its private PKCS#8 handoff bytes.
pub(crate) fn key_digest_from_pkcs8(bytes: &[u8]) -> io::Result<[u8; 32]> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(refused());
    }
    let key = PKey::private_key_from_pkcs8(bytes).map_err(|_| refused())?;
    let public = key.raw_public_key().map_err(|_| refused())?;
    Ok(openssl::sha::sha256(&public))
}

/// Reuse a previously enrolled key or persist one private key for the later CSR.
fn prepared_key(data: &Path) -> io::Result<PKey<openssl::pkey::Private>> {
    prepare_directory(data)?;
    match std::fs::symlink_metadata(data.join("identity.json")) {
        Ok(_) => {
            let (stored, _) = load_snapshot(data)?;
            return PKey::private_key_from_pkcs8(&decode_candidate_key(&stored.key_der)?)
                .map_err(|_| refused());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(refused()),
    }
    if let Some(key) = read_pending_key(data)? {
        return Ok(key);
    }
    let key = PKey::generate_ed25519().map_err(|_| refused())?;
    if write_pending_key(data, &key)? {
        Ok(key)
    } else {
        read_pending_key(data)?.ok_or_else(refused)
    }
}

/// Read the join key saved before elevation, if one exists and is private to this account.
/// Returns `Ok(None)` when there is none; a shared or foreign file is refused.
fn read_pending_key(data: &Path) -> io::Result<Option<PKey<openssl::pkey::Private>>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let file = match std::fs::OpenOptions::new()
        .read(true)
        // Nonblocking, so a FIFO at the name is opened, refused as not a file, and never
        // waited on (#901).
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(data.join(PENDING_JOIN_KEY))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() == 0
        || metadata.len() > 4096
    {
        return Err(unsafe_file(
            metadata.is_file() && metadata.uid() == nix::unistd::Uid::effective().as_raw(),
            metadata.permissions().mode(),
        ));
    }
    let capacity = usize::try_from(metadata.len()).map_err(|_| refused())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(4097).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(refused());
    }
    PKey::private_key_from_pkcs8(&bytes)
        .map(Some)
        .map_err(|_| refused())
}

fn write_pending_key(data: &Path, key: &PKey<openssl::pkey::Private>) -> io::Result<bool> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let bytes = Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| refused())?);
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(data.join(PENDING_JOIN_KEY))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(false);
        }
        Err(_) => return Err(refused()),
    };
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::File::open(data)?.sync_all()?;
    Ok(true)
}

fn retire_pending_key(data: &Path) -> io::Result<()> {
    match std::fs::remove_file(data.join(PENDING_JOIN_KEY)) {
        Ok(()) => std::fs::File::open(data)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(refused()),
    }
}

fn https_origin(value: &str) -> io::Result<(url::Url, String)> {
    let parsed = url::Url::parse(value).map_err(|_| refused())?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(refused());
    }
    Ok((parsed.clone(), parsed.origin().ascii_serialization()))
}

/// Use the app origin for HTTPS and preserve the invitation's D168 identity name.
fn invitation_origin(invitation: &JoinInvitation) -> io::Result<(String, String)> {
    let legacy = invitation.public_origin.is_empty();
    let value = if legacy {
        format!("https://{}", invitation.server_name)
    } else {
        invitation.public_origin.clone()
    };
    let (origin, canonical) = https_origin(&value)?;
    let server_name = if legacy {
        origin.host_str().ok_or_else(refused)?.to_owned()
    } else if invitation.server_name.is_empty() {
        return Err(refused());
    } else {
        invitation.server_name.clone()
    };
    Ok((canonical, server_name))
}

/// Enrollment and the steady-state link must name the same public app origin.
fn join_origin(value: &str) -> io::Result<String> {
    let parsed = url::Url::parse(value).map_err(|_| refused())?;
    if parsed.scheme() != "https"
        || parsed.path() != "/remote/join"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(refused());
    }
    Ok(parsed.origin().ascii_serialization())
}

/// Verify `certificate` as a client certificate issued under `root` alone,
/// classifying clock-skew failures separately from chain mismatches (#669).
fn verify_client_certificate(certificate: &X509, root: X509) -> Result<(), JoinRefusalReason> {
    /// OpenSSL `X509_V_ERR_CERT_NOT_YET_VALID` (`x509_vfy.h`).
    const X509_V_ERR_CERT_NOT_YET_VALID: i32 = 9;
    /// OpenSSL `X509_V_ERR_CERT_HAS_EXPIRED` (`x509_vfy.h`).
    const X509_V_ERR_CERT_HAS_EXPIRED: i32 = 10;
    let mut trust =
        X509StoreBuilder::new().map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    trust
        .add_cert(root)
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    let mut parameters = openssl::x509::verify::X509VerifyParam::new()
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    parameters
        .set_purpose(openssl::x509::X509PurposeId::SSL_CLIENT)
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    trust
        .set_param(&parameters)
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    let chain =
        openssl::stack::Stack::new().map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    let verify_result = X509StoreContext::new()
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?
        .init(&trust.build(), certificate, &chain, |context| {
            if context.verify_cert()? {
                Ok(Ok(()))
            } else {
                Ok(Err(context.error()))
            }
        })
        .map_err(|_| JoinRefusalReason::CertificateChainInvalid)?;
    verify_result.map_err(|code| match code.as_raw() {
        X509_V_ERR_CERT_NOT_YET_VALID => JoinRefusalReason::CertificateNotYetValid,
        X509_V_ERR_CERT_HAS_EXPIRED => JoinRefusalReason::CertificateExpired,
        _ => JoinRefusalReason::CertificateChainInvalid,
    })
}

/// Verify `certificate` as a client certificate issued under `root` alone.
fn chains_to(certificate: &X509, root: X509) -> bool {
    verify_client_certificate(certificate, root).is_ok()
}

/// Return the key of an identity this invitation may re-enroll, and the file
/// it was read from.
///
/// The host id alone does not name a host: a cloned server database or any
/// other server can issue the same id (#230). Only the server that enrolled
/// the identity may re-enroll it: same host id, uid and server name, and the
/// invitation's CA is the stored one or issued the stored certificate. The
/// endpoint may change (a server moved to another address).
fn enrolled_key(
    data: &Path,
    invitation: &JoinInvitation,
    uid: u32,
    server_name: &str,
) -> io::Result<Option<(PKey<openssl::pkey::Private>, Snapshot)>> {
    prepare_directory(data)?;
    match std::fs::symlink_metadata(data.join("identity.json")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused()),
        Ok(_) => {}
    }
    let (stored, snapshot) = load_snapshot(data)?;
    if stored.host_id != invitation.host_id
        || stored.execution_uid != uid
        || stored.server_name != server_name
    {
        return Err(refused());
    }
    let der = |value: &str| B64.decode(value).map_err(|_| refused());
    let stored_ca = der(&stored.ca_der)?;
    let invited_ca = der(&invitation.ca_der)?;
    if stored_ca != invited_ca {
        let certificate = X509::from_der(&der(&stored.certificate_der)?).map_err(|_| refused())?;
        let root = X509::from_der(&invited_ca).map_err(|_| refused())?;
        if !chains_to(&certificate, root) {
            return Err(refused());
        }
    }
    let key = PKey::private_key_from_pkcs8(&decode_candidate_key(&stored.key_der)?)
        .map_err(|_| refused())?;
    Ok(Some((key, snapshot)))
}

/// How long a name lookup may take before it is reported as a resolution failure.
///
/// `getaddrinfo` runs on a blocking thread and cannot be cancelled; with an unreachable
/// resolver glibc retries per nameserver and per search domain, so a join could sit silent
/// for far longer than the 10 s connect budget. Bounding it keeps the failure prompt and named.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The sentence shown when the server's name cannot be resolved.
const DNS_FAILURE: &str = "The infraternal agent on this host cannot resolve the server's HTTPS origin. Check DNS for the public origin and allow outbound TCP 443.";

/// DNS is its own boundary: retain only known public resolver diagnostics.
async fn connect_enrollment(name: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    connect_enrollment_with(name, port, RESOLVE_TIMEOUT, |name, port| async move {
        infraternal_plugin_api::name_lookup::lookup(&name, port).await
    })
    .await
}

/// [`connect_enrollment`] with the resolver and its time budget injected, so tests resolve
/// without touching the host's DNS configuration.
///
/// A resolver error and a resolver that does not answer within `resolve_budget` are both
/// the DNS failure; only a successful lookup moves on to the TCP connect.
async fn connect_enrollment_with<R, F>(
    name: &str,
    port: u16,
    resolve_budget: Duration,
    resolve: R,
) -> io::Result<tokio::net::TcpStream>
where
    R: FnOnce(String, u16) -> F,
    F: std::future::Future<Output = io::Result<Vec<std::net::SocketAddr>>>,
{
    let addresses = tokio::time::timeout(resolve_budget, resolve(name.to_owned(), port))
        .await
        .map_err(|_| Failure::Dns(DNS_FAILURE).error(io::ErrorKind::TimedOut))?
        .map_err(|error| Failure::Dns(DNS_FAILURE).error(error.kind()))?;
    tokio::time::timeout(
        Duration::from_secs(10),
        infraternal_plugin_api::name_lookup::connect(name, port, &addresses),
    )
    .await
    .map_err(|_| Failure::Connect.error(io::ErrorKind::TimedOut))?
    .map(|(stream, _)| stream)
    .map_err(|failure| Failure::Connect.error(failure.error.kind()))
}

/// Verify that the target can reach the enrolled public app listener before installation.
async fn preflight(origin: &str, root: Option<&X509>, system_roots: bool) -> io::Result<()> {
    use infraternal_agent::remote_websocket::PreflightFailure as WebSocketFailure;
    infraternal_agent::remote_websocket::preflight(origin, root, system_roots)
        .await
        .map_err(|failure| match failure {
            WebSocketFailure::InvalidOrigin => refused(),
            WebSocketFailure::Dns => {
                Failure::Dns(DNS_FAILURE).error(io::ErrorKind::AddrNotAvailable)
            }
            WebSocketFailure::Connect => Failure::Connect.error(io::ErrorKind::NotConnected),
            WebSocketFailure::Tls => Failure::Tls.error(io::ErrorKind::PermissionDenied),
            WebSocketFailure::Upgrade => Failure::Upgrade.error(io::ErrorKind::InvalidData),
            WebSocketFailure::ServerNotReady => {
                Failure::ServerNotReady.error(io::ErrorKind::NotConnected)
            }
            WebSocketFailure::Link => Failure::AgentLink.error(io::ErrorKind::InvalidData),
        })
}

/// A failure at the shared outbound HTTPS boundary, before application JSON is decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ClientFailure {
    Dns(&'static str, io::ErrorKind),
    Connect(io::ErrorKind),
    SocketOption(io::ErrorKind),
    TlsConfiguration,
    TlsHandshake,
    HttpHandshake,
    Request,
    ResponseBody,
}

/// Status and the bounded, zeroizable body returned by the shared JSON client.
pub(crate) struct ClientResponse {
    pub(crate) status: StatusCode,
    pub(crate) retry_after: Option<Duration>,
    /// Stable, content-free refusal reason from [`JOIN_REASON_HEADER`], when present (#669).
    pub(crate) join_reason: Option<JoinRefusalReason>,
    /// A current approval proved this caller owns the earlier local install.
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    pub(crate) retirement_authorized: bool,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

/// Keeps request bytes zeroizable after Hyper has consumed its reference to the payload.
struct SecretBytes(bytes::Bytes);

impl SecretBytes {
    fn clone_for_request(&self) -> bytes::Bytes {
        self.0.clone()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        let bytes = std::mem::replace(&mut self.0, bytes::Bytes::new());
        if let Ok(mut bytes) = bytes.try_into_mut() {
            bytes.as_mut().zeroize();
        }
    }
}

/// Sends a bounded JSON POST over the same TLS and HTTP path as remote enrollment.
///
/// Callers own timeout policy and JSON interpretation. `root` is only for the join
/// invitation's pinned trust root; ordinary sign-in uses the platform CA store.
pub(crate) async fn post_json(
    url: &url::Url,
    path: &str,
    body: bytes::Bytes,
    root: Option<&X509>,
    max_response_bytes: usize,
    request_started: &mut bool,
    preference: Option<&str>,
) -> Result<ClientResponse, ClientFailure> {
    send_json(
        "POST",
        url,
        path,
        body,
        root,
        max_response_bytes,
        request_started,
        preference,
    )
    .await
}

/// Reads a server's public health answer over the same TLS and HTTP path, with the
/// platform CA store. `infraternal up` and the Mac app check an address this way before
/// they ask for administrator approval, so a mistyped server costs nothing (#580, #802).
#[cfg(machine_up)]
pub(crate) async fn get_health(
    url: &url::Url,
    max_response_bytes: usize,
) -> Result<ClientResponse, ClientFailure> {
    send_json(
        "GET",
        url,
        "/healthz",
        bytes::Bytes::new(),
        None,
        max_response_bytes,
        &mut false,
        None,
    )
    .await
}

/// The one bounded request behind [`post_json`] and `get_health`.
async fn send_json(
    method: &'static str,
    url: &url::Url,
    path: &str,
    body: bytes::Bytes,
    root: Option<&X509>,
    max_response_bytes: usize,
    request_started: &mut bool,
    preference: Option<&str>,
) -> Result<ClientResponse, ClientFailure> {
    use http_body_util::BodyExt;

    let name = url.host_str().ok_or(ClientFailure::HttpHandshake)?;
    let port = url
        .port_or_known_default()
        .ok_or(ClientFailure::HttpHandshake)?;
    let tls = outbound_tls_connector(root)?;
    let socket =
        connect_enrollment(name, port)
            .await
            .map_err(|error| match Failure::of(&error) {
                Some(Failure::Dns(message)) => ClientFailure::Dns(message, error.kind()),
                _ => ClientFailure::Connect(error.kind()),
            })?;
    socket
        .set_nodelay(true)
        .map_err(|error| ClientFailure::SocketOption(error.kind()))?;
    let stream = connect_public_https(&tls, name, socket)
        .await
        .map_err(|_| ClientFailure::TlsHandshake)?;

    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|_| ClientFailure::HttpHandshake)?;
    let connection = AbortConnection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request_body = SecretBytes(body);
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(
            header::HOST,
            url[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
        )
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(preference) = preference {
        request = request.header("prefer", preference);
    }
    let request = request
        .body(http_body_util::Full::new(request_body.clone_for_request()))
        .map_err(|_| ClientFailure::HttpHandshake)?;
    // Hyper may poll the request body as soon as this send future is polled.
    *request_started = true;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| ClientFailure::Request);
    drop(request_body);
    let response = response?;
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let join_reason = response
        .headers()
        .get(JOIN_REASON_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(JoinRefusalReason::parse);
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    let retirement_authorized = response
        .headers()
        .get("infraternal-retired-install")
        .is_some_and(|value| value == "yes");
    let body = if status == StatusCode::OK {
        let bytes = http_body_util::Limited::new(response.into_body(), max_response_bytes)
            .collect()
            .await
            .map_err(|_| ClientFailure::ResponseBody)?
            .to_bytes();
        let body = Zeroizing::new(bytes.to_vec());
        if let Ok(mut bytes) = bytes.try_into_mut() {
            bytes.as_mut().zeroize();
        }
        body
    } else {
        // Error bodies are not part of these protocols; status and headers decide the outcome.
        drop(response.into_body());
        Zeroizing::new(Vec::new())
    };
    drop(connection);
    Ok(ClientResponse {
        status,
        retry_after,
        join_reason,
        #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
        retirement_authorized,
        body,
    })
}

/// Build verified HTTPS with the invitation pin or the fixed public CA bundle.
pub(crate) fn outbound_tls_connector(
    root: Option<&X509>,
) -> Result<public_https::Connector, ClientFailure> {
    let error = |_| ClientFailure::TlsConfiguration;
    if let Some(root) = root {
        return public_https::pinned(root.to_der().map_err(error)?.into(), false)
            .map_err(|_| ClientFailure::TlsConfiguration);
    }
    // A `test-trust-anchor` build adds its named test CA inside the shared public store (#795).
    public_https::public([], false).map_err(|_| ClientFailure::TlsConfiguration)
}

/// Open verified public TLS and tell a CLI operator once if a server falls back.
pub(crate) async fn connect_public_https(
    connector: &public_https::Connector,
    host: &str,
    socket: tokio::net::TcpStream,
) -> io::Result<public_https::Stream> {
    static NOTICE: std::sync::Once = std::sync::Once::new();
    let stream = public_https::connect(connector, host, socket).await?;
    if let Some(note) = public_https::notice(stream.get_ref().1) {
        NOTICE.call_once(|| eprintln!("{note}"));
    }
    Ok(stream)
}

/// Recognize authored Linux and macOS Mesh restore messages without exposing raw local errors.
pub(crate) fn mesh_restore_failure(error: &io::Error) -> Option<(&'static str, &'static str)> {
    #[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "plugin-mesh"))]
    {
        let refusal = error
            .get_ref()?
            .downcast_ref::<infraternal_plugin_mesh::node::MachineBindingError>()?;
        Some((refusal.summary(), refusal.recovery()))
    }
    #[cfg(not(all(any(target_os = "linux", target_os = "macos"), feature = "plugin-mesh")))]
    {
        let _ = error;
        None
    }
}

/// CLI output can carry only these authored public sentences, never arbitrary errors.
pub(crate) fn public_error(error: &io::Error) -> &'static str {
    if let Some((summary, _)) = mesh_restore_failure(error) {
        return summary;
    }
    match Failure::of(error) {
        Some(Failure::Dns(sentence)) => sentence,
        Some(Failure::Connect) => {
            "The infraternal agent on this host cannot reach the server over HTTPS. Allow outbound TCP 443 to the server's public origin, then try again."
        }
        Some(Failure::Tls) => {
            "The infraternal agent on this host could not verify the server's HTTPS certificate. Check the public certificate chain and server name, then try again."
        }
        Some(Failure::Upgrade) => {
            "The infraternal agent on this host reached the server over HTTPS, but the server or proxy did not accept the HTTP/1.1 WebSocket upgrade at /remote/agent. Check that the TLS proxy forwards WebSocket upgrades on this path, then try again."
        }
        Some(Failure::ServerNotReady) => {
            "The server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then try again."
        }
        Some(Failure::AgentLink) => {
            "The server opened the WebSocket at /remote/agent, but no infraternal agent link answered inside it. Deploy a server build that matches this infraternal agent and try again."
        }
        Some(Failure::IdentityMismatch) => IDENTITY_MISMATCH,
        Some(Failure::SharedFile) => SHARED_FILE,
        #[cfg(target_os = "linux")]
        Some(Failure::ManagedPaths) => MANAGED_PATHS,
        #[cfg(target_os = "linux")]
        Some(Failure::JoinPaths) => JOIN_PATHS,
        #[cfg(target_os = "linux")]
        Some(Failure::NoLocalAccount) => NO_LOCAL_ACCOUNT,
        #[cfg(target_os = "linux")]
        Some(Failure::UnsafeRuntime) => UNSAFE_RUNTIME,
        Some(Failure::JoinRefused(reason)) => reason.plain_message(),
        Some(Failure::Refused) | None => "Remote infraternal agent operation failed",
    }
}

/// Supply a generic retry hint only when the refusal has no runtime instructions of its own.
pub(crate) fn public_recovery(error: &io::Error) -> &'static str {
    if let Some(Failure::JoinRefused(reason)) = Failure::of(error) {
        return reason.recovery_hint();
    }
    #[cfg(target_os = "linux")]
    match Failure::of(error) {
        Some(Failure::JoinPaths) => return JOIN_PATHS_RECOVERY,
        Some(Failure::NoLocalAccount) => return NO_LOCAL_ACCOUNT_RECOVERY,
        _ => {}
    }
    #[cfg(target_os = "linux")]
    if matches!(
        Failure::of(error),
        Some(Failure::ManagedPaths | Failure::UnsafeRuntime)
    ) {
        return "";
    }
    mesh_restore_failure(error).map_or(
        "Check the server address and that this host is still enrolled, then run the command again.",
        |(_, recovery)| recovery,
    )
}

/// Redeem a machine invitation over HTTPS using its pinned trust when provided.
async fn redeem(url: &str, root: Option<&X509>, request: &JoinRequest) -> io::Result<JoinResponse> {
    let url = url::Url::parse(url).map_err(|_| refused())?;
    if url.scheme() != "https"
        || url.path() != "/remote/join"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(refused());
    }
    let body = serde_json::to_vec(request).map_err(|_| refused())?;
    let mut request_started = false;
    let response = post_json(
        &url,
        url.path(),
        bytes::Bytes::from(body),
        root,
        8192,
        &mut request_started,
        None,
    )
    .await
    .map_err(client_failure_to_io)?;
    if response.status != StatusCode::OK {
        return Err(classify_join_http_error(
            response.status,
            response.join_reason,
        ));
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| join_refused(JoinRefusalReason::InvalidServerReply))
}

/// Map a non-200 `POST /remote/join` response to a refusal error (#669, J1449 P2-5).
///
/// When `infraternal-join-reason` is absent (for example a reverse-proxy 400 or 503,
/// or an older server), headerless 400/503 responses fall back to a generic refusal
/// rather than guessing a specific server-side reason.
fn classify_join_http_error(
    status: StatusCode,
    join_reason: Option<JoinRefusalReason>,
) -> io::Error {
    if let Some(reason) = join_reason {
        return join_refused(reason);
    }
    match status {
        StatusCode::TOO_MANY_REQUESTS => join_refused(JoinRefusalReason::RateLimited),
        StatusCode::REQUEST_TIMEOUT => join_refused(JoinRefusalReason::RequestTimeout),
        _ => refused(),
    }
}

/// Map an outbound HTTPS client failure to the corresponding public `io::Error` class.
fn client_failure_to_io(failure: ClientFailure) -> io::Error {
    match failure {
        ClientFailure::Dns(message, kind) => Failure::Dns(message).error(kind),
        ClientFailure::Connect(kind) => Failure::Connect.error(kind),
        ClientFailure::SocketOption(kind) => io::Error::from(kind),
        ClientFailure::TlsHandshake => Failure::Tls.error(io::ErrorKind::PermissionDenied),
        ClientFailure::TlsConfiguration
        | ClientFailure::HttpHandshake
        | ClientFailure::Request
        | ClientFailure::ResponseBody => join_refused(JoinRefusalReason::HttpExchangeFailed),
    }
}

struct AbortConnection(tokio::task::JoinHandle<()>);
impl Drop for AbortConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn prepare(data: &Path) -> io::Result<()> {
    prepare_directory(data)?;
    match std::fs::symlink_metadata(data.join("identity.json")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(refused()),
    }
}

/// Create the data directory as `0700` and refuse one that is shared, foreign or a symlink.
fn prepare_directory(data: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data)?;
    let metadata = std::fs::symlink_metadata(data)?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(unsafe_file(
            metadata.is_dir() && metadata.uid() == nix::unistd::Uid::effective().as_raw(),
            metadata.permissions().mode(),
        ));
    }
    Ok(())
}

fn publish(data: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    prepare(data)?;
    let pending = data.join(format!("identity-{}.pending", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        // Do not replace an existing installation. hard_link publishes the exact
        // fsynced inode with atomic no-replace semantics on the same filesystem.
        std::fs::hard_link(&pending, data.join("identity.json"))?;
        std::fs::File::open(data)?.sync_all()
    })();
    let _ = std::fs::remove_file(pending);
    result
}

/// Read the private identity, refusing links, shared files and oversized input.
/// The identity file a join or renewal read: its inode and exact bytes.
/// A replace aborts unless identity.json is still this file, so a concurrent
/// enrollment or renewal is never overwritten with a stale identity.
struct Snapshot {
    device: u64,
    inode: u64,
    /// The identity document can include the pending candidate's base64 private key.
    bytes: Zeroizing<Vec<u8>>,
}

/// The host this account's enrolled infraternal agent is, and its server's public origin, read
/// from the identity in `data` through the same checked, no-follow read as the link (#795).
///
/// # Errors
/// The identity is missing, unsafe or unreadable.
#[cfg(all(feature = "release", feature = "ssh"))]
pub(crate) fn enrolled_host(data: &Path) -> io::Result<(uuid::Uuid, Option<String>)> {
    let (stored, _) = load_snapshot(data)?;
    Ok((stored.host_id, stored.public_origin))
}

/// Read the stored identity and its snapshot through checked, no-follow files.
fn load_snapshot(data: &Path) -> io::Result<(StoredIdentity, Snapshot)> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        // Nonblocking, so a FIFO at the name is opened, refused as not a file, and never
        // waited on (#901).
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(data.join("identity.json"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > 8192
    {
        return Err(unsafe_file(
            metadata.is_file() && metadata.uid() == nix::unistd::Uid::effective().as_raw(),
            metadata.permissions().mode(),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(8192));
    file.take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err(refused());
    }
    let stored = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    let snapshot = Snapshot {
        device: metadata.dev(),
        inode: metadata.ino(),
        bytes,
    };
    Ok((stored, snapshot))
}

/// Read the host ID from this account's private enrollment (Linux, and a Mac's system mode
/// for its join link, #876).
#[cfg(all(machine_up, any(target_os = "linux", target_os = "macos")))]
pub(crate) fn local_enrolled_host(data: &Path, uid: u32) -> io::Result<uuid::Uuid> {
    let (identity, _) = load_snapshot(data)?;
    if identity.execution_uid != uid {
        return Err(refused());
    }
    Ok(identity.host_id)
}

/// The canonical server origin the device's infraternal agent is enrolled to, read from the
/// private identity in `data` through the same checked, no-follow read as
/// [`local_enrolled_host`]; `None` only when no identity is stored there (#901).
///
/// The origin is in the join link's canonical form (`join_link::canonical_origin`: no default
/// port, no trailing DNS dot), the one form `up` and `server init` both compare in (#901).
/// A legacy identity without a public origin is read as `https://<server name>`,
/// the way the service's own migration reads it. `up` and `server init` both decide "this device
/// already joined this server" from this one reader, never from the install alone.
///
/// # Errors
/// The identity is unsafe, unreadable, or names no valid HTTPS origin.
#[cfg(all(machine_up, target_os = "linux"))]
pub(crate) fn local_enrolled_origin(data: &Path) -> io::Result<Option<String>> {
    let identity = match load_snapshot(data) {
        Ok((identity, _)) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let value = identity
        .public_origin
        .unwrap_or_else(|| format!("https://{}", identity.server_name));
    infraternal_roster::join_link::canonical_origin(&value)
        .map(Some)
        .map_err(|_| refused())
}

/// Check whether the Mac's private enrollment names this host, user and HTTPS origin.
#[cfg(all(machine_up, target_os = "macos"))]
pub(crate) fn local_enrollment_matches(
    data: &Path,
    uid: u32,
    host: uuid::Uuid,
    origin: &str,
) -> io::Result<bool> {
    let (identity, _) = load_snapshot(data)?;
    Ok(identity.execution_uid == uid
        && identity.host_id == host
        && identity.public_origin.as_deref().map(canonical_or_same) == Some(origin.to_owned()))
}

/// A stored origin in the join link's canonical form, so one written before `up` canonicalized
/// (`https://example.org.`) still names the same server; a value that does not parse is kept
/// as it is and so never matches a canonical one (#901).
#[cfg(all(machine_up, target_os = "macos"))]
fn canonical_or_same(stored: &str) -> String {
    infraternal_roster::join_link::canonical_origin(stored).unwrap_or_else(|_| stored.to_owned())
}

/// The server origin this machine's infraternal agent is enrolled to, read from the private
/// identity in `data`; `None` when no identity is stored there.
///
/// `up` compares it with the server typed on the command line, so a second `up` to another
/// server is refused by name instead of silently refreshing the old enrollment (#802).
#[cfg(all(machine_up, target_os = "macos"))]
pub(crate) fn local_enrollment_origin(data: &Path) -> io::Result<Option<String>> {
    match load_snapshot(data) {
        Ok((identity, _)) => Ok(identity.public_origin.as_deref().map(canonical_or_same)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read and migrate the private fixture identity.
#[cfg(test)]
fn migrate_identity(data: &Path) -> io::Result<StoredIdentity> {
    let (stored, snapshot) = load_snapshot(data)?;
    migrate_identity_snapshot(data, stored, &snapshot)
}

/// Move a loaded enrollment off its legacy 7443 address before the service retries.
fn migrate_identity_snapshot(
    data: &Path,
    mut stored: StoredIdentity,
    snapshot: &Snapshot,
) -> io::Result<StoredIdentity> {
    let mut changed = false;
    if stored.public_origin.is_none() {
        let legacy_origin = format!("https://{}", stored.server_name);
        let (_, canonical) = https_origin(&legacy_origin)?;
        stored.public_origin = Some(canonical);
        stored.https_der = None;
        stored.https_system_roots = true;
        // The legacy 7443 address is filtered in the networks that motivated
        // #291; an identity enrolled with a public origin keeps its endpoint.
        stored.endpoint = None;
        changed = true;
    }
    if changed {
        let bytes = serialize_identity_document(&stored)?;
        replace(data, &bytes, Some(snapshot))?;
    }
    Ok(stored)
}

/// The address to dial for the direct QUIC link, or `None` to use only HTTPS.
///
/// The server hands out its listener address, which is `0.0.0.0:<port>` (or
/// `[::]`) when it listens on every address; that means "the public origin's
/// host, this port". The name is looked up once per agent start. A failed
/// lookup only skips the direct dial: the HTTPS origin still links (#146).
async fn direct_endpoint(
    endpoint: Option<std::net::SocketAddr>,
    public_origin: &str,
) -> Option<std::net::SocketAddr> {
    let endpoint = endpoint?;
    if !endpoint.ip().is_unspecified() {
        return Some(endpoint);
    }
    let host = url::Url::parse(public_origin).ok()?.host_str()?.to_owned();
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    // The direct dial's name lookup is the server link's first step.
    infraternal_plugin_api::startup::mark(infraternal_plugin_api::startup::Step::ServerDial);
    infraternal_plugin_api::name_lookup::lookup_protected(&host, endpoint.port())
        .await
        .ok()?
        .into_iter()
        .next()
}

/// The mesh enrolment the infraternal agent binds its mesh folder to at every start, read from
/// the enrolled identity in `data` the same way the agent derives it (coordinator CA, host ID,
/// public half of the enrolled key). `up`'s install binds a join link's fresh mesh key to it
/// before the first start (#801 L1, `Node::bind_fresh_key`). Read-only: it never migrates
/// the stored identity.
///
/// # Errors
/// No identity is stored in `data`, or it does not decode.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
pub(crate) fn local_mesh_enrolment(
    data: &Path,
) -> io::Result<infraternal_plugin_mesh::node::Enrolment> {
    let (stored, _) = load_snapshot(data)?;
    let key_der = decode_candidate_key(&stored.key_der)?;
    let key = PKey::private_key_from_pkcs8(&key_der).map_err(|_| refused())?;
    // Re-encoded through OpenSSL, as the agent's `roots.first().to_der()` is.
    let coordinator = X509::from_der(&B64.decode(&stored.ca_der).map_err(|_| refused())?)
        .and_then(|ca| ca.to_der())
        .map_err(|_| refused())?;
    Ok(infraternal_plugin_mesh::node::Enrolment::new(
        &coordinator,
        &stored.host_id.simple().to_string(),
        &key.public_key_to_der().map_err(|_| refused())?,
    ))
}

/// The enrolled host leaf, its key and the deployment CA from `data`, for relay connections.
/// Read-only: it never migrates the stored identity.
#[cfg(all(feature = "plugin-mesh", any(target_os = "linux", target_os = "macos")))]
fn relay_host_leaf(
    data: &Path,
) -> io::Result<infraternal_plugin_mesh::node_actions::RelayHostLeaf> {
    let (stored, _) = load_snapshot(data)?;
    let key_der = decode_candidate_key(&stored.key_der)?;
    // The key file holds PKCS#8; re-encode through OpenSSL so a malformed one is refused here.
    let key = PKey::private_key_from_pkcs8(&key_der).map_err(|_| refused())?;
    let https_root = identity_https_root(&stored)?;
    let system_roots = stored.https_system_roots;
    let websocket = stored
        .public_origin
        .map(|origin| relay_websocket(origin, https_root, system_roots));
    Ok(infraternal_plugin_mesh::node_actions::RelayHostLeaf {
        certificate: B64.decode(&stored.certificate_der).map_err(|_| refused())?,
        key: Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| refused())?),
        roots: vec![B64.decode(&stored.ca_der).map_err(|_| refused())?],
        websocket,
    })
}

/// Open the configured public origin with the same TLS trust as the leg-B HTTPS dial.
#[cfg(all(feature = "plugin-mesh", any(target_os = "linux", target_os = "macos")))]
fn relay_websocket(
    origin: String,
    root: Option<X509>,
    system_roots: bool,
) -> infraternal_plugin_mesh::node_actions::RelayOpenCarrier {
    use infraternal_plugin_mesh::node_actions::RelayCarrier;
    std::sync::Arc::new(move || {
        let origin = origin.clone();
        let root = root.clone();
        Box::pin(async move {
            let stream = infraternal_agent::remote_websocket::open_carrier(
                &origin,
                infraternal_plugin_mesh::relay_list::STREAM_PATH,
                root.as_ref(),
                system_roots,
            )
            .await?;
            Ok(Box::new(stream) as Box<dyn RelayCarrier>)
        })
    })
}

/// Give an unenrolled node in the NAT matrix a disposable HTTPS origin and host leaf.
#[cfg(all(feature = "mesh-transport-proof", target_os = "linux"))]
pub(crate) fn enable_fixture_relay_websocket() {
    use infraternal_plugin_mesh::node_actions::{set_relay_credentials, test_relay_credentials};
    let (Ok(origin), Some(ca)) = (
        std::env::var("INFRATERNAL_TEST_RELAY_HTTPS_ORIGIN"),
        std::env::var_os("INFRATERNAL_TEST_RELAY_CA"),
    ) else {
        return;
    };
    if let Ok(pem) = std::fs::read(ca)
        && let Ok(root) = X509::from_pem(&pem)
        && let Some(source) =
            test_relay_credentials(Some(relay_websocket(origin, Some(root), false)))
    {
        set_relay_credentials(source);
    }
}

/// What the server knows after a local installation asked it to retire the host (#717).
#[cfg(machine_up)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalRetirement {
    /// The server no longer lists this host.
    Complete,
    /// The server recorded the removal and still lists the host as removal pending.
    Pending,
    /// No answer shows the server recorded anything.
    Unconfirmed,
}

/// How long uninstall waits for the running service to give the server its cleanup receipt.
/// A host that cannot reach the server's direct port needs one failed dial before HTTPS.
#[cfg(machine_up)]
const RETIREMENT_WAIT: Duration = Duration::from_secs(30);
/// The pause between two questions while the receipt is on its way.
#[cfg(machine_up)]
const RETIREMENT_POLL: Duration = Duration::from_secs(1);

/// Send bounded, host-signed retirement requests before stopping the local service, until
/// the server has completed the removal or waiting cannot help.
#[cfg(machine_up)]
pub(crate) fn retire_for_local_uninstall(data: &Path, host: &str) -> LocalRetirement {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_or(LocalRetirement::Unconfirmed, |runtime| {
            runtime.block_on(await_retirement(|| retirement_answer(data, host, false)))
        })
}

/// Ask until the answer is final. `204` is complete, `202` means the receipt is on its way,
/// `200` and a server-side timeout mean the removal is recorded and waits. A server from
/// before #717 answers only `204` or `408`, so it is never asked twice.
#[cfg(machine_up)]
async fn await_retirement<Answer>(mut ask: impl FnMut() -> Answer) -> LocalRetirement
where
    Answer: std::future::Future<Output = Option<StatusCode>>,
{
    let mut recorded = false;
    let answered = tokio::time::timeout(RETIREMENT_WAIT, async {
        loop {
            match ask().await {
                Some(StatusCode::NO_CONTENT) => return LocalRetirement::Complete,
                Some(StatusCode::ACCEPTED) => recorded = true,
                Some(StatusCode::OK | StatusCode::REQUEST_TIMEOUT) => {
                    return LocalRetirement::Pending;
                }
                _ if recorded => {}
                _ => return LocalRetirement::Unconfirmed,
            }
            tokio::time::sleep(RETIREMENT_POLL).await;
        }
    })
    .await;
    answered.unwrap_or(if recorded {
        LocalRetirement::Pending
    } else {
        LocalRetirement::Unconfirmed
    })
}

/// Ask the server to drop the record of a join whose service never started (#713).
///
/// The server completes such a removal at once. A server that does not know the unfinished
/// form refuses it; the ordinary request then at least revokes the access, and the record
/// waits for a person to forget it, so the answer is still false.
#[cfg(all(machine_up, target_os = "linux"))]
pub(crate) async fn retire_unfinished_install(data: &Path, host: &str) -> bool {
    if retirement_answer(data, host, true).await == Some(StatusCode::NO_CONTENT) {
        return true;
    }
    retirement_answer(data, host, false).await;
    false
}

/// One retirement request under its deadline; `None` when nothing came back.
#[cfg(machine_up)]
async fn retirement_answer(data: &Path, host: &str, unfinished: bool) -> Option<StatusCode> {
    tokio::time::timeout(
        Duration::from_secs(8),
        request_local_retirement(data, host, unfinished),
    )
    .await
    .ok()?
    .ok()
}

/// #717: uninstall keeps asking while the receipt is on its way and stops as soon as the
/// answer is final.
#[cfg(all(test, machine_up))]
#[tokio::test(start_paused = true)]
async fn uninstall_asks_until_the_server_has_completed_the_removal() {
    use LocalRetirement::{Complete, Pending, Unconfirmed};
    let accepted = Some(StatusCode::ACCEPTED);
    for (answers, outcome, asked) in [
        (
            vec![accepted, accepted, Some(StatusCode::NO_CONTENT)],
            Complete,
            3,
        ),
        (vec![Some(StatusCode::OK)], Pending, 1),
        (vec![Some(StatusCode::REQUEST_TIMEOUT)], Pending, 1),
        (
            vec![accepted, None, Some(StatusCode::NO_CONTENT)],
            Complete,
            3,
        ),
        (vec![None], Unconfirmed, 1),
        (vec![Some(StatusCode::FORBIDDEN)], Unconfirmed, 1),
    ] {
        let mut next = answers.iter().copied();
        let mut count = 0;
        let result = await_retirement(|| {
            count += 1;
            std::future::ready(next.next().flatten())
        })
        .await;
        assert_eq!((result, count), (outcome, asked), "{answers:?}");
    }
    let started = tokio::time::Instant::now();
    assert_eq!(
        await_retirement(|| std::future::ready(accepted)).await,
        Pending
    );
    assert!(started.elapsed() >= RETIREMENT_WAIT);
}

/// Authenticate the HTTPS origin and send proof only for the reviewed host.
#[cfg(machine_up)]
async fn request_local_retirement(
    data: &Path,
    host: &str,
    unfinished: bool,
) -> io::Result<StatusCode> {
    use infraternal_plugin_remote::local_retirement::{self, Request};
    let (stored, _) = load_snapshot(data)?;
    if stored.host_id.simple().to_string() != host
        || stored.execution_uid != nix::unistd::Uid::effective().as_raw()
    {
        return Err(refused());
    }
    let origin = stored.public_origin.as_deref().ok_or_else(refused)?;
    let url = url::Url::parse(origin).map_err(|_| refused())?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
        return Err(refused());
    }
    let root = identity_https_root(&stored)?;
    let certificate = B64.decode(&stored.certificate_der).map_err(|_| refused())?;
    let signed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .ok_or_else(refused)?;
    let mut request = Request {
        host_id: stored.host_id,
        fingerprint: openssl::sha::sha256(&certificate),
        signed_at,
        signature: Vec::new(),
        unfinished,
    };
    let key_der = decode_candidate_key(&stored.key_der)?;
    let key = PKey::private_key_from_pkcs8(&key_der).map_err(|_| refused())?;
    request.signature = openssl::sign::Signer::new_without_digest(&key)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&local_retirement::transcript(&request)))
        .map_err(|_| refused())?;
    let body = serde_json::to_vec(&request).map_err(io::Error::other)?;
    let response = post_json(
        &url,
        local_retirement::PATH,
        body.into(),
        root.as_ref(),
        256,
        &mut false,
        Some(local_retirement::ASKS_AGAIN),
    )
    .await
    .map_err(|_| refused())?;
    Ok(response.status)
}

/// Load the same public HTTPS trust the enrollment uses when dialing its server.
fn identity_https_root(stored: &StoredIdentity) -> io::Result<Option<X509>> {
    if stored.https_system_roots {
        return Ok(None);
    }
    let trusted = stored.https_der.as_ref().unwrap_or(&stored.ca_der);
    X509::from_der(&B64.decode(trusted).map_err(|_| refused())?)
        .map(Some)
        .map_err(|_| refused())
}

/// Run the remote client from the stored identity in `data`.
pub(crate) async fn run(data: &Path, state: Option<PathBuf>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let (data, state, installation, stored, snapshot) = {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};

        let resolved_data = std::fs::canonicalize(data)?;
        let pinned = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_PATH | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(&resolved_data)?;
        // Classify the same directory from which we read the private identity.
        // Someone who can redirect the original data path cannot substitute
        // a managed identity between reading it and choosing the runtime lock.
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd()));
        let (stored, snapshot) = load_snapshot(&fd_path)?;
        let uid = nix::unistd::Uid::effective();
        if stored.execution_uid != uid.as_raw() {
            return Err(refused());
        }
        let home = account_home(uid)?;
        let installation = bootstrap_installation(
            &resolved_data,
            state.as_deref(),
            stored.host_id,
            stored.execution_uid,
            &home,
            Some(&pinned.metadata()?),
        )?;
        let (data, state) = if let Some(context) = installation.as_ref() {
            (context.data.clone(), Some(context.sessions.clone()))
        } else {
            if has_bootstrap_marker(data, DATA_SLOT)?
                || has_bootstrap_marker(&std::fs::read_link(fd_path)?, DATA_SLOT)?
            {
                return Err(Failure::ManagedPaths.error(io::ErrorKind::InvalidInput));
            }
            (resolved_data, state)
        };
        (data, state, installation, stored, snapshot)
    };
    #[cfg(target_os = "linux")]
    let data = data.as_path();
    #[cfg(not(target_os = "linux"))]
    let (stored, snapshot) = load_snapshot(data)?;
    let stored = migrate_identity_snapshot(data, stored, &snapshot)?;
    // An enrollment without the server's direct address can only link over
    // HTTPS, so it never gets App Windows lanes. The Hello says so, and the
    // canvas asks the person to add the machine again (#146, D349). This
    // reads the stored enrollment, not the lookup below, which can fail for a
    // moment without meaning anything.
    if stored.endpoint.is_none() {
        infraternal_agent::host_os::enrolled_without_direct_endpoint();
    }
    let public_origin = stored.public_origin.clone().ok_or_else(refused)?;
    let https_root = identity_https_root(&stored)?;
    let certificate = X509::from_der(&B64.decode(&stored.certificate_der).map_err(|_| refused())?)
        .map_err(|_| refused())?;
    let key_der = decode_candidate_key(&stored.key_der)?;
    let key = PKey::private_key_from_pkcs8(&key_der).map_err(|_| refused())?;
    // A mismatched pair can never reconnect. Check it before starting the
    // supervisor, so the service reports the local problem immediately.
    if !certificate
        .public_key()
        .map_err(|_| refused())?
        .public_eq(&key)
    {
        return Err(Failure::IdentityMismatch.error(io::ErrorKind::PermissionDenied));
    }
    // Process-wide state is set only after every local refusal above, so a host that cannot
    // start leaves none behind, a refusal that needs no key reports its own reason (never a
    // clash with a home set earlier), and a test process can check several stored identities.
    // The node identity key lives in this data folder, bound to this host ID, so it survives
    // reboots and upgrades instead of changing with the runtime folder (#801 U5). Linux and macOS
    // hosts both set it: the host roster keeps its anchor and pin store there, and a Mac gates
    // its mesh peers on that roster too (#876, D531). Browser peers end only on Linux hosts. The
    // home is set once per process and still precedes the first link.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !infraternal_agent::node_identity::set_identity_home(
        infraternal_agent::node_identity::IdentityHome {
            data: data.to_owned(),
            installation: stored.host_id,
        },
    ) {
        return Err(refused());
    }
    // Host roles come only from the roster this host verified (#801 U5, D491).
    #[cfg(target_os = "linux")]
    infraternal_agent::host_roles::install_roster_roles();
    #[cfg(target_os = "linux")]
    if let (None, Some(state)) = (&installation, &state) {
        infraternal_plugin_remote::runtime_lock::prepare_explicit(state)
            .map_err(|error| Failure::UnsafeRuntime.error(error.kind()))?;
    }
    infraternal_plugin_api::name_lookup::set_bypass_hosts([
        public_origin.as_str(),
        stored.server_name.as_str(),
    ]);
    // The mesh node presents this host leaf to relays (D402 Q3), read fresh at each start of
    // its relay paths so a renewed leaf is picked up.
    #[cfg(all(feature = "plugin-mesh", any(target_os = "linux", target_os = "macos")))]
    {
        infraternal_plugin_mesh::node_actions::set_protected_dns_server_hosts([
            public_origin.as_str(),
            stored.server_name.as_str(),
        ]);
        let data = data.to_owned();
        infraternal_plugin_mesh::node_actions::set_relay_credentials(std::sync::Arc::new(
            move || relay_host_leaf(&data),
        ));
    }
    let identity = RemoteIdentity {
        host_id: stored.host_id,
        identity: Identity { certificate, key },
        roots: vec![
            X509::from_der(&B64.decode(&stored.ca_der).map_err(|_| refused())?)
                .map_err(|_| refused())?,
        ],
        endpoint: direct_endpoint(stored.endpoint, &public_origin).await,
        server_name: stored.server_name.clone(),
        public_origin: Some(public_origin),
        https_root,
        https_system_roots: stored.https_system_roots,
        execution_uid: stored.execution_uid,
        server_leaf: std::sync::Arc::new(ServerLeafFile::floor(data, stored.host_id)),
    };
    // The Mac node discards saved mesh state that another enrolment issued (#265, #325).
    #[cfg(all(target_os = "macos", feature = "plugin-mesh"))]
    let installation = Some(infraternal_plugin_mesh::node::Enrolment::new(
        &B64.decode(&stored.ca_der).map_err(|_| refused())?,
        &stored.host_id.simple().to_string(),
        &identity
            .identity
            .key
            .public_key_to_der()
            .map_err(|_| refused())?,
    ));
    #[cfg(not(any(target_os = "linux", all(target_os = "macos", feature = "plugin-mesh"))))]
    let installation = None;
    let publisher = std::sync::Arc::new(IdentityPublisher {
        data: data.to_owned(),
    });
    // Components' host state goes when the service ends, by return or SIGTERM
    // (#221). Boxed once per service lifetime: the loop's future is large.
    let result = infraternal_agent::shutdown::run_then_stop(Box::pin(
        remote_client::run_with_identity_rotation(
            &identity,
            state,
            publisher.clone(),
            publisher,
            installation.as_ref(),
        ),
    ))
    .await;
    if !result.as_ref().is_err_and(remote_client::is_retired) {
        return result;
    }
    eprintln!("This infraternal installation was retired by its server. Reconnects have stopped.");
    #[cfg(target_os = "linux")]
    if retire_service::disable(stored.execution_uid).await.is_err() {
        eprintln!("Could not finish disabling infraternal-agent.service.");
    }
    Ok(())
}

/// Use the account record for managed paths, independent of the service environment.
///
/// Both `agent join` and `agent run` come through here, so an account that has
/// no local entry is refused by that name in both. Only the local lookup counts;
/// other account directories aren't supported.
#[cfg(target_os = "linux")]
fn account_home(uid: nix::unistd::Uid) -> io::Result<PathBuf> {
    if uid.is_root() {
        // The root install uses /var/lib/infraternal regardless of its home.
        return Ok(PathBuf::from("/"));
    }
    let account = nix::unistd::User::from_uid(uid)?
        .ok_or_else(|| Failure::NoLocalAccount.error(io::ErrorKind::NotFound))?;
    Some(account.dir)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| Failure::ManagedPaths.error(io::ErrorKind::InvalidInput))
}

/// Resolve a directory alias, allowing only its final entry to be absent.
#[cfg(target_os = "linux")]
fn layout_path(path: &Path) -> io::Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let Some(leaf) = path.file_name() else {
                return Err(error);
            };
            let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
            match std::fs::canonicalize(parent.unwrap_or_else(|| Path::new("."))) {
                Ok(parent) => Ok(parent.join(leaf)),
                // A fresh installation may not have created its base yet.
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(path.to_owned()),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Compare installation slots by resolved pathname and, for existing entries, by inode.
#[cfg(target_os = "linux")]
fn same_layout_slot(
    left: &Path,
    pinned: Option<&std::fs::Metadata>,
    right: &Path,
) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    /// Return the filesystem identity of an existing slot.
    fn inode(path: &Path) -> io::Result<Option<(u64, u64)>> {
        match std::fs::metadata(path) {
            Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    if left == right {
        return Ok(true);
    }
    let left = match pinned {
        Some(metadata) => Some((metadata.dev(), metadata.ino())),
        None => inode(left)?,
    };
    Ok(left.is_some() && left == inode(right)?)
}

/// The installer's reserved name for the identity directory inside its base.
#[cfg(target_os = "linux")]
const DATA_SLOT: &str = "state";

/// The installer's reserved name for the runtime directory inside its base.
#[cfg(target_os = "linux")]
const RUNTIME_SLOT: &str = "sessions";

/// Report whether `path` is the installer's `slot` with evidence of SSH
/// bootstrap ownership beside it, which refuses standalone use.
///
/// Only a directory with the reserved name is judged by its neighbours. The
/// installer's base also holds things that aren't the installation's, such as a
/// manually joined node's data in `agent` on the same account (#235), and those
/// stay usable while an installation is live, half set up or left behind.
#[cfg(target_os = "linux")]
fn has_bootstrap_marker(path: &Path, slot: &str) -> io::Result<bool> {
    if path.file_name() != Some(std::ffi::OsStr::new(slot)) {
        return Ok(false);
    }
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    for name in [
        ".bootstrap-owner",
        ".bootstrap-lock",
        ".bootstrap-transaction",
    ] {
        match std::fs::symlink_metadata(parent.join(name)) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Classify the SSH installer's two reserved slots together, including aliases.
/// Pass the reserved paths to runtime acquisition so managed starts always
/// take the installer's setup guard and check its owner and rollback receipts.
///
/// Aliases are resolved only to compare. A managed start gets the installer's
/// own spelling of `home`, because the removal handler checks the paths against
/// it character for character; resolving a linked home would silently leave the
/// server unable to remove the machine. The one exception is a linked share
/// directory (`~/.local/share`), which is resolved so the setup guard still
/// sits in a real directory.
#[cfg(target_os = "linux")]
fn bootstrap_installation(
    data: &Path,
    state: Option<&Path>,
    host_id: uuid::Uuid,
    uid: u32,
    home: &Path,
    pinned_data: Option<&std::fs::Metadata>,
) -> io::Result<Option<infraternal_plugin_remote::uninstall::Context>> {
    let managed = infraternal_plugin_remote::uninstall::installation(
        &host_id.simple().to_string(),
        home,
        uid,
    );
    // Keep the setup guard beside the installed base. A final base symlink is
    // classified by its target below, then refused instead of moving the guard.
    let installed_base = managed.data.parent().ok_or_else(refused)?;
    let share = installed_base.parent().ok_or_else(refused)?;
    let base = layout_path(share)?.join(installed_base.file_name().ok_or_else(refused)?);
    let resolved_slots = [base.join("state"), base.join("sessions")];
    let expected_data = layout_path(&resolved_slots[0])?;
    let expected_state = layout_path(&resolved_slots[1])?;
    let resolved_data = layout_path(data)?;
    let managed_data = same_layout_slot(&resolved_data, pinned_data, &expected_data)?;
    let fallback = if state.is_none() {
        infraternal_agent::sessions::state_path(None).ok()
    } else {
        None
    };
    let runtime = state.or(fallback.as_deref());
    let resolved_state = runtime.map(layout_path).transpose().map_err(|error| {
        if state.is_some() {
            Failure::UnsafeRuntime.error(error.kind())
        } else {
            error
        }
    })?;
    let managed_state = match &resolved_state {
        Some(path) => same_layout_slot(path, None, &expected_state)?,
        None => false,
    };

    if managed_data && managed_state && state.is_some() {
        for path in std::iter::once(&base).chain(&resolved_slots) {
            match std::fs::symlink_metadata(path) {
                Ok(entry) if !entry.is_dir() => {
                    return Err(Failure::ManagedPaths.error(io::ErrorKind::InvalidInput));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let linked_share = std::fs::symlink_metadata(share).is_ok_and(|entry| entry.is_symlink());
        let [data, sessions] = resolved_slots;
        return Ok(Some(if linked_share {
            infraternal_plugin_remote::uninstall::Context {
                data,
                sessions,
                ..managed
            }
        } else {
            managed
        }));
    }
    if managed_data
        || managed_state
        || same_layout_slot(&resolved_data, pinned_data, &expected_state)?
        || has_bootstrap_marker(data, DATA_SLOT)?
        || has_bootstrap_marker(&resolved_data, DATA_SLOT)?
    {
        return Err(Failure::ManagedPaths.error(io::ErrorKind::InvalidInput));
    }
    if let Some(path) = &resolved_state
        && same_layout_slot(path, None, &expected_data)?
    {
        return Err(Failure::ManagedPaths.error(io::ErrorKind::InvalidInput));
    }
    for path in runtime.into_iter().chain(resolved_state.as_deref()) {
        if has_bootstrap_marker(path, RUNTIME_SLOT)? {
            return Err(Failure::ManagedPaths.error(io::ErrorKind::InvalidInput));
        }
    }
    Ok(None)
}

/// Apply [`bootstrap_installation`] to an `agent join` that hasn't enrolled yet.
///
/// A managed pair and any standalone layout pass, including the installer's own
/// enrollment into its staged directory. A refused layout is reported with the
/// join's own sentence, since there is no installed service to start yet.
#[cfg(target_os = "linux")]
fn check_join_paths(
    data: &Path,
    state: Option<&Path>,
    host_id: uuid::Uuid,
    uid: u32,
    home: &Path,
) -> io::Result<()> {
    bootstrap_installation(data, state, host_id, uid, home, None)
        .map(drop)
        .map_err(|error| match Failure::of(&error) {
            Some(Failure::ManagedPaths) => Failure::JoinPaths.error(error.kind()),
            _ => error,
        })
}

/// Stops the proven systemd service, if one owns this retired process.
#[cfg(target_os = "linux")]
#[path = "remote_retire_service.rs"]
mod retire_service;

/// Durable record of the newest server leaf this enrollment accepted (#559).
///
/// It lives in its own file, `server-leaf`, next to `identity.json` rather
/// than inside it: the identity document refuses unknown fields, so an older
/// infraternal agent after an A/B rollback could not read a document carrying
/// a new one. The file holds one line, `<host id> <notBefore seconds>`. The
/// host id ties the value to this enrollment: a file left behind by an earlier
/// enrollment (possibly with another server and CA) is ignored, never used to
/// refuse the new server.
///
/// A missing, unsafe or malformed file reads as "no floor yet". That is no
/// weaker than a deleted file, which anyone able to write here could arrange,
/// and it never turns local corruption into a host that cannot connect.
struct ServerLeafFile {
    /// The private enrollment data directory that holds `identity.json`.
    data: PathBuf,
    /// The enrolled host id the stored value belongs to.
    host: uuid::Uuid,
}

impl ServerLeafFile {
    /// Name of the floor file inside the data directory.
    const NAME: &'static str = "server-leaf";

    /// Build the enrollment's floor, starting from the stored value.
    fn floor(
        data: &Path,
        host: uuid::Uuid,
    ) -> infraternal_agent::server_leaf_floor::ServerLeafFloor {
        let file = Self {
            data: data.to_owned(),
            host,
        };
        let newest = file.load();
        infraternal_agent::server_leaf_floor::ServerLeafFloor::new(
            newest,
            std::sync::Arc::new(file),
        )
    }

    /// Read the stored floor; `None` when absent, unsafe, malformed or from another enrollment.
    fn load(&self) -> Option<i64> {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(self.data.join(Self::NAME))
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > 64
        {
            return None;
        }
        let mut text = String::with_capacity(64);
        file.take(64).read_to_string(&mut text).ok()?;
        let (host, seconds) = text.trim_end().split_once(' ')?;
        if host
            != self
                .host
                .simple()
                .encode_lower(&mut uuid::Uuid::encode_buffer())
        {
            return None;
        }
        seconds.parse().ok().filter(|seconds: &i64| *seconds >= 0)
    }
}

impl infraternal_agent::server_leaf_floor::ServerLeafStore for ServerLeafFile {
    /// Replace the file atomically: write a private pending file, fsync it,
    /// rename it over `server-leaf`, then fsync the directory.
    fn remember(&self, not_before: i64) -> io::Result<()> {
        use std::{
            io::Write,
            os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        };
        let directory = std::fs::symlink_metadata(&self.data)?;
        if !directory.is_dir()
            || directory.uid() != nix::unistd::Uid::effective().as_raw()
            || directory.permissions().mode() & 0o077 != 0
        {
            return Err(refused());
        }
        let pending = self
            .data
            .join(format!("server-leaf-{}.pending", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&pending)?;
            writeln!(file, "{} {not_before}", self.host.simple())?;
            file.sync_all()?;
            std::fs::rename(&pending, self.data.join(Self::NAME))?;
            std::fs::File::open(&self.data)?.sync_all()
        })();
        let _ = std::fs::remove_file(pending);
        result
    }
}

/// The existing installation is the publication boundary; no new key is generated.
struct IdentityPublisher {
    data: PathBuf,
}
impl infraternal_agent::remote_renewal::CertificatePublisher for IdentityPublisher {
    /// Save the server's new public origin (D478). The caller validated it as an https origin.
    fn publish_origin(&self, origin: &str) -> io::Result<()> {
        let (mut stored, snapshot) = load_snapshot(&self.data)?;
        if stored.public_origin.as_deref() == Some(origin) {
            return Ok(());
        }
        stored.public_origin = Some(origin.to_owned());
        let bytes = serialize_identity_document(&stored)?;
        replace(&self.data, &bytes, Some(&snapshot))
    }

    fn publish(&self, certificate: &X509) -> io::Result<()> {
        let (mut stored, snapshot) = load_snapshot(&self.data)?;
        let certificate_der = B64.encode(certificate.to_der().map_err(|_| refused())?);
        if let Some(pending) = &mut stored.identity_rotation {
            let candidate_der = decode_candidate_key(&pending.candidate_key_der)?;
            let candidate = PKey::private_key_from_pkcs8(&candidate_der).map_err(|_| refused())?;
            if certificate
                .public_key()
                .map_err(|_| refused())?
                .public_eq(&candidate)
            {
                pending.certificate_der = Some(certificate_der);
            } else {
                stored.certificate_der = certificate_der;
            }
        } else {
            stored.certificate_der = certificate_der;
        }
        let bytes = serialize_identity_document(&stored)?;
        replace(&self.data, &bytes, Some(&snapshot))
    }
}

impl infraternal_plugin_remote::identity_rotation::RotationPublisher for IdentityPublisher {
    fn load(&self) -> io::Result<infraternal_plugin_remote::identity_rotation::RotationStorage> {
        use infraternal_plugin_remote::identity_rotation::{PendingRotation, RotationStorage};
        let (stored, _) = load_snapshot(&self.data)?;
        let pending = stored
            .identity_rotation
            .map(|pending| -> io::Result<PendingRotation> {
                Ok(PendingRotation {
                    challenge: pending.challenge,
                    candidate_key_pkcs8: decode_candidate_key(&pending.candidate_key_der)?,
                    candidate_certificate_der: pending
                        .certificate_der
                        .map(|certificate| B64.decode(certificate).map_err(|_| refused()))
                        .transpose()?,
                })
            })
            .transpose()?;
        Ok(RotationStorage {
            pending,
            completed: stored.completed_identity_rotation,
        })
    }

    fn store_candidate(
        &self,
        challenge: &infraternal_plugin_remote::identity_rotation::Challenge,
        key_pkcs8: &[u8],
    ) -> io::Result<()> {
        if key_pkcs8.is_empty() || key_pkcs8.len() > 1024 {
            return Err(refused());
        }
        let key = PKey::private_key_from_pkcs8(key_pkcs8).map_err(|_| refused())?;
        if key.id() != openssl::pkey::Id::ED25519 {
            return Err(refused());
        }
        let (mut stored, snapshot) = load_snapshot(&self.data)?;
        let current = X509::from_der(&B64.decode(&stored.certificate_der).map_err(|_| refused())?)
            .map_err(|_| refused())?;
        if stored.identity_rotation.is_some()
            || current
                .digest(MessageDigest::sha256())
                .map_err(|_| refused())?
                .as_ref()
                != challenge.predecessor_fingerprint
        {
            return Err(refused());
        }
        stored.identity_rotation = Some(StoredRotation {
            challenge: challenge.clone(),
            candidate_key_der: encode_candidate_key(key_pkcs8),
            certificate_der: None,
        });
        let bytes = serialize_identity_document(&stored)?;
        replace(&self.data, &bytes, Some(&snapshot))
    }

    fn store_certificate(&self, operation_id: uuid::Uuid, der: &[u8]) -> io::Result<()> {
        if der.is_empty() || der.len() > 8192 {
            return Err(refused());
        }
        let (mut stored, snapshot) = load_snapshot(&self.data)?;
        let pending = stored.identity_rotation.as_mut().ok_or_else(refused)?;
        if pending.challenge.operation_id != operation_id {
            return Err(refused());
        }
        pending.certificate_der = Some(B64.encode(der));
        let bytes = serialize_identity_document(&stored)?;
        replace(&self.data, &bytes, Some(&snapshot))
    }

    fn promote(
        &self,
        completed: &infraternal_plugin_remote::identity_rotation::CompletedRotation,
    ) -> io::Result<()> {
        let (mut stored, snapshot) = load_snapshot(&self.data)?;
        let mut pending = stored.identity_rotation.take().ok_or_else(refused)?;
        if pending.challenge.operation_id != completed.operation_id
            || pending.challenge.sequence != completed.sequence
        {
            return Err(refused());
        }
        let certificate_der = pending.certificate_der.ok_or_else(refused)?;
        let certificate = X509::from_der(&B64.decode(&certificate_der).map_err(|_| refused())?)
            .map_err(|_| refused())?;
        if certificate
            .digest(MessageDigest::sha256())
            .map_err(|_| refused())?
            .as_ref()
            != completed.certificate_fingerprint
        {
            return Err(refused());
        }
        stored.key_der = Zeroizing::new(std::mem::take(&mut *pending.candidate_key_der));
        stored.certificate_der = certificate_der;
        stored.completed_identity_rotation = Some(completed.clone());
        let bytes = serialize_identity_document(&stored)?;
        replace(&self.data, &bytes, Some(&snapshot))
    }
}

/// Atomically replace an existing private identity; never create one or follow a link.
///
/// With `expected`, identity.json must still be that file (same inode and
/// bytes) just before the rename; otherwise nothing is replaced. The window
/// left between this check and the rename is a few syscalls.
fn replace(data: &Path, bytes: &[u8], expected: Option<&Snapshot>) -> io::Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let directory = std::fs::symlink_metadata(data)?;
    let current = std::fs::symlink_metadata(data.join("identity.json"))?;
    let uid = nix::unistd::Uid::effective().as_raw();
    if !directory.is_dir()
        || directory.uid() != uid
        || directory.permissions().mode() & 0o077 != 0
        || !current.is_file()
        || current.uid() != uid
        || current.permissions().mode() & 0o077 != 0
        || bytes.len() > 8192
    {
        return Err(refused());
    }
    let pending = data.join(format!("identity-{}.pending", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Some(expected) = expected {
            let (_, now) = load_snapshot(data)?;
            if now.device != expected.device
                || now.inode != expected.inode
                || now.bytes.as_slice() != expected.bytes.as_slice()
            {
                return Err(refused());
            }
        }
        std::fs::rename(&pending, data.join("identity.json"))?;
        std::fs::File::open(data)?.sync_all()
    })();
    let _ = std::fs::remove_file(pending);
    result
}

#[cfg(test)]
#[path = "remote_tests.rs"]
mod tests;

/// `--promotion-retire <host> <uid>`: retire the rootless installation of
/// account `uid` after a root upgrade (D376, #399). Only the root infraternal
/// agent starts this, as root. It becomes the account before anything else
/// (see `infraternal_agent::privilege_take_over::become_account`).
#[cfg(target_os = "linux")]
pub(crate) fn promotion_retire_if_requested() -> Option<std::process::ExitCode> {
    let arguments = std::env::args_os().collect::<Vec<_>>();
    if arguments
        .get(1)
        .is_none_or(|argument| argument != infraternal_agent::privilege_take_over::COMMAND)
    {
        return None;
    }
    let execute = || -> io::Result<()> {
        let [_, _, host, account] = arguments.as_slice() else {
            return Err(refused());
        };
        let account: u32 = account
            .to_str()
            .and_then(|account| account.parse().ok())
            .ok_or_else(refused)?;
        // Root starts this; it becomes the account before it reads anything
        // of the account's (#795: no setpriv at a fixed path on NixOS).
        let account = infraternal_agent::privilege_take_over::become_account(account)
            .map_err(|_| refused())?;
        let home = account.dir;
        let uid = account.uid.as_raw();
        let plan = infraternal_plugin_remote::uninstall::installation(
            host.to_str().ok_or_else(refused)?,
            &home,
            uid,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        infraternal_agent::block_on_io(
            &runtime,
            Box::pin(infraternal_plugin_remote::uninstall::retire_for_promotion(
                &plan, &home, uid,
            )),
        )
    };
    Some(if execute().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    })
}

/// `--promotion-abandon <host> <transaction>`: put the host back after an
/// abandoned root upgrade (D376, #399, J465 P1). Only the root agent starts
/// this, in its own transient unit (`infraternal_agent::privilege_take_over::abandon`).
///
/// Roll back only an open journal with this transaction id, then remove only
/// the committed installation whose durable marker still names that id.
/// Exit 75 means the request was stale and safely changed nothing; the caller
/// uses that result to leave a later root daemon running.
#[cfg(all(feature = "ssh", target_os = "linux"))]
pub(crate) fn promotion_abandon_if_requested() -> Option<std::process::ExitCode> {
    let arguments = std::env::args_os().collect::<Vec<_>>();
    if arguments
        .get(1)
        .is_none_or(|argument| argument != infraternal_agent::privilege_take_over::ABANDON_COMMAND)
    {
        return None;
    }
    let execute = || -> io::Result<bool> {
        let [_, _, host, transaction] = arguments.as_slice() else {
            return Err(refused());
        };
        if !nix::unistd::Uid::effective().is_root() {
            return Err(refused());
        }
        let host =
            uuid::Uuid::try_parse(host.to_str().ok_or_else(refused)?).map_err(|_| refused())?;
        let transaction = uuid::Uuid::try_parse(transaction.to_str().ok_or_else(refused)?)
            .map_err(|_| refused())?;
        let rollback =
            infraternal_plugin_ssh::install::Installation::root_rollback_script(host, transaction);
        let rolled = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&rollback)
            .env_clear()
            .env("PATH", infraternal_agent::privilege_relay_host::ROOT_PATH)
            .env("HOME", "/root")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .status()?;
        let rolled_back = match rolled.code() {
            Some(75) => false,
            Some(0) => true,
            _ => return Err(io::Error::other("transaction-bound rollback failed")),
        };
        let home = std::path::PathBuf::from("/root");
        let plan = infraternal_plugin_remote::uninstall::installation(
            &host.simple().to_string(),
            &home,
            0,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let cleaned =
            runtime.block_on(infraternal_plugin_remote::uninstall::cleanup_for_promotion(
                &plan,
                &home,
                0,
                transaction,
                infraternal_agent::plugins::KERNEL,
            ))?;
        Ok(rolled_back || cleaned)
    };
    Some(match execute() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::from(
            infraternal_agent::privilege_take_over::STALE_ABANDON_EXIT_CODE,
        ),
        Err(_) => std::process::ExitCode::FAILURE,
    })
}

/// Host uninstall: the independent helper service, or the owner by hand (#235).
///
/// `--bootstrap-uninstall` alone is the transient service the infraternal
/// agent started: it consumes the private plan that agent left.
/// `--bootstrap-uninstall <host>` is the command the server hands the owner
/// when it could not reach the host. Both run the same cleanup, which
/// removes nothing unless this account's `.bootstrap-owner` names the host,
/// retires only this installation's own shells, and leaves kernel objects and
/// files it did not create.
#[cfg(target_os = "linux")]
pub(crate) fn uninstall_if_requested() -> Option<std::process::ExitCode> {
    let arguments = std::env::args_os().collect::<Vec<_>>();
    if arguments
        .get(1)
        .is_none_or(|argument| argument != "--bootstrap-uninstall")
    {
        return None;
    }
    let by_hand = arguments.len() == 3;
    let execute = || -> io::Result<Vec<String>> {
        let home = std::env::var_os("HOME").map_or_else(|| "/".into(), PathBuf::from);
        let uid = nix::unistd::Uid::effective().as_raw();
        let plan = match arguments.as_slice() {
            [_, _] => infraternal_plugin_remote::uninstall::take_plan(&home, uid)?,
            [_, _, host] => infraternal_plugin_remote::uninstall::installation(
                host.to_str().ok_or_else(refused)?,
                &home,
                uid,
            ),
            _ => return Err(refused()),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut report = Vec::new();
        infraternal_agent::block_on_io(
            &runtime,
            Box::pin(async {
                report = infraternal_plugin_remote::uninstall::cleanup(
                    &plan,
                    &home,
                    uid,
                    infraternal_agent::plugins::KERNEL,
                )
                .await?;
                Ok(())
            }),
        )?;
        Ok(report)
    };
    // The helper's output goes to its unit's journal, the owner's to the terminal.
    Some(match execute() {
        Ok(report) => {
            for line in report {
                println!("{line}");
            }
            if by_hand {
                println!("infraternal was removed from this host.");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            if by_hand {
                eprintln!(
                    "infraternal was not removed: {error}. It removes only the installation infraternal setup made for this host, as the account that installed it."
                );
            }
            std::process::ExitCode::FAILURE
        }
    })
}
