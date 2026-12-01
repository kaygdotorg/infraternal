//! Runs one credential proxy request after live program, vault and endpoint checks (D415).

use crate::{
    proxy_http::{Client, Outcome, ReviewedEndpoint},
    proxy_policy::{
        Authority, Credential, Destination, Grant, HostChoice, MeshPeer, Refusal, RenewalKey,
    },
    proxy_reply::Reply,
    proxy_vault::{HostMode, ProxyVault, VaultFailure},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Limit the size of one body accepted by this HTTP slice.
const MAX_BODY: usize = 1024 * 1024;
/// Default list size for the local audit command.
const RECENT_USES: usize = 100;

/// Input from the authenticated mesh HTTP listener.
pub struct Use<'a> {
    /// Peer and current role from trusted transport metadata.
    pub caller: MeshPeer,
    /// Short program credential presented over the authenticated channel.
    pub credential: &'a Credential,
    /// The requested method and endpoint, which must also be granted and reviewed.
    pub destination: &'a Destination,
    /// Only the body crosses to the reviewed HTTP service.
    pub body: Bytes,
}

/// Fixed outcomes stored in the local audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseResult {
    /// The request was refused before outreach.
    Refused,
    /// Admission was committed to disk before the key was used.
    Started,
    /// Acknowledged by the reviewed service.
    Acknowledged,
    /// The local vault or the upstream failed, or the grant was cancelled.
    Failed,
    /// An unknown host needs a decision in the app.
    HostReviewRequired,
    /// A previous use has already asked for the same key and host decision.
    HostReviewPending,
    /// The approved decision made this a stored host.
    HostAllowedAlways,
    /// One approval was spent without storing the host.
    HostAllowedOnce,
    /// The host or global key policy refused this use.
    HostDenied,
    /// Durable intent before changing the key's global mode.
    KeyModeChangeStarted(HostMode),
    /// The local operator changed the key's global host mode.
    KeyModeChanged(HostMode),
}

impl From<Outcome> for UseResult {
    /// Keep the upstream's fixed result category, leaving all HTTP data at the sender.
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Acknowledged => Self::Acknowledged,
            Outcome::UpstreamFailure => Self::Failed,
        }
    }
}

/// A local diagnostic record with no credential, request bytes or reply data.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditRow {
    /// Joins the admission and result rows of one use.
    pub request: [u8; 16],
    /// The program named by the selected grant.
    pub program: [u8; 16],
    /// Authenticated requesting mesh node.
    pub node: u64,
    /// The key name approved in the app.
    pub key_name: String,
    /// Host name from the local review list, when the endpoint matched one.
    pub host: Option<String>,
    /// Recording time in UTC seconds.
    pub time: i64,
    /// Local result, independent of upstream status text and data.
    pub result: UseResult,
}

/// Private append-only audit log held on the proxy node.
struct Audit {
    /// Reopened read-only to list rows without moving the writer.
    path: PathBuf,
    /// Serializes writes and hides an uncommitted tail from readers.
    file: Mutex<File>,
}

impl Audit {
    /// Open a new or previous log in the operator's private state directory.
    fn open(path: PathBuf) -> io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
        let file = options.open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("proxy audit path is not a file"));
        }
        #[cfg(unix)]
        if metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        {
            return Err(io::Error::other("proxy audit file is not private"));
        }
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("missing audit directory"))?;
        File::open(directory)?.sync_all()?;
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    /// Flush admission before delivery so a crash still leaves evidence.
    fn record(&self, row: &AuditRow) -> io::Result<()> {
        let mut data = serde_json::to_vec(row)?;
        data.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("proxy audit unavailable"))?;
        let _disk_guard = Flock::lock(file.try_clone()?, FlockArg::LockExclusive)
            .map_err(|(_, error)| io::Error::from(error))?;
        let old_length = Self::repair_tail(&mut file)?;
        if let Err(error) = file.write_all(&data).and_then(|()| file.sync_data()) {
            file.set_len(old_length)?;
            return Err(error);
        }
        Ok(())
    }

    /// Discard an interrupted append while holding the cross-process writer lock.
    fn repair_tail(file: &mut File) -> io::Result<u64> {
        let length = file.metadata()?.len();
        let start = length.saturating_sub(4096);
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        file.read_to_end(&mut tail)?;
        if tail.is_empty() || tail.ends_with(b"\n") {
            return Ok(length);
        }
        let complete = match tail.iter().rposition(|byte| *byte == b'\n') {
            Some(index) => start + index as u64 + 1,
            None if start == 0 => 0,
            None => return Err(io::ErrorKind::InvalidData.into()),
        };
        file.set_len(complete)?;
        Ok(complete)
    }

    /// Read a bounded page of recent audit records.
    fn recent(&self) -> io::Result<Vec<AuditRow>> {
        let _file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("proxy audit unavailable"))?;
        let file = File::open(&self.path)?;
        let _disk_guard = Flock::lock(file.try_clone()?, FlockArg::LockShared)
            .map_err(|(_, error)| io::Error::from(error))?;
        let mut rows = VecDeque::with_capacity(RECENT_USES);
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? > 0 {
            if !line.ends_with(b"\n") {
                break;
            }
            if rows.len() == RECENT_USES {
                rows.pop_front();
            }
            rows.push_back(serde_json::from_slice(&line)?);
            line.clear();
        }
        Ok(rows.into())
    }
}

/// HTTP credential proxy running on the assigned node.
pub struct CredentialProxy {
    /// The current mesh node, supplied by the trusted local runtime.
    node: u64,
    /// Signs short program credentials for this process.
    authority: Authority,
    /// Private key store and key-specific destination policies.
    vault: Arc<ProxyVault>,
    /// Locally reviewed HTTPS destinations, independent of the app's grants.
    reviewed: Vec<ReviewedEndpoint>,
    /// HTTP transport with public certificate verification.
    client: Client,
    /// Durable use records.
    audit: Arc<Audit>,
}

impl CredentialProxy {
    /// Open a proxy using the node's private state and reviewed endpoint list.
    ///
    /// # Errors
    /// Returns an I/O error if public TLS or the private audit log cannot open.
    pub fn new(
        node: u64,
        vault: ProxyVault,
        reviewed: Vec<ReviewedEndpoint>,
        audit_path: PathBuf,
    ) -> io::Result<Self> {
        Ok(Self {
            node,
            authority: Authority::new(),
            vault: Arc::new(vault),
            reviewed,
            client: Client::new().map_err(|_| io::Error::other("proxy TLS unavailable"))?,
            audit: Arc::new(Audit::open(audit_path)?),
        })
    }

    /// Apply a lasting host decision from a newly effective app grant.
    #[cfg(target_os = "linux")]
    pub(crate) fn apply_host_policy(&self, grant: &Grant) -> Result<(), VaultFailure> {
        if let Some(approval) = grant.persistent_host_approval() {
            let time = now().map_err(|_| VaultFailure::Unavailable)?;
            self.vault
                .apply_host_approval(grant.key_name(), approval, time)?;
        }
        Ok(())
    }

    /// Renew a short program credential without prompting for a second passkey.
    ///
    /// # Errors
    /// Refuses a wrong peer or program proof, closed grant, or unusable local clock.
    pub fn renew(
        &self,
        grant: &Grant,
        peer: MeshPeer,
        proof: &RenewalKey,
    ) -> Result<Credential, Refusal> {
        self.check_grant(grant)?;
        let credential = self.authority.renew(grant, peer, proof, now()?)?;
        if *grant.revocations().borrow() {
            return Err(Refusal::Revoked);
        }
        Ok(credential)
    }

    /// Deliver one allowed request, returning only a locally generated status.
    pub async fn execute(&self, grant: &Grant, request: Use<'_>) -> Response<Full<Bytes>> {
        let Ok(time) = now() else {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        };
        let reviewed = self
            .reviewed
            .iter()
            .find(|entry| &entry.destination == request.destination);
        let mut audit = AuditRow {
            request: rand::random(),
            program: grant.program().uid,
            node: request.caller.node,
            key_name: grant.key_name().to_owned(),
            host: reviewed.map(|entry| entry.host().to_owned()),
            time,
            result: UseResult::Refused,
        };
        let mut revoked = grant.revocations();
        let key_name = self.check_grant(grant).and_then(|()| {
            self.authority.authorize(
                grant,
                request.caller,
                request.credential,
                reviewed.map_or(&[], |entry| std::slice::from_ref(&entry.destination)),
                request.destination,
                time,
            )
        });
        let (Some(endpoint), Ok(key_name)) = (reviewed, key_name) else {
            return self.record(&audit, StatusCode::FORBIDDEN).await;
        };
        if request.body.len() > MAX_BODY {
            return self.record(&audit, StatusCode::PAYLOAD_TOO_LARGE).await;
        }
        audit.result = UseResult::Started;
        if self.append(&audit).await.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        let vault = Arc::clone(&self.vault);
        let key_name = key_name.to_owned();
        let destination = request.destination.clone();
        let approval = grant.host_approval(endpoint.host());
        let key = tokio::task::spawn_blocking(move || {
            vault.for_destination(&key_name, &destination, approval, time)
        })
        .await;
        let key = match key {
            Ok(Ok(key)) => key,
            Ok(Err(VaultFailure::HostApprovalRequired)) => {
                audit.result = UseResult::HostReviewRequired;
                return self.record(&audit, StatusCode::PRECONDITION_REQUIRED).await;
            }
            Ok(Err(VaultFailure::HostApprovalPending)) => {
                audit.result = UseResult::HostReviewPending;
                return self.record(&audit, StatusCode::PRECONDITION_REQUIRED).await;
            }
            Ok(Err(VaultFailure::HostDenied)) => {
                audit.result = UseResult::HostDenied;
                return self.record(&audit, StatusCode::FORBIDDEN).await;
            }
            _ => {
                audit.result = UseResult::Failed;
                return self.record(&audit, StatusCode::BAD_GATEWAY).await;
            }
        };
        if let Some(choice) = key.applied {
            audit.result = match choice {
                HostChoice::Always => UseResult::HostAllowedAlways,
                HostChoice::Once => UseResult::HostAllowedOnce,
                HostChoice::Deny => UseResult::HostDenied,
            };
            if self.append(&audit).await.is_err() {
                return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let current = now();
        let reply = match current {
            Ok(current) if current < request.credential.expires_at() => {
                let remaining = request.credential.expires_at().saturating_sub(current);
                let timeout = Duration::from_secs(remaining.unsigned_abs());
                tokio::select! {
                    biased;
                    _ = revoked.wait_for(|closed| *closed) => Reply::fixed(Outcome::UpstreamFailure),
                    _ = tokio::time::sleep(timeout) => Reply::fixed(Outcome::UpstreamFailure),
                    outcome = self.client.send(endpoint, key, request.body) => outcome,
                }
            }
            _ => Reply::fixed(Outcome::UpstreamFailure),
        };
        audit.result = reply.outcome.into();
        audit.time = now().unwrap_or(time);
        if self.append(&audit).await.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        reply.into_response()
    }

    /// Read the latest use rows for the local operator.
    ///
    /// # Errors
    /// Returns an I/O error if the private audit log could not be read.
    pub fn recent_uses(&self) -> io::Result<Vec<AuditRow>> {
        self.audit.recent()
    }

    /// Refuse grants intended for a different proxy even if they are otherwise valid.
    fn check_grant(&self, grant: &Grant) -> Result<(), Refusal> {
        if grant.proxy_node() != self.node {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    /// Keep durable local writes off the daemon's async reactor.
    async fn append(&self, row: &AuditRow) -> io::Result<()> {
        let audit = Arc::clone(&self.audit);
        let row = row.clone();
        tokio::task::spawn_blocking(move || audit.record(&row))
            .await
            .map_err(io::Error::other)?
    }

    /// Refusals use a fixed status and record only the audit metadata.
    async fn record(&self, row: &AuditRow, status: StatusCode) -> Response<Full<Bytes>> {
        if self.append(row).await.is_err() {
            return fixed_reply(StatusCode::SERVICE_UNAVAILABLE);
        }
        fixed_reply(status)
    }
}

/// Send a proxy-generated status with an empty body and no upstream headers.
fn fixed_reply(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// Record an operator policy change before and after its durable vault write.
#[cfg(target_os = "linux")]
pub(crate) fn audit_mode_change(
    path: PathBuf,
    node: u64,
    name: &str,
    mode: HostMode,
    change: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let log = Audit::open(path)?;
    let mut row = AuditRow {
        request: rand::random(),
        program: [0; 16],
        node,
        key_name: name.to_owned(),
        host: None,
        time: now().map_err(|_| io::ErrorKind::Other)?,
        result: UseResult::KeyModeChangeStarted(mode),
    };
    log.record(&row)?;
    change()?;
    row.result = UseResult::KeyModeChanged(mode);
    row.time = now().unwrap_or(row.time);
    log.record(&row)
}

/// List the private audit log for the local proxy operator.
#[cfg(target_os = "linux")]
pub(crate) fn read_audit(path: PathBuf) -> io::Result<Vec<AuditRow>> {
    match path.try_exists() {
        Ok(false) => Ok(Vec::new()),
        Ok(true) => Audit::open(path)?.recent(),
        Err(error) => Err(error),
    }
}

/// Convert the local clock to Unix seconds for credential expiry and audit records.
pub(crate) fn now() -> Result<i64, Refusal> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Expired)?
        .as_secs();
    i64::try_from(seconds).map_err(|_| Refusal::Expired)
}

#[cfg(test)]
#[path = "proxy_service_tests.rs"]
mod tests;
