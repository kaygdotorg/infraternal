//! Owns one nonpersistent OpenSSH connection and its unreaped process group for a host attempt.

use crate::{
    model::{Failure, FailureKind, MeshEvidence},
    openssh::classify,
    process::Group,
    prompt::{PromptLease, PromptParent},
    transport::Secret,
};
use nix::unistd::Pid;
use std::{net::IpAddr, os::unix::process::CommandExt};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    task::JoinHandle,
};

/// Bounded startup diagnostics are wiped as soon as the authenticated target is known.
struct Diagnostics {
    method: crate::auth_evidence::MethodReceipt,
    bytes: Secret,
    host: Option<PeerKey>,
    authenticated: bool,
    failed: bool,
    complete: bool,
}

/// Hold a retry's SSH key and TCP peer before releasing any password to this master.
pub(crate) struct TargetAdmission {
    /// Expected peer and key from the original authenticated connection.
    pub(crate) expected: PeerKey,
    /// The private askpass task cannot answer until the actual peer matches.
    pub(crate) approve: tokio::sync::oneshot::Sender<()>,
}

/// The child is never reaped until its group has been retired. Healthy connections
/// have one blocked diagnostic reader and no polling task or persistent reconnect.
pub struct Master {
    // Drop retires the group before Child's Tokio reaper can release the pid.
    group: Group,
    _prompt: PromptLease,
    child: Child,
    socket: PathBuf,
    diagnostics: Arc<Mutex<Diagnostics>>,
    reading: JoinHandle<()>,
}
impl Master {
    /// Authenticate with one owned foreground master; socket readiness follows SSH authentication.
    /// # Errors
    /// Refuses authentication/trust, diagnostic overflow, timeout and invalid control sockets.
    pub(crate) async fn start(
        mut command: Command,
        socket: PathBuf,
        timeout: Duration,
        mesh: MeshEvidence,
        parent: &PromptParent,
        direct: bool,
        mut admission: Option<TargetAdmission>,
    ) -> Result<Self, Failure> {
        infraternal_shim::prepare_child(command.as_std_mut());
        command.as_std_mut().process_group(0);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| Failure::install("The SSH connection helper could not start."))?;
        let group = Group::owned(&child)?;
        let prompt = parent.register(&child)?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| Failure::install("The SSH connection diagnostics are unavailable."))?;
        let diagnostics = Arc::new(Mutex::new(Diagnostics {
            method: crate::auth_evidence::MethodReceipt::default(),
            bytes: Secret::new(Vec::new()),
            host: None,
            authenticated: false,
            failed: false,
            complete: false,
        }));
        let progress = Arc::new(tokio::sync::Notify::new());
        let reading = crate::tasks::spawn(read_diagnostics(
            stderr,
            diagnostics.clone(),
            progress.clone(),
        ));
        let master = Self {
            group,
            _prompt: prompt,
            child,
            socket,
            diagnostics,
            reading,
        };
        tokio::time::timeout(timeout, async {
            loop {
                let (failed, complete) = {
                    let state = lock(&master.diagnostics);
                    if !state.failed {
                        approve_target(&mut admission, state.bytes.expose())?;
                    }
                    (state.failed, state.complete)
                };
                if failed {
                    return Err(Failure::install(
                        "The SSH diagnostics exceeded their safety limit.",
                    ));
                }
                if complete {
                    let state = lock(&master.diagnostics);
                    let failure = classify(state.bytes.expose(), true, mesh);
                    if admission.is_some() && failure.kind == FailureKind::Auth {
                        return Err(target_mismatch());
                    }
                    return Err(failure);
                }
                if !master.alive()? {
                    // Keep the leader unreaped and allow its bounded stderr to
                    // drain before classifying an authentication/trust refusal.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                if let Ok(metadata) = std::fs::symlink_metadata(&master.socket) {
                    if !metadata.file_type().is_socket()
                        || metadata.uid() != nix::unistd::geteuid().as_raw()
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err(Failure::install("The SSH control socket is invalid."));
                    }
                    if admission.is_some() {
                        return Err(target_mismatch());
                    }
                    let mut state = lock(&master.diagnostics);
                    if direct {
                        state.host = peer_key(state.bytes.expose());
                    }
                    if !direct || state.host.is_some() {
                        state.authenticated = true;
                        state.bytes = Secret::new(Vec::new());
                        return Ok(());
                    }
                    if state.method.network().is_some() {
                        return Err(Failure::unsupported(
                            "This OpenSSH client did not report a verifiable direct target.",
                        ));
                    }
                }
                // Active connection startup only. No healthy/idle polling loop.
                master.startup_pause(&progress).await;
            }
        })
        .await
        .map_err(|_| {
            Failure::new(
                FailureKind::Unreachable,
                crate::connection_diagnostics::TIMEOUT,
            )
        })??;
        Ok(master)
    }

    /// OpenSSH listens on the control socket right after it logs the method
    /// receipt, so poll briefly from then on; before it, wake on diagnostics
    /// or the coarse interval (#189).
    async fn startup_pause(&self, progress: &tokio::sync::Notify) {
        if lock(&self.diagnostics).method.network().is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        } else {
            let _ = tokio::time::timeout(Duration::from_millis(10), progress.notified()).await;
        }
    }

    /// Observe exit without reaping: cancellation must retain the owned group identity.
    /// # Errors
    /// An unavailable child identity is a closed connection, never a new login attempt.
    pub fn alive(&self) -> Result<bool, Failure> {
        let id = self
            .child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .map(Pid::from_raw)
            .ok_or_else(|| {
                Failure::new(FailureKind::Unreachable, "The SSH connection has closed.")
            })?;
        match crate::child_exit::exited(id) {
            Ok(exited) => Ok(!exited),
            Err(_) => Err(Failure::new(
                FailureKind::Unreachable,
                "The SSH connection has closed.",
            )),
        }
    }
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Return only public host identity from the admitted connection.
    pub(crate) fn peer_key(&self) -> Option<PeerKey> {
        lock(&self.diagnostics).host.clone()
    }

    /// Local protocol method only; provider identity never comes from diagnostics.
    #[must_use]
    pub fn network_authenticated(&self) -> bool {
        lock(&self.diagnostics).method.network() == Some(true)
    }
}
/// Public identity from the SSH client's own key exchange and final auth receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerKey {
    /// Numeric peer of the admitted direct SSH connection.
    pub(crate) peer: IpAddr,
    /// Admitted TCP port.
    pub(crate) port: u16,
    /// Key fingerprint computed locally during SSH key exchange.
    pub(crate) fingerprint: String,
}

/// Approve exactly once on the first complete key exchange receipt.
fn approve_target(
    admission: &mut Option<TargetAdmission>,
    diagnostics: &[u8],
) -> Result<(), Failure> {
    if admission.is_some()
        && let Some(actual) = connecting_key(diagnostics)
        && let Some(binding) = admission.take()
    {
        if binding.expected != actual {
            return Err(target_mismatch());
        }
        let _ = binding.approve.send(());
    }
    Ok(())
}

/// Refuse before showing a password prompt or disclosing a saved credential.
pub(crate) fn target_mismatch() -> Failure {
    Failure::new(
        FailureKind::HostKey,
        "The SSH target differs from the saved setup. Check the SSH address and host key before retrying.",
    )
}

/// Source-tagged logs are CRLF on some builds. A partial pipe read is never a receipt.
fn diagnostic_lines(bytes: &[u8]) -> impl DoubleEndedIterator<Item = &str> {
    let complete = bytes.iter().rposition(|byte| *byte == b'\n').unwrap_or(0);
    bytes[..complete]
        .split(|byte| *byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// Read the fingerprint computed by OpenSSH before it accepts the host key.
fn host_fingerprint(line: &str) -> Option<&str> {
    let message = source_message(line, "sshconnect.c:verify_host_key():")?;
    let key = message
        .strip_prefix("Server host key: ")
        .or_else(|| message.strip_prefix("Server host certificate: "))?;
    let fingerprint = key.split_ascii_whitespace().nth(1)?;
    fingerprint.get(7..).filter(|encoded| {
        fingerprint.starts_with("SHA256:")
            && encoded.len() == 43
            && encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })?;
    Some(fingerprint)
}

/// Get the selected TCP connection and KEX key before OpenSSH requests a password.
/// The last direct dial before key exchange is the socket that reached KEX.
fn connecting_key(bytes: &[u8]) -> Option<PeerKey> {
    let mut connected = None;
    diagnostic_lines(bytes).find_map(|line| {
        if let Some(address) = source_message(line, "sshconnect.c:ssh_connect_direct():")
            .and_then(|message| message.strip_prefix("Connecting to "))
        {
            connected = address.rsplit_once(" [").and_then(|(_, peer)| {
                let (ip, port) = peer.strip_suffix('.')?.split_once("] port ")?;
                Some((ip.parse::<IpAddr>().ok()?, port.parse::<u16>().ok()?))
            });
        }
        let fingerprint = host_fingerprint(line)?;
        let (peer, port) = connected?;
        Some(PeerKey {
            peer,
            port,
            fingerprint: fingerprint.to_owned(),
        })
    })
}

/// Fresh receipts use the authenticated connection rather than an attempted dial.
fn peer_key(bytes: &[u8]) -> Option<PeerKey> {
    let fingerprint = diagnostic_lines(bytes)
        .find_map(host_fingerprint)?
        .to_owned();
    let (peer, port) = diagnostic_lines(bytes)
        .filter_map(|line| source_message(line, "sshconnect2.c:ssh_userauth2():"))
        .filter_map(|line| {
            let (address, method) = line
                .strip_prefix("Authenticated to ")?
                .rsplit_once(" using \"")?;
            method.strip_suffix("\".")?;
            let (_, peer) = address.rsplit_once(" ([")?;
            let (ip, port) = peer.strip_suffix(')')?.split_once("]:")?;
            Some((ip.parse::<IpAddr>().ok()?, port.parse::<u16>().ok()?))
        })
        .next_back()?;
    Some(PeerKey {
        peer,
        port,
        fingerprint,
    })
}

/// Consume the fixed local source tag, line number and logging context.
fn source_message<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let forced = line.strip_prefix("debug1: ").unwrap_or(line);
    let (number, rest) = forced.strip_prefix(tag)?.split_once(" (")?;
    if number.is_empty() || number.len() > 10 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (_, message) = rest.split_once("): ")?;
    Some(message)
}

impl Drop for Master {
    fn drop(&mut self) {
        self.group.retire();
        self.reading.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Retain bounded pre-authentication diagnostics and wake the startup wait.
async fn read_diagnostics(
    mut stderr: tokio::process::ChildStderr,
    observed: Arc<Mutex<Diagnostics>>,
    progressed: Arc<tokio::sync::Notify>,
) {
    let mut chunk = zeroize::Zeroizing::new([0; 1024]);
    loop {
        let count = match stderr.read(&mut chunk[..]).await {
            Ok(0) => {
                lock(&observed).complete = true;
                return;
            }
            Ok(count) => count,
            Err(_) => {
                lock(&observed).failed = true;
                return;
            }
        };
        let mut state = lock(&observed);
        state.method.feed(&chunk[..count]);
        progressed.notify_one();
        // Retain no further raw diagnostics after trusted authentication.
        // Command stderr belongs to each separate mux client's bounded pipe.
        if state.authenticated {
            continue;
        }
        if state.bytes.expose().len() + count > 8192 {
            state.failed = true;
            return;
        }
        let mut bytes = state.bytes.expose().to_vec();
        bytes.extend_from_slice(&chunk[..count]);
        state.bytes = Secret::new(bytes);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Recovery needs both the negotiated key and the peer from a real auth receipt.
#[cfg(test)]
mod tests {
    use super::*;

    /// Ignore unrelated diagnostics and detect peer or key changes across sessions.
    #[test]
    fn authenticated_target_changes_with_the_peer_or_the_negotiated_key() {
        let log = concat!(
            "debug1: sshconnect.c:verify_host_key():1514 (bin=ssh, pid=10): Server host key: ssh-ed25519 ",
            "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
            "sshconnect2.c:input_userauth_banner():481 (pid=10): Authenticated to fixture ([::2]:22) using \"none\".\n",
            "sshconnect2.c:ssh_userauth2():553 (bin=ssh, pid=10): Authenticated to fixture ([::1]:22) using \"publickey\".\r\n",
        );
        let original = peer_key(log.as_bytes());
        assert!(original.is_some());
        assert_ne!(
            original,
            peer_key(log.replace("[::1]:22", "[::1]:2222").as_bytes())
        );
        assert_ne!(
            original,
            peer_key(log.replace("SHA256:a", "SHA256:b").as_bytes())
        );
        assert!(
            peer_key(
                log.replace("ssh_userauth2", "input_userauth_banner")
                    .as_bytes()
            )
            .is_none()
        );
        assert!(peer_key(log.replace("verify_host_key", "check_host_key").as_bytes()).is_none());
    }

    /// A different trusted host must not qualify for the CLI password prompt or receive a password.
    #[test]
    fn changed_target_refuses_before_password() {
        let dial = "debug1: sshconnect.c:ssh_connect_direct():522 (bin=ssh, pid=10): Connecting to fixture [127.0.0.1] port 22.\r\n";
        let key = "debug1: sshconnect.c:verify_host_key():1514 (bin=ssh, pid=10): Server host key: ssh-ed25519 SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        let original = PeerKey {
            peer: std::net::Ipv4Addr::LOCALHOST.into(),
            port: 22,
            fingerprint: format!("SHA256:{}", "a".repeat(43)),
        };
        let (approve, mut reply) = tokio::sync::oneshot::channel();
        let mut admission = Some(TargetAdmission {
            expected: original.clone(),
            approve,
        });
        assert!(approve_target(&mut admission, dial.as_bytes()).is_ok());
        assert!(
            reply.try_recv().is_err(),
            "the connection alone grants no password"
        );
        let wrong = format!("{dial}{}", key.replace("SHA256:a", "SHA256:b"));
        let refusal = approve_target(&mut admission, wrong.as_bytes()).unwrap_err();
        assert_eq!(refusal.kind, FailureKind::HostKey);
        assert!(
            reply.try_recv().is_err(),
            "a changed key cannot release the password"
        );

        let (approve, mut reply) = tokio::sync::oneshot::channel();
        let mut admission = Some(TargetAdmission {
            expected: original,
            approve,
        });
        let actual = format!("{dial}{key}");
        assert!(approve_target(&mut admission, actual.as_bytes()).is_ok());
        assert_eq!(
            reply.try_recv(),
            Ok(()),
            "the exact peer and key authorize the reply"
        );
    }
}
