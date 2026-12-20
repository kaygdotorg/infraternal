//! Runs bounded OpenSSH children with strict host trust and isolated credential policy [141 H12].

use crate::process::{execute, execute_bounded};
use crate::{
    config::PublicSshConfiguration,
    credentials::{CredentialConfig, CredentialSession},
    master::Master,
    model::{Destination, Failure, FailureKind, MeshEvidence},
    transport::{
        CommandOutput, Credentials, Input, Operation, SshSession, SshTransport, shell_quote,
    },
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::process::Command;

/// The system OpenSSH client adapter. Executable paths are caller configuration, never request fields.
pub struct OpenSsh {
    /// The `ssh` client program.
    pub ssh: PathBuf,
    /// The `ssh-agent` program started for a private key.
    pub ssh_agent: PathBuf,
    /// The `ssh-add` program that loads that key.
    pub ssh_add: PathBuf,
    /// The `ssh-keyscan` program used only to show an unknown host key's fingerprints.
    pub ssh_keyscan: PathBuf,
    /// The `ssh-keygen` program that turns scanned keys into fingerprints.
    pub ssh_keygen: PathBuf,
    /// Our own executable, copied to answer the password prompt (`__ssh-askpass`).
    pub askpass_binary: PathBuf,
    /// Trusted optional binary implementing only the private socket handoff.
    pub tcp_connector: Option<PathBuf>,
    /// Root for each connection's private 0700 directory.
    pub scratch: PathBuf,
    /// Bound on connecting and on each command run over the connection.
    pub command_timeout: Duration,
}

impl SshTransport for OpenSsh {
    fn open(
        &self,
        destination: Destination,
        credentials: Credentials,
        mesh: MeshEvidence,
    ) -> Operation<'_, Arc<dyn SshSession>> {
        Box::pin(async move {
            // Outer strict checking is not inherited by arbitrary proxy hops.
            // Refuse those configurations before materializing credentials or
            // contacting a host; a future adapter must enforce every hop.
            let configuration = effective_destination(&self.ssh, &destination).await?;
            self.open_session(configuration, credentials, mesh)
                .await
                .map_err(|error| error.at_ssh_boundary(false))
        })
    }
}

impl OpenSsh {
    /// Own the control socket and all optional key material for exactly this connection.
    async fn open_session(
        &self,
        configuration: PublicSshConfiguration,
        credentials: Credentials,
        mesh: MeshEvidence,
    ) -> Result<Arc<dyn SshSession>, Failure> {
        async {
            if !configuration.validate_trust_paths() {
                return Err(Failure::unsupported(
                    "The SSH public trust paths are ambiguous or inaccessible.",
                ));
            }
            let credentials = CredentialSession::prepare(
                &CredentialConfig {
                    ssh_agent: self.ssh_agent.clone(),
                    ssh_add: self.ssh_add.clone(),
                    askpass_binary: self.askpass_binary.clone(),
                    scratch: self.scratch.clone(),
                },
                credentials,
            )
            .await?;
            let socket = credentials.control_socket()?;
            let mut session = Session {
                ssh: self.ssh.clone(),
                keyscan: self.ssh_keyscan.clone(),
                keygen: self.ssh_keygen.clone(),
                configuration,
                credentials,
                mesh,
                timeout: self.command_timeout,
                tcp_connector: self.tcp_connector.clone(),
                master: None,
            };
            match Master::start(
                session.command(&socket),
                socket,
                session.timeout,
                session.mesh,
                &session.credentials.prompt_parent,
            )
            .await
            {
                Ok(master) => session.master = Some(master),
                Err(mut failure) => {
                    if failure.kind == FailureKind::HostKey {
                        failure.fingerprints = session.observed_fingerprints().await;
                    }
                    return Err(failure);
                }
            }
            session.credentials.authenticated().await?;
            Ok(Arc::new(session) as Arc<dyn SshSession>)
        }
        .await
        .map_err(|error: Failure| error.at_ssh_boundary(false))
    }
}

/// One authenticated connection: its master process, credential scope and policy.
struct Session {
    ssh: PathBuf,
    keyscan: PathBuf,
    keygen: PathBuf,
    configuration: PublicSshConfiguration,
    credentials: CredentialSession,
    mesh: MeshEvidence,
    timeout: Duration,
    tcp_connector: Option<PathBuf>,
    master: Option<Master>,
}

impl Session {
    /// Fingerprints of the keys the host offers now, shown when its key is unknown.
    async fn observed_fingerprints(&self) -> Vec<String> {
        let destination = &self.configuration.destination;
        // Keyscan is an unauthenticated observation, never an admission path or
        // known_hosts update. Configuration aliases/proxies may not be scannable.
        let mut scan = Command::new(&self.keyscan);
        scan.args(["-T", "3", "-t", "ed25519,ecdsa,rsa", "-p"])
            .arg(destination.port().unwrap_or(22).to_string())
            .arg("--")
            .arg(destination.host());
        let Ok(output) = execute(&mut scan, Input::Empty, Duration::from_secs(5)).await else {
            return Vec::new();
        };
        let mut fingerprints = Command::new(&self.keygen);
        fingerprints.args(["-l", "-E", "sha256", "-f", "/dev/stdin"]);
        let Ok(output) = execute(
            &mut fingerprints,
            Input::Bytes(&output.stdout),
            Duration::from_secs(3),
        )
        .await
        else {
            return Vec::new();
        };
        output
            .stdout
            .split(u8::is_ascii_whitespace)
            .filter_map(|bytes| std::str::from_utf8(bytes).ok())
            .filter(|word| {
                word.starts_with("SHA256:")
                    && word.len() == 50
                    && word[7..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
            })
            .take(4)
            .map(str::to_owned)
            .collect()
    }
    /// Start the strictly checked master, enabling only scoped diagnostic receipts.
    fn command(&self, socket: &std::path::Path) -> Command {
        let mut command = Command::new(&self.ssh);
        // Method-specific authentication precedes retained public preferences;
        // OpenSSH singleton command-line options keep their first value.
        self.credentials.configure(&mut command);
        if let Some(connector) = &self.tcp_connector
            && self.configuration.permits_connector()
        {
            let destination = &self.configuration.destination;
            let dial = format!(
                "{} __ssh-connect {} {}",
                shell_quote(&connector.to_string_lossy()),
                shell_quote(destination.host()),
                destination.port().unwrap_or(22),
            );
            // This local helper receives no credential and passes a socket,
            // not a proxy stream. Public config was already checked for hops;
            // all host-key/authentication checks remain in the same SSH child.
            command
                .args(["-o", "ProxyUseFdpass=yes", "-o"])
                .arg(format!("ProxyCommand={dial}"));
        }
        self.configuration.configure(&mut command);
        // Command-line precedence forces these over config: host keys cannot be accepted or rewritten;
        // forwarding/control sockets from the local config must not outlive this connection.
        command.args([
            "-T",
            "-o",
            "ProxyJump=none",
            "-o",
            "ProxyCommand=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ControlPersist=no",
            "-o",
            "ForkAfterAuthentication=no",
            "-o",
            "ConnectionAttempts=1",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "LogLevel=ERROR",
        ]);
        let locations = "LogVerbose=kex.c:kex_exchange_identification():*,sshconnect2.c:ssh_userauth2():*,sshconnect2.c:input_userauth_failure():*,sshconnect2.c:userauth():*";
        command.arg("-o").arg(locations);
        let destination = &self.configuration.destination;
        command.args(["-M", "-N", "-S"]).arg(socket);
        command.arg("-l").arg(destination.user());
        if let Some(port) = destination.port() {
            command.arg("-p").arg(port.to_string());
        }
        command.arg("--").arg(destination.host());
        command
    }
}

/// Resolve the destination OpenSSH will actually use without returning private configuration.
pub(crate) async fn effective_destination(
    ssh: &std::path::Path,
    destination: &Destination,
) -> Result<PublicSshConfiguration, Failure> {
    let mut configuration = Command::new(ssh);
    configuration
        .args(["-G", "-o", "ForkAfterAuthentication=no", "-l"])
        .arg(destination.user());
    if let Some(port) = destination.port() {
        configuration.arg("-p").arg(port.to_string());
    }
    configuration.arg("--").arg(destination.host());
    let configuration = execute_bounded(
        &mut configuration,
        Input::Empty,
        Duration::from_secs(3),
        65536,
    )
    .await?;
    if !configuration.success {
        return Err(Failure::unsupported(
            "SSH could not read its saved settings for this address.",
        ));
    }
    if std::str::from_utf8(&configuration.stdout).is_ok_and(|config| {
        config.lines().any(|line| {
            line.split_once(' ').is_some_and(|(name, value)| {
                matches!(name, "proxyjump" | "proxycommand") && value.trim() != "none"
            })
        })
    }) {
        return Err(Failure::unsupported(
            "The SSH settings for this address use ProxyJump or ProxyCommand. Use an address this device can reach without a proxy.",
        ));
    }
    PublicSshConfiguration::parse(destination, &configuration.stdout).ok_or_else(|| {
        Failure::unsupported("SSH cannot connect to this address with its saved settings.")
    })
}

/// Resolve only the effective network endpoint; never scan a different configured port or proxy hop.
#[must_use]
pub fn scan_destination(original: &Destination, bytes: &[u8]) -> Option<Destination> {
    if bytes.len() > 65536 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut host = None;
    let mut port = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        match name {
            "hostname" => {
                if host.replace(value).is_some() {
                    return None;
                }
            }
            "port" => {
                if port.replace(value).is_some() {
                    return None;
                }
            }
            "proxyjump" | "proxycommand" if value != "none" => return None,
            _ => {}
        }
    }
    let host = host?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Destination::parse(&format!("{}@{host}:{}", original.user(), port?)).ok()
}

impl Session {
    /// One command over the existing master; it can never open a new connection.
    fn channel_command(&self, script: &str) -> Result<Command, Failure> {
        let master = self.master.as_ref().ok_or_else(|| {
            Failure::new(FailureKind::Unreachable, "The SSH connection has closed.")
        })?;
        if !master.alive()? {
            return Err(Failure::new(
                FailureKind::Unreachable,
                "The SSH connection has closed.",
            ));
        }
        let mut command = Command::new(&self.ssh);
        command
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_ASKPASS")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .env("LC_ALL", "C");
        // A missing/stale master must fail locally, never create another
        // connection or reuse the browser's now-erased credential.
        command
            .args(["-F", "/dev/null", "-T", "-S"])
            .arg(master.socket())
            .args([
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPersist=no",
                "-o",
                "ProxyJump=none",
                "-o",
                "ProxyCommand=/bin/sh -c 'exit 1'",
                "-o",
                "ForkAfterAuthentication=no",
                "-o",
                "IdentityFile=none",
                "-o",
                "CertificateFile=none",
                "-o",
                "IdentityAgent=none",
                "-o",
                "BatchMode=yes",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "GSSAPIAuthentication=no",
            ]);
        let destination = &self.configuration.destination;
        command
            .arg("-l")
            .arg(destination.user())
            .arg("-p")
            .arg(destination.port().unwrap_or(22).to_string())
            .arg("--")
            .arg(destination.host());
        command.arg(format!("sh -c {}", shell_quote(script)));
        Ok(command)
    }
}

impl SshSession for Session {
    fn run<'a>(&'a self, script: &'a str, input: Input<'a>) -> Operation<'a, CommandOutput> {
        self.run_with_timeout(script, input, self.timeout)
    }

    fn run_with_timeout<'a>(
        &'a self,
        script: &'a str,
        input: Input<'a>,
        timeout: Duration,
    ) -> Operation<'a, CommandOutput> {
        Box::pin(async move {
            let mut command = self.channel_command(script)?;
            let result = execute(&mut command, input, timeout).await?;
            if result.success {
                return Ok(CommandOutput {
                    stdout: result.stdout,
                });
            }
            // Authentication already succeeded. Never treat remote stderr or
            // a command's exit 255 as permission to try a different credential.
            Err(command_failure(&result.stderr, result.exit_status).at_ssh_boundary(true))
        })
    }
}

/// The failure of a command that ran after sign-in, from its bounded stderr and
/// its exit status. `NetBird` ends a session for a missing account with status
/// 1 (#394); the same line with any other status is a command's own failure.
/// (The master connection has no command status and matches on the line
/// alone.) The rest of stderr stays withheld.
fn command_failure(stderr: &[u8], exit_status: Option<u8>) -> Failure {
    let mut failure = classify(stderr, false, MeshEvidence::default());
    if failure.kind == FailureKind::NoAccount && exit_status != Some(1) {
        failure = classify(b"", false, MeshEvidence::default());
    }
    failure.exit_status = exit_status;
    failure
}

impl Drop for Session {
    fn drop(&mut self) {
        // Retire the unreaped master group before removing its private scope.
        drop(self.master.take());
    }
}

/// The whole stderr of a `NetBird` SSH session for a login name that is no
/// account on the host (measured against `NetBird-SSH-Server` 0.82.0, #394).
const NETBIRD_NO_ACCOUNT: &str = "User authentication failed";

/// Only allowlisted categories/text survive; remote banners and command output are discarded.
#[must_use]
pub fn classify(stderr: &[u8], ssh_failure: bool, mesh: MeshEvidence) -> Failure {
    use crate::connection_diagnostics;

    let text = String::from_utf8_lossy(&stderr[..stderr.len().min(8192)]);
    let mut failure = if text.trim() == NETBIRD_NO_ACCOUNT {
        // The `NetBird` SSH server accepts the network sign-in, then ends the
        // session with exactly this line and status 1 when it can't find the
        // login name's account: none there (#394: kayg on Proxmox hosts), or a
        // directory lookup that failed (J342 P3-5). Read as a
        // command failure, it was reported as a generic setup failure.
        // Nothing else matches: only this whole stderr selects the kind.
        Failure::new(
            FailureKind::NoAccount,
            "This host couldn't find an account with that user name.",
        )
    } else if !ssh_failure {
        Failure::install("The command on the host could not finish.")
    } else if text.lines().any(|line| {
        line.trim() == "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @"
            || line.trim() == "REMOTE HOST IDENTIFICATION HAS CHANGED"
    }) {
        Failure::new(
            FailureKind::HostKey,
            "The SSH host key differs from the trusted key. Verify the fingerprint on the host before replacing it.",
        )
    } else if text.lines().any(|line| {
        line.starts_with("Host key verification failed")
            || (line.starts_with("No ") && line.contains("host key is known"))
    }) {
        Failure::new(
            FailureKind::HostKey,
            "The SSH host key needs review before connecting.",
        )
    } else if connection_diagnostics::auth_refused(&text) {
        Failure::new(FailureKind::Auth, "The SSH server rejected sign-in.")
    } else if ssh_failure
        && (text.contains("Connection refused") || text.contains("Connection timed out"))
        && mesh.is_peer
        && mesh.reachable_otherwise
    {
        Failure::new(
            FailureKind::MeshPolicy,
            "The mesh peer is reachable, but its policy may block SSH.",
        )
    } else if ssh_failure {
        Failure::new(
            FailureKind::Unreachable,
            "The SSH host could not be reached.",
        )
    } else {
        Failure::install("The command on the host could not finish.")
    };
    if ssh_failure {
        if let Some(reason) = connection_diagnostics::dial_reason(&text)
            && matches!(
                failure.kind,
                FailureKind::Unreachable | FailureKind::MeshPolicy
            )
        {
            failure.message = reason;
        }
        if failure.kind == FailureKind::Auth {
            connection_diagnostics::authentication(&text, &mut failure);
        }
    }
    failure.log_tail.push(match failure.kind {
        FailureKind::HostKey => "OpenSSH refused host-key verification.",
        FailureKind::Auth => "OpenSSH refused authentication.",
        FailureKind::MeshPolicy => {
            "Discovery confirms mesh reachability; SSH was refused or timed out."
        }
        FailureKind::Unreachable => "OpenSSH could not establish the connection.",
        FailureKind::NoAccount => "The host's SSH server couldn't find that account.",
        _ => "The command on the host could not finish. Additional output was hidden.",
    });
    failure.at_ssh_boundary(!ssh_failure)
}

/// Pins stderr classification to its allowlist.
#[cfg(test)]
mod tests {
    use super::*;

    /// #394: the `NetBird` SSH server signs in over the network, then ends the
    /// session with this one line when the login name is no account there.
    #[test]
    fn a_login_name_with_no_account_is_named_not_a_setup_failure() {
        for ssh_failure in [false, true] {
            let failure = classify(
                b"User authentication failed\n",
                ssh_failure,
                MeshEvidence::default(),
            );
            assert_eq!(failure.kind, FailureKind::NoAccount);
            assert_eq!(failure.diagnostic_kind(), "no-account");
        }
        // Only the whole stderr selects it: a script that mentions it is not it.
        let other = classify(
            b"step 3\nUser authentication failed\n",
            false,
            MeshEvidence::default(),
        );
        assert_eq!(other.kind, FailureKind::Install);
    }

    /// J314 P2-2: `no_account` needs `NetBird`'s status 1 on a command session.
    #[test]
    fn a_command_failure_reads_only_its_status() {
        let missing = b"User authentication failed\n";
        assert_eq!(
            command_failure(missing, Some(1)).kind,
            FailureKind::NoAccount
        );
        for status in [Some(2), Some(71), None] {
            assert_eq!(
                command_failure(missing, status).kind,
                FailureKind::Install,
                "{status:?}"
            );
        }
    }
}
