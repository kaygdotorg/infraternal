//! Runs direct SSH setup locally and sends only join coordinates to the server.

use super::{
    ActionFailure, bearer_header, bootstrap_event_failure, challenge_failure, host_header,
    host_setup_failure, is_challenge, status_failure, tls_stream,
};
use crate::{
    cli::output::{Exit, Progress, interrupted_notice},
    sign_in,
};
use futures_util::{SinkExt, StreamExt};
use hyper::header::{AUTHORIZATION, HeaderValue};
use infraternal_plugin_api::authority::{SURFACE_HEADER, Surface};
use infraternal_plugin_api::present::{OutputStyle, Tone};
use infraternal_plugin_ssh::{
    direct_setup::{
        Completion, JoinRequest, PATH, ReleaseReference, ResumeRequest, SetupTarget,
        StagingProgress,
    },
    install::{Installation, JoinMaterial},
    model::{Destination, Failure, FailureKind, InstallMode, Target, TargetAddress},
    openssh::OpenSsh,
    probe::{CHECK_SCRIPT, Check},
    release_check::HostTrust,
    transport::{
        ConfirmationAuthority, Credentials, DirectTarget, Input, Operation, Secret, SshSession,
    },
    trust::TrustedOpenSsh,
};
use infraternal_shim::readiness::Registration;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{IsTerminal, Write},
    os::{fd::OwnedFd, unix::fs::OpenOptionsExt as _},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Error, Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use url::Url;
use zeroize::Zeroizing;

/// Persist only the exact coordinates needed to finish a stopped setup.
#[path = "client_host_attempt.rs"]
mod attempt;
use attempt::{AttemptFile, Installed, Receipt};

/// Keep cleanup live across an interrupt. Once startup is reported, only the
/// server's durable decision can tell us whether to remove the journal.
struct Pending {
    file: AttemptFile,
    installation: Installation,
    deciding: bool,
}

/// Coordinator waits are separate from target download progress.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Facts, terminal and login are checked after the target reports startup.
const PROOF_TIMEOUT: Duration = Duration::from_secs(240);

/// Wire setup has one bounded coordinator connection per command.
type SetupSocket = WebSocketStream<tokio_openssl::SslStream<TcpStream>>;

/// Drive one setup and roll back the target journal before returning a failure.
pub(super) async fn run(
    server: &Url,
    api_key: &str,
    input: &Value,
    json_output: bool,
) -> Result<Value, ActionFailure> {
    let address = input["address"]
        .as_str()
        .ok_or_else(|| ActionFailure::new(Exit::Usage, "Provide an SSH address."))?;
    let root = input["root"] == true;
    let mut pending = None;
    let result = tokio::select! {
        biased;
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|_| ActionFailure::new(Exit::Failed, "The interrupt handler could not start."))?;
            Err(ActionFailure::new(Exit::Interrupted, "Host setup stopped."))
        }
        result = install(server, api_key, address, root, json_output, &mut pending) => result,
    };
    let Err(mut failure) = result else {
        return result;
    };
    if let Some(pending) = pending {
        if pending.deciding {
            if failure.exit != Exit::Interrupted {
                failure.exit = Exit::Partial;
                failure.details =
                    Some("Run the same host add command to recover this attempt.".to_owned());
            }
        } else if !matches!(
            tokio::time::timeout(REQUEST_TIMEOUT, pending.installation.rollback()).await,
            Ok(Ok(()))
        ) || pending.file.clear().is_err()
        {
            failure.details = Some("Run the same host add command to finish cleanup.".to_owned());
        }
    }
    Err(failure)
}

/// Enroll with the verified release using the same SSH session that passed the probe.
async fn install(
    server: &Url,
    api_key: &str,
    address: &str,
    root: bool,
    json_output: bool,
    pending: &mut Option<Pending>,
) -> Result<Value, ActionFailure> {
    let destination = Destination::parse(address).map_err(ssh_failure)?;
    let origin = server.origin().ascii_serialization();
    let config = sign_in::credential_directory().map_err(|_| receipt_failure())?;
    let file = AttemptFile::open(&config, &origin, address, root).map_err(|_| receipt_failure())?;
    let previous = file.read().map_err(|_| receipt_failure())?;
    if let Some(previous) = &previous {
        completion(server, api_key, address, previous).await?;
    }
    let ssh = local_transport()?;
    let session = open(
        &ssh,
        destination,
        json_output,
        previous.as_ref().map(|prior| &prior.ssh_target),
    )
    .await?;
    let ssh_target = session.direct_target().ok_or_else(endpoint_failure)?;
    if previous
        .as_ref()
        .is_some_and(|prior| prior.ssh_target != ssh_target)
    {
        return Err(endpoint_failure());
    }
    let mut style = OutputStyle::for_progress(
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
        json_output,
    );
    // Each phase prints once. Waiting for SSH or the server does not wake a renderer.
    if style.progress == infraternal_plugin_api::present::ProgressMode::Animated {
        style.progress = infraternal_plugin_api::present::ProgressMode::StaticLine;
    }
    let _phase = Progress::start("Checking the target over SSH", style, Tone::Attention);
    let check = session
        .run(CHECK_SCRIPT, Input::Empty)
        .await
        .map_err(ssh_failure)?;
    let facts = Check::parse(&check.stdout).map_err(ssh_failure)?;
    let mode = if root {
        InstallMode::Root
    } else {
        InstallMode::Rootless
    };
    facts.authorize_mode(mode).map_err(ssh_failure)?;
    let report = String::from_utf8(check.stdout).map_err(|_| protocol_failure())?;
    if let Some(previous) = previous {
        // An interactive login can take arbitrarily long. Re-read authority and
        // the durable decision on the matched endpoint before touching the journal.
        let decision = completion(server, api_key, address, &previous).await?;
        let host = previous.cleanup.host();
        let target = target_for(address, mode, host);
        let installation = Installation::resume_cleanup(session.clone(), &target, previous.cleanup)
            .map_err(ssh_failure)?;
        match decision {
            Completion::Complete => {
                let installed = previous.installed.ok_or_else(receipt_failure)?;
                installation.commit_direct().await.map_err(ssh_failure)?;
                file.clear().map_err(|_| receipt_failure())?;
                return Ok(done(host, installed));
            }
            Completion::Retired | Completion::Unregistered => {
                installation.rollback().await.map_err(ssh_failure)?;
                if matches!(decision, Completion::Retired) {
                    installation
                        .uninstall_committed()
                        .await
                        .map_err(ssh_failure)?;
                }
                file.clear().map_err(|_| receipt_failure())?;
            }
            Completion::Pending | Completion::Unmatched => return Err(account_failure()),
        }
    }

    let mut socket = connect(server, api_key).await?;
    let target = SetupTarget {
        address: address.to_owned(),
        root,
        check: report,
    };
    send(
        &mut socket,
        serde_json::to_string(&target).map_err(|_| protocol_failure())?,
    )
    .await?;
    let release: ReleaseReference = serde_json::from_value(
        tokio::time::timeout(REQUEST_TIMEOUT, event(&mut socket))
            .await
            .map_err(|_| protocol_failure())??,
    )
    .map_err(|_| protocol_failure())?;
    let target = target_for(address, mode, release.host_id);
    let installation =
        Installation::new_pending(session, &target, release.host_id, HostTrust::NoPrograms)
            .map_err(ssh_failure)?;
    let mut receipt = Receipt {
        cleanup: installation.cleanup_coordinates(),
        person_id: release.person_id,
        ssh_target,
        installed: None,
    };
    file.write(&receipt).map_err(|_| receipt_failure())?;
    let pending = pending.insert(Pending {
        file,
        installation,
        deciding: false,
    });

    let _phase = Progress::start("Verifying the target's download", style, Tone::Attention);
    let key_digest = stage(
        &mut socket,
        &pending.installation,
        &release.version,
        facts.architecture,
        &origin,
    )
    .await?;
    let request =
        serde_json::to_string(&JoinRequest { key_digest }).map_err(|_| protocol_failure())?;
    send(&mut socket, request).await?;
    let _phase = Progress::start(
        "Joining the target and checking a terminal",
        style,
        Tone::Attention,
    );
    let material = tokio::time::timeout(
        REQUEST_TIMEOUT,
        invite(&mut socket, release.host_id, &origin),
    )
    .await
    .map_err(|_| protocol_failure())??;
    let linger = pending
        .installation
        .setup(&material)
        .await
        .map_err(ssh_failure)?;
    drop(material);
    let installed = Installed {
        linger,
        alias_skipped: pending.installation.alias_skipped(),
    };
    receipt.installed = Some(installed);
    pending
        .file
        .write(&receipt)
        .map_err(|_| receipt_failure())?;
    pending.deciding = true;
    send(&mut socket, "started".to_owned()).await?;
    let message = tokio::time::timeout(PROOF_TIMEOUT, receive(&mut socket))
        .await
        .map_err(|_| protocol_failure())??;
    let Message::Text(reply) = message else {
        return Err(protocol_failure());
    };
    let result: Value = serde_json::from_str(&reply).map_err(|_| protocol_failure())?;
    if result["step"] == "failed" {
        pending.deciding = false;
        return Err(host_setup_failure(result));
    }
    if result["step"] != "done" || result["host_id"] != release.host_id.to_string() {
        return Err(protocol_failure());
    }
    pending
        .installation
        .commit_direct()
        .await
        .map_err(ssh_failure)?;
    pending.file.clear().map_err(|_| receipt_failure())?;
    Ok(done(release.host_id, installed))
}

/// Forward only validated public byte counts, with no periodic wakeup during a stall.
async fn stage(
    socket: &mut SetupSocket,
    installation: &Installation,
    version: &str,
    architecture: infraternal_plugin_ssh::probe::Architecture,
    origin: &str,
) -> Result<[u8; 32], ActionFailure> {
    let (saved, mut progress) = tokio::sync::watch::channel(0_u64);
    let download = installation.download_join_key(version, architecture, origin, &saved);
    tokio::pin!(download);
    let mut last_sent = None;
    loop {
        tokio::select! {
            biased;
            result = &mut download => return result.map_err(ssh_failure),
            response = event(socket) => {
                response?;
                return Err(protocol_failure());
            }
            updated = progress.changed() => {
                updated.map_err(|_| protocol_failure())?;
                let saved_bytes = *progress.borrow_and_update();
                let now = tokio::time::Instant::now();
                if last_sent.is_none_or(|sent| now - sent >= Duration::from_secs(5)) {
                    let receipt = StagingProgress { saved_bytes };
                    let message = serde_json::to_string(&receipt).map_err(|_| protocol_failure())?;
                    tokio::time::timeout(REQUEST_TIMEOUT, send(socket, message))
                        .await.map_err(|_| protocol_failure())??;
                    last_sent = Some(now);
                }
            }
        }
    }
}

/// Preserve both the original target and the receipt when authority does not match.
fn account_failure() -> ActionFailure {
    ActionFailure::new(
        Exit::Partial,
        "The server could not match the saved setup to this account and host. Sign in as the original Owner and retry the same command.",
    )
}

/// A matching coordinator row alone cannot authorize replay on a different SSH host.
fn endpoint_failure() -> ActionFailure {
    ActionFailure::new(
        Exit::Partial,
        "The authenticated SSH target could not be matched to the setup. Check the SSH address and host key before retrying.",
    )
}

/// Both fresh setup and retry use the same exact target coordinates.
fn target_for(address: &str, mode: InstallMode, host: uuid::Uuid) -> Target {
    Target {
        id: host.to_string(),
        address: TargetAddress::Manual(address.to_owned()),
        credential: None,
        mode,
        root_consent: mode == InstallMode::Root,
    }
}

/// Query before touching an earlier journal whose completion receipt was lost.
async fn completion(
    server: &Url,
    api_key: &str,
    address: &str,
    previous: &Receipt,
) -> Result<Completion, ActionFailure> {
    let mut socket = connect(server, api_key).await?;
    let request = ResumeRequest {
        host_id: previous.cleanup.host(),
        person_id: previous.person_id.clone(),
        address: address.to_owned(),
    };
    send(
        &mut socket,
        serde_json::to_string(&request).map_err(|_| protocol_failure())?,
    )
    .await?;
    let reply = tokio::time::timeout(REQUEST_TIMEOUT, event(&mut socket))
        .await
        .map_err(|_| protocol_failure())??;
    let decision = serde_json::from_value(reply).map_err(|_| protocol_failure())?;
    match decision {
        Completion::Pending => Err(ActionFailure::new(
            Exit::Partial,
            "The server is still resolving this host setup. Retry the same command.",
        )),
        Completion::Unmatched => Err(account_failure()),
        Completion::Unregistered if previous.installed.is_some() => Err(account_failure()),
        _ => Ok(decision),
    }
}

/// Preserve the original user-visible policy and alias result on retry.
fn done(host: uuid::Uuid, installed: Installed) -> Value {
    json!({"step":"done","host_id":host,"message":"Host setup completed.",
        "linger":installed.linger,"alias_skipped":installed.alias_skipped})
}

/// A local receipt must be available before setup can write anything to the target.
fn receipt_failure() -> ActionFailure {
    ActionFailure::new(
        Exit::Failed,
        "The private host setup receipt is unavailable. Check whether another setup is running.",
    )
}

/// Keep app-managed fingerprints beside the CLI's device key configuration.
fn local_transport() -> Result<TrustedOpenSsh, ActionFailure> {
    let state = sign_in::credential_directory().map_err(|_| {
        ActionFailure::new(
            Exit::Failed,
            "The private CLI configuration directory is unavailable.",
        )
    })?;
    let executable = std::env::current_exe().map_err(|_| protocol_failure())?;
    let mut scratch = infraternal_plugin_ssh::credentials::runtime_root();
    if !scratch.parent().is_some_and(std::path::Path::is_dir) {
        scratch = std::path::PathBuf::from(format!("/tmp/if-ssh-{}", nix::unistd::geteuid()));
    }
    Ok(TrustedOpenSsh::new(
        OpenSsh {
            ssh: "ssh".into(),
            ssh_agent: "ssh-agent".into(),
            ssh_add: "ssh-add".into(),
            ssh_keyscan: "ssh-keyscan".into(),
            ssh_keygen: "ssh-keygen".into(),
            askpass_binary: executable,
            tcp_connector: None,
            scratch,
            command_timeout: Duration::from_secs(30),
        },
        state.join("ssh-host-pins"),
    ))
}

/// Pin only the exact locally confirmed observation, never a changed key.
async fn open(
    ssh: &TrustedOpenSsh,
    destination: Destination,
    json_output: bool,
    expected: Option<&DirectTarget>,
) -> Result<Arc<dyn SshSession>, ActionFailure> {
    let mut confirmed = None;
    // On a retry the local-agent public-key login may reach a changed target before its receipt
    // is checked. That login sends a signature, never a password, and agent forwarding is
    // off, so no secret leaves this device. Only the password step waits for the receipt.
    let mut result = ssh
        .open_direct(destination.clone(), Credentials::LocalAgent, expected)
        .await;
    if expected.is_none()
        && let Err(failure) = &result
        && !failure.host_key_changed
        && let Some(challenge) = failure.host_key_challenge()
        && let Some(fingerprint) = failure.fingerprints.first()
    {
        let prompt = format!(
            "SSH host key for {} is {fingerprint}. Check it with the host operator, then type yes to trust it: ",
            destination.host()
        );
        let answer = prompt_tty(&prompt, false, json_output)
            .await
            .ok_or_else(|| {
                ActionFailure::new(
                    Exit::NotAllowed,
                    format!("Verify SSH host key {fingerprint} in a terminal before retrying."),
                )
            })?;
        if answer.expose() != b"yes" {
            return Err(ActionFailure::new(
                Exit::NotAllowed,
                "The SSH host key was not accepted.",
            ));
        }
        let key = ssh
            .confirm(
                destination.clone(),
                &challenge.to_string(),
                fingerprint,
                &LocalConfirmation,
            )
            .await
            .map_err(ssh_failure)?;
        result = ssh
            .open_confirmed(destination.clone(), Credentials::LocalAgent, &key)
            .await;
        confirmed = Some(key);
    }
    if let Err(failure) = &result
        && failure.kind == FailureKind::Auth
    {
        let password = prompt_tty("SSH password: ", true, json_output).await.ok_or_else(|| {
            ActionFailure::new(Exit::NotAllowed, "SSH authentication failed. Load your key into your local SSH agent, or retry in a terminal to enter a password.")
        })?;
        let credential = Credentials::Password(password);
        result = if let Some(key) = &confirmed {
            ssh.open_confirmed(destination, credential, key).await
        } else {
            ssh.open_direct(destination, credential, expected).await
        };
    }
    result.map_err(ssh_failure)
}

/// The local approval was read from this process's controlling terminal.
struct LocalConfirmation;

impl ConfirmationAuthority for LocalConfirmation {
    /// Local host-key trust belongs to the OS account, independent of server sign-in.
    fn authorize(&self) -> Operation<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Restore the original terminal mode on success, refusal and cancellation.
struct PromptTerminal {
    tty: Registration<OwnedFd>,
    original: Option<nix::sys::termios::Termios>,
}

impl Drop for PromptTerminal {
    /// Restore echo before any cleanup command or exit writes to the terminal.
    fn drop(&mut self) {
        if let Some(original) = &self.original {
            let _ = nix::sys::termios::tcsetattr(
                self.tty.get_ref(),
                nix::sys::termios::SetArg::TCSANOW,
                original,
            );
            let _ = nix::unistd::write(self.tty.get_ref(), b"\n");
        }
    }
}

/// Read a bounded response using the controlling terminal, with cancellation-safe echo.
/// `None` when there is no terminal, `--json` was asked for, or the answer is empty or too long.
pub(crate) async fn prompt_tty(prompt: &str, hidden: bool, json_output: bool) -> Option<Secret> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    if json_output || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open("/dev/tty")
        .ok()?;
    let tty = Registration::new(file.into()).ok()?;
    let mut terminal = PromptTerminal {
        tty,
        original: None,
    };
    if hidden {
        let original = tcgetattr(terminal.tty.get_ref()).ok()?;
        let mut no_echo = original.clone();
        no_echo.local_flags.remove(LocalFlags::ECHO);
        tcsetattr(terminal.tty.get_ref(), SetArg::TCSAFLUSH, &no_echo).ok()?;
        terminal.original = Some(original);
    }
    if nix::unistd::write(terminal.tty.get_ref(), prompt.as_bytes()).ok()? != prompt.len() {
        return None;
    }
    let mut input = Zeroizing::new(vec![0_u8; 16386]);
    loop {
        let mut ready = terminal.tty.readable().await.ok()?;
        if let Ok(read) =
            ready.try_io(|tty| nix::unistd::read(tty, &mut input).map_err(std::io::Error::from))
        {
            let len = read.ok()?;
            let line = input[..len].strip_suffix(b"\n")?;
            if line.is_empty()
                || line.len() > 16384
                || line.iter().any(|b| matches!(*b, 0 | b'\r' | b'\n'))
            {
                return None;
            }
            return Some(Secret::new(line.to_vec()));
        }
    }
}

/// Authenticate one bounded WebSocket to the already selected server.
async fn connect(server: &Url, api_key: &str) -> Result<SetupSocket, ActionFailure> {
    let authority = host_header(server);
    let mut request = format!("wss://{authority}{PATH}")
        .into_client_request()
        .map_err(|_| protocol_failure())?;
    request.headers_mut().insert(
        AUTHORIZATION,
        bearer_header(api_key).map_err(|()| protocol_failure())?,
    );
    // The server's audit names the client surface, as for every other CLI action.
    request.headers_mut().insert(
        SURFACE_HEADER,
        HeaderValue::from_static(Surface::Cli.label()),
    );
    let stream = tokio::time::timeout(REQUEST_TIMEOUT, tls_stream(server))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| {
            ActionFailure::new(
                Exit::Unreachable,
                "The server could not be reached securely.",
            )
        })?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(8192))
        .max_frame_size(Some(8192));
    tokio::time::timeout(
        REQUEST_TIMEOUT,
        client_async_with_config(request, stream, Some(config)),
    )
    .await
    .map_err(|_| protocol_failure())?
    .map(|(socket, _)| socket)
    .map_err(|error| match error {
        Error::Http(response) => status_failure(response.status()),
        _ => protocol_failure(),
    })
}

/// Write public enrollment metadata only.
async fn send(socket: &mut SetupSocket, text: String) -> Result<(), ActionFailure> {
    socket
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| protocol_failure())
}

/// Read a server response, flushing the WebSocket's automatic pong when needed.
async fn receive(socket: &mut SetupSocket) -> Result<Message, ActionFailure> {
    loop {
        match socket.next().await {
            Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => return Ok(message),
            Some(Ok(Message::Ping(_))) => socket.flush().await.map_err(|_| protocol_failure())?,
            Some(Ok(Message::Pong(_))) => {}
            _ => return Err(protocol_failure()),
        }
    }
}

/// Decode a public event without exposing the invitation's binary response.
async fn event(socket: &mut SetupSocket) -> Result<Value, ActionFailure> {
    match receive(socket).await? {
        Message::Text(text) => decode_event(&text),
        _ => Err(protocol_failure()),
    }
}

/// Bind invitation stdin to this attempt's UUID and the selected HTTPS origin.
async fn invite(
    socket: &mut SetupSocket,
    host: uuid::Uuid,
    origin: &str,
) -> Result<JoinMaterial, ActionFailure> {
    /// Borrow the public envelope fields without decoding or copying the token.
    #[derive(serde::Deserialize)]
    struct Binding<'a> {
        host_id: uuid::Uuid,
        public_origin: &'a str,
    }
    let bytes = match receive(socket).await? {
        Message::Binary(bytes) => bytes,
        Message::Text(text) => return decode_event(&text).and_then(|_| Err(protocol_failure())),
        _ => return Err(protocol_failure()),
    };
    let binding: Binding<'_> = serde_json::from_slice(&bytes).map_err(|_| protocol_failure())?;
    if binding.host_id != host || binding.public_origin != origin {
        return Err(protocol_failure());
    }
    Ok(JoinMaterial {
        host,
        url: format!("{origin}/remote/join"),
        stdin: Secret::new(bytes.to_vec()),
    })
}

/// Keep existing setup failure and exit code presentation.
fn decode_event(text: &str) -> Result<Value, ActionFailure> {
    let event: Value = serde_json::from_str(text).map_err(|_| protocol_failure())?;
    if is_challenge(&event) {
        return Err(challenge_failure(event));
    }
    if event["step"] == "failed" {
        return Err(host_setup_failure(event));
    }
    if event.get("error").is_some() {
        return Err(bootstrap_event_failure(event));
    }
    Ok(event)
}

/// Translate fixed SSH errors without printing raw target output.
fn ssh_failure(failure: Failure) -> ActionFailure {
    let exit = match failure.kind {
        FailureKind::Unreachable => Exit::Unreachable,
        FailureKind::Auth | FailureKind::HostKey => Exit::NotAllowed,
        _ => Exit::Failed,
    };
    let details = failure.log_tail.join("\n");
    let mut result = ActionFailure::new(exit, failure.message);
    result.data = json!({ "failure": serde_json::to_value(failure).unwrap_or_default() });
    if !details.is_empty() {
        result.details = Some(details);
    }
    result
}

/// Refuse incorrect or incomplete public setup messages.
fn protocol_failure() -> ActionFailure {
    ActionFailure::new(
        Exit::Failed,
        "The direct host setup connection could not be completed.",
    )
}

/// Print the normal cancel result after cleanup, then end by SIGINT (D305).
pub(super) fn interrupted(command: &str, json_output: bool) -> ! {
    if json_output {
        let _ = std::io::stdout()
            .lock()
            .write_all(&interrupted_notice(command));
    } else {
        eprintln!("Host setup stopped.");
    }
    infraternal_shim::exit_by_signal(nix::sys::signal::Signal::SIGINT)
}

#[cfg(test)]
mod tests {
    //! `open` must hold a retry to the saved target. A stand-in `ssh` answers only `-G` from the
    //! real client and leaves a marker file when anything starts a connection.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use infraternal_plugin_ssh::{model::Destination, openssh::OpenSsh, trust::TrustedOpenSsh};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    /// The target a first run saved, for an address that no longer matches `fixture.invalid`.
    fn saved(host: &str) -> DirectTarget {
        serde_json::from_value(json!({
            "user": "user", "host": host, "port": 22,
            "peer": "127.0.0.1", "fingerprint": format!("SHA256:{}", "a".repeat(43)),
        }))
        .unwrap()
    }

    /// A scratch root that its owner removes on drop, also when an assertion fails.
    struct Root(std::path::PathBuf);
    impl Drop for Root {
        /// Remove the root and everything the stand-in left in it.
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A private root with a stand-in `ssh`. Returns the trust store and the root.
    fn rig() -> (TrustedOpenSsh, Root) {
        let root = std::env::temp_dir().join(format!(
            "o-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let config = root.join("config");
        std::fs::write(
            &config,
            "Host *\n GlobalKnownHostsFile /dev/null\n UserKnownHostsFile /dev/null\n IdentityFile none\n",
        )
        .unwrap();
        let ssh = root.join("ssh");
        std::fs::write(
            &ssh,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -G ] && exec /usr/bin/ssh -F '{}' \"$@\"; done\n: > '{}/spawned'\necho 'Host key verification failed.' >&2\nexit 255\n",
                config.display(),
                root.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let trust = TrustedOpenSsh::new(
            OpenSsh {
                ssh,
                ssh_agent: "unused".into(),
                ssh_add: "unused".into(),
                ssh_keyscan: "unused".into(),
                ssh_keygen: "/usr/bin/ssh-keygen".into(),
                askpass_binary: "unused".into(),
                tcp_connector: None,
                scratch: root.clone(),
                command_timeout: Duration::from_secs(5),
            },
            root.join("pins"),
        );
        (trust, Root(root))
    }

    /// A retry whose alias now selects another host stops before any SSH connection starts.
    #[tokio::test]
    async fn a_retry_to_a_changed_target_starts_no_connection() {
        let (trust, root) = rig();
        let destination = Destination::parse("user@fixture.invalid").unwrap();
        let expected = saved("original.invalid");
        let refused = open(&trust, destination.clone(), true, Some(&expected)).await;
        assert!(refused.is_err(), "a changed target must refuse");
        assert!(!root.0.join("spawned").exists(), "no connection may start");
        // Control: a first run (no saved target) does start one, so the marker works.
        let _ = open(&trust, destination, true, None).await;
        assert!(root.0.join("spawned").exists());
    }
}
