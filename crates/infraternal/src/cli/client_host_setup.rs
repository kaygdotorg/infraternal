//! Runs direct SSH setup locally and sends only join coordinates to the server.

use super::{
    ActionFailure, bearer_header, bootstrap_event_failure, host_header, host_setup_failure,
    status_failure, tls_stream,
};
use crate::{
    cli::output::{Exit, Progress, interrupted_notice},
    sign_in,
};
use futures_util::{SinkExt, StreamExt};
use hyper::header::AUTHORIZATION;
use infraternal_plugin_api::present::{OutputStyle, Tone};
use infraternal_plugin_ssh::{
    direct_setup::{JoinRequest, PATH, ReleaseReference, SetupTarget},
    install::{Installation, JoinMaterial},
    model::{Destination, Failure, FailureKind, InstallMode, MeshEvidence, Target, TargetAddress},
    openssh::OpenSsh,
    probe::{CHECK_SCRIPT, Check},
    release_check::HostTrust,
    transport::{
        ConfirmationAuthority, Credentials, Input, Operation, Secret, SshSession, SshTransport,
    },
    trust::TrustedOpenSsh,
};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt as _,
    sync::Arc,
    time::Duration,
};
use tokio::{io::unix::AsyncFd, net::TcpStream};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Error, Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use url::Url;
use zeroize::Zeroizing;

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
    let mut installation = None;
    let result = tokio::select! {
        biased;
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|_| ActionFailure::new(Exit::Failed, "The interrupt handler could not start."))?;
            Err(ActionFailure::new(Exit::Interrupted, "Host setup stopped."))
        }
        result = tokio::time::timeout(Duration::from_secs(240), install(
            server, api_key, address, root, json_output, &mut installation,
        )) => result.unwrap_or_else(|_| Err(ActionFailure::new(Exit::Unreachable, "Direct SSH setup timed out."))),
    };
    let Err(mut failure) = result else {
        return result;
    };
    if let Some(installation) = installation {
        if installation.committed() {
            // A lost acknowledgement may mean the server finished. Never undo a
            // committed target based only on a transport error.
            if failure.exit != Exit::Interrupted {
                failure.exit = Exit::Partial;
                failure.message = "The target finished setup, but the server result is unknown. Check the host list before retrying.".to_owned();
            }
        } else if !matches!(
            tokio::time::timeout(Duration::from_secs(10), installation.rollback()).await,
            Ok(Ok(()))
        ) {
            failure.details = Some(
                "The target could not confirm rollback. Check the target before retrying."
                    .to_owned(),
            );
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
    installation: &mut Option<Installation>,
) -> Result<Value, ActionFailure> {
    let destination = Destination::parse(address).map_err(ssh_failure)?;
    let ssh = local_transport()?;
    let session = open(&ssh, destination, json_output).await?;
    let style = OutputStyle::for_progress(
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
        json_output,
    );
    let checking = Progress::start("Checking the target over SSH", style, Tone::Attention);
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
    let release: ReleaseReference =
        serde_json::from_value(event(&mut socket).await?).map_err(|_| protocol_failure())?;
    drop(checking);
    let target = Target {
        id: release.host_id.to_string(),
        address: TargetAddress::Manual(address.to_owned()),
        credential: None,
        mode,
        root_consent: root,
    };
    let install = installation.insert(
        Installation::new_pending(session, &target, release.host_id, HostTrust::NoPrograms)
            .map_err(ssh_failure)?,
    );
    let downloading = Progress::start("Verifying the target's download", style, Tone::Attention);
    let origin = server.origin().ascii_serialization();
    let key_digest = install
        .download_join_key(&release.version, facts.architecture, &origin)
        .await
        .map_err(ssh_failure)?;
    drop(downloading);
    let request = JoinRequest { key_digest };
    let request = serde_json::to_string(&request).map_err(|_| protocol_failure())?;
    send(&mut socket, request).await?;
    let _joining = Progress::start(
        "Joining the target and starting its service",
        style,
        Tone::Attention,
    );
    let material = invite(&mut socket, release.host_id, &origin).await?;
    let linger = install.setup(&material).await.map_err(ssh_failure)?;
    drop(material);
    send(&mut socket, "started".to_owned()).await?;
    if event(&mut socket).await?["step"] != "ready" {
        return Err(protocol_failure());
    }
    install.commit().await.map_err(ssh_failure)?;
    send(&mut socket, "committed".to_owned()).await?;
    let mut result = event(&mut socket).await?;
    if result["step"] != "done" || result["host_id"] != release.host_id.to_string() {
        return Err(protocol_failure());
    }
    result["linger"] = linger.into();
    result["alias_skipped"] = install.alias_skipped().into();
    Ok(result)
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
) -> Result<Arc<dyn SshSession>, ActionFailure> {
    let mesh = MeshEvidence::default();
    let mut result = ssh
        .open(destination.clone(), Credentials::LocalAgent, mesh)
        .await;
    if let Err(failure) = &result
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
        ssh.confirm_host_key(
            destination.clone(),
            &challenge.to_string(),
            fingerprint,
            &LocalConfirmation,
        )
        .await
        .map_err(ssh_failure)?;
        result = ssh
            .open(destination.clone(), Credentials::LocalAgent, mesh)
            .await;
    }
    if let Err(failure) = &result
        && failure.kind == FailureKind::Auth
    {
        let password = prompt_tty("SSH password: ", true, json_output).await.ok_or_else(|| {
            ActionFailure::new(Exit::NotAllowed, "SSH authentication failed. Load your key into your local SSH agent, or retry in a terminal to enter a password.")
        })?;
        result = ssh
            .open(destination, Credentials::Password(password), mesh)
            .await;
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
    tty: AsyncFd<File>,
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
            let _ = writeln!(self.tty.get_ref());
        }
    }
}

/// Read a bounded response using the controlling terminal, with cancellation-safe echo.
async fn prompt_tty(prompt: &str, hidden: bool, json_output: bool) -> Option<Secret> {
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
    let tty = AsyncFd::new(file).ok()?;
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
    terminal.tty.get_ref().write_all(prompt.as_bytes()).ok()?;
    let mut input = Zeroizing::new(vec![0_u8; 16386]);
    loop {
        let mut ready = terminal.tty.readable().await.ok()?;
        if let Ok(read) = ready.try_io(|tty| tty.get_ref().read(&mut input)) {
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
    let stream = tls_stream(server).await.map_err(|()| {
        ActionFailure::new(
            Exit::Unreachable,
            "The server could not be reached securely.",
        )
    })?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(8192))
        .max_frame_size(Some(8192));
    client_async_with_config(request, stream, Some(config))
        .await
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
