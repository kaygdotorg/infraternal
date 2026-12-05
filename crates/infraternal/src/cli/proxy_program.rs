//! account identity and request commands for the credential proxy (D415).

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use clap::ArgMatches;
#[cfg(feature = "remote")]
use infraternal_plugin_secrets::proxy_policy::Credential;
use infraternal_plugin_secrets::proxy_policy::RenewalKey;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    process::ExitCode,
};
#[cfg(feature = "remote")]
use std::{io::Read as _, os::unix::fs::MetadataExt as _, path::Path};
use uuid::Uuid;
#[cfg(feature = "remote")]
use zeroize::Zeroizing;

/// Handle account commands separately from the proxy node's root operator commands.
pub(super) fn run(command: &str, matches: &ArgMatches, json_output: bool) -> ExitCode {
    let result = match command {
        "secrets identity init" => identity(matches).map(ProgramOutput::Public),
        #[cfg(feature = "remote")]
        "secrets use" => request(matches).map(ProgramOutput::Private),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    };
    let (state, exit, message, data) = match result {
        Ok(result) => {
            let status = result.status();
            if status == Some(428) {
                (
                    CommandState::Refused,
                    Exit::NotAllowed,
                    "This key needs a host decision in the app.",
                    result,
                )
            } else if status.is_some_and(|status| status >= 400) {
                (
                    CommandState::Failed,
                    Exit::Failed,
                    "The credential proxy request failed.",
                    result,
                )
            } else {
                (
                    CommandState::Ready,
                    Exit::Ok,
                    "Credential proxy command completed.",
                    result,
                )
            }
        }
        Err(error) => {
            let (exit, message) = match error.kind() {
                io::ErrorKind::AlreadyExists => {
                    (Exit::Failed, "That account identity file exists.")
                }
                io::ErrorKind::PermissionDenied => (
                    Exit::NotAllowed,
                    "The proxy refused this account or request.",
                ),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => (
                    Exit::Usage,
                    "Provide a mesh proxy address, approved grant, and private account identity.",
                ),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut => {
                    (Exit::Unreachable, "The credential proxy did not answer.")
                }
                _ => (
                    Exit::Failed,
                    "The credential proxy could not complete the request.",
                ),
            };
            (
                CommandState::Failed,
                exit,
                message,
                ProgramOutput::Public(json!({})),
            )
        }
    };
    match data {
        ProgramOutput::Public(data) => emit(
            CommandResult::new(command, state, message, data),
            json_output,
            exit,
        ),
        #[cfg(feature = "remote")]
        ProgramOutput::Private(reply) => reply.emit(command, state, message, json_output, exit),
    }
}

/// Separate public account fields from bytes owned by the wiping reply path.
enum ProgramOutput {
    /// Identity output and fixed failures have no received body.
    Public(Value),
    /// Received replies are kept out of untyped JSON and the ordinary text renderer.
    #[cfg(feature = "remote")]
    Private(ProxyReply),
}

impl ProgramOutput {
    /// Only an HTTP reply has an upstream status.
    fn status(&self) -> Option<u16> {
        match self {
            Self::Public(_) => None,
            #[cfg(feature = "remote")]
            Self::Private(reply) => Some(reply.status),
        }
    }
}

/// Received response bytes and public protocol metadata.
#[cfg(feature = "remote")]
struct ProxyReply {
    /// Effective HTTP status.
    status: u16,
    /// Wiping aggregate, moved from the HTTP receiver.
    body: Zeroizing<Vec<u8>>,
    /// Whether the external endpoint omitted hybrid TLS.
    classical_tls: bool,
}

#[cfg(feature = "remote")]
impl ProxyReply {
    /// Borrow UTF-8 from the owner. Encode binary data directly into wipeable bytes.
    fn emit(
        self,
        command: &str,
        state: CommandState,
        message: &str,
        json: bool,
        exit: Exit,
    ) -> ExitCode {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        #[derive(serde::Serialize)]
        struct Data<'a> {
            status: u16,
            #[serde(skip_serializing_if = "Option::is_none")]
            body: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            body_base64: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            upstream_tls: Option<&'static str>,
        }

        let mut encoded = Zeroizing::new(Vec::new());
        let (body, body_base64) = if let Ok(text) = std::str::from_utf8(&self.body) {
            (Some(text), None)
        } else {
            let Some(size) = base64::encoded_len(self.body.len(), true) else {
                return ExitCode::from(Exit::Failed.code());
            };
            encoded.resize(size, 0);
            let Ok(written) = STANDARD.encode_slice(self.body.as_slice(), encoded.as_mut_slice())
            else {
                return ExitCode::from(Exit::Failed.code());
            };
            (None, std::str::from_utf8(&encoded[..written]).ok())
        };
        let data = Data {
            status: self.status,
            body,
            body_base64,
            upstream_tls: self.classical_tls.then_some("not post-quantum"),
        };
        super::output::emit_private(
            CommandResult::new(command, state, message, data),
            json,
            exit,
            body.or(body_base64).unwrap_or_default(),
            body_base64.is_some(),
            self.status,
            self.classical_tls,
        )
    }
}

/// Create one private local renewal identity and print only its public grant fields.
fn identity(matches: &ArgMatches) -> io::Result<Value> {
    let file = matches
        .get_one::<String>("proof_file")
        .ok_or(io::ErrorKind::InvalidInput)?;
    let uid = nix::unistd::Uid::effective().as_raw();
    let proof = RenewalKey::generate()?;
    let mut identity = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(file)?;
    identity.write_all(&uid.to_be_bytes())?;
    identity.write_all(proof.as_bytes())?;
    identity.sync_all()?;
    Ok(json!({"uid":uid,"renewal_verifier":proof.verifier()}))
}

/// Load exactly one user's owner-only, non-linked account identity file.
#[cfg(feature = "remote")]
fn read_proof(path: &Path) -> io::Result<RenewalKey> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() != 36
        || metadata.nlink() != 1
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut uid = [0; 4];
    file.read_exact(&mut uid)?;
    if u32::from_be_bytes(uid) != nix::unistd::Uid::effective().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut proof = Zeroizing::new([0; 32]);
    file.read_exact(proof.as_mut())?;
    Ok(RenewalKey::from_bytes(&proof))
}

/// Renew and call over the selected mesh address. Request bodies come from stdin.
#[cfg(feature = "remote")]
fn request(matches: &ArgMatches) -> io::Result<ProxyReply> {
    use infraternal_plugin_secrets::{proxy_http::HttpsEndpoint, proxy_policy::Destination};
    use std::{
        io::IsTerminal as _,
        net::{IpAddr, SocketAddr},
    };
    let input = |name| {
        matches
            .get_one::<String>(name)
            .map(String::as_str)
            .ok_or(io::ErrorKind::InvalidInput)
    };
    let address = input("proxy")?
        .parse::<IpAddr>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let address = SocketAddr::new(address, infraternal_plugin_secrets::proxy_node::PORT);
    let grant = Uuid::parse_str(input("grant")?).map_err(|_| io::ErrorKind::InvalidInput)?;
    let pin = infraternal_plugin_secrets::proxy_tls::parse_pin(input("proxy_identity")?)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let proof_file = Path::new(input("proof_file")?);
    let method = input("method")?;
    let url = input("url")?;
    if HttpsEndpoint::new(&Destination {
        method: method.into(),
        url: url.into(),
    })
    .is_none()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut body = Vec::new();
    if !io::stdin().is_terminal() {
        io::stdin()
            .lock()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut body)?;
    }
    if body.len() > 1024 * 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    crate::block_on(&runtime, async move {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let target = ProxyTarget {
            address,
            grant,
            pin,
        };
        let use_request = |credential: Credential, body| async move {
            target
                .send(
                    "/use",
                    method,
                    Some(url),
                    "Bearer ",
                    &credential.encode(),
                    body,
                )
                .await
        };
        let body: bytes::Bytes = body.into();
        let cached = target.read_cached(proof_file);
        let response = if let Some(credential) = cached {
            let reply = use_request(credential, body.clone()).await?;
            (reply.0 != hyper::StatusCode::UNAUTHORIZED).then_some(reply)
        } else {
            None
        };
        let (status, body, classical_tls) = if let Some(reply) = response {
            reply
        } else {
            let proof = read_proof(proof_file)?;
            let proof = Zeroizing::new(URL_SAFE_NO_PAD.encode(proof.as_bytes()));
            let renewed = target
                .send(
                    "/renew",
                    "POST",
                    None,
                    "Renewal ",
                    &proof,
                    bytes::Bytes::new(),
                )
                .await?;
            if renewed.0 != hyper::StatusCode::OK {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let credential = parse_credential(&renewed.1).ok_or(io::ErrorKind::InvalidData)?;
            target.cache(proof_file, &renewed.1);
            use_request(credential, body).await?
        };
        if classical_tls {
            eprintln!("The external service connection is not post-quantum.");
        }
        Ok(ProxyReply {
            status: status.as_u16(),
            body,
            classical_tls,
        })
    })
}

/// One approved grant used through a pinned proxy endpoint.
#[cfg(feature = "remote")]
#[derive(Clone, Copy)]
struct ProxyTarget {
    /// Mesh address supplied by the operator.
    address: std::net::SocketAddr,
    /// App-approved scope.
    grant: Uuid,
    /// TLS subject public key fingerprint in the same approval receipt.
    pin: [u8; 32],
}

/// Decode the short bearer without including it in any error.
#[cfg(feature = "remote")]
fn parse_credential(encoded: &[u8]) -> Option<Credential> {
    Credential::decode(std::str::from_utf8(encoded).ok()?).ok()
}

/// Reuse one short credential per private account identity.
#[cfg(feature = "remote")]
impl ProxyTarget {
    /// Use one sibling cache file, with the grant and proxy pin bound in its first 48 bytes.
    fn cache_path(file: &Path) -> std::path::PathBuf {
        let mut path = file.as_os_str().to_owned();
        path.push(".credential");
        path.into()
    }

    /// Load a current cached credential only from an owner-only ordinary file.
    fn read_cached(self, proof: &Path) -> Option<Credential> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(Self::cache_path(proof))
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file()
            || metadata.len() != 102
            || metadata.nlink() != 1
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return None;
        }
        let mut bytes = Zeroizing::new([0; 102]);
        file.read_exact(bytes.as_mut()).ok()?;
        if bytes[..16] != *self.grant.as_bytes() || bytes[16..48] != self.pin {
            return None;
        }
        let credential = parse_credential(&bytes[48..])?;
        let elapsed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        let time = i64::try_from(elapsed.as_secs()).ok()?;
        (credential.expires_at() > time.saturating_add(2)).then_some(credential)
    }

    /// Publish a complete private cache file. A failed cache write does not fail a request.
    fn cache(self, proof: &Path, credential: &[u8]) {
        let path = Self::cache_path(proof);
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(".{}", Uuid::new_v4()));
        let temp = std::path::PathBuf::from(temp);
        let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&temp)
        else {
            return;
        };
        let result = file
            .write_all(self.grant.as_bytes())
            .and_then(|()| file.write_all(&self.pin))
            .and_then(|()| file.write_all(credential));
        drop(file);
        if result.and_then(|()| std::fs::rename(&temp, path)).is_err() {
            let _ = std::fs::remove_file(temp);
        }
    }

    /// Exchange one small control or use request without forwarding server diagnostics.
    async fn send(
        self,
        path: &str,
        method: &str,
        endpoint: Option<&str>,
        scheme: &str,
        proof: &str,
        body: bytes::Bytes,
    ) -> io::Result<(hyper::StatusCode, Zeroizing<Vec<u8>>, bool)> {
        use http_body_util::{BodyExt as _, Full, Limited};
        use hyper::{Request, header};
        use hyper_util::rt::TokioIo;
        use infraternal_plugin_secrets::proxy_http::{SensitiveHeaderIo, wiping_header};
        tokio::time::timeout(std::time::Duration::from_secs(20), async move {
            let socket =
                infraternal_plugin_secrets::proxy_tls::connect(self.address, self.pin).await?;
            let mut authorization = Zeroizing::new(Vec::with_capacity(scheme.len() + proof.len()));
            authorization.extend_from_slice(scheme.as_bytes());
            authorization.extend_from_slice(proof.as_bytes());
            let value = wiping_header(authorization).map_err(|_| io::ErrorKind::InvalidInput)?;
            let transport = SensitiveHeaderIo::new(socket, (header::AUTHORIZATION, value));
            let (mut sender, driver) = hyper::client::conn::http1::Builder::new()
                .writev(true)
                .wipe_read_buffers(true)
                .wipe_write_buffers(true)
                .handshake(TokioIo::new(transport))
                .await
                .map_err(|_| io::ErrorKind::Other)?;
            let max_body = if path == "/renew" {
                128
            } else {
                infraternal_plugin_secrets::proxy_reply::MAX_REPLY_BYTES
            };
            let result = async {
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, self.address.to_string())
                    .header("x-infraternal-grant", self.grant.to_string())
                    .header(header::CONNECTION, "close");
                if let Some(endpoint) = endpoint {
                    request = request.header("x-infraternal-target", endpoint);
                }
                let request = request
                    .body(Full::new(body))
                    .map_err(|_| io::ErrorKind::InvalidInput)?;
                let reply = sender
                    .send_request(request)
                    .await
                    .map_err(|_| io::ErrorKind::Other)?;
                let status = reply.status();
                let classical_tls = reply
                    .headers()
                    .get(infraternal_plugin_secrets::proxy_reply::TLS_NOTICE)
                    .is_some_and(|value| value == "not post-quantum");
                let body = Limited::new(reply.into_body(), max_body)
                    .collect()
                    .await
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                let body =
                    infraternal_plugin_secrets::proxy_reply::copy_received_body(body.aggregate());
                Ok((status, body, classical_tls))
            };
            tokio::pin!(result);
            tokio::select! {
                biased;
                reply = &mut result => reply,
                _ = driver => result.await,
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}
