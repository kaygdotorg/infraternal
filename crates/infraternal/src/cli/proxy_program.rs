//! Program identity and request commands for the credential proxy (D415).

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use clap::ArgMatches;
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

/// Handle program commands separately from the proxy node's root operator commands.
pub(super) fn run(command: &str, matches: &ArgMatches, json_output: bool) -> ExitCode {
    let result = match command {
        "secrets program init" => identity(matches),
        #[cfg(feature = "remote")]
        "secrets use" => request(matches),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    };
    let (state, exit, message, data) = match result {
        Ok(result) => {
            let status = result["status"].as_u64();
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
                    (Exit::Failed, "That program identity file exists.")
                }
                io::ErrorKind::PermissionDenied => (
                    Exit::NotAllowed,
                    "The proxy refused this program or request.",
                ),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => (
                    Exit::Usage,
                    "Provide a mesh proxy address, approved grant, and private program identity.",
                ),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut => {
                    (Exit::Unreachable, "The credential proxy did not answer.")
                }
                _ => (
                    Exit::Failed,
                    "The credential proxy could not complete the request.",
                ),
            };
            (CommandState::Failed, exit, message, json!({}))
        }
    };
    let body = data["body"]
        .as_str()
        .filter(|body| !body.is_empty())
        .map(|text| {
            text.chars()
                .filter(|char| !char.is_control() || matches!(char, '\n' | '\t'))
                .collect::<String>()
        });
    let mut reply = CommandResult::new(command, state, message, data);
    if !json_output && let Some(body) = body {
        reply = reply.with_body(body);
    }
    emit(reply, json_output, exit)
}

/// Create one private local renewal identity and print only its public grant fields.
fn identity(matches: &ArgMatches) -> io::Result<Value> {
    let file = matches
        .get_one::<String>("proof_file")
        .ok_or(io::ErrorKind::InvalidInput)?;
    let id = Uuid::new_v4();
    let proof = RenewalKey::generate();
    let mut identity = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(file)?;
    identity.write_all(id.as_bytes())?;
    identity.write_all(proof.as_bytes())?;
    identity.sync_all()?;
    Ok(json!({"uid":id.as_bytes(),"renewal_verifier":proof.verifier()}))
}

/// Load exactly one user's owner-only, non-linked program identity file.
#[cfg(feature = "remote")]
fn read_proof(path: &Path) -> io::Result<RenewalKey> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() != 48
        || metadata.nlink() != 1
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut id = [0; 16];
    file.read_exact(&mut id)?;
    let mut proof = Zeroizing::new([0; 32]);
    file.read_exact(proof.as_mut())?;
    Ok(RenewalKey::from_bytes(*proof))
}

/// Renew and call over the selected mesh address. Request bodies come from stdin.
#[cfg(feature = "remote")]
fn request(matches: &ArgMatches) -> io::Result<Value> {
    use infraternal_plugin_secrets::{proxy_http::ReviewedEndpoint, proxy_policy::Destination};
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
    let proof = read_proof(Path::new(input("proof_file")?))?;
    let method = input("method")?;
    let url = input("url")?;
    if ReviewedEndpoint::new(Destination {
        method: method.to_owned(),
        url: url.to_owned(),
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
        let proof = Zeroizing::new(URL_SAFE_NO_PAD.encode(proof.as_bytes()));
        let renewed = send(
            address,
            grant,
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
        let credential = std::str::from_utf8(&renewed.1).map_err(|_| io::ErrorKind::InvalidData)?;
        infraternal_plugin_secrets::proxy_policy::Credential::decode(credential)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let (status, body) = send(
            address,
            grant,
            "/use",
            method,
            Some(url),
            "Bearer ",
            credential,
            body.into(),
        )
        .await?;
        let status = status.as_u16();
        Ok(match std::str::from_utf8(&body) {
            Ok(text) => json!({"status":status,"body":text}),
            Err(_) => json!({
                "status":status,"body_base64":base64::engine::general_purpose::STANDARD.encode(&*body),
            }),
        })
    })
}

/// Exchange one small control or use request without forwarding server diagnostics.
#[cfg(feature = "remote")]
async fn send(
    address: std::net::SocketAddr,
    grant: Uuid,
    path: &str,
    method: &str,
    endpoint: Option<&str>,
    scheme: &str,
    proof: &str,
    body: bytes::Bytes,
) -> io::Result<(hyper::StatusCode, Zeroizing<Vec<u8>>)> {
    use http_body_util::{BodyExt as _, Full, Limited};
    use hyper::{Request, header};
    use hyper_util::rt::TokioIo;
    tokio::time::timeout(std::time::Duration::from_secs(20), async move {
        let socket = tokio::net::TcpStream::connect(address).await?;
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .map_err(|_| io::ErrorKind::Other)?;
        let driver = tokio::spawn(async move {
            let _ = driver.await;
        });
        let max_body = if path == "/renew" {
            128
        } else {
            infraternal_plugin_secrets::proxy_reply::MAX_REPLY_BYTES
        };
        let result = async {
            let mut authorization = Zeroizing::new(String::from(scheme));
            authorization.push_str(proof);
            let mut value = header::HeaderValue::from_bytes(authorization.as_bytes())
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            value.set_sensitive(true);
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, address.to_string())
                .header("x-infraternal-grant", grant.to_string())
                .header(header::AUTHORIZATION, value)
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
            let body = Limited::new(reply.into_body(), max_body)
                .collect()
                .await
                .map_err(|_| io::ErrorKind::InvalidData)?
                .to_bytes();
            Ok((status, Zeroizing::new(body.to_vec())))
        }
        .await;
        driver.abort();
        result
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}
