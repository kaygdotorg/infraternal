//! Measurement driver for the direct terminal path against the server path (#580);
//! never shipped and never a product command.
//!
//! `node` runs on the target machine beside an infraternal agent that already
//! holds a terminal (opened through the server, running `cat` in raw mode). It
//! serves the product's node listener on a given address with a **test** CA,
//! signs one attach permission and writes it, with the client's test key, to a
//! private file. `client` runs where the person would sit: it reads that file,
//! attaches directly and times each key until its echo returns, the same
//! procedure as the server path's measurement, so the two compare key for key.
//!
//! The mesh is stood in for by whatever network carries the two addresses; the
//! listener admits only the named peer address. The test CA and keys are
//! throwaway files of the measurement run.

use infraternal_agent::{
    node_service::{Node, NodeService},
    node_terminals::Terminals,
    sessions,
};
use infraternal_plugin_api::mesh_view::{MeshPeer, MeshView};
use infraternal_plugin_remote::{
    node_fixtures,
    node_permission::{self, Grant, Permission, Scope, Subject},
    node_transport::Client,
    remote_tls::Identity,
};
use infraternal_protocol::Frame;
use openssl::{pkey::PKey, x509::X509};
use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    io::Write,
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// A result whose error is any boxed error, which is all a measurement driver needs.
type Outcome<T> = Result<T, Box<dyn Error>>;

/// `--name value` pairs after the mode.
fn options() -> Outcome<(String, HashMap<String, String>)> {
    let mut arguments = std::env::args().skip(1);
    let mode = arguments.next().ok_or("mode: node or client")?;
    let mut options = HashMap::new();
    while let Some(name) = arguments.next() {
        let value = arguments.next().ok_or("every option takes a value")?;
        options.insert(name.trim_start_matches("--").to_owned(), value);
    }
    Ok((mode, options))
}

/// The value of `--name`, or a complaint that it is missing.
fn option<'a>(options: &'a HashMap<String, String>, name: &str) -> Outcome<&'a str> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing --{name}").into())
}

/// A certificate and key read from two PEM files.
fn identity(certificate: &str, key: &str) -> Outcome<Identity> {
    Ok(Identity {
        certificate: X509::from_pem(&std::fs::read(certificate)?)?,
        key: PKey::private_key_from_pem(&std::fs::read(key)?)?,
    })
}

/// Serve the node listener beside a running infraternal agent and hand over one permission.
async fn node(options: &HashMap<String, String>) -> Outcome<()> {
    let listen: SocketAddr = option(options, "listen")?.parse()?;
    let host: Uuid = option(options, "host")?.parse()?;
    let session: Uuid = option(options, "session")?.parse()?;
    let ca = identity(option(options, "ca")?, option(options, "ca-key")?)?;
    let leaf = identity(option(options, "cert")?, option(options, "key")?)?;
    let state = sessions::state(options.get("state").map(Into::into))?;
    let client = PKey::generate_ed25519()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let grant = node_fixtures::grant_key(&ca);
    let permission = Permission::new(
        Subject::Person(Uuid::new_v4()),
        host,
        Grant::TerminalAttach { session },
        vec![Scope::Read, Scope::Write],
        client
            .raw_public_key()?
            .try_into()
            .map_err(|_| "client key length")?,
        now,
        now + node_permission::MAX_LIFETIME,
    );
    let permission = node_permission::sign(&permission, &grant.certificate, &grant.key)
        .map_err(node_permission::Refused::reason)?;
    let service = NodeService::new(
        Node {
            host,
            roots: vec![ca.certificate.clone()],
            identity: Box::new(move || {
                Ok(Identity {
                    certificate: leaf.certificate.clone(),
                    key: leaf.key.clone(),
                })
            }),
            state: state.clone(),
        },
        vec![Arc::new(Terminals::new(state, std::env::current_exe()?))],
    );
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let (_mesh, views) = tokio::sync::watch::channel(Some(MeshView {
        node: 1,
        addresses: vec![listen.ip()],
        interface: String::new(),
        userspace_filter: false,
        peers: BTreeMap::from([(
            2,
            MeshPeer {
                addresses: vec![option(options, "peer")?.parse()?],
                ssh_allowed: false,
            },
        )]),
    }));
    let handover = serde_json::json!({
        "address": listener.local_addr()?,
        "host": host,
        "session": session,
        "permission": permission,
        "client_key": String::from_utf8(client.private_key_to_pem_pkcs8()?)?,
        "ca": String::from_utf8(ca.certificate.to_pem()?)?,
    });
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(option(options, "out")?)?
        .write_all(&serde_json::to_vec(&handover)?)?;
    println!("READY");
    tokio::select! {
        () = service.accept_on(listener, views) => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    Ok(())
}

/// The next terminal output, giving its credit back at once.
async fn output(client: &mut Client) -> Outcome<Vec<u8>> {
    loop {
        let bytes = match tokio::time::timeout(Duration::from_secs(15), client.receive()).await?? {
            Frame::Output { bytes, .. } | Frame::Snapshot { bytes, .. } => bytes.to_vec(),
            Frame::Close { reason, .. } => return Err(reason.to_owned().into()),
            _ => continue,
        };
        if !bytes.is_empty() {
            client
                .send(&Frame::Credit {
                    bytes: u32::try_from(bytes.len())?,
                })
                .await?;
        }
        return Ok(bytes);
    }
}

/// The value at `hundredths` percent of the sorted samples, rounding the rank up.
fn percentile(sorted: &[f64], hundredths: usize) -> f64 {
    let index = (sorted.len() * hundredths).div_ceil(100).max(1) - 1;
    sorted[index.min(sorted.len() - 1)]
}

/// Attach directly with the handed-over permission and time each key until its echo returns.
async fn client(options: &HashMap<String, String>) -> Outcome<()> {
    let handover: serde_json::Value =
        serde_json::from_slice(&std::fs::read(option(options, "in")?)?)?;
    let samples: usize = options.get("samples").map_or(Ok(200), |s| s.parse())?;
    let warmup: usize = options.get("warmup").map_or(Ok(10), |s| s.parse())?;
    let address: SocketAddr = serde_json::from_value(handover["address"].clone())?;
    let host: Uuid = serde_json::from_value(handover["host"].clone())?;
    let session: Uuid = serde_json::from_value(handover["session"].clone())?;
    let permission: Vec<u8> = serde_json::from_value(handover["permission"].clone())?;
    let key = PKey::private_key_from_pem(
        handover["client_key"]
            .as_str()
            .ok_or("client key")?
            .as_bytes(),
    )?;
    let roots = [X509::from_pem(
        handover["ca"].as_str().ok_or("ca")?.as_bytes(),
    )?];
    let id = session.into_bytes();
    // Each run is a new writer only if its key is new; this reuses the key, so
    // it continues from the node's cursor, as a reconnecting window does.
    let attach = Frame::AttachTerm {
        session_id: &id,
        last_out_seq: 0,
        last_in_seq: 0,
    };
    let opened = Instant::now();
    let (mut client, _) = Client::admit(
        address,
        host,
        &roots,
        &permission,
        &key,
        serde_json::Value::Null,
        Some(&attach),
    )
    .await?;
    let mut in_seq = loop {
        if let Frame::Ack { in_seq_acked } = client.receive().await? {
            break in_seq_acked;
        }
    };
    let open_ms = opened.elapsed().as_secs_f64() * 1000.0;
    client.send(&Frame::Credit { bytes: 1 << 20 }).await?;
    // Drain the replayed history before timing.
    while let Ok(frame) =
        tokio::time::timeout(Duration::from_millis(500), output(&mut client)).await
    {
        frame?;
    }
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut jitter: u64 = 0x2545_f491_4f6c_dd1d;
    let mut times = Vec::with_capacity(samples);
    for index in 0..warmup + samples {
        jitter ^= jitter << 13;
        jitter ^= jitter >> 7;
        jitter ^= jitter << 17;
        // sleep: the typing gap between keys, 15 to 35 ms.
        tokio::time::sleep(Duration::from_millis(15 + jitter % 21)).await;
        let key = alphabet[index % alphabet.len()];
        let start = Instant::now();
        client
            .send(&Frame::Input {
                in_seq,
                bytes: &[key],
            })
            .await?;
        in_seq += 1;
        while !output(&mut client).await?.contains(&key) {}
        if index >= warmup {
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    times.sort_by(f64::total_cmp);
    let mean = times.iter().sum::<f64>() / f64::from(u32::try_from(times.len())?);
    println!(
        "{}",
        serde_json::json!({
            "label": options.get("label").cloned().unwrap_or_default(),
            "kind": "direct path (client -> node TLS -> PTY cat)",
            "samples": times.len(),
            "open_ms": open_ms,
            "p50_ms": percentile(&times, 50),
            "p95_ms": percentile(&times, 95),
            "p99_ms": percentile(&times, 99),
            "mean_ms": mean,
            "min_ms": times.first(),
            "max_ms": times.last(),
        })
    );
    Ok(())
}

/// Run one mode of the driver: `node` or `client`.
#[tokio::main(flavor = "current_thread")]
pub async fn main() -> Outcome<()> {
    let (mode, options) = options()?;
    match mode.as_str() {
        "node" => node(&options).await,
        "client" => client(&options).await,
        _ => Err("mode: node or client".into()),
    }
}
