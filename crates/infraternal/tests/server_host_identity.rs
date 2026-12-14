//! The server host's own infraternal agent as a roster host (U5, #801, D436, owner K1): the real
//! binary, started the way the server starts it (`agent --fd` with the server host's identity
//! folder and installation ID), answers `roster.genesis_proof` with a `Host` record for that
//! installation, and a restart names the same installation and the same identity key.
#![cfg(all(feature = "remote", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
use infraternal_roster::{InstallationId, MachineKind, MachineRecord, codec::Reader};
use std::{
    io::{Read as _, Write as _},
    os::{fd::AsRawFd as _, unix::fs::PermissionsExt as _, unix::net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use uuid::Uuid;

/// How long one read waits for the infraternal agent's next frame: a guard against a hang
/// only, never a speed limit (#1049).
///
/// A read returns as soon as a frame arrives, and returns end-of-file once the agent's end of
/// the socketpair closes, as it does when the agent exits. Only an agent that is alive and
/// silent waits this long. The first frame follows a cold start of the real binary, which
/// on a loaded build host took longer than the 20 s this used to allow (TRAIN run 72032).
const AGENT_HANG: Duration = Duration::from_secs(300);

/// A private scratch folder, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    /// Make a new private (0700) scratch folder under the system temp folder.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("server-host-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The child and the server's end of its socketpair; the child is killed on drop.
struct Agent {
    child: Child,
    socket: UnixStream,
    pending: Vec<u8>,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Agent {
    /// Start the agent as the server does, with the server host's identity folder and ID.
    fn start(server: &Path, installation: Uuid) -> Self {
        let (socket, theirs) = UnixStream::pair().unwrap();
        // The child inherits only this descriptor; std opens both ends close-on-exec.
        nix::fcntl::fcntl(
            &theirs,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_infraternal"))
            .arg("agent")
            .arg("--fd")
            .arg(theirs.as_raw_fd().to_string())
            .arg("--state")
            .arg(server.join("state"))
            .arg("--mesh-state")
            .arg(server.join("mesh"))
            .arg("--identity-data")
            .arg(server.join("host"))
            .arg("--installation")
            .arg(installation.hyphenated().to_string())
            .env("XDG_RUNTIME_DIR", server.join("run"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        drop(theirs);
        socket.set_read_timeout(Some(AGENT_HANG)).unwrap();
        let mut agent = Self {
            child,
            socket,
            pending: Vec::new(),
        };
        let (stream, hello) = agent.read();
        assert_eq!(stream, 0);
        assert!(hello.starts_with("Hello"), "first frame {hello}");
        agent.send(&Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "server-host-test",
        });
        agent
    }

    /// Send one frame to the infraternal agent on stream 0.
    fn send(&mut self, frame: &Frame<'_>) {
        let mut bytes = Vec::new();
        encode_muxed_frame_into(0, frame, &mut bytes).unwrap();
        self.socket.write_all(&bytes).unwrap();
    }

    /// The next frame's stream and a debug rendering; results are taken by [`Self::call`].
    fn read(&mut self) -> (u32, String) {
        self.next(|stream, frame| (stream, format!("{frame:?}")))
    }

    /// Read until one whole frame is buffered, hand it to `take`, and drop it from the buffer.
    fn next<T>(&mut self, mut take: impl FnMut(u32, &Frame<'_>) -> T) -> T {
        loop {
            match decode_muxed_frame(&self.pending) {
                Ok(decoded) => {
                    let value = take(decoded.stream_id, &decoded.frame);
                    let length = decoded.wire_len;
                    self.pending.drain(..length);
                    return value;
                }
                Err(DecodeError::Incomplete) => {
                    let mut buffer = vec![0; 64 * 1024];
                    let read = self.socket.read(&mut buffer).unwrap_or_else(|error| {
                        panic!("no frame from the infraternal agent within {AGENT_HANG:?}: {error}")
                    });
                    assert_ne!(read, 0, "the infraternal agent closed its socket");
                    self.pending.extend_from_slice(&buffer[..read]);
                }
                Err(error) => panic!("invalid frame from the infraternal agent: {error:?}"),
            }
        }
    }

    /// Call `action` on stream 0 and return its result, skipping unrelated frames.
    fn call(&mut self, action: &str, input: &[u8]) -> (bool, Vec<u8>) {
        self.send(&Frame::Call {
            call_id: 7,
            action_id: action,
            input_json: input,
        });
        loop {
            let answer = self.next(|stream, frame| match frame {
                Frame::Result {
                    call_id: 7,
                    ok,
                    json,
                } if stream == 0 => Some((*ok, json.to_vec())),
                _ => None,
            });
            if let Some(answer) = answer {
                return answer;
            }
        }
    }
}

/// Ask for this host's genesis record for `deployment`: whether it was given, and the answer.
fn ask_genesis(agent: &mut Agent, deployment: [u8; 32]) -> (bool, Vec<u8>) {
    let request = serde_json::json!({
        "deployment": BASE64.encode(deployment),
        "owner": BASE64.encode([7; 16]),
        "mesh_v4": "100.80.0.1",
    });
    agent.call(
        "roster.genesis_proof",
        &serde_json::to_vec(&request).unwrap(),
    )
}

/// Ask for the genesis record and return it decoded.
fn genesis_record(agent: &mut Agent) -> MachineRecord {
    let (ok, json) = ask_genesis(agent, [0x5a; 32]);
    assert!(
        ok,
        "roster.genesis_proof refused: {}",
        String::from_utf8_lossy(&json)
    );
    let reply: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let bytes = BASE64.decode(reply["record"].as_str().unwrap()).unwrap();
    let mut reader = Reader::new(&bytes);
    let record = MachineRecord::read(&mut reader).unwrap();
    reader.finish().unwrap();
    record
}

/// A scratch server data folder with the private `run` and `host` folders the server makes.
fn server_folders() -> Scratch {
    let server = Scratch::new();
    for folder in ["run", "host"] {
        std::fs::create_dir(server.0.join(folder)).unwrap();
        std::fs::set_permissions(
            server.0.join(folder),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    server
}

/// The server's re-genesis (R1 (a), a new deployment): over its own socketpair the server
/// clears its host's genesis lock with `roster.genesis_reset`, and the host then signs for the
/// new deployment, which holds across a restart.
#[test]
fn the_server_clears_its_own_hosts_genesis_lock_for_a_new_deployment() {
    let server = server_folders();
    let installation = Uuid::new_v4();
    let mut agent = Agent::start(&server.0, installation);
    assert!(ask_genesis(&mut agent, [0x5a; 32]).0);
    assert!(
        !ask_genesis(&mut agent, [0x6b; 32]).0,
        "a second deployment was signed"
    );
    assert_eq!(
        agent.call("roster.genesis_reset", b"{}"),
        (true, b"{}".to_vec())
    );
    assert!(ask_genesis(&mut agent, [0x6b; 32]).0);
    drop(agent);
    let mut agent = Agent::start(&server.0, installation);
    assert!(ask_genesis(&mut agent, [0x6b; 32]).0);
    assert!(!ask_genesis(&mut agent, [0x5a; 32]).0);
}

/// The real server-host agent answers `roster.genesis_proof` with a `Host` record for the
/// installation the server named, keeps its identity key in that folder (0700), and after a
/// restart names the same installation and identity key.
#[test]
fn the_server_hosts_agent_answers_genesis_proof_as_a_host_across_restarts() {
    // The server creates its host folder (server_host::open) before it starts the agent.
    let server = server_folders();
    let installation = Uuid::new_v4();

    let mut agent = Agent::start(&server.0, installation);
    let first = genesis_record(&mut agent);
    drop(agent);
    assert_eq!(first.kind, MachineKind::Host);
    assert_eq!(
        first.installation_id,
        InstallationId(installation.into_bytes())
    );
    let identity = server.0.join("host").join("node-identity");
    assert_eq!(
        std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let mut agent = Agent::start(&server.0, installation);
    let again = genesis_record(&mut agent);
    assert_eq!(again.installation_id, first.installation_id);
    assert_eq!(again.identity_key, first.identity_key);
    assert_eq!(again.wireguard_key, first.wireguard_key);
}
