//! Signed release fixtures and a local release bucket for the update tests (#211, #721, #823).
//!
//! [`Release`] signs a throwaway release with both the composite key the server checks
//! and an OpenSSH key, as `scripts/release/build` does; [`Bucket`] serves its files over
//! loopback HTTP and counts requests.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use infraternal_test_support::SocketTempDir;
use std::time::Duration;
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

/// The release's OpenSSH Ed25519 signature of `SHA256SUMS`, which every bundle carries
/// beside the composite signature the server verifies.
const HOST_SIGNATURE_FILE: &str = "SHA256SUMS.sig";

/// Create `path` as a directory only this account can enter, or check that it is one.
fn private_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Reads one HTTP request head from `socket`, waiting for as long as the client
/// takes. Returns `None` only when `stop` is raised first.
///
/// The bucket answers one connection at a time, so a client that connects and
/// is then descheduled (a loaded test host runs many suites at once) must not
/// fail the bucket: a fixed read deadline here measured the *client's*
/// scheduling delay, panicked the bucket thread with `WouldBlock`, and the
/// panic-in-destructor abort took the whole test process down (#509). The
/// short poll below exists only so a stopped bucket can leave its read.
fn read_request(
    socket: &mut std::net::TcpStream,
    stop: &std::sync::atomic::AtomicBool,
) -> Option<String> {
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut head = Vec::new();
    let mut chunk = [0; 4096];
    while !head.windows(4).any(|end| end == b"\r\n\r\n") {
        match socket.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => head.extend_from_slice(&chunk[..size]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::Relaxed) {
                    return None;
                }
            }
            Err(error) => panic!("{error}"),
        }
    }
    Some(String::from_utf8(head).unwrap())
}

/// A loopback HTTP release bucket that serves `files` by path until dropped.
pub(crate) struct Bucket {
    /// The bucket's `http://127.0.0.1:<port>` origin.
    pub(crate) origin: String,
    /// The served files by request path; tests may change them while it runs.
    pub(crate) files: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
    /// How many requests the bucket has answered.
    pub(crate) requests: Arc<AtomicUsize>,
    /// Raised on drop to stop the serving thread.
    stop: Arc<std::sync::atomic::AtomicBool>,
    /// The serving thread, joined on drop.
    task: Option<thread::JoinHandle<()>>,
}
impl Bucket {
    /// Serve HTTP 500 for every request, including the channel pointer.
    #[cfg(feature = "release")]
    pub(crate) fn failing() -> Self {
        Self::on(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            HashMap::new(),
            Some("500 Internal Server Error"),
            String::new(),
        )
    }
    /// Serve `files` on a fresh loopback port.
    pub(crate) fn new(files: HashMap<String, Vec<u8>>) -> Self {
        Self::with_response(files, false)
    }
    /// Starts a bucket serving `files` on the fixed loopback `address`, for a proof whose
    /// server must find the same origin again after a reboot (#211 S4).
    #[cfg(feature = "remote")]
    pub(crate) fn at(address: std::net::SocketAddr, files: HashMap<String, Vec<u8>>) -> Self {
        Self::on(
            TcpListener::bind(address).unwrap(),
            files,
            None,
            String::new(),
        )
    }
    /// Send the supplied header lines with successful channel pointer responses.
    #[cfg(feature = "release")]
    pub(crate) fn with_pointer_headers(files: HashMap<String, Vec<u8>>, headers: String) -> Self {
        Self::on(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            files,
            None,
            headers,
        )
    }
    /// Starts a bucket serving `files`; with `refused` it answers every request with an error status.
    fn with_response(files: HashMap<String, Vec<u8>>, refused: bool) -> Self {
        Self::on(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            files,
            refused.then_some("403 Forbidden"),
            String::new(),
        )
    }
    /// Serve `files` (or refusals) on `listener` until dropped.
    fn on(
        listener: TcpListener,
        files: HashMap<String, Vec<u8>>,
        refusal: Option<&'static str>,
        headers: String,
    ) -> Self {
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let files = Arc::new(StdMutex::new(files));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (data, count, stopping) = (files.clone(), requests.clone(), stop.clone());
        let task = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let Some(request) = read_request(&mut socket, &stopping) else {
                            // Stopped before a client finished its request.
                            break;
                        };
                        let request = request.as_str();
                        let path = request.split_whitespace().nth(1).unwrap();
                        count.fetch_add(1, Ordering::Relaxed);
                        let files = data.lock().unwrap();
                        let body = if refusal.is_some() {
                            None
                        } else {
                            files.get(path)
                        };
                        let status = if let Some(refusal) = refusal {
                            refusal
                        } else if body.is_some() {
                            "200 OK"
                        } else {
                            "404 Not Found"
                        };
                        let body = body.map_or(&[][..], Vec::as_slice);
                        let headers =
                            if status == "200 OK" && path.starts_with("/releases/channels/") {
                                headers.as_str()
                            } else {
                                ""
                            };
                        write!(
                            socket,
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
                            body.len()
                        )
                        .unwrap();
                        socket.write_all(body).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        // sleep: the fixture server's socket is non-blocking and has no readiness wait; 2 ms bounds the spin.
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        });
        Self {
            origin,
            files,
            requests,
            stop,
            task: Some(task),
        }
    }
}
impl Drop for Bucket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.task.take().unwrap().join().unwrap();
    }
}

/// A signed release fixture: its private root, the files it serves, and the trust line
/// of the composite manifest signature the server checks (#823).
pub(crate) struct Release {
    /// The private fixture folder, also used as the server's data folder by update tests.
    pub(crate) root: PathBuf,
    /// The release files by bucket path, `/releases/<version>/<name>`.
    pub(crate) files: HashMap<String, Vec<u8>>,
    /// The composite trust line of this release's throwaway key.
    pub(crate) trust: String,
    /// Keeps the private fixture root alive while update tests bind its control socket.
    _socket_directory: SocketTempDir,
}
impl Release {
    /// A signed release `0.1.0` with `size`-byte images.
    pub(crate) fn new(size: usize) -> Self {
        Self::with_version(size, "0.1.0")
    }
    /// A signed release `version` with `size`-byte images.
    pub(crate) fn with_version(size: usize, version: &str) -> Self {
        Self::with_manifest_entries(size, version, 0)
    }
    /// A signed release `version` with `size`-byte images and `extra` filler entries in
    /// its signed list, for checks of the list's size bound.
    pub(crate) fn with_manifest_entries(size: usize, version: &str, extra: usize) -> Self {
        Self::with_artifacts(size, version, extra, false, true)
    }
    /// A signed release `version` that carries only the device payloads and no server
    /// image, for proving the updater refuses it (J1134).
    pub(crate) fn without_server_image(version: &str) -> Self {
        Self::with_artifacts(4096, version, 0, false, false)
    }
    /// Builds a release of `size` bytes plus `extra` filler; `sessions` adds the
    /// session-capable artifact and `server` the server image `infraternal`.
    fn with_artifacts(
        size: usize,
        version: &str,
        extra: usize,
        sessions: bool,
        server: bool,
    ) -> Self {
        use sha2::{Digest, Sha256};
        use std::process::Command;
        // The downloader bounds every write and fsync at 30 s; the slow build disk's
        // fsync stalls exceed that, so the fixture lives on the private TMPDIR (#509).
        let socket_directory =
            SocketTempDir::new("restart/control.sock").expect("create private release fixture");
        let root = socket_directory.path().to_path_buf();
        // The fixture root owns latest-check staging; keep it private as the server does.
        private_directory(&root).unwrap();
        let key = root.join("fixture-key");
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key)
                .status()
                .unwrap()
                .success()
        );
        let payload = vec![0x42; size];
        // Both signed binaries let the same test exercise a remote download on x86_64 and aarch64.
        // `infraternal` is the server image with its own bytes, as in the bundles
        // `scripts/release/build` makes: the updater must stage it, never a host payload (J1134).
        let mut full_payloads = vec![
            ("infraternal-aarch64-musl", payload.clone()),
            ("infraternal-x86_64-musl", payload),
        ];
        if server {
            full_payloads.insert(0, ("infraternal", vec![0x53; size]));
        }
        let version_name = version;
        let version = format!("{version}\n").into_bytes();
        let mut sums = format!(
            "{:x}  VERSION\n",
            base16ct::HexDisplay(&Sha256::digest(&version))
        )
        .into_bytes();
        for (name, bytes) in &full_payloads {
            sums.extend_from_slice(
                format!(
                    "{:x}  {name}\n",
                    base16ct::HexDisplay(&Sha256::digest(bytes))
                )
                .as_bytes(),
            );
        }
        let session_files = if sessions {
            vec![
                ("infraternal-x86_64-session-musl", b"x86 session".to_vec()),
                ("infraternal-aarch64-session-musl", b"arm session".to_vec()),
            ]
        } else {
            Vec::new()
        };
        for (name, bytes) in &session_files {
            sums.extend_from_slice(
                format!(
                    "{:x}  {name}\n",
                    base16ct::HexDisplay(&Sha256::digest(bytes))
                )
                .as_bytes(),
            );
        }
        for index in 0..extra {
            sums.extend_from_slice(
                format!(
                    "{:x}  fixture-{index:04}\n",
                    base16ct::HexDisplay(&Sha256::digest([]))
                )
                .as_bytes(),
            );
        }
        let sums_file = root.join("SHA256SUMS");
        std::fs::write(&sums_file, &sums).unwrap();
        assert!(
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-f"])
                .arg(&key)
                .args(["-n", "infraternal-release"])
                .arg(&sums_file)
                .output()
                .unwrap()
                .status
                .success()
        );
        std::fs::remove_file(key).unwrap();
        let host_signature = std::fs::read(sums_file.with_extension("sig")).unwrap();
        let composite = infraternal_sig::release::testing::Throwaway::new();
        let signature = composite.sign(&sums);
        let trust = composite.trust;
        let files = full_payloads
            .into_iter()
            .chain([
                ("VERSION", version),
                ("SHA256SUMS", sums),
                (crate::release_verify::SIGNATURE_FILE, signature),
                (HOST_SIGNATURE_FILE, host_signature),
            ])
            .chain(session_files)
            .map(|(name, bytes)| (format!("/releases/{version_name}/{name}"), bytes))
            .collect();
        Self {
            root,
            files,
            trust,
            _socket_directory: socket_directory,
        }
    }
}
