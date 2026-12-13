//! Publishes the first machine issuer, remote TLS identity and wrapped administrator copy as one durable private directory [151][168], #78.
//!
//! On a first run the remote listener cannot start with the server: it needs
//! the CA that this module creates. [`BootstrapRuntime`] holds the listener's
//! configuration until then and starts it in [`BootstrapRuntime::activate`].
//!
//! Socket activation (D436, #892): when the service manager bound the
//! `remote-tcp` and `remote-udp` sockets, the server claims them at startup
//! like any other listener and parks them here
//! ([`BootstrapRuntime::with_adopted`]). Activation then serves on exactly
//! those sockets and never binds, so an unprivileged server can use a port it
//! could not bind itself, and the port stays held from boot on. The listener
//! started here keeps serving for the rest of the process. The next start (a
//! restart, or a warm exec that passes the same sockets on) finds the CA and
//! claims the sockets in the normal startup path instead, so the hand-over
//! never re-binds and leaves no moment when nothing holds the port.
use crate::{
    ca::{CaError, CaMaterial, wrapping::WrappedCa},
    ca_copies::CaCopies,
    ca_memory::MemoryCaSource,
    enrollment::EnrollmentStore,
    inherited_listeners::InheritedRemote,
    remote_runtime::{RemoteHosts, RemoteListeners},
    remote_startup::{private_directory, private_file},
};
use infraternal_agent::remote_tls::Identity;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, KeyUsage},
    },
};
use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

/// Configured server coordinates; no initialization or background work occurs at construction.
#[derive(Clone)]
pub struct BootstrapConfig {
    /// Directory that holds the CA state, including the `active` directory once a CA is published.
    pub(crate) directory: PathBuf,
    /// Common name given to the first host identity certificate created at bootstrap.
    pub(crate) name: String,
    /// Address the deferred remote listener binds once the CA is unlocked.
    pub(crate) address: SocketAddr,
    /// True if the remote listeners start only after bootstrap activates them.
    pub(crate) deferred: bool,
}
/// Owns deferred listeners with the router, so disabling/dropping remote leaves no work.
pub(crate) struct BootstrapRuntime {
    /// The configuration this runtime was built from.
    pub(crate) config: BootstrapConfig,
    /// Registry of enrolled remote hosts.
    pub(crate) hosts: RemoteHosts,
    /// Database-backed store for host enrollment and revocation.
    pub(crate) store: EnrollmentStore,
    /// The CA signer; the listeners' leaf rotation signs with it while unlocked (#559).
    source: Arc<MemoryCaSource>,
    /// What activation starts and what it starts on; the lock also makes
    /// concurrent activations run one at a time.
    state: Mutex<Deferred>,
}
/// The deferred listener's state inside a [`BootstrapRuntime`].
#[derive(Default)]
struct Deferred {
    /// The running listeners; `None` until activation succeeds.
    listeners: Option<RemoteListeners>,
    /// The service manager's `remote-tcp` and `remote-udp` sockets (D436),
    /// already checked against the configured address. `None` means
    /// activation binds the address itself, which happens only when the
    /// server is not socket-activated (startup refuses a socket-activated
    /// server whose sockets are missing). Kept until a start on them
    /// succeeds, so a failed activation can be retried on the same sockets.
    adopted: Option<InheritedRemote>,
}
impl BootstrapRuntime {
    /// Construct inactive plugin listener ownership; no work starts here.
    #[must_use]
    pub(crate) fn new(
        config: BootstrapConfig,
        hosts: RemoteHosts,
        store: EnrollmentStore,
        source: Arc<MemoryCaSource>,
    ) -> Self {
        Self {
            config,
            hosts,
            store,
            source,
            state: Mutex::new(Deferred::default()),
        }
    }
    /// Start the deferred listener on `adopted`, the sockets the service
    /// manager passed for [`BootstrapConfig::address`] (D436), instead of
    /// binding it. `None` keeps the bind. Startup claims the sockets (and
    /// checks them) before it builds this runtime.
    #[must_use]
    pub(crate) fn with_adopted(mut self, adopted: Option<InheritedRemote>) -> Self {
        self.state.get_mut().adopted = adopted;
        self
    }
    /// Activate configured listeners after durable machine trust exists.
    ///
    /// With adopted sockets ([`Self::with_adopted`]) the listener serves on
    /// them and nothing is bound. It starts on a second handle to the same
    /// sockets and drops the original only once the start succeeded, so a
    /// failed activation leaves the sockets for the next one. Activating
    /// again after a success does nothing.
    /// # Errors
    /// Refuses invalid retained trust or unavailable configured ports.
    pub(crate) async fn activate(&self) -> Result<(), CaError> {
        if !self.config.deferred {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        if state.listeners.is_some() {
            return Ok(());
        }
        let directory = self.config.directory.join("active");
        let retained = directory.clone();
        let (identity, issuer) = tokio::task::spawn_blocking(move || retained_identity(&retained))
            .await
            .map_err(|_| CaError)??;
        let adopted = match &state.adopted {
            Some(sockets) => {
                tracing::info!(
                    listen = %self.config.address,
                    "starting the remote listener on the sockets passed by the service manager"
                );
                Some(sockets.try_clone().map_err(|_| CaError)?)
            }
            None => None,
        };
        let mut started = RemoteListeners::start_adopted(
            self.config.address,
            &identity,
            std::slice::from_ref(&issuer),
            self.store.clone(),
            self.hosts.clone(),
            adopted,
        )
        .await
        .map_err(|_| CaError)?;
        // The listener holds its own handles now; close ours.
        state.adopted = None;
        let rotation = crate::server_leaf::Rotation {
            source: self.source.clone(),
            directory,
            name: self.config.name.clone(),
            kind: crate::server_leaf::Kind::LegB,
        };
        // The relay on the server's host is on by default (D416, 2026-12-09); on a first
        // run it can only start now, with the CA it needs. No HTTPS relay route exists yet.
        #[cfg(feature = "mesh")]
        if let Some(task) = crate::relay_role::start_in(
            self.source.clone(),
            rotation.directory.clone(),
            rotation.name.clone(),
            std::slice::from_ref(&issuer),
            false,
        ) {
            started.keep_task(task);
        }
        if let Some(task) = self
            .hosts
            .grant_keys()
            .rotation_task(rotation.clone(), vec![issuer])
        {
            started.keep_task(task);
        }
        started.rotate_server_leaf(rotation, identity.certificate);
        state.listeners = Some(started);
        Ok(())
    }
}

/// Load only durable public trust without reading transport or signing keys.
/// # Errors
/// Refuses unsafe files or an issuer that is not self-signed Ed25519.
pub fn public_issuer(directory: &Path) -> Result<X509, CaError> {
    private_directory(directory).map_err(|_| CaError)?;
    let issuer = X509::from_pem(&private_file(&directory.join("issuer.pem")).map_err(|_| CaError)?)
        .map_err(|_| CaError)?;
    let key = issuer.public_key().map_err(|_| CaError)?;
    if key.id() != openssl::pkey::Id::ED25519 || !issuer.verify(&key).map_err(|_| CaError)? {
        return Err(CaError);
    }
    Ok(issuer)
}
/// Load retained public trust and its private remote TLS leaf identity
/// (current file or the pre-#559 pair, see `server_leaf`).
/// # Errors
/// Refuses unsafe files, invalid certificates or a mismatched leaf key.
pub fn retained_identity(directory: &Path) -> Result<(Identity, X509), CaError> {
    let issuer = public_issuer(directory)?;
    Ok((crate::server_leaf::load(directory)?, issuer))
}
/// Creates `path` with mode 0600, writes `bytes` and flushes to disk. Fails if the file already exists, so nothing is overwritten.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| CaError)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| CaError)
}
/// The caller owns the database writer lock. A retained directory wins even
/// after a crash between directory publication and in-memory installation.
/// Never repair incomplete/unsafe retained state by minting a different issuer.
/// # Errors
/// Refuses retained trust, unsafe directories or failed cryptography/storage.
pub fn publish_first(
    config: &BootstrapConfig,
    member: &str,
    generation: u64,
    salt: &[u8; 32],
    key: &[u8; 32],
    now: i64,
) -> Result<CaMaterial, CaError> {
    private_directory(&config.directory).map_err(|_| CaError)?;
    let active = config.directory.join("active");
    if active.try_exists().map_err(|_| CaError)? {
        return Err(CaError);
    }
    let stage = config
        .directory
        .join(format!(".bootstrap-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage)
        .map_err(|_| CaError)?;
    let result = (|| {
        let (material, identity) = generate(&config.name, now)?;
        CaCopies::new(&stage)?.publish(
            member,
            generation,
            &WrappedCa::seal(&material, member, generation, salt, key)?,
        )?;
        write_new(
            &stage.join("issuer.pem"),
            &material.issuer().to_pem().map_err(|_| CaError)?,
        )?;
        write_new(
            &stage.join("remote-leaf.pem"),
            &crate::server_leaf::encode(&identity)?,
        )?;
        std::fs::File::open(&stage)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| CaError)?;
        // The SQLite writer lock serializes every authorized provisioning process.
        // Rename exposes either the complete copy set or no issuer at all.
        std::fs::rename(&stage, &active).map_err(|_| CaError)?;
        std::fs::remove_file(config.directory.join("pending")).map_err(|_| CaError)?;
        std::fs::File::open(&config.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| CaError)?;
        Ok(material)
    })();
    if stage.exists() {
        let _ = std::fs::remove_dir_all(stage);
    }
    result
}
/// Creates a new CA (valid from `now - HOST_CERT_BACKDATE` for ten years after `now`;
/// `now` must be non-negative) and the server's first leg-B leaf for `name`, which lasts
/// `server_leaf::LIFETIME` like every later one (#559, #669). Returns the CA
/// material and the leaf identity; nothing is written to disk.
fn generate(name: &str, now: i64) -> Result<(CaMaterial, Identity), CaError> {
    let end = now
        .checked_add(315_360_000)
        .filter(|_| now >= 0)
        .ok_or(CaError)?;
    let (key, issuer) = generate_issuer(now, end)?;
    let material = CaMaterial::new(key, issuer);
    let identity = crate::server_leaf::issue(&material, name, None, now)?;
    Ok((material, identity))
}

/// Creates a fresh Ed25519 key and a self-signed CA certificate for it, valid from
/// `now - HOST_CERT_BACKDATE` (clamped at 0) until `end` (#669).
fn generate_issuer(now: i64, end: i64) -> Result<(PKey<openssl::pkey::Private>, X509), CaError> {
    let key = PKey::generate_ed25519().map_err(|_| CaError)?;
    let mut subject = X509NameBuilder::new().map_err(|_| CaError)?;
    subject
        .append_entry_by_text("CN", "infraternal machine certificate authority")
        .map_err(|_| CaError)?;
    let subject = subject.build();
    let mut issuer = X509::builder().map_err(|_| CaError)?;
    issuer.set_version(2).map_err(|_| CaError)?;
    let serial = BigNum::from_slice(uuid::Uuid::new_v4().as_bytes())
        .and_then(|v| v.to_asn1_integer())
        .map_err(|_| CaError)?;
    issuer.set_serial_number(&serial).map_err(|_| CaError)?;
    issuer.set_subject_name(&subject).map_err(|_| CaError)?;
    issuer.set_issuer_name(&subject).map_err(|_| CaError)?;
    issuer.set_pubkey(&key).map_err(|_| CaError)?;
    let issuer_start = now.saturating_sub(crate::ca::HOST_CERT_BACKDATE).max(0);
    issuer
        .set_not_before(
            Asn1Time::from_unix(issuer_start)
                .map_err(|_| CaError)?
                .as_ref(),
        )
        .map_err(|_| CaError)?;
    issuer
        .set_not_after(Asn1Time::from_unix(end).map_err(|_| CaError)?.as_ref())
        .map_err(|_| CaError)?;
    issuer
        .append_extension(
            BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(0)
                .build()
                .map_err(|_| CaError)?,
        )
        .map_err(|_| CaError)?;
    issuer
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .map_err(|_| CaError)?,
        )
        .map_err(|_| CaError)?;
    issuer
        .sign(&key, MessageDigest::null())
        .map_err(|_| CaError)?;
    let issuer = issuer.build();
    Ok((key, issuer))
}

/// Install only validated material with durable copies; no caller can replace trust.
/// Install durably provisioned material in the configured memory source.
/// # Errors
/// Refuses inconsistent or replaced trust.
pub fn install(source: &Arc<MemoryCaSource>, material: CaMaterial) -> Result<(), CaError> {
    source.provision(material)
}

/// Tests for creating and checking bootstrap certificate material.
#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that a generated remote leaf survives cold-start chain validation.
    #[test]
    fn generated_remote_leaf_is_verifiable_after_cold_restart() {
        // Leave room between whole-second ASN.1 validity and OpenSSL's live clock check.
        let generated_at = crate::runtime::unix_seconds().unwrap().saturating_sub(60);
        let (material, identity) = generate("bootstrap.example.test", generated_at).unwrap();
        let mut trust = openssl::x509::store::X509StoreBuilder::new().unwrap();
        trust.add_cert(material.issuer().clone()).unwrap();
        let mut params = openssl::x509::verify::X509VerifyParam::new().unwrap();
        params.set_host("bootstrap.example.test").unwrap();
        params
            .set_purpose(openssl::x509::X509PurposeId::SSL_SERVER)
            .unwrap();
        trust.set_param(&params).unwrap();
        let chain = openssl::stack::Stack::new().unwrap();
        let verified = openssl::x509::X509StoreContext::new()
            .unwrap()
            .init(&trust.build(), &identity.certificate, &chain, |context| {
                let verified = context.verify_cert()?;
                // Keep the failure inside the initialized context: verification
                // state is cleared when init returns. Public dates distinguish a
                // clock failure from chain/purpose failures without logging keys.
                assert!(
                    verified,
                    "certificate verification: error={} depth={} generated_at={} verified_at={} root_validity={}..{} leaf_validity={}..{}",
                    context.error(),
                    context.error_depth(),
                    generated_at,
                    crate::runtime::unix_seconds().unwrap(),
                    material.issuer().not_before(),
                    material.issuer().not_after(),
                    identity.certificate.not_before(),
                    identity.certificate.not_after(),
                );
                Ok(verified)
            })
            .unwrap();
        assert!(verified);
    }

    /// How many ports [`passed_pair`] tries before it gives up.
    const PAIR_ATTEMPTS: usize = 32;

    /// A fresh private CA directory (mode 0700) holding the `pending` marker
    /// a first run writes before its CA exists.
    fn fresh_directory() -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("ca-bootstrap-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        std::fs::File::create(directory.join("pending")).unwrap();
        directory
    }

    /// Bind a listening TCP socket and a UDP socket on one loopback port, the
    /// way the service manager binds `remote-tcp` and `remote-udp`.
    ///
    /// Port 0 only promises a TCP port that is free; another socket may hold
    /// the same UDP port. Then this drops the TCP socket and tries a fresh
    /// port, at most [`PAIR_ATTEMPTS`] times.
    fn passed_pair() -> (SocketAddr, std::net::TcpListener, std::net::UdpSocket) {
        for _ in 0..PAIR_ATTEMPTS {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = tcp.local_addr().unwrap();
            match std::net::UdpSocket::bind(address) {
                Ok(udp) => return (address, tcp, udp),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("binding UDP on {address} failed: {error}"),
            }
        }
        panic!("{PAIR_ATTEMPTS} loopback ports were all held for UDP");
    }

    /// Hand `tcp` and `udp` in the way `main` does (`ListenFds::from_fds`)
    /// and claim them the way server startup does, for `expected`.
    /// `activated` is whether the unit set `INFRATERNAL_SOCKET_ACTIVATED=1`.
    fn adopted(
        tcp: std::net::TcpListener,
        udp: std::net::UdpSocket,
        expected: SocketAddr,
        activated: bool,
    ) -> InheritedRemote {
        use infraternal_shim::listen_fds::{ListenFds, Name};
        use std::os::fd::OwnedFd;
        let set = ListenFds::from_fds(
            [
                (Name::RemoteTcp, OwnedFd::from(tcp)),
                (Name::RemoteUdp, OwnedFd::from(udp)),
            ],
            activated,
        )
        .unwrap();
        crate::InheritedListeners::new(set)
            .remote(expected)
            .expect("the passed sockets match")
            .expect("both sockets were passed")
    }

    /// A first-run bootstrap for `directory` whose remote listener waits for
    /// activation on `address`.
    async fn first_run(directory: &Path, address: SocketAddr) -> BootstrapRuntime {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        BootstrapRuntime::new(
            BootstrapConfig {
                directory: directory.to_owned(),
                name: "localhost".into(),
                address,
                deferred: true,
            },
            RemoteHosts::default(),
            EnrollmentStore::new(pool),
            Arc::new(MemoryCaSource::unprovisioned(None)),
        )
    }

    /// Create the CA the way the first administrator's unlock does, so the
    /// `active` directory activation reads exists.
    fn publish(runtime: &BootstrapRuntime) {
        let now = crate::runtime::unix_seconds().unwrap();
        publish_first(&runtime.config, "test-owner", 1, &[0; 32], &[7; 32], now).unwrap();
    }

    /// The address the running listener serves on, and whether the runtime
    /// still holds its own handles on adopted sockets.
    async fn served(runtime: &BootstrapRuntime) -> (SocketAddr, bool) {
        let state = runtime.state.lock().await;
        let listeners = state.listeners.as_ref().expect("the listener runs");
        (listeners.local_addr().unwrap(), state.adopted.is_some())
    }

    /// First-run activation serves on the sockets the service manager passed
    /// (D436, #892) and binds nothing.
    ///
    /// Why this proves there was no bind: the runtime keeps its own handles
    /// on the passed sockets until the listener has started, so a bind of
    /// the same address would fail with "address in use" and activation
    /// would fail. Instead it succeeds on that exact address, and the TCP
    /// socket still accepts once the runtime closed its handles: the
    /// listener holds the passed socket itself.
    #[tokio::test]
    async fn activate_uses_adopted_sockets_without_binding() {
        let directory = fresh_directory();
        let (address, tcp, udp) = passed_pair();
        let runtime = first_run(&directory, address)
            .await
            .with_adopted(Some(adopted(tcp, udp, address, true)));
        publish(&runtime);
        runtime
            .activate()
            .await
            .expect("activation on the passed sockets");
        assert_eq!(served(&runtime).await, (address, false));
        tokio::net::TcpStream::connect(address)
            .await
            .expect("the passed TCP socket still listens");
        // A second activation keeps the running listener.
        runtime.activate().await.unwrap();
        assert_eq!(served(&runtime).await, (address, false));
        drop(runtime);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A failed activation keeps the passed sockets, and the next activation
    /// starts on them: an activation before the CA exists fails, and must not
    /// leave a socket-activated server with nothing to listen on (it may not
    /// bind instead).
    #[tokio::test]
    async fn activate_uses_adopted_sockets_after_a_failed_try() {
        let directory = fresh_directory();
        let (address, tcp, udp) = passed_pair();
        let runtime = first_run(&directory, address)
            .await
            .with_adopted(Some(adopted(tcp, udp, address, true)));
        assert!(runtime.activate().await.is_err(), "activated without a CA");
        {
            let state = runtime.state.lock().await;
            assert!(state.listeners.is_none());
            assert!(state.adopted.is_some(), "a failed try closed the sockets");
        }
        publish(&runtime);
        runtime
            .activate()
            .await
            .expect("activation on the kept sockets");
        assert_eq!(served(&runtime).await, (address, false));
        drop(runtime);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Without passed sockets the listener binds its address itself, as in
    /// development and the user-scope server. A socket-activated server never
    /// reaches that bind: claiming the missing pair at startup fails closed.
    #[tokio::test]
    async fn activate_uses_adopted_sockets_or_binds_only_when_not_activated() {
        use infraternal_shim::listen_fds::{Error, ListenFds, Name};
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let activated = crate::InheritedListeners::new(ListenFds::from_fds([], true).unwrap());
        assert!(matches!(
            activated.remote(address),
            Err(Error::Missing(Name::RemoteTcp))
        ));
        let plain = crate::InheritedListeners::new(ListenFds::from_fds([], false).unwrap());
        assert!(plain.remote(address).unwrap().is_none());

        let directory = fresh_directory();
        let runtime = first_run(&directory, address).await.with_adopted(None);
        publish(&runtime);
        runtime.activate().await.expect("activation with a bind");
        let (bound, kept) = served(&runtime).await;
        assert_eq!(bound.ip(), address.ip());
        assert_ne!(bound.port(), 0);
        assert!(!kept);
        drop(runtime);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
