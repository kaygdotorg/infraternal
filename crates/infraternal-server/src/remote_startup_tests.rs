//! Checks real OpenSSL startup trust, cold signing lock and bounded private-file reads without persisting a CA key (#78).

use super::*;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(".cache/codex-scratch/remote-agents/startup")
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn write(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}
/// Write a retained CA generation the way first-run setup leaves it: `active/issuer.pem` and the
/// server's own leaf with its key in `active/remote-leaf.pem`.
fn write_active(directory: &Path, issuer: &X509, leaf: &Identity) {
    let active = directory.join("active");
    if !active.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&active)
            .unwrap();
    }
    write(&active.join("issuer.pem"), &issuer.to_pem().unwrap());
    let mut pem = leaf.certificate.to_pem().unwrap();
    pem.extend_from_slice(&leaf.key.private_key_to_pem_pkcs8().unwrap());
    write(&active.join("remote-leaf.pem"), &pem);
}

/// A private CA directory in the current layout, the `--tls-cert`/`--tls-key` pair beside it,
/// its remote startup and a matching config.
fn fixture() -> (Directory, RemoteStartup, ServerConfig) {
    let directory = Directory::new();
    let (identity, material) = crate::remote_runtime::tests::server_material();
    write_active(&directory.0, material.issuer(), &identity);
    write(
        &directory.0.join("server.pem"),
        &identity.certificate.to_pem().unwrap(),
    );
    write(
        &directory.0.join("server.key"),
        &identity.key.private_key_to_pem_pkcs8().unwrap(),
    );
    let startup = RemoteStartup {
        listen: Some("127.0.0.1:7443".parse().unwrap()),
        ca_dir: Some(directory.0.clone()),
    };
    let config = ServerConfig {
        listen: "127.0.0.1:4701".parse().unwrap(),
        data_dir: directory.0.join("db"),
        public_origin: "https://localhost:4701".into(),
        passkey_domain: None,
        web_root: None,
        tls: Some(crate::TlsFiles {
            certificate: directory.0.join("server.pem"),
            private_key: directory.0.join("server.key"),
        }),
        behind_proxy: false,
        trusted_proxies: vec![],
        inherited: crate::InheritedListeners::default(),
    };
    (directory, startup, config)
}

/// A cold start reads only public trust and the leaf: the CA key is never loaded or made,
/// nothing is added to the CA directory, and a missing `active/issuer.pem` refuses startup.
#[test]
fn normal_cold_start_uses_public_trust_without_loading_or_generating_ca_key() {
    let (directory, startup, config) = fixture();
    let service = startup.cold_start(&config).unwrap();
    assert!(service.enrollment.source.load().is_err());
    assert_eq!(
        service.roots[0].to_der().unwrap(),
        service.enrollment.endpoint.ca_der
    );
    assert_eq!(service.enrollment.endpoint.server_name, "localhost");
    assert_eq!(service.enrollment.endpoint.endpoint, startup.listen);
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 3);
    // Memory handoff stays an explicitly trusted process interface; a later cold
    // start must not infer it from retained public trust or the leaf transport key.
    assert!(
        startup
            .cold_start(&config)
            .unwrap()
            .enrollment
            .source
            .load()
            .is_err()
    );
    std::fs::remove_file(directory.0.join("active/issuer.pem")).unwrap();
    assert!(startup.cold_start(&config).is_err());
    assert!(!directory.0.join("active/issuer.pem").exists());
}

/// A CA directory with `issuer.pem` at its top and no `active` generation is the retired
/// single-issuer layout (D548): startup refuses it, names the layout and says to set up again,
/// and never reads or rewrites it.
#[test]
fn the_retired_single_issuer_layout_is_refused_with_its_remedy() {
    let (directory, startup, config) = fixture();
    let (_, material) = crate::remote_runtime::tests::server_material();
    std::fs::remove_dir_all(directory.0.join("active")).unwrap();
    write(
        &directory.0.join("issuer.pem"),
        &material.issuer().to_pem().unwrap(),
    );
    let message = refusal(&startup, &config);
    assert_eq!(
        message,
        "TLS configuration failed: the file `issuer.pem` in the CA directory belongs to a \
         retired CA directory layout (no `active` CA); move the CA directory aside and run \
         `infraternal server init` again"
    );
    assert!(!message.contains(directory.0.to_str().unwrap()));
    assert!(!directory.0.join("active").exists());
    assert_eq!(
        std::fs::read(directory.0.join("issuer.pem")).unwrap(),
        material.issuer().to_pem().unwrap()
    );
}

/// A server without `--remote-listen` still starts its device side (Q15, #1053): its
/// invitations name no direct endpoint, and its first-run listener waits to bind loopback only.
#[test]
fn without_a_remote_listener_devices_are_served_and_nothing_public_is_bound() {
    let (directory, mut startup, config) = fixture();
    startup.listen = None;
    startup.ca_dir = Some(directory.0.join("fresh-ca"));
    let service = startup.cold_start(&config).unwrap();
    assert_eq!(service.enrollment.endpoint.endpoint, None);
    assert_eq!(service.enrollment.endpoint.server_name, "localhost");
    let bootstrap = service
        .ca_administration
        .and_then(|administration| administration.bootstrap)
        .expect("a first-run CA waits for its passkey setup");
    assert!(bootstrap.address.ip().is_loopback());
    assert!(listener_address(None).ip().is_loopback());
    let configured: SocketAddr = "0.0.0.0:7444".parse().unwrap();
    assert_eq!(listener_address(Some(configured)), configured);
}

/// `--remote-listen 0.0.0.0:P` starts (Q16, #1053): the server binds every address and its
/// invitations carry the unspecified IP, which devices read as the public origin's host.
#[test]
fn a_wildcard_remote_listener_starts_and_is_advertised_unspecified() {
    let (_directory, mut startup, config) = fixture();
    startup.listen = Some("0.0.0.0:7444".parse().unwrap());
    let service = startup.cold_start(&config).unwrap();
    assert_eq!(
        service.enrollment.endpoint.endpoint,
        Some("0.0.0.0:7444".parse().unwrap())
    );
}

/// What invitations carry for each kind of `--remote-listen` (Q15, Q16, #1053): nothing
/// without one, the wildcard kept as is (never a local address behind NAT), and the real
/// port for a configured port 0.
#[test]
fn the_advertised_endpoint_follows_the_configured_listener() {
    let loopback: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    assert_eq!(advertised_endpoint(None, loopback), None);
    let wildcard: SocketAddr = "0.0.0.0:7444".parse().unwrap();
    assert_eq!(
        advertised_endpoint(Some(wildcard), wildcard),
        Some(wildcard)
    );
    let v6: SocketAddr = "[::]:7444".parse().unwrap();
    assert_eq!(advertised_endpoint(Some(v6), v6), Some(v6));
    // Port 0 reaches the runtime only from tests (cold_start refuses it); the real port wins.
    assert_eq!(
        advertised_endpoint(Some("127.0.0.1:0".parse().unwrap()), loopback),
        Some(loopback)
    );
}

/// Startup refuses a direct listener on port 0, a `--tls-key` that does not belong to
/// `--tls-cert`, and a retained leaf that does not chain to the retained issuer; the matching
/// issuer starts again.
#[test]
fn wrong_port_key_or_leaf_issuer_refuses_startup() {
    let (directory, mut startup, config) = fixture();
    startup.listen = Some("0.0.0.0:0".parse().unwrap());
    assert!(startup.cold_start(&config).is_err());
    startup.listen = Some("127.0.0.1:7443".parse().unwrap());
    let (other, material) = crate::remote_runtime::tests::server_material();
    let good_key = std::fs::read(directory.0.join("server.key")).unwrap();
    write(
        &directory.0.join("server.key"),
        &other.key.private_key_to_pem_pkcs8().unwrap(),
    );
    assert!(startup.cold_start(&config).is_err());
    write(&directory.0.join("server.key"), &good_key);
    assert!(startup.cold_start(&config).is_ok());
    let mut pem = other.certificate.to_pem().unwrap();
    pem.extend_from_slice(&other.key.private_key_to_pem_pkcs8().unwrap());
    write(&directory.0.join("active/remote-leaf.pem"), &pem);
    assert!(startup.cold_start(&config).is_err());
    write_active(&directory.0, material.issuer(), &other);
    assert!(startup.cold_start(&config).is_ok());
}

/// The retained issuer is refused when it is shared, oversized, a symbolic link or a FIFO,
/// and the CA directory is refused when others may enter it.
#[test]
fn symlink_shared_oversized_or_special_trust_files_fail_closed() {
    let (directory, startup, config) = fixture();
    let issuer = directory.0.join("active/issuer.pem");
    std::fs::set_permissions(&issuer, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(startup.cold_start(&config).is_err());
    std::fs::set_permissions(&issuer, std::fs::Permissions::from_mode(0o600)).unwrap();
    write(&issuer, &[0; 8193]);
    assert!(startup.cold_start(&config).is_err());
    std::fs::remove_file(&issuer).unwrap();
    std::os::unix::fs::symlink(directory.0.join("server.pem"), &issuer).unwrap();
    assert!(startup.cold_start(&config).is_err());
    std::fs::remove_file(&issuer).unwrap();
    nix::unistd::mkfifo(
        &issuer,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    assert!(startup.cold_start(&config).is_err());
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(startup.cold_start(&config).is_err());
}

/// The startup error text of a refused cold start.
fn refusal(startup: &RemoteStartup, config: &ServerConfig) -> String {
    match startup.cold_start(config) {
        Ok(_) => panic!("startup must be refused"),
        Err(error) => error.to_string(),
    }
}

/// The J1237 finding (#595): `openssl req` leaves a certificate group or world
/// readable under the usual umask, and the refusal must say so, naming the
/// option and the mode without printing the path.
#[test]
fn a_refused_startup_names_the_file_and_the_rule_without_its_path() {
    let (directory, startup, config) = fixture();
    let certificate = directory.0.join("server.pem");
    let key = directory.0.join("server.key");
    std::fs::set_permissions(&certificate, std::fs::Permissions::from_mode(0o644)).unwrap();
    let message = refusal(&startup, &config);
    assert_eq!(
        message,
        "TLS configuration failed: the --tls-cert file has mode 0644; group and other users \
         must have no access (chmod go-rwx)"
    );
    assert!(!message.contains(directory.0.to_str().unwrap()));
    std::fs::set_permissions(&certificate, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(refusal(&startup, &config).contains("the --tls-key file has mode 0640"));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

    let real = directory.0.join("real.pem");
    std::fs::rename(&certificate, &real).unwrap();
    assert!(refusal(&startup, &config).contains("the --tls-cert file does not exist"));
    std::os::unix::fs::symlink(&real, &certificate).unwrap();
    assert!(refusal(&startup, &config).contains("the --tls-cert file is a symbolic link"));
    std::fs::remove_file(&certificate).unwrap();
    write(&certificate, b"not a certificate");
    assert!(
        refusal(&startup, &config).contains("the --tls-cert file does not hold a PEM certificate")
    );
    write(&certificate, &[b'a'; 8193]);
    assert!(refusal(&startup, &config).contains("the --tls-cert file is larger than 8192 bytes"));
    std::fs::rename(&real, &certificate).unwrap();

    let (other, _) = crate::remote_runtime::tests::server_material();
    let good_key = std::fs::read(&key).unwrap();
    write(&key, &other.key.private_key_to_pem_pkcs8().unwrap());
    assert!(refusal(&startup, &config).contains("the --tls-cert and --tls-key files do not match"));
    write(&key, &good_key);

    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        refusal(&startup, &config).contains("the CA directory (--remote-ca-dir) has mode 0755")
    );
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(startup.cold_start(&config).is_ok());
}

/// The listener without `--remote-listen` loads the two files itself; its
/// failure is explained by reading them again.
#[test]
fn a_standalone_listener_failure_is_explained() {
    let (directory, _, _) = fixture();
    let certificate = directory.0.join("server.pem");
    let key = directory.0.join("server.key");
    let explain = |certificate: &Path, key: &Path| {
        crate::tls_problem::explain_load(certificate, key).to_string()
    };
    assert_eq!(
        explain(&directory.0.join("absent.pem"), &key),
        "the --tls-cert file does not exist"
    );
    assert_eq!(
        explain(&certificate, &certificate),
        "the --tls-key file does not hold a PEM private key that can be loaded"
    );
    let (other, _) = crate::remote_runtime::tests::server_material();
    write(&key, &other.key.private_key_to_pem_pkcs8().unwrap());
    assert!(explain(&certificate, &key).contains("do not match"));
}

/// The unprivileged system server keeps its CA in `<data>/ca`, never under a home folder
/// (D436, #892); every other server keeps the XDG data rule.
#[test]
fn unpriv_startup_ca_dir_is_under_data() {
    use std::ffi::OsString;
    let data = Path::new("/var/lib/infraternal/server");
    let xdg = || Some(OsString::from("/x/data"));
    let home = || Some(OsString::from("/home/a"));
    assert_eq!(
        ca_dir_default(true, data, xdg(), home()),
        Some(data.join("ca"))
    );
    assert_eq!(
        ca_dir_default(true, data, None, None),
        Some(data.join("ca"))
    );
    assert_eq!(
        ca_dir_default(false, data, xdg(), home()),
        Some(PathBuf::from("/x/data/infraternal/ca"))
    );
    assert_eq!(
        ca_dir_default(false, data, Some(OsString::from("relative")), home()),
        Some(PathBuf::from("/home/a/.local/share/infraternal/ca"))
    );
    assert_eq!(ca_dir_default(false, data, None, None), None);
}
