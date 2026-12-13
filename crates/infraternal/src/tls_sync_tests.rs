//! Tests for the root TLS copy (D436, #892). They run as a normal account,
//! which stands in for root: a private folder stands in for `/`, and the
//! account's own IDs stand in for root and for the server account.

use super::*;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    x509::{X509, X509NameBuilder},
};
use std::{
    fs::{self, Permissions},
    os::unix::fs::{PermissionsExt, symlink},
    sync::atomic::{AtomicU64, Ordering},
};

/// Numbers each test root so parallel tests never share one.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

/// The test account, which stands in for root.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// The test account's group, which stands in for the server's group.
fn my_group() -> u32 {
    nix::unistd::getegid().as_raw()
}

/// A private folder that stands in for `/`, removed when dropped.
struct Root(PathBuf);

impl Root {
    /// Create a fresh, empty 0700 folder named after this process and a counter.
    fn new() -> Self {
        let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "infraternal-tls-sync-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        // The walk compares paths with the anchor, so use the canonical form.
        Self(fs::canonicalize(&path).unwrap())
    }

    /// The trust rule with this folder as `/` and the test account as root.
    fn trust(&self) -> Trust {
        Trust {
            anchor: self.0.clone(),
            owner: me(),
        }
    }

    /// A path inside this root.
    fn at(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// Create a folder (and any missing ones above it) and give it `mode`.
    fn folder(&self, relative: &str, mode: u32) -> PathBuf {
        let path = self.at(relative);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for Root {
    /// Remove the whole test root.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fresh key and a self-signed certificate for it, as PEM.
fn pair(name: &str) -> (Vec<u8>, Vec<u8>) {
    let key = PKey::generate_ed25519().unwrap();
    let certificate = certificate_for(&key, name);
    (
        certificate.to_pem().unwrap(),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
}

/// A one-day self-signed certificate for `key`, named `name`.
fn certificate_for(key: &PKey<Private>, name: &str) -> X509 {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&subject).unwrap();
    builder.set_issuer_name(&subject).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.sign(key, MessageDigest::null()).unwrap();
    builder.build()
}

/// The files of one ACME-style layout inside a test root.
struct Layout {
    /// The request that copies `live/` into `var/tls`.
    request: Request,
    /// The archived chain the certificate link points at.
    chain: PathBuf,
    /// The archived key the key link points at.
    key: PathBuf,
    /// The chain's bytes: a leaf and a second certificate after it.
    chain_bytes: Vec<u8>,
    /// The key's bytes.
    key_bytes: Vec<u8>,
}

/// Lay out an ACME client's folders: an archive with the real files, and
/// `live/` links to them, one relative and one absolute. Every folder is
/// the test account's and closed to others, as root's would be.
fn layout(root: &Root) -> Layout {
    // Every mode is set explicitly, so a loose umask cannot open a folder.
    for (folder, mode) in [
        ("etc", 0o755),
        ("etc/acme", 0o755),
        ("etc/acme/archive", 0o700),
        ("etc/acme/archive/site", 0o700),
        ("etc/acme/live", 0o700),
        ("etc/acme/live/site", 0o700),
        ("var", 0o755),
    ] {
        root.folder(folder, mode);
    }
    let (leaf, key_bytes) = pair("site.test");
    let (intermediate, _) = pair("intermediate.test");
    let chain_bytes = [leaf, intermediate].concat();
    let chain = root.at("etc/acme/archive/site/fullchain1.pem");
    let key = root.at("etc/acme/archive/site/privkey1.pem");
    fs::write(&chain, &chain_bytes).unwrap();
    fs::write(&key, &key_bytes).unwrap();
    fs::set_permissions(&chain, Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    let live_chain = root.at("etc/acme/live/site/fullchain.pem");
    let live_key = root.at("etc/acme/live/site/privkey.pem");
    symlink("../../archive/site/fullchain1.pem", &live_chain).unwrap();
    symlink(&key, &live_key).unwrap();
    Layout {
        request: Request {
            certificate: live_chain,
            key: live_key,
            destination: root.at("var/tls"),
            server_uid: me(),
            server_gid: my_group(),
        },
        chain,
        key,
        chain_bytes,
        key_bytes,
    }
}

/// The two copies' bytes, read back.
fn copies(root: &Root) -> (Vec<u8>, Vec<u8>) {
    (
        fs::read(root.at("var/tls").join(CERTIFICATE_NAME)).unwrap(),
        fs::read(root.at("var/tls").join(KEY_NAME)).unwrap(),
    )
}

/// A matching pair reached through safe links is copied byte for byte (the
/// whole chain), owned by the server account with mode 0400, into a 0750
/// folder of the server's group; a second run changes nothing.
#[test]
fn copies_a_matching_pair_through_safe_links_byte_for_byte() {
    let root = Root::new();
    let layout = layout(&root);
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Copied
    );
    assert_eq!(copies(&root), (layout.chain_bytes, layout.key_bytes));
    for name in [CERTIFICATE_NAME, KEY_NAME] {
        let metadata = fs::symlink_metadata(root.at("var/tls").join(name)).unwrap();
        assert!(metadata.is_file());
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
            (me(), my_group(), 0o400),
            "{name}"
        );
    }
    let folder = fs::symlink_metadata(root.at("var/tls")).unwrap();
    assert!(folder.is_dir());
    assert_eq!(
        (folder.uid(), folder.gid(), folder.mode() & 0o7777),
        (me(), my_group(), 0o750)
    );
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Unchanged
    );
}

/// While a renewal has replaced only the certificate, the run succeeds and
/// changes nothing: no folder appears, and earlier copies stay as they were.
#[test]
fn a_mismatched_pair_waits_and_changes_nothing() {
    let root = Root::new();
    let layout = layout(&root);
    let (other_certificate, _) = pair("site.test");
    fs::write(&layout.chain, &other_certificate).unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::WaitingForPair
    );
    assert!(!root.at("var/tls").exists());

    fs::write(&layout.chain, &layout.chain_bytes).unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Copied
    );
    fs::write(&layout.chain, &other_certificate).unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::WaitingForPair
    );
    assert_eq!(copies(&root), (layout.chain_bytes, layout.key_bytes));
}

/// When the second file lands, the next run copies the new pair.
#[test]
fn a_completed_renewal_is_copied() {
    let root = Root::new();
    let layout = layout(&root);
    sync(&layout.request, &root.trust()).unwrap();
    let (certificate, key) = pair("site.test");
    fs::write(&layout.chain, &certificate).unwrap();
    fs::write(&layout.key, &key).unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Copied
    );
    assert_eq!(copies(&root), (certificate, key));
}

/// A source over the server's own size limit is refused before anything is written.
#[test]
fn an_oversized_source_is_refused() {
    let root = Root::new();
    let layout = layout(&root);
    fs::write(&layout.chain, vec![b'A'; PRIVATE_FILE_LIMIT + 1]).unwrap();
    assert!(matches!(
        sync(&layout.request, &root.trust()),
        Err(SyncError::TooLarge { .. })
    ));
    assert!(!root.at("var/tls").exists());
}

/// A file that is not a PEM certificate is an error, not a wait.
#[test]
fn a_source_that_is_not_pem_is_refused() {
    let root = Root::new();
    let layout = layout(&root);
    fs::write(&layout.chain, b"not a certificate\n").unwrap();
    let Err(SyncError::Pem(problem)) = sync(&layout.request, &root.trust()) else {
        panic!("a broken certificate was accepted");
    };
    assert_eq!(problem.fault, TlsFault::NotCertificate);
}

/// A link that passes through a folder others can write is refused, even
/// a sticky one: another account could plant or swap a link there.
#[test]
fn a_link_through_a_writable_folder_is_refused() {
    for mode in [0o770, 0o707, 0o1777] {
        let root = Root::new();
        let layout = layout(&root);
        fs::set_permissions(root.at("etc/acme/archive"), Permissions::from_mode(mode)).unwrap();
        assert!(
            matches!(
                sync(&layout.request, &root.trust()),
                Err(SyncError::Untrusted { .. })
            ),
            "{mode:o}"
        );
        assert!(!root.at("var/tls").exists());
    }
}

/// A source file that others can write is refused.
#[test]
fn a_writable_source_file_is_refused() {
    let root = Root::new();
    let layout = layout(&root);
    fs::set_permissions(&layout.chain, Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        sync(&layout.request, &root.trust()),
        Err(SyncError::Untrusted { .. })
    ));
}

/// An absolute link that leaves the trusted root is refused.
#[test]
fn a_link_out_of_the_trusted_root_is_refused() {
    let root = Root::new();
    let layout = layout(&root);
    fs::remove_file(&layout.request.key).unwrap();
    symlink(std::env::temp_dir(), &layout.request.key).unwrap();
    assert!(matches!(
        sync(&layout.request, &root.trust()),
        Err(SyncError::Untrusted { .. })
    ));
}

/// A source that is one of the copies, directly or through a hard link,
/// is refused.
#[test]
fn a_source_inside_the_destination_is_refused() {
    let root = Root::new();
    let layout = layout(&root);
    sync(&layout.request, &root.trust()).unwrap();
    let mut request = Request {
        certificate: root.at("var/tls").join(CERTIFICATE_NAME),
        ..layout.request
    };
    assert!(matches!(
        sync(&request, &root.trust()),
        Err(SyncError::SameAsDestination { .. })
    ));
    let linked = root.at("etc/acme/archive/site/linked.pem");
    fs::hard_link(root.at("var/tls").join(KEY_NAME), &linked).unwrap();
    request.certificate = layout.chain;
    request.key = linked;
    assert!(matches!(
        sync(&request, &root.trust()),
        Err(SyncError::SameAsDestination { .. })
    ));
}

/// Anyone but root is refused before anything is read or written.
#[test]
fn only_root_may_run_it() {
    let root = Root::new();
    let layout = layout(&root);
    let stranger = Trust {
        owner: me().wrapping_add(1),
        ..root.trust()
    };
    assert!(matches!(
        sync(&layout.request, &stranger),
        Err(SyncError::NotRoot)
    ));
    assert!(!root.at("var/tls").exists());
}

/// The destination is never reached through a link, at its end or on the way.
#[test]
fn the_destination_never_follows_a_link() {
    let root = Root::new();
    let layout = layout(&root);
    root.folder("var/real", 0o750);
    symlink("real", root.at("var/tls")).unwrap();
    assert!(matches!(
        sync(&layout.request, &root.trust()),
        Err(SyncError::Untrusted { .. })
    ));
    symlink("var", root.at("lib")).unwrap();
    let through = Request {
        destination: root.at("lib/elsewhere"),
        ..layout.request
    };
    assert!(matches!(
        sync(&through, &root.trust()),
        Err(SyncError::Untrusted { .. })
    ));
    assert!(!root.at("var/elsewhere").exists());
}

/// An existing destination that is too open is narrowed to 0750 and the
/// server's group, and scratch files a killed run left behind are removed.
#[test]
fn an_existing_destination_is_narrowed_and_cleaned() {
    let root = Root::new();
    let layout = layout(&root);
    let folder = root.folder("var/tls", 0o755);
    fs::write(folder.join(".tls-sync-left-behind"), b"partial").unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Copied
    );
    assert_eq!(
        fs::symlink_metadata(&folder).unwrap().mode() & 0o7777,
        0o750
    );
    assert!(!folder.join(".tls-sync-left-behind").exists());
}

/// A copy whose mode was changed by hand is rewritten, not taken as current.
#[test]
fn a_copy_with_the_wrong_mode_is_rewritten() {
    let root = Root::new();
    let layout = layout(&root);
    sync(&layout.request, &root.trust()).unwrap();
    let key = root.at("var/tls").join(KEY_NAME);
    fs::set_permissions(&key, Permissions::from_mode(0o440)).unwrap();
    assert_eq!(
        sync(&layout.request, &root.trust()).unwrap(),
        Outcome::Copied
    );
    assert_eq!(fs::symlink_metadata(&key).unwrap().mode() & 0o7777, 0o400);
}

/// Fixed account answers for the option tests.
struct Fixed;

impl Accounts for Fixed {
    /// Only `infraternal-server` exists, as 990.
    fn uid(&self, name: &str) -> Option<u32> {
        (name == "infraternal-server").then_some(990)
    }

    /// Only `infraternal-server` exists, as 991.
    fn gid(&self, name: &str) -> Option<u32> {
        (name == "infraternal-server").then_some(991)
    }
}

/// Parse a command line given as plain strings.
fn parse_strings(arguments: &[&str]) -> Result<Request, SyncError> {
    parse(arguments.iter().map(OsString::from), &Fixed)
}

/// Names and numeric IDs both work, and `--dest` defaults to the fixed folder.
#[test]
fn options_take_names_or_numbers() {
    let request = parse_strings(&[
        "--cert",
        "/c.pem",
        "--key",
        "/k.pem",
        "--user",
        "infraternal-server",
        "--group",
        "1234",
    ])
    .unwrap();
    assert_eq!(
        request,
        Request {
            certificate: PathBuf::from("/c.pem"),
            key: PathBuf::from("/k.pem"),
            destination: PathBuf::from(DEFAULT_DESTINATION),
            server_uid: 990,
            server_gid: 1234,
        }
    );
    let request = parse_strings(&[
        "--dest",
        "/d",
        "--group",
        "infraternal-server",
        "--user",
        "7",
        "--key",
        "/k",
        "--cert",
        "/c",
    ])
    .unwrap();
    assert_eq!(
        (request.destination, request.server_uid, request.server_gid),
        (PathBuf::from("/d"), 7, 991)
    );
}

/// Unknown, repeated, valueless and missing options, and unknown accounts, are refused.
#[test]
fn bad_options_are_refused() {
    let full = ["--cert", "/c", "--key", "/k", "--user", "7", "--group", "7"];
    let repeated = [&full[..], &["--cert", "/again"][..]].concat();
    let unknown = [
        "--cert",
        "/c",
        "--key",
        "/k",
        "--user",
        "nobody-here",
        "--group",
        "7",
    ];
    for bad in [
        &["--bogus", "x"][..],
        &full[..7],
        &full[..6],
        &repeated[..],
        &unknown[..],
    ] {
        assert!(
            matches!(parse_strings(bad), Err(SyncError::Usage(_))),
            "{bad:?}"
        );
    }
}

/// As real root, the copies go to another account and the folder to its group.
#[test]
#[ignore = "needs real root: hands the copies to another account (65534)"]
fn real_root_hands_the_copies_to_the_server_account() {
    let root = Root::new();
    let layout = layout(&root);
    let request = Request {
        server_uid: 65534,
        server_gid: 65534,
        ..layout.request
    };
    let trust = Trust {
        owner: 0,
        ..root.trust()
    };
    assert_eq!(sync(&request, &trust).unwrap(), Outcome::Copied);
    for name in [CERTIFICATE_NAME, KEY_NAME] {
        let metadata = fs::symlink_metadata(root.at("var/tls").join(name)).unwrap();
        assert_eq!((metadata.uid(), metadata.gid()), (65534, 65534));
    }
    let folder = fs::symlink_metadata(root.at("var/tls")).unwrap();
    assert_eq!((folder.uid(), folder.gid()), (0, 65534));
}
