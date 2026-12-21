//! A node accepts what the coordinator's grant key signs, and nothing signed by
//! any other certificate of the same CA (contracts/node-service.md §1).
use super::*;
use crate::ca::{CaMaterial, CertificateAuthority};
use crate::ca_memory::MemoryCaSource;
use infraternal_plugin_remote::node_permission::{Grant, Refused, Scope, Subject};
use openssl::pkey::PKey;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::{path::PathBuf, time::Duration};
use uuid::Uuid;

/// A private (0700) scratch directory, removed on drop.
struct Directory(PathBuf);
impl Directory {
    /// Create a fresh private scratch directory under the test state root.
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                PathBuf::from(std::env::var_os("HOME").unwrap())
                    .join(".cache/codex-scratch/grant-key-tests")
            },
            PathBuf::from,
        );
        let path = root.join(format!("g{}", Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Unix seconds now.
fn now() -> u64 {
    u64::try_from(crate::runtime::unix_seconds().unwrap()).unwrap()
}

/// A permission for `host`, issued now for the longest allowed time.
fn permission(host: Uuid) -> Permission {
    Permission::new(
        Subject::Person(Uuid::new_v4()),
        host,
        Grant::TerminalAttach {
            session: Uuid::new_v4(),
        },
        vec![Scope::Read],
        [7; 32],
        now(),
        now() + node_permission::MAX_LIFETIME,
    )
}

/// The rotation settings for `directory` and `source`.
fn rotation(source: Arc<MemoryCaSource>, directory: &Directory) -> server_leaf::Rotation {
    server_leaf::Rotation {
        source,
        directory: directory.0.clone(),
        name: "server.example.test".into(),
        kind: server_leaf::Kind::LegB,
    }
}

/// Wait until `keys` signs.
async fn signed(keys: &GrantKeys, host: Uuid) -> Signed {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(signed) = keys.sign(permission(host)) {
                break signed;
            }
            // sleep: the rotation task issues on its own task; poll for it.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no grant key was issued")
}

/// A CA source that has been unlocked with `material`.
fn unlocked(material: &CaMaterial) -> Arc<MemoryCaSource> {
    let source = Arc::new(MemoryCaSource::cold_start_with_https(
        material.issuer().clone(),
        material.issuer().clone(),
    ));
    source.install(material.clone()).unwrap();
    source
}

/// A disabled lane starts no task even when the CA could issue a grant key.
#[test]
fn a_disabled_direct_lane_has_no_grant_key_rotation_task() {
    let directory = Directory::new();
    let material = crate::ca::tests::test_material();
    let keys = GrantKeys::default();
    assert!(
        keys.rotation_task_if(
            false,
            rotation(unlocked(&material), &directory),
            vec![material.issuer().clone()],
        )
        .is_none()
    );
}

/// An unlocked CA issues a grant key whose permissions a node accepts; after a
/// restart with a locked CA the saved key signs at once (D168).
#[tokio::test]
async fn a_node_accepts_the_grant_key_also_after_a_locked_restart() {
    let directory = Directory::new();
    let material = crate::ca::tests::test_material();
    let roots = vec![material.issuer().clone()];
    let host = Uuid::new_v4();

    let keys = GrantKeys::default();
    assert!(keys.sign(permission(host)).is_none(), "no key yet");
    let task = tokio::spawn(
        keys.rotation_task(rotation(unlocked(&material), &directory), roots.clone())
            .unwrap(),
    );
    let first = signed(&keys, host).await;
    task.abort();
    let accepted = node_permission::verify(&first.bytes, &roots, host, now()).unwrap();
    assert_eq!(accepted.host, host);
    assert_eq!(accepted.expires_at, first.expires_at);
    assert_eq!(first.roots.len(), 1);

    let locked = Arc::new(MemoryCaSource::cold_start_with_https(
        material.issuer().clone(),
        material.issuer().clone(),
    ));
    let restarted = GrantKeys::default();
    let task = restarted
        .rotation_task(rotation(locked, &directory), roots.clone())
        .unwrap();
    // The retained key serves before the task is even polled.
    let after = restarted
        .sign(permission(host))
        .expect("a locked server signs");
    assert!(node_permission::verify(&after.bytes, &roots, host, now()).is_ok());
    drop(task);

    let mode = std::fs::metadata(directory.0.join("grant-key.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A permission never outlives the certificate that signs it, and a key that
/// was not yet valid when it was issued signs nothing.
#[test]
fn the_certificate_bounds_the_permission() {
    let material = crate::ca::tests::test_material();
    let authority = CertificateAuthority::from_material(material.clone()).unwrap();
    let key = PKey::generate_ed25519().unwrap();
    let at = i64::try_from(now()).unwrap();
    let certificate = authority.sign_grant_key(&key, at - 60, at + 120).unwrap();
    let keys = GrantKeys::default();
    keys.install(
        Identity { certificate, key },
        vec![material.issuer().clone()],
    );
    let signed = keys.sign(permission(Uuid::new_v4())).unwrap();
    assert_eq!(signed.expires_at, u64::try_from(at + 120).unwrap());

    let mut early = permission(Uuid::new_v4());
    early.issued_at -= 600;
    assert!(keys.sign(early).is_none());
    let mut late = permission(Uuid::new_v4());
    late.issued_at += 600;
    late.expires_at += 600;
    assert!(keys.sign(late).is_none());
}

/// The CA also certifies the server's TLS and relay keys. A node must refuse a
/// permission signed with either.
#[test]
fn the_servers_other_leaves_sign_nothing_a_node_accepts() {
    let material = crate::ca::tests::test_material();
    let at = i64::try_from(now()).unwrap();
    let host = Uuid::new_v4();
    let roots = vec![material.issuer().clone()];
    for other in [
        server_leaf::issue(&material, "server.example.test", None, at).unwrap(),
        server_leaf::issue_relay(&material, "server.example.test", Uuid::new_v4(), None, at)
            .unwrap(),
    ] {
        let bytes =
            node_permission::sign(&permission(host), &other.certificate, &other.key).unwrap();
        assert_eq!(
            node_permission::verify(&bytes, &roots, host, now()),
            Err(Refused::GrantKey)
        );
    }
}
