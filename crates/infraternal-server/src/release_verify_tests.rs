//! Exercises the composite release verifier against fresh throwaway keys and byte mutations
//! (#823, D434). Only composite signatures by a listed key pass; the older OpenSSH Ed25519
//! format is refused outright.
use super::*;
use infraternal_sig::release::testing::Throwaway;
use std::{
    io::{Seek, SeekFrom},
    path::PathBuf,
    process::Command,
};

/// The compiled trust list starts with `release/composite_signers`; only `staging-trust` builds
/// add the staging line.
#[test]
fn compiled_authorities_keep_production_and_isolate_staging() {
    let production = include_str!("../../../release/composite_signers");
    assert!(TRUST.starts_with(production));
    assert_eq!(
        TRUST.contains("infraternal-staging-trust-v1"),
        cfg!(feature = "staging-trust")
    );
}

/// A per-run staging signature verifies only in a staging-trust build.
#[test]
fn per_run_signature_obeys_the_compiled_feature_boundary() {
    let Some(directory) = std::env::var_os("INFRATERNAL_STAGING_SIGNED_FIXTURE") else {
        return;
    };
    let directory = PathBuf::from(directory);
    let file = File::open(directory.join("payload")).unwrap();
    let sums = std::fs::read(directory.join("SHA256SUMS")).unwrap();
    let signature = std::fs::read(directory.join(SIGNATURE_FILE)).unwrap();
    let result = verify_release_file(&file, "payload", &sums, &signature);
    if cfg!(feature = "staging-trust") {
        assert_eq!(result, Ok(()));
    } else {
        assert!(result.is_err());
    }
}

/// A one-file release signed by a fresh composite key.
struct Fixture {
    root: PathBuf,
    sums: Vec<u8>,
    sig: Vec<u8>,
    trust: String,
    file: File,
}
impl Fixture {
    /// Writes the release fixture under the private TMPDIR.
    fn new() -> Self {
        // Release fixtures are written, fsynced and read back by the code under test, which bounds
        // each step; keep them on the private TMPDIR, not the slow build disk (#509).
        let root = std::env::temp_dir().join(format!("release-fixture-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let payload = b"synthetic release payload\n";
        std::fs::write(root.join("payload"), payload).unwrap();
        let sums = format!(
            "{:x}  payload\n",
            base16ct::HexDisplay(&Sha256::digest(payload))
        )
        .into_bytes();
        let signer = Throwaway::new();
        let sig = signer.sign(&sums);
        let file = File::open(root.join("payload")).unwrap();
        Self {
            root,
            sums,
            sig,
            trust: signer.trust,
            file,
        }
    }
    fn verify(&self, sums: &[u8], sig: &[u8]) -> Result<(), ReleaseError> {
        verify_with_trust(&self.file, "payload", sums, sig, &self.trust)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

/// A composite-signed release verifies through the opened file, and any changed byte, length or name is refused.
#[test]
fn composite_signatures_preserve_descriptor_and_reject_mutations() {
    let mut fixture = Fixture::new();
    fixture.file.seek(SeekFrom::Start(7)).unwrap();
    fixture.verify(&fixture.sums, &fixture.sig).unwrap();
    assert_eq!(
        verify_with_trust(
            &File::open("/dev/null").unwrap(),
            "payload",
            &fixture.sums,
            &fixture.sig,
            &fixture.trust
        ),
        Err(ReleaseError::Read)
    );
    assert_eq!(fixture.file.stream_position().unwrap(), 7);
    // Every byte of the short Ed25519 half and a stride through the ML-DSA half.
    let indexes = (0..fixture.sig.len())
        .filter(|index| index % 97 == 0 || *index >= SIGNATURE_BYTES - 64)
        .collect::<Vec<_>>();
    for index in indexes {
        let mut sig = fixture.sig.clone();
        sig[index] ^= 1;
        assert_eq!(
            fixture.verify(&fixture.sums, &sig),
            Err(ReleaseError::Invalid),
            "signature byte {index}"
        );
    }
    for index in 0..fixture.sums.len() {
        let mut sums = fixture.sums.clone();
        sums[index] ^= 1;
        assert!(
            fixture.verify(&sums, &fixture.sig).is_err(),
            "manifest byte {index}"
        );
    }
    for size in [0, 1, 64, SIGNATURE_BYTES - 1] {
        assert_eq!(
            fixture.verify(&fixture.sums, &fixture.sig[..size]),
            Err(ReleaseError::Signature)
        );
    }
    let mut trailing = fixture.sig.clone();
    trailing.push(b'\n');
    assert_eq!(
        fixture.verify(&fixture.sums, &trailing),
        Err(ReleaseError::Signature)
    );
    let original = std::fs::read(fixture.root.join("payload")).unwrap();
    for index in 0..original.len() {
        let mut changed = original.clone();
        changed[index] ^= 1;
        std::fs::write(fixture.root.join("payload"), changed).unwrap();
        assert_eq!(
            fixture.verify(&fixture.sums, &fixture.sig),
            Err(ReleaseError::Digest)
        );
    }
}

/// Unlisted keys, Ed25519-only (OpenSSH) signatures and ambiguous manifests are refused (#823).
#[test]
fn untrusted_keys_ed25519_only_signatures_and_manifest_ambiguity_are_refused() {
    let good = Fixture::new();
    // The compiled-in production keys never signed this throwaway release.
    assert!(verify_release_file(&good.file, "payload", &good.sums, &good.sig).is_err());
    let stranger = Throwaway::new();
    assert_eq!(
        verify_with_trust(
            &good.file,
            "payload",
            &good.sums,
            &good.sig,
            &stranger.trust
        ),
        Err(ReleaseError::Invalid)
    );
    assert_eq!(
        verify_with_trust(&good.file, "payload", &good.sums, &good.sig, "# empty\n"),
        Err(ReleaseError::Untrusted)
    );
    // A real OpenSSH Ed25519 signature of the same manifest, the pre-#823 format.
    let key = good.root.join("legacy-key");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(good.root.join("SHA256SUMS"), &good.sums).unwrap();
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-f"])
            .arg(&key)
            .args(["-n", "infraternal-release"])
            .arg(good.root.join("SHA256SUMS"))
            .status()
            .unwrap()
            .success()
    );
    std::fs::remove_file(&key).unwrap();
    let legacy = std::fs::read(good.root.join("SHA256SUMS.sig")).unwrap();
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let legacy_trust = format!(
        "{}release@infraternal.com namespaces=\"infraternal-release\" {public}",
        good.trust
    );
    assert_eq!(
        good.verify(&good.sums, &legacy),
        Err(ReleaseError::Signature)
    );
    // Listing the Ed25519 key in the composite trust list makes the list unusable, not trusted.
    assert_eq!(
        verify_with_trust(&good.file, "payload", &good.sums, &legacy, &legacy_trust),
        Err(ReleaseError::Signature)
    );
    assert_eq!(
        verify_with_trust(&good.file, "payload", &good.sums, &good.sig, &legacy_trust),
        Err(ReleaseError::Untrusted)
    );
    let mut duplicate = good.sums.clone();
    duplicate.extend_from_slice(&good.sums);
    assert_eq!(
        checksum("payload", &duplicate),
        Err(ReleaseError::Checksums)
    );
    for name in ["../payload", "", "payload\n", "missing"] {
        assert!(checksum(name, &good.sums).is_err());
    }
}

/// Lists the signer Worker writes name the license notices by bundle path (#419), so every
/// real release has `licenses/libghostty-vt/<file>` lines. Those must parse; traversal and
/// other non-canonical paths must still refuse the whole list, #211 S1.
#[test]
fn signed_lists_with_nested_notice_paths_are_parsed_and_traversal_is_refused() {
    let line = |name: &str| format!("{}  {name}\n", "ab".repeat(32));
    let real: String = [
        "VERSION",
        "infraternal-x86_64-musl",
        "licenses/libghostty-vt/README.md",
        "licenses/libghostty-vt/highway-BSD-3-Clause.txt",
        "proxy-traefik-linux-amd64.json",
    ]
    .into_iter()
    .map(line)
    .collect();
    assert_eq!(checksum("VERSION", real.as_bytes()), Ok([0xab; 32]));
    assert_eq!(
        checksum("infraternal-x86_64-musl", real.as_bytes()),
        Ok([0xab; 32])
    );
    // Lookups stay plain file names; a nested entry is listed, never selected.
    assert!(checksum("licenses/libghostty-vt/README.md", real.as_bytes()).is_err());
    for bad in [
        "licenses/../VERSION",
        "/etc/passwd",
        "licenses//README.md",
        "licenses/./README.md",
        "licenses/",
        "./VERSION",
        "licenses/libghostty-vt/README md",
    ] {
        let listed = format!("{real}{}", line(bad));
        assert_eq!(
            checksum("VERSION", listed.as_bytes()),
            Err(ReleaseError::Checksums),
            "{bad:?} must refuse the whole list"
        );
    }
    let duplicate = format!("{real}{}", line("licenses/libghostty-vt/README.md"));
    assert_eq!(
        checksum("VERSION", duplicate.as_bytes()),
        Err(ReleaseError::Checksums)
    );
}

/// Measure verification time across repeated checks of a 20 MiB fixture.
#[test]
#[ignore = "run release-profile measurements in a weighted scope"]
fn verification_twenty_megabytes_fifty_runs() {
    let fixture = Fixture::new();
    let payload = vec![0x42; 20 * 1024 * 1024];
    std::fs::write(fixture.root.join("payload"), &payload).unwrap();
    let sums = format!(
        "{:x}  payload\n",
        base16ct::HexDisplay(&Sha256::digest(&payload))
    )
    .into_bytes();
    let signer = Throwaway::new();
    let sig = signer.sign(&sums);
    let mut samples = Vec::new();
    for _ in 0..50 {
        let start = std::time::Instant::now();
        verify_with_trust(&fixture.file, "payload", &sums, &sig, &signer.trust).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "METRIC name=verify_release_file payload_bytes={} samples=50 p50_ms={:.3}",
        payload.len(),
        samples[25]
    );
}
