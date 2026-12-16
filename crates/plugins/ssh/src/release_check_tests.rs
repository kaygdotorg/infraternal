//! The host's release check, run by a real shell against real `ssh-keygen` signatures (#721).
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::test_common as common;
use std::{os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

/// Refuse a release reference that could select another origin or URL path.
#[test]
fn direct_download_uses_only_the_exact_release_version() {
    use crate::probe::Architecture::{Aarch64, X86_64};
    let script = direct_download("0.1.0", X86_64).unwrap();
    assert!(script.contains("https://infraternal.com/releases/0.1.0"));
    assert!(script.contains("infraternal-x86_64-musl"));
    assert!(
        direct_download("0.1.0", Aarch64)
            .unwrap()
            .contains("release_artifact='infraternal-aarch64-musl'")
    );
    for version in ["../0.1.0", "0.1.0?x=y", "https://example.invalid/0.1.0"] {
        assert!(direct_download(version, X86_64).is_err());
    }
}

/// An old curl can stream an oversized response without an advertised length.
#[test]
fn direct_download_caps_unknown_length_writes() {
    let fixture = Fixture::new("infraternal-release");
    let curl = fixture.root.join("curl");
    std::fs::write(
        &curl,
        r#"#!/bin/sh
output=/dev/stdout
while [ "$#" -gt 0 ]; do
    case "$1" in --output|-o) output=$2; shift;; esac
    shift
done
head -c 131072 /dev/zero > "$output"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let target = fixture.root.join("target");
    std::fs::create_dir(&target).unwrap();
    let script = direct_download("0.1.0", crate::probe::Architecture::X86_64).unwrap();
    let output = Command::new("sh")
        .args(["-euC", "-c", &script])
        .env("stage", &target)
        .env(
            "PATH",
            format!(
                "{}:{}",
                fixture.root.display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(i32::from(REJECTED)));
    for entry in std::fs::read_dir(&target).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            for file in std::fs::read_dir(path).unwrap() {
                assert!(file.unwrap().metadata().unwrap().len() <= 65536);
            }
        } else {
            assert!(path.metadata().unwrap().len() <= 65536);
        }
    }
}

/// The target verifier downloads over HTTPS only, redirects included, with TLS 1.2 or newer
/// (#1080), accepts the signed payload, and refuses a replay, a
/// changed payload or no network before making a program executable.
#[test]
fn direct_download_checks_signed_bytes_before_execution() {
    use sha2::{Digest, Sha256};

    /// Public name fetched by the target.
    const ARTIFACT: &str = "infraternal-x86_64-musl";
    /// Stand-in bytes for the signed executable.
    const CONTENT: &[u8] = b"verified program fixture";
    let sums = format!(
        "{:x}  VERSION\n{:x}  {ARTIFACT}\n",
        base16ct::HexDisplay(&Sha256::digest(b"0.1.0\n")),
        base16ct::HexDisplay(&Sha256::digest(CONTENT))
    );
    let fixture = Fixture::with_sums("infraternal-release", sums.into_bytes());
    std::fs::write(fixture.root.join("VERSION"), b"0.1.0\n").unwrap();
    std::fs::write(fixture.root.join(ARTIFACT), CONTENT).unwrap();
    let curl = fixture.root.join("curl");
    std::fs::write(
        &curl,
        r#"#!/bin/sh
set -eu
[ "$#" -eq 10 ] && [ "$1 $2 $3 $4 $5 $6 $7 $8 $9" = "-qfsSL --no-buffer --proto =https --proto-redir =https --tlsv1.2 --connect-timeout 30" ] || exit 1
[ "${10%/*}" = "$fixture_url" ] || exit 1
cat "$fixture_files/${10##*/}"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let downloaded = |version: &str, label: &str| {
        let stage = fixture.root.join(label);
        std::fs::create_dir(&stage).unwrap();
        let script = direct_download(version, crate::probe::Architecture::X86_64).unwrap();
        let script = script.replace(
            &shell_quote(include_str!("../../../../release/allowed_signers")),
            &shell_quote(&fixture.signers),
        );
        let result = Command::new("sh")
            .args(["-euC", "-c", &script])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    fixture.root.display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env(
                "fixture_url",
                format!("https://infraternal.com/releases/{version}"),
            )
            .env("fixture_files", &fixture.root)
            .env("stage", &stage)
            .output()
            .unwrap();
        let executable = std::fs::metadata(stage.join("payload"))
            .is_ok_and(|m| m.permissions().mode() & 0o111 != 0);
        assert_eq!(result.status.success(), executable);
        result.status.code().unwrap()
    };
    assert_eq!(downloaded("0.1.0", "valid"), 0);
    assert_eq!(downloaded("0.1.1", "wrong-version"), i32::from(REJECTED));
    std::fs::write(fixture.root.join(ARTIFACT), b"wrong bytes").unwrap();
    assert_eq!(downloaded("0.1.0", "changed-payload"), i32::from(REJECTED));
    std::fs::remove_file(fixture.root.join(ARTIFACT)).unwrap();
    assert_eq!(downloaded("0.1.0", "offline"), i32::from(DOWNLOAD_FAILED));
}

/// A digest the fixture release names as the x86-64 add-host program.
const PROGRAM: &str = "1111111111111111111111111111111111111111111111111111111111111111";
/// A digest the fixture release names, but as a web archive, which no host may run.
const ARCHIVE: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// A digest no list names.
const UNLISTED: &str = "3333333333333333333333333333333333333333333333333333333333333333";

/// One signed release list in a private folder, which also serves as the host's `TMPDIR`.
struct Fixture {
    root: PathBuf,
    sums: Vec<u8>,
    signature: Vec<u8>,
    signers: String,
    _scratch: common::ScratchRoot,
}
impl Fixture {
    /// Sign the list with a new key in `namespace`.
    fn new(namespace: &str) -> Self {
        let sums = format!(
            "{PROGRAM}  infraternal-x86_64-musl\n{ARCHIVE}  infraternal-web.tar\n{UNLISTED_OTHER}  licenses/libghostty-vt/README.md\n",
            UNLISTED_OTHER = "4".repeat(64),
        )
        .into_bytes();
        Self::with_sums(namespace, sums)
    }

    /// Sign a caller-supplied list with this test's new key.
    fn with_sums(namespace: &str, sums: Vec<u8>) -> Self {
        let scratch = common::scratch();
        let root = scratch.join(format!("release-check-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(root.join("tmp")).unwrap();
        let key = root.join("key");
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key)
                .status()
                .unwrap()
                .success()
        );
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let blob = public.split_whitespace().nth(1).unwrap();
        let signers = format!(
            "# fixture\nrelease@infraternal.com namespaces=\"infraternal-release\" ssh-ed25519 {blob} fixture\n"
        );
        let list = root.join("SHA256SUMS");
        std::fs::write(&list, &sums).unwrap();
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-Y", "sign", "-f"])
                .arg(&key)
                .args(["-n", namespace])
                .arg(&list)
                .output()
                .unwrap()
                .status
                .success()
        );
        let signature = std::fs::read(list.with_extension("sig")).unwrap();
        Self {
            root,
            sums,
            signature,
            signers,
            _scratch: scratch,
        }
    }

    /// Run the admission for `digest` the way the setup programs do, and report the exit status
    /// and whether the check left anything in the host's temporary folder.
    fn admit(&self, digest: &str, signers: &str, sums: &[u8], path: Option<&str>) -> (i32, bool) {
        let release = SignedRelease::new(sums, &self.signature, signers).unwrap();
        let script = format!(
            "set -euC\numask 077\n{}printf 'ran\\n'\n",
            HostTrust::Release(Arc::new(release)).admission(digest)
        );
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(script)
            .env("TMPDIR", self.root.join("tmp"));
        if let Some(path) = path {
            command.env("PATH", path);
        }
        let output = command.output().unwrap();
        let status = output.status.code().unwrap();
        assert_eq!(status == 0, output.stdout == b"ran\n", "{output:?}");
        let left = std::fs::read_dir(self.root.join("tmp")).unwrap().count() != 0;
        (status, left)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Only a listed host program under a pinned release signature passes.
#[test]
fn only_a_program_named_by_a_correctly_signed_release_passes() {
    let fixture = Fixture::new("infraternal-release");
    let other = Fixture::new("infraternal-release");
    let ours = |digest| fixture.admit(digest, &fixture.signers, &fixture.sums, None);
    assert_eq!(ours(PROGRAM), (0, false));
    // Listed but not a host program, and not listed at all.
    assert_eq!(ours(ARCHIVE), (i32::from(REJECTED), false));
    assert_eq!(ours(UNLISTED), (i32::from(REJECTED), false));
    // A list changed after signing, even to name the digest.
    let forged = format!("{UNLISTED}  infraternal-x86_64-musl\n").into_bytes();
    assert_eq!(
        fixture.admit(UNLISTED, &fixture.signers, &forged, None),
        (i32::from(REJECTED), false)
    );
    // A key that is not pinned.
    assert_eq!(
        fixture.admit(PROGRAM, &other.signers, &fixture.sums, None),
        (i32::from(REJECTED), false)
    );
    // A signature for the channel pointer cannot sign a release.
    let channel = Fixture::new("infraternal-channel");
    assert_eq!(
        channel.admit(PROGRAM, &channel.signers, &channel.sums, None),
        (i32::from(REJECTED), false)
    );
}

/// A missing or old `ssh-keygen` refuses the program instead of skipping the check.
#[test]
fn a_host_that_cannot_check_signatures_is_refused() {
    let fixture = Fixture::new("infraternal-release");
    let tools = fixture.root.join("tools");
    std::fs::create_dir(&tools).unwrap();
    // Every tool the check uses except ssh-keygen.
    let path = std::env::var_os("PATH").unwrap();
    for tool in ["mktemp", "grep", "rm"] {
        let found = std::env::split_paths(&path)
            .map(|folder| folder.join(tool))
            .find(|candidate| candidate.is_file())
            .unwrap();
        std::os::unix::fs::symlink(found, tools.join(tool)).unwrap();
    }
    // No ssh-keygen at all.
    assert_eq!(
        fixture.admit(
            PROGRAM,
            &fixture.signers,
            &fixture.sums,
            Some(tools.to_str().unwrap())
        ),
        (i32::from(CANNOT_CHECK), false)
    );
    // An ssh-keygen older than signature support, as it answers.
    let old = tools.join("ssh-keygen");
    std::fs::write(
        &old,
        "#!/bin/sh\necho 'ssh-keygen: unknown option -- Y' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        fixture.admit(
            PROGRAM,
            &fixture.signers,
            &fixture.sums,
            Some(tools.to_str().unwrap())
        ),
        (i32::from(CANNOT_CHECK), false)
    );
}

/// Release data with unexpected characters or sizes never becomes shell text.
#[test]
fn bytes_that_could_change_the_command_are_refused_before_any_host_sees_them() {
    let fixture = Fixture::new("infraternal-release");
    let bad_lists: [&[u8]; 5] = [
        b"",
        b"not a list\n",
        b"1111111111111111111111111111111111111111111111111111111111111111  a;reboot\n",
        b"1111111111111111111111111111111111111111111111111111111111111111  $(reboot)\n",
        b"1111111111111111111111111111111111111111111111111111111111111111  name",
    ];
    for sums in bad_lists {
        assert!(SignedRelease::new(sums, &fixture.signature, &fixture.signers).is_err());
    }
    let oversized = format!("{PROGRAM}  infraternal-x86_64-musl\n").repeat(200);
    assert!(
        SignedRelease::new(oversized.as_bytes(), &fixture.signature, &fixture.signers).is_err()
    );
    assert!(SignedRelease::new(&fixture.sums, b"$(reboot)\n", &fixture.signers).is_err());
    assert!(SignedRelease::new(&fixture.sums, &fixture.signature, "").is_err());
    assert!(
        SignedRelease::new(
            &fixture.sums,
            &fixture.signature,
            "anyone ssh-ed25519 AAAA x\n"
        )
        .is_err()
    );
}

/// The check travels inside the setup programs, so it keeps their rules and stays small.
#[test]
fn the_generated_check_survives_compaction_and_nesting() {
    let fixture = Fixture::new("infraternal-release");
    // The repository's own pinned keys parse.
    let release = SignedRelease::new(
        &fixture.sums,
        &fixture.signature,
        include_str!("../../../../release/allowed_signers"),
    )
    .unwrap();
    let script = HostTrust::Release(Arc::new(release)).admission(PROGRAM);
    assert!(!script.contains('\''), "{script}");
    assert!(!script.contains("<<"), "{script}");
    for line in script.lines() {
        assert!(!line.starts_with(['#', ' ', '\t']), "{line}");
        assert!(!line.ends_with('\\'), "{line}");
        let quotes = line.matches('"').count() - line.matches("\\\"").count();
        assert_eq!(quotes % 2, 0, "{line}");
    }
    println!("METRIC release_check_script_bytes={}", script.len());
    assert!(script.len() < 4096);
    assert_eq!(HostTrust::Unsigned.admission(PROGRAM), "");
}
