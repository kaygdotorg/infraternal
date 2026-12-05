//! A new host runs an uploaded program only when a signed release names it (#721, D184, D224).
//!
//! Every path that stages a program is driven through the real setup scripts with a throwaway
//! release key: the buffered upload, the framed setup channel, the early session upload and the
//! recovery helper.
use super::*;
use infraternal_plugin_ssh::release_check::{HostTrust, SignedRelease};
use sha2::{Digest, Sha256};

/// A signed release list that names `program` as the x86-64 add-host image when `names_it`,
/// and some other program otherwise.
fn release(fixture: &Fixture, program: &std::path::Path, names_it: bool) -> HostTrust {
    let bytes = std::fs::read(program).unwrap();
    let digest = if names_it {
        format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes)))
    } else {
        "5".repeat(64)
    };
    let folder = fixture
        .root
        .join(format!("release-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&folder).unwrap();
    let key = folder.join("key");
    let keygen = |arguments: &[&str], path: &std::path::Path| {
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(arguments)
                .arg(path)
                .output()
                .unwrap()
                .status
                .success()
        );
    };
    keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    let list = folder.join("SHA256SUMS");
    std::fs::write(&list, format!("{digest}  infraternal-x86_64-musl\n")).unwrap();
    keygen(
        &[
            "-q",
            "-Y",
            "sign",
            "-n",
            "infraternal-release",
            "-f",
            key.to_str().unwrap(),
        ],
        &list,
    );
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let blob = public.split_whitespace().nth(1).unwrap();
    HostTrust::Release(Arc::new(
        SignedRelease::new(
            &std::fs::read(&list).unwrap(),
            &std::fs::read(list.with_extension("sig")).unwrap(),
            &format!(
                "release@infraternal.com namespaces=\"infraternal-release\" ssh-ed25519 {blob} fixture\n"
            ),
        )
        .unwrap(),
    ))
}

/// A transaction that must satisfy `trust`, over the compound setup channel or one command each.
fn transaction(fixture: &Fixture, compound: bool, trust: HostTrust) -> Installation {
    let local = Local {
        root: fixture.root.clone(),
    };
    let session: Arc<dyn SshSession> = if compound {
        Arc::new(Compound(local))
    } else {
        Arc::new(local)
    };
    Installation::new(session, &fixture.target, &fixture.join, trust).unwrap()
}

/// The refusal a person reads, and proof that the host wrote nothing of the installation.
fn assert_refused(fixture: &Fixture, failure: &Failure) {
    assert_eq!(failure.exit_status, Some(82), "{failure:?}");
    assert_eq!(
        failure.message,
        infraternal_plugin_ssh::model::RELEASE_REJECTED
    );
    assert!(
        !fixture.base().exists(),
        "a refused program left setup files"
    );
}

/// A listed program installs over single commands and over the compound channel.
#[tokio::test]
async fn a_signed_program_installs_through_both_upload_forms() {
    for compound in [false, true] {
        let fixture = Fixture::new();
        let trust = release(&fixture, &fixture.binary, true);
        let install = transaction(&fixture, compound, trust);
        install
            .stage_and_setup(&fixture.binary, &fixture.join)
            .await
            .unwrap();
        assert!(fixture.base().join(".bootstrap-lock/activating").exists());
        install.rollback().await.unwrap();
    }
}

/// An unlisted program is refused before setup writes anything, and never runs.
#[tokio::test]
async fn a_program_outside_the_signed_release_is_never_staged_or_run() {
    for compound in [false, true] {
        let fixture = Fixture::new();
        // The program would leave a mark if the host ran it in any form.
        let ran = fixture.root.join("ran");
        executable(
            &fixture.binary,
            &format!("#!/bin/sh\n: > '{}'\n", ran.display()),
        );
        let trust = release(&fixture, &fixture.binary, false);
        let install = transaction(&fixture, compound, trust);
        let failure = install
            .stage_and_setup(&fixture.binary, &fixture.join)
            .await
            .unwrap_err();
        assert_refused(&fixture, &failure);
        let failure = install
            .prepare_join_key(&fixture.binary, "https://fixture.invalid")
            .await
            .unwrap_err();
        assert_refused(&fixture, &failure);
        assert!(!ran.exists(), "the host ran a program it refused");
        install.rollback().await.unwrap();
    }
}

/// The early session upload refuses an unlisted program with the same sentence.
#[tokio::test]
async fn the_early_session_upload_refuses_an_unlisted_program() {
    let fixture = Fixture::new();
    let trust = release(&fixture, &fixture.binary, false);
    let install = transaction(&fixture, true, trust);
    let failure = install.stage_session(&fixture.binary).await.err().unwrap();
    assert_refused(&fixture, &failure);
}

/// The recovery helper reaches the cache only when the signed release lists it.
#[tokio::test]
async fn the_recovery_helper_is_not_published_without_a_signature() {
    let fixture = Fixture::new();
    let session = Local {
        root: fixture.root.clone(),
    };
    let cache = fixture
        .root
        .join(".local/share/infraternal.bootstrap-cache/payload");
    std::fs::create_dir_all(cache.parent().unwrap().parent().unwrap()).unwrap();
    let refused = Installation::prepare_recovery(
        &session,
        &fixture.target,
        &fixture.binary,
        release(&fixture, &fixture.binary, false),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.exit_status, Some(82), "{refused:?}");
    assert!(!cache.exists());
    Installation::prepare_recovery(
        &session,
        &fixture.target,
        &fixture.binary,
        release(&fixture, &fixture.binary, true),
    )
    .await
    .unwrap();
    assert!(cache.exists());
}

/// An installation rebuilt for cleanup cannot stage any program.
#[tokio::test]
async fn a_cleanup_installation_cannot_stage_a_program() {
    let fixture = Fixture::new();
    let cleanup = fixture.transaction().cleanup_coordinates();
    let resumed = Installation::resume_cleanup(
        Arc::new(Local {
            root: fixture.root.clone(),
        }),
        &fixture.target,
        cleanup,
    )
    .unwrap();
    let failure = resumed.stage(&fixture.binary).await.unwrap_err();
    assert_refused(&fixture, &failure);
}

/// A signed list the size of a published release: every file name the release build lists, with
/// a signature of the usual length. Its signature does not verify; only its size matters.
pub(super) fn published_size() -> HostTrust {
    let mut names: Vec<String> = [
        "VERSION",
        "infraternal",
        "infraternal-aarch64-musl",
        "infraternal-x86_64-musl",
        "infraternal-aarch64-session-musl",
        "infraternal-x86_64-session-musl",
        "infraternal-web.tar",
        "MACOS-BUILD",
        "infraternal-aarch64-darwin",
        "infraternal-macos-arm64.zip",
        "proxy-traefik-darwin-amd64.json",
        "proxy-traefik-darwin-arm64.json",
        "proxy-traefik-linux-amd64.json",
        "proxy-traefik-linux-arm64.json",
    ]
    .map(str::to_owned)
    .into();
    names.extend(
        (0..12).map(|index| format!("licenses/libghostty-vt/highway-Apache-2.{index}.txt")),
    );
    let digest = "a".repeat(64);
    let mut list = String::new();
    for name in &names {
        writeln!(list, "{digest}  {name}").unwrap();
    }
    // 70-column armor over a 300 character signature, as ssh-keygen writes it.
    let signature = format!(
        "-----BEGIN SSH SIGNATURE-----\n{}-----END SSH SIGNATURE-----\n",
        format!("{}\n", "B".repeat(70)).repeat(5)
    );
    HostTrust::Release(Arc::new(
        SignedRelease::new(
            list.as_bytes(),
            signature.as_bytes(),
            include_str!("../../../../../release/allowed_signers"),
        )
        .unwrap(),
    ))
}
