//! Drives `up` and its root helper over a private machine (#713, #714): each refusal must
//! happen at the entry point, before the server is contacted.

use super::{Failure, INSTALL_CHECK_REQUEST, Machine, TEST_MACHINE, TEST_SERVER_CHECK};
use std::{
    fs, io,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// A machine under its own folder, substituted for this thread until dropped.
struct Substitute(
    /// The folder that stands in for the filesystem root.
    PathBuf,
);

impl Substitute {
    /// A machine with `sudo` and `systemctl`, but no `nft` and no earlier install.
    /// Its `sudo` records its arguments and answers as a helper that refuses the machine.
    fn new(is_root: bool) -> Self {
        let root = std::env::temp_dir().join(format!("up-{}", uuid::Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let tools = root.join("tools");
        fs::DirBuilder::new().mode(0o700).create(&tools).unwrap();
        let sudo = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncat >/dev/null\nprintf 'UP_PREFLIGHT_REFUSED\\nUP_RESULT=3\\n'\nexit 3\n",
            root.join("sudo-ran").display()
        );
        crate::test_executable::write(&tools.join("sudo"), &sudo, 0o700);
        crate::test_executable::write(&tools.join("systemctl"), "#!/bin/sh\n", 0o700);
        TEST_MACHINE.set(Some(Machine {
            is_root,
            owner: nix::unistd::geteuid().as_raw(),
            at_terminal: |_| true,
            sudo: vec![tools.join("sudo")],
            root: root.clone(),
            systemctl: vec![tools.join("systemctl")],
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            nft: vec![tools.join("nft")],
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            nix_store: root.join("nix/store"),
        }));
        Self(root)
    }

    /// Everything `sudo` was asked to run.
    fn sudo_runs(&self) -> String {
        fs::read_to_string(self.0.join("sudo-ran")).unwrap_or_default()
    }
}

impl Drop for Substitute {
    fn drop(&mut self) {
        TEST_MACHINE.set(None);
        TEST_SERVER_CHECK.set(None);
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run `up` against a local listener and fail if anything connected to it.
fn up_without_contact() -> Result<(), Failure> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = format!("https://{}", listener.local_addr().unwrap());
    let result = super::termination::scope(|cancelled| async move {
        Box::pin(super::run(
            &server,
            &[],
            super::LinkFlags::default(),
            false,
            &cancelled,
        ))
        .await
        .map(|_| ())
    })
    .unwrap();
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "up contacted the server before it refused: {result:?}"
    );
    result
}

/// The private input of a root helper for a fresh join. The invitation is not valid, so
/// only a refusal that comes before it can name anything else.
fn handoff() -> Vec<u8> {
    let mut input = b"UPJ2".to_vec();
    for field in [&b"{}"[..], b"k"] {
        input.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        input.extend_from_slice(field);
    }
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&2_u32.to_be_bytes());
    input.extend_from_slice(b"[]");
    input
}

/// Run the root helper with `input` as its private input.
fn helper(input: &[u8]) -> Result<(), Failure> {
    super::run_helper_inner("https://mesh.example.org", &mut io::Cursor::new(input))
}

/// Give the machine at `root` an agent directory that no journal owns.
fn installed(root: &Path) {
    let base = root.join("var/lib/infraternal");
    fs::create_dir_all(base.join("agent")).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
}

/// #713: a machine without `nft` is refused before `sudo` or the server.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
#[test]
fn up_names_a_missing_nft_before_it_contacts_the_server() {
    let machine = Substitute::new(false);
    assert!(matches!(up_without_contact(), Err(Failure::MissingNft(_))));
    assert_eq!(machine.sudo_runs(), "");
}

/// #713: the root helper checks `nft` again, before it enrolls the machine.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
#[test]
fn the_root_helper_names_a_missing_nft_before_it_enrolls() {
    let _machine = Substitute::new(true);
    assert!(matches!(helper(&handoff()), Err(Failure::MissingNft(_))));
}

/// #714: with an install on record, `up` lets the root helper refuse before anything asks
/// for an approval. The server's health check (#802) stands in as healthy here; the
/// listener proves no approval was requested.
#[test]
fn up_lets_root_refuse_a_recorded_install_before_it_contacts_the_server() {
    let machine = Substitute::new(false);
    TEST_SERVER_CHECK.set(Some(Ok(())));
    // The records come with their own `nft`-less tree, so give this machine one.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    super::install::cut_off_before_commit(&machine.0);
    assert_eq!(up_without_contact(), Err(Failure::InstallConflict));
    let runs = machine.sudo_runs();
    assert!(runs.contains("__up-system"), "{runs}");
    assert_eq!(runs.lines().count(), 1, "{runs}");
}

/// #802: with an install on record but no server answering, `up` stops at the server check
/// and never asks for administrator access.
#[test]
fn up_asks_for_no_administrator_access_when_the_server_does_not_answer() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    super::install::cut_off_before_commit(&machine.0);
    // A port that was just freed refuses the connection at once.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let result = super::termination::scope(|cancelled| async move {
        Box::pin(super::run(
            &format!("https://127.0.0.1:{port}"),
            &[],
            super::LinkFlags::default(),
            false,
            &cancelled,
        ))
        .await
        .map(|_| ())
    })
    .unwrap();
    assert_eq!(result, Err(Failure::Unreachable));
    assert_eq!(machine.sudo_runs(), "");
}

/// #714: the root helper answers the check request from the machine alone.
#[test]
fn the_root_helper_refuses_the_check_request_on_an_installed_machine() {
    let machine = Substitute::new(true);
    installed(&machine.0);
    assert_eq!(helper(INSTALL_CHECK_REQUEST), Err(Failure::InstallConflict));
}
