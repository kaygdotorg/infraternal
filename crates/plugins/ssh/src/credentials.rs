//! Hands decrypted SSH material to ephemeral helpers without secret files, argv or environment values [23][141].
//!
//! A [`CredentialSession`] owns one private directory (mode 0700, under a
//! trusted scratch root) for the lifetime of a single OpenSSH connection attempt:
//!
//! - A private key is loaded into a throw-away `ssh-agent` bound to a socket in
//!   that directory, by piping the key to `ssh-add -` on stdin. The key is never
//!   written to a file.
//! - A password or passphrase is served over a private Unix socket to a tiny
//!   askpass helper script (also in that directory). The helper only answers the
//!   two expected prompt shapes (passphrase and password) and refuses everything
//!   else, so it can never approve a host-trust or permission prompt.
//! - The environment holds only paths (`SSH_AUTH_SOCK`, `SSH_ASKPASS`, the
//!   socket path), never secret values. Secrets are never in argv.
//!
//! [`CredentialSession::configure`] then pins the OpenSSH child to exactly that
//! one method and switches off every ambient identity, certificate, hardware
//! provider and GSSAPI delegation. After login, `CredentialSession::authenticated`
//! erases the helpers; dropping the session kills them and removes the directory.

use crate::{
    model::{Failure, FailureKind},
    process::{Group, execute_prompt},
    prompt::{PromptParent, serve},
    transport::{Credentials, Input, Secret, shell_quote},
};
use std::{
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    process::{Child, Command},
    task::JoinHandle,
};

/// Trusted helper paths and private socket root; requests cannot set these paths.
pub struct CredentialConfig {
    /// Path of the `ssh-agent` program started per session.
    pub ssh_agent: PathBuf,
    /// Path of the `ssh-add` program used to load a key.
    pub ssh_add: PathBuf,
    /// Our own executable, copied into the session directory to answer askpass prompts.
    pub askpass_binary: PathBuf,
    /// Root under which per-session 0700 directories are created. If it is too long
    /// for a Unix socket address, [`runtime_root`] is used instead.
    pub scratch: PathBuf,
}

/// Scope owns every helper and its 0700 directory, including during failed preparation.
pub struct CredentialSession {
    /// The per-session private directory; `None` until created. Removed on drop.
    directory: Option<PathBuf>,
    /// The throw-away `ssh-agent`, present only when a private key was supplied.
    agent: Option<KeyHelper>,
    /// Task serving the password/passphrase over the askpass socket.
    askpass: Option<JoinHandle<()>>,
    /// Exactly one authentication policy applies to each master.
    mode: CredentialMode,
    /// An askpass script exists in the directory (it refuses when there is no secret).
    prompt_helper: bool,
    /// Lets the prompt machinery tell the caller about prompts it saw.
    pub(crate) prompt_parent: PromptParent,
}

/// Controls which credential source the SSH child can use.
#[derive(PartialEq, Eq)]
enum CredentialMode {
    /// Authenticate using network identity without an SSH credential.
    Network,
    /// Use the local device's existing SSH agent.
    LocalAgent,
    /// Use the temporary agent holding one explicitly supplied private key.
    ScopedKey,
    /// Answer one SSH password prompt.
    Password,
}

impl CredentialSession {
    /// Materialize only private helper programs/sockets; secrets stay in stdin or memory.
    ///
    /// Takes ownership of `credentials` and consumes them. For a key, the key is
    /// loaded into the scoped agent and the passphrase task is stopped again right
    /// after. For a password, the askpass task stays alive until
    /// `Self::authenticated` or drop. Network identity and the local SSH agent
    /// only need the control socket directory. `Credentials::Automatic` must go through the
    /// ordered auth adapter first.
    /// # Errors
    /// Refuses invalid material, long socket paths or unavailable/refusing helpers.
    pub async fn prepare(
        adapter: &CredentialConfig,
        credentials: Credentials,
    ) -> Result<Self, Failure> {
        Self::prepare_bound(adapter, credentials, None).await
    }

    /// Optionally wait for the master to match the saved target before serving its password.
    pub(crate) async fn prepare_bound(
        adapter: &CredentialConfig,
        credentials: Credentials,
        approval: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<Self, Failure> {
        let (mode, key, prompt_secret) = match credentials {
            Credentials::Network => (CredentialMode::Network, None, None),
            Credentials::LocalAgent => (CredentialMode::LocalAgent, None, None),
            Credentials::PrivateKey { key, passphrase } => {
                (CredentialMode::ScopedKey, Some(key), passphrase)
            }
            Credentials::Password(password) => (CredentialMode::Password, None, Some(password)),
            Credentials::Automatic(_) => {
                return Err(Failure::install(
                    "Automatic SSH authentication requires its ordered adapter.",
                ));
            }
        };
        let mut session = Self {
            directory: None,
            agent: None,
            askpass: None,
            mode,
            prompt_helper: false,
            prompt_parent: PromptParent::default(),
        };
        // Configured test adapters may use a short owned fixture root. A long
        // data prefix must never constrain the kernel's Unix-socket address.
        let scratch = if adapter.scratch.as_os_str().len() + 48 >= 108 {
            runtime_root()
        } else {
            adapter.scratch.clone()
        };
        match std::fs::DirBuilder::new().mode(0o700).create(&scratch) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => {
                return Err(Failure::install(
                    "The private SSH helper root could not be created.",
                ));
            }
        }
        let root = std::fs::symlink_metadata(&scratch)
            .map_err(|_| Failure::install("The private SSH helper root is unavailable."))?;
        if !root.is_dir()
            || root.permissions().mode() & 0o077 != 0
            || root.uid() != nix::unistd::geteuid().as_raw()
        {
            return Err(Failure::install(
                "The SSH helper root must be a private owned directory.",
            ));
        }
        let directory = scratch
            // 96 random bits keep helper socket paths within Linux sun_path.
            .join(format!(
                "ssh-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..24]
            ));
        // OpenSSH binds a temporary control name with a 17-byte suffix.
        // The private root must fit that name before any credential helper starts.
        if directory.join("c").as_os_str().len() + 17 >= 108 {
            return Err(Failure::install(
                "The SSH helper socket directory is too long.",
            ));
        }
        // scratch is explicit trusted server configuration. Do not follow a request path.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| {
                Failure::install("The private SSH helper directory could not be created.")
            })?;
        session.directory = Some(directory.clone());
        if matches!(
            session.mode,
            CredentialMode::Network | CredentialMode::LocalAgent
        ) {
            return Ok(session);
        }
        // Missing passphrases must refuse through the private route rather than
        // allowing ssh-add to open the server operator's controlling terminal.
        session.prepare_prompt(adapter, &directory, prompt_secret, approval)?;
        if let Some(key) = key {
            session.prepare_key(adapter, &directory, key).await?;
            // The key is now inside the scoped ssh-agent. Its passphrase is no
            // longer needed by SSH and must not remain in the prompt task.
            if let Some(task) = session.askpass.take() {
                task.abort();
                let _ = task.await;
            }
        }
        Ok(session)
    }

    /// Writes the askpass script and, when there is a secret, starts the task that serves it.
    ///
    /// With a secret: binds `askpass.sock` (mode 0600), copies the helper image and
    /// serves the secret to it. Without one the script just exits with failure, so
    /// a missing passphrase fails instead of prompting a terminal. The script only
    /// replies to `Enter passphrase for ...: ` and `...'s password: ` prompts.
    /// The secret is rejected when empty, over 16 KiB or containing NUL or newline.
    fn prepare_prompt(
        &mut self,
        adapter: &CredentialConfig,
        directory: &std::path::Path,
        secret: Option<Secret>,
        approval: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<(), Failure> {
        if secret.as_ref().is_some_and(|secret| {
            secret.expose().is_empty()
                || secret.expose().len() > 16 * 1024
                || secret.expose().contains(&0)
                || secret.expose().contains(&b'\n')
        }) {
            return Err(Failure::new(
                FailureKind::Auth,
                "The SSH password or passphrase is invalid.",
            ));
        }
        let socket_path = directory.join("askpass.sock");
        let prompt = if let Some(secret) = secret {
            let listener = UnixListener::bind(&socket_path)
                .map_err(|_| Failure::install("The private SSH prompt socket could not start."))?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| Failure::install("The SSH prompt socket could not be protected."))?;
            Some((listener, secret))
        } else {
            None
        };
        // Without a secret the private helper always refuses. Avoid copying and
        // hashing a release image merely to refuse a missing passphrase.
        let (command, image) = if prompt.is_some() {
            let (binary_path, image) =
                crate::prompt_image::materialize(&adapter.askpass_binary, directory)
                    .map_err(|_| Failure::install("The SSH prompt image is unavailable."))?;
            let binary = binary_path
                .to_str()
                .ok_or_else(|| Failure::install("The SSH prompt helper path is invalid."))?;
            (
                format!("exec {} __ssh-askpass", shell_quote(binary)),
                Some(image),
            )
        } else {
            ("exit 1".to_owned(), None)
        };
        let mut helper = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(directory.join("askpass"))
            .map_err(|_| Failure::install("The SSH prompt helper could not be created."))?;
        writeln!(
            helper,
            "#!/bin/sh\n# Private credential reply; never approve a trust or permission prompt.\ncase \"${{1-}}\" in\n\"Enter passphrase for \"*\": \"|*\"'s password: \") ;;\n*) exit 1;;\nesac\n{command}"
        )
        .map_err(|_| Failure::install("The SSH prompt helper could not be written."))?;
        self.prompt_helper = true;
        if let Some((listener, secret)) = prompt {
            let image =
                image.ok_or_else(|| Failure::install("The SSH prompt image is unavailable."))?;
            let parent = self.prompt_parent.clone();
            self.askpass = Some(crate::tasks::spawn(async move {
                if let Some(approval) = approval
                    && approval.await.is_err()
                {
                    return;
                }
                serve(listener, secret, parent, image).await;
            }));
        }
        Ok(())
    }
    /// Starts the scoped `ssh-agent` (own process group, socket `agent.sock`) and loads `key` into it.
    ///
    /// The key bytes go to `ssh-add -` on stdin only. Waits up to 3 seconds for
    /// the agent socket and 10 seconds for `ssh-add`; a refusal (wrong passphrase
    /// or bad key) is an authentication failure with no key material in the message.
    async fn prepare_key(
        &mut self,
        adapter: &CredentialConfig,
        directory: &std::path::Path,
        key: Secret,
    ) -> Result<(), Failure> {
        if key.expose().is_empty() || key.expose().len() > 64 * 1024 {
            return Err(Failure::new(
                FailureKind::Auth,
                "The SSH private key is invalid.",
            ));
        }
        let agent_socket = directory.join("agent.sock");
        let mut agent_command = Command::new(&adapter.ssh_agent);
        infraternal_shim::prepare_child(agent_command.as_std_mut());
        agent_command.as_std_mut().process_group(0);
        let agent = agent_command
            .args(["-D", "-a"])
            .arg(&agent_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Failure::install("The temporary SSH key helper could not start."))?;
        self.agent = Some(KeyHelper {
            group: Group::owned(&agent)?,
            child: agent,
        });
        // Only active startup uses a short retry; healthy helpers have no polling task.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if tokio::net::UnixStream::connect(&agent_socket).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| Failure::install("The temporary SSH key helper did not become ready."))?;
        let mut add = Command::new(&adapter.ssh_add);
        add.arg("-");
        self.configure_helpers(&mut add);
        let output = execute_prompt(
            &mut add,
            Input::Bytes(key.expose()),
            Duration::from_secs(10),
            &self.prompt_parent,
        )
        .await?;
        if !output.success {
            return Err(Failure::new(
                FailureKind::Auth,
                "The SSH private key or passphrase was refused.",
            ));
        }
        Ok(())
    }

    /// Path of the OpenSSH connection-sharing control socket for this session.
    ///
    /// This path belongs to the owned private directory, never request input.
    /// Fails if the directory was not created.
    pub(crate) fn control_socket(&self) -> Result<PathBuf, Failure> {
        self.directory
            .as_ref()
            .map(|directory| directory.join("c"))
            .ok_or_else(|| Failure::install("The private SSH control scope is unavailable."))
    }

    /// Erase prompt/signing helpers before any post-authentication command.
    ///
    /// Stops the askpass task, retires the agent (error if it does not stop
    /// within 3 seconds) and deletes the helper sockets and scripts. The directory
    /// itself stays, since the control socket lives in it, until drop.
    pub(crate) async fn authenticated(&mut self) -> Result<(), Failure> {
        if let Some(task) = self.askpass.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(helper) = self.agent.take() {
            helper.retire().await?;
        }
        if let Some(directory) = &self.directory {
            for name in ["agent.sock", "askpass.sock", "askpass", "askpass-image"] {
                let _ = std::fs::remove_file(directory.join(name));
            }
        }
        Ok(())
    }

    /// Points a child at this session's agent and askpass script via environment paths.
    ///
    /// Only paths are set. Without a prompt helper, askpass is disabled
    /// (`SSH_ASKPASS_REQUIRE=never`) so nothing can ask on a terminal.
    fn configure_helpers(&self, command: &mut Command) {
        if let Some(directory) = &self.directory {
            // These are paths, never credential values. Supplied keys use only
            // this child's ephemeral helper, independently of inherited identities.
            if self.agent.is_some() {
                command.env("SSH_AUTH_SOCK", directory.join("agent.sock"));
            }
            if self.prompt_helper {
                command
                    .env("SSH_ASKPASS", directory.join("askpass"))
                    .env("SSH_ASKPASS_REQUIRE", "force")
                    .env("DISPLAY", ":0")
                    .env(
                        "INFRATERNAL_SSH_ASKPASS_SOCKET",
                        directory.join("askpass.sock"),
                    );
            } else {
                command
                    .env_remove("SSH_ASKPASS")
                    .env("SSH_ASKPASS_REQUIRE", "never");
            }
        }
    }

    /// Apply credential paths and authentication policy to one OpenSSH child.
    ///
    /// Only the local CLI mode retains the inherited agent. All modes turn off
    /// identity files, certificates, PKCS#11 providers, host-based authentication,
    /// GSSAPI delegation, and keyboard-interactive authentication.
    pub fn configure(&self, command: &mut Command) {
        // Replace the inherited agent only with this scope's helper, if any.
        if self.mode != CredentialMode::LocalAgent {
            command.env_remove("SSH_AUTH_SOCK");
        }
        self.configure_helpers(command);
        command.env("LC_ALL", "C");
        // No method may accidentally use system identity files, certificates or
        // hardware providers inherited from the server user's SSH configuration.
        command.args([
            "-o",
            "IdentityFile=none",
            "-o",
            "CertificateFile=none",
            "-o",
            "PKCS11Provider=none",
            "-o",
            "HostbasedAuthentication=no",
            "-o",
            "GSSAPIDelegateCredentials=no",
        ]);
        if self.mode == CredentialMode::LocalAgent {
            command.args(["-o", "IdentitiesOnly=no", "-o", "PubkeyAuthentication=yes"]);
        }
        if self.mode == CredentialMode::Network {
            command
                .env_remove("SSH_AUTH_SOCK")
                .env_remove("SSH_ASKPASS")
                .env("SSH_ASKPASS_REQUIRE", "never");
            command.args([
                "-o",
                "IdentityAgent=none",
                "-o",
                "BatchMode=yes",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "GSSAPIDelegateCredentials=no",
            ]);
            // Agent-free mesh SSH can authenticate its network identity without
            // any local public-key/password material. Trusted inventory reports
            // the provider; a remote banner is never authority for that label.
            return;
        }
        if self.agent.is_some() {
            command.args(["-o", "IdentityFile=none", "-o", "IdentitiesOnly=no"]);
            if let Some(directory) = &self.directory {
                command.arg("-o").arg(format!(
                    "IdentityAgent={}",
                    directory.join("agent.sock").display()
                ));
            }
        }
        if self.mode == CredentialMode::Password {
            command.args([
                "-o",
                "IdentityAgent=none",
                "-o",
                "PasswordAuthentication=yes",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "BatchMode=no",
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "PubkeyAuthentication=no",
            ]);
        } else {
            command.args([
                "-o",
                "BatchMode=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ]);
        }
    }
}

/// Retain the signer leader until its owned group has been retired.
struct KeyHelper {
    /// Process group of the agent; retired (killed) as a unit.
    group: Group,
    /// The agent's leader process.
    child: Child,
}
impl KeyHelper {
    /// Kills the agent's group and waits up to 3 seconds for the leader to exit.
    async fn retire(mut self) -> Result<(), Failure> {
        self.group.retire();
        tokio::time::timeout(Duration::from_secs(3), self.child.wait())
            .await
            .map_err(|_| Failure::install("The temporary SSH key helper did not retire."))?
            .map_err(|_| Failure::install("The temporary SSH key helper could not retire."))?;
        Ok(())
    }
}
/// Dropping without `retire` still kills the group, so a failed attempt never leaks an agent.
impl Drop for KeyHelper {
    fn drop(&mut self) {
        self.group.retire();
    }
}

/// Cleanup on every exit path: stop the prompt task, kill the agent group, delete the directory.
impl Drop for CredentialSession {
    fn drop(&mut self) {
        if let Some(task) = self.askpass.take() {
            task.abort();
        }
        // The helper guard retires its group before Tokio may reap the leader.
        drop(self.agent.take());
        if let Some(directory) = &self.directory {
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

/// Hidden CLI mode invoked only by SSH's askpass protocol; stdout is its private reply pipe.
///
/// Connects to the socket named by `INFRATERNAL_SSH_ASKPASS_SOCKET`, reads at
/// most 16 KiB and writes the secret to stdout for OpenSSH. Prints nothing
/// else, and nothing on failure. See [`receive_reply`] for why the read has no
/// deadline of its own.
/// # Errors
/// Refuses missing/oversized socket paths, unavailable helpers or oversized replies.
pub fn askpass_reply() -> std::io::Result<()> {
    let path = std::env::var_os("INFRATERNAL_SSH_ASKPASS_SOCKET")
        .ok_or_else(|| std::io::Error::other("SSH prompt unavailable"))?;
    let secret = receive_reply(std::path::Path::new(&path))?;
    std::io::stdout().write_all(secret.expose())
}

/// Reads the one reply the server serves on the prompt socket at `path`.
///
/// There is no read deadline here, on purpose (#798). Every caller that runs
/// this helper already bounds the whole OpenSSH run and kills its process
/// group, this helper included, when that bound passes: `execute_prompt`'s
/// 10 s around ssh-add, and the master's command timeout. Before replying,
/// the server checks the helper's identity, which hashes its executable; on a
/// starved host that took longer than the 3 s this read used to allow. The
/// helper then gave up, and ssh-add reported a correct passphrase as
/// "refused". Now a late reply still arrives, and one that never comes ends as
/// the caller's "timed out".
///
/// # Errors
/// Refuses paths too long for a socket address, failed reads, and empty or
/// oversized replies.
fn receive_reply(path: &std::path::Path) -> std::io::Result<Secret> {
    if path.as_os_str().len() > 108 {
        return Err(std::io::Error::other("SSH prompt unavailable"));
    }
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    // Read into one wiped buffer sized for the largest accepted reply, so no
    // reallocation leaves part of the secret in freed memory, and an error
    // part-way through still wipes what arrived (#559 L2).
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(16 * 1024 + 1));
    stream.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    let secret = Secret::new(std::mem::take(&mut *bytes));
    if secret.expose().is_empty() || secret.expose().len() > 16 * 1024 {
        return Err(std::io::Error::other("SSH prompt unavailable"));
    }
    Ok(secret)
}

/// Use a short runtime root for sockets; persistent data paths never enter `sun_path`.
/// The lazy helper preparation checks ownership, permissions and symlinks before use.
///
/// Uses `$XDG_RUNTIME_DIR` when it is absolute and short (40 bytes or less),
/// otherwise `/run` for root or `/run/user/<uid>`, plus an `if-ssh-<uid>` leaf.
/// Only computes the path; it does not create it.
#[must_use]
pub fn runtime_root() -> PathBuf {
    let uid = nix::unistd::geteuid().as_raw();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.as_os_str().len() <= 40)
        .unwrap_or_else(|| {
            if uid == 0 {
                PathBuf::from("/run")
            } else {
                PathBuf::from(format!("/run/user/{uid}"))
            }
        });
    runtime.join(format!("if-ssh-{uid}"))
}

#[cfg(test)]
mod tests {
    //! The retry's password waits for the target approval. A real helper process asks over the
    //! private askpass route, so these tests need Linux `/proc` and a C compiler.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::{os::unix::fs::DirBuilderExt, path::Path, time::Duration};
    use tokio::{process::Command, sync::oneshot};

    /// A private scratch root that its owner removes on drop, also when an assertion fails.
    struct Root(PathBuf);
    impl Drop for Root {
        /// Remove the root and everything the session left in it.
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Build the one-reply helper and a password session that waits for `approval`.
    /// The helper accepts only the exact reply `synthetic-reply`.
    async fn session(approval: oneshot::Receiver<()>) -> (Root, CredentialSession) {
        let root = std::env::temp_dir().join(format!(
            "a-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let root = Root(root);
        let helper = root.0.join("reply");
        assert!(
            std::process::Command::new("cc")
                .args(["-O2", "-o"])
                .arg(&helper)
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prompt-reply.c"))
                .status()
                .unwrap()
                .success()
        );
        let session = CredentialSession::prepare_bound(
            &CredentialConfig {
                ssh_agent: "unused".into(),
                ssh_add: "unused".into(),
                askpass_binary: helper,
                scratch: root.0.clone(),
            },
            Credentials::Password(Secret::new(b"synthetic-reply".to_vec())),
            Some(approval),
        )
        .await
        .unwrap();
        (root, session)
    }

    /// Start a login stand-in that asks for the password, registered as the prompt's parent.
    /// It exits 0 only if the exact reply arrived.
    fn ask(session: &CredentialSession) -> (tokio::process::Child, crate::prompt::PromptLease) {
        let directory = session.directory.clone().unwrap();
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg(r#""$1" "user@host's password: "; exit $?"#)
            .arg("login")
            .arg(directory.join("askpass"))
            .env("INFRATERNAL_PROMPT_FIXTURE", directory.join("askpass.sock"))
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lease = session.prompt_parent.register(&child).unwrap();
        (child, lease)
    }

    /// No reply is served before approval; the same pending prompt is answered after it.
    #[tokio::test]
    async fn password_waits_for_the_target_approval() {
        let (approve, approval) = oneshot::channel();
        let (_root, session) = session(approval).await;
        let (mut child, _lease) = ask(&session);
        // A real helper process waits on real I/O, so this wait uses the wall clock.
        assert!(
            tokio::time::timeout(Duration::from_millis(500), child.wait())
                .await
                .is_err(),
            "the password was served before the target was approved"
        );
        approve.send(()).unwrap();
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("the approved prompt must be answered")
            .unwrap();
        assert!(status.success(), "the approved prompt got the wrong reply");
    }

    /// A refused or abandoned approval never serves the password.
    #[tokio::test]
    async fn dropped_approval_never_serves_the_password() {
        let (approve, approval) = oneshot::channel();
        let (_root, session) = session(approval).await;
        drop(approve);
        let (mut child, _lease) = ask(&session);
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("the helper must not hang once approval is gone")
            .unwrap();
        assert!(
            !status.success(),
            "the password was served without approval"
        );
    }

    /// A reply that arrives after the old 3 s read bound is still delivered,
    /// not dropped (#798). Dropping it made ssh-add report a correct
    /// passphrase as refused whenever the server was slow to answer.
    #[test]
    fn a_late_reply_is_still_delivered() {
        let root = std::env::temp_dir().join(format!(
            "l-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let root = Root(root);
        let path = root.0.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The defect is a fixed read bound in the reader: only a reply
            // later than that bound shows it, and nothing can signal "late".
            // sleep: outlasts the old 3 s read bound; nothing signals lateness.
            std::thread::sleep(Duration::from_millis(3_500));
            stream.write_all(b"late-secret").unwrap();
        });
        let reply = receive_reply(&path).expect("a late reply must still be read");
        assert_eq!(reply.expose(), b"late-secret");
        server.join().unwrap();
    }
}
