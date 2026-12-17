//! Keeps callers independent of an SSH engine; the system OpenSSH adapter is the only engine.
//!
//! Defines the traits and value types used to talk to an SSH server:
//! [`SshTransport`] opens an authenticated [`SshSession`]; a session runs
//! commands with a chosen [`Input`] and returns a [`CommandOutput`]. Credentials
//! travel as [`Secret`] values, which cannot be printed, are not serialized for
//! output and are zeroed when dropped. Secrets go through stdin, never argv.

use crate::model::{Destination, Failure, MeshEvidence};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

/// Object-safe asynchronous boundary without adding an async-trait dependency.
pub type Operation<'a, T> = Pin<Box<dyn Future<Output = Result<T, Failure>> + Send + 'a>>;

/// Decrypted material has no Debug/Display or output serialization and is erased on drop.
pub struct Secret(Vec<u8>);
impl Secret {
    /// Trusted vault adapters transfer decrypted data only for this operation.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// Borrow the secret bytes. Callers must not log, print or copy them into argv or the environment.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
/// Overwrites the bytes with zeros before the memory is released.
impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// The one sign-in method an attempt may use; material is consumed by the attempt.
pub enum Credentials {
    /// Use the SSH agent already running on the person's CLI device.
    LocalAgent,
    /// Authenticate with the mesh network identity only: no key, password or agent.
    Network,
    /// A private key, with its passphrase if it is encrypted.
    PrivateKey {
        /// The private key file contents.
        key: Secret,
        /// Passphrase for `key`.
        passphrase: Option<Secret>,
    },
    /// An account password.
    Password(Secret),
}

/// What is written to a command's stdin; secrets never enter argv.
pub enum Input<'a> {
    /// No input; stdin is closed.
    Empty,
    /// These bytes, then end of input.
    Bytes(&'a [u8]),
}

/// Outputs are bounded and never automatically logged or serialized.
pub struct CommandOutput {
    /// What the command wrote to stdout. Stderr is not kept.
    pub stdout: Vec<u8>,
}

/// Every implementation must enforce strict host keys and cancellation-safe child cleanup.
pub trait SshTransport: Send + Sync {
    /// Connect and authenticate to `destination`, returning a live session.
    /// An unknown host key fails closed; it is never trusted silently.
    /// `mesh` is public evidence about the destination's network identity.
    fn open(
        &self,
        destination: Destination,
        credentials: Credentials,
        mesh: MeshEvidence,
    ) -> Operation<'_, Arc<dyn SshSession>>;
}

/// A session owns ephemeral credentials and cleans them when its final owner drops it.
pub trait SshSession: Send + Sync {
    /// Run `script` on the host with `input` on stdin and return its bounded stdout.
    fn run<'a>(&'a self, script: &'a str, input: Input<'a>) -> Operation<'a, CommandOutput>;
    /// Run one command under a caller-derived deadline when the adapter supports it.
    /// Adapters without per-command deadlines retain their configured bound.
    fn run_with_timeout<'a>(
        &'a self,
        script: &'a str,
        input: Input<'a>,
        _timeout: Duration,
    ) -> Operation<'a, CommandOutput> {
        self.run(script, input)
    }
}

/// Shell quote trusted generated values; destinations are passed as SSH arguments separately.
///
/// The result is wrapped in single quotes, with each `'` and `\` replaced by a
/// double-quoted segment so the text survives several levels of shell
/// parsing unchanged and nothing in it is expanded.
#[must_use]
pub fn shell_quote(value: &str) -> String {
    // The supported login shells interpret backslashes differently inside
    // single quotes. Isolate both special characters in double-quoted segments
    // so each nesting level preserves the exact script bytes and no expansion.
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        match character {
            '\'' => quoted.push_str("'\"'\"'"),
            '\\' => quoted.push_str("'\"\\\\\"'"),
            _ => quoted.push(character),
        }
    }
    quoted.push('\'');
    quoted
}
