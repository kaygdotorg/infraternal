//! Defines the SSH client's validated destination and its bounded, fixed-text failures [141].

use std::net::Ipv6Addr;

/// A validated destination; fields are private to prevent bypassing shell/option safety.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    user: String,
    host: String,
    port: Option<u16>,
}

impl Destination {
    /// Accept `user@host[:port]`, including bracketed IPv6; never accept SSH options.
    /// # Errors
    /// Refuses malformed, unbounded, ambiguous or shell-active destination text.
    pub fn parse(value: &str) -> Result<Self, Failure> {
        if value.len() > 320 {
            return Err(Failure::unsupported("The SSH address is too long."));
        }
        let (user, address) = value
            .split_once('@')
            .ok_or_else(|| Failure::unsupported("Use an SSH address such as user@host."))?;
        if user.is_empty()
            || user.len() > 64
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || user.starts_with('-')
        {
            return Err(Failure::unsupported("The SSH username is invalid."));
        }
        let (host, port) = if let Some(bracketed) = address.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .ok_or_else(|| Failure::unsupported("The IPv6 address is invalid."))?;
            host.parse::<Ipv6Addr>()
                .map_err(|_| Failure::unsupported("The IPv6 address is invalid."))?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(parse_port(suffix.strip_prefix(':').ok_or_else(|| {
                    Failure::unsupported("The SSH port is invalid.")
                })?)?)
            };
            (host.to_owned(), port)
        } else {
            let (host, port) = match address.split_once(':') {
                Some((host, port)) => (host, Some(parse_port(port)?)),
                None => (address, None),
            };
            if host.is_empty()
                || host.len() > 253
                || host.starts_with('-')
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            {
                return Err(Failure::unsupported("The SSH hostname is invalid."));
            }
            (host.to_owned(), port)
        };
        Ok(Self {
            user: user.to_owned(),
            host,
            port,
        })
    }

    /// SSH login name, separately passed with `-l`.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }
    /// Hostname or unbracketed numeric address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
    /// Explicit port; absent preserves the local SSH configuration.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

fn parse_port(value: &str) -> Result<u16, Failure> {
    value
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0 && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| Failure::unsupported("The SSH port is invalid."))
}

/// Public failure categories; raw process output never becomes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// The SSH connection could not be made or has closed.
    Unreachable,
    /// The SSH server refused sign-in, or the supplied material was refused.
    Auth,
    /// The mesh peer is reachable but its policy may block SSH.
    MeshPolicy,
    /// The host key is unknown or differs from the trusted one.
    HostKey,
    /// The address, configuration or request cannot be used.
    Unsupported,
    /// A local helper or the remote command failed.
    Install,
    /// The SSH server has no account with the login name (#394).
    NoAccount,
}

/// Human diagnostics are trusted static text; fingerprints are independently validated.
#[derive(Clone, Debug)]
pub struct Failure {
    /// The public category.
    pub kind: FailureKind,
    /// One fixed sentence for the person.
    pub message: &'static str,
    /// Fixed public lines for Details; never remote bytes.
    pub log_tail: Vec<&'static str>,
    /// Public process status only; command output is never kept.
    pub exit_status: Option<u8>,
    /// Locally computed fingerprints of an unknown host key, for the person to verify.
    pub fingerprints: Vec<String>,
}

impl Failure {
    /// A failure of `kind` with the fixed sentence `message` and nothing else.
    #[must_use]
    pub fn new(kind: FailureKind, message: &'static str) -> Self {
        Self {
            kind,
            message,
            log_tail: Vec::new(),
            exit_status: None,
            fingerprints: Vec::new(),
        }
    }

    /// Bounded diagnosis for logs; authentication and trust always retain their categories.
    #[must_use]
    pub fn diagnostic_kind(&self) -> &'static str {
        match self.kind {
            FailureKind::Auth => "auth",
            FailureKind::HostKey => "host-key",
            FailureKind::Unreachable | FailureKind::MeshPolicy => "transport",
            FailureKind::NoAccount => "no-account",
            FailureKind::Unsupported => "unsupported",
            FailureKind::Install if self.log_tail.contains(&"The SSH command did not finish.") => {
                "channel"
            }
            FailureKind::Install
                if self
                    .log_tail
                    .contains(&"The SSH connection could not be made.") =>
            {
                "transport"
            }
            FailureKind::Install => "setup",
        }
    }

    /// Attach a fixed local boundary: channel execution when true, connection setup otherwise.
    #[must_use]
    // Failure-only rewrites stay out of x86_64 async callers under the measured
    // size budget; ARM retains its existing code generation [243], #230.
    #[cfg_attr(target_arch = "x86_64", cold)]
    #[cfg_attr(target_arch = "x86_64", inline(never))]
    pub fn at_ssh_boundary(mut self, channel: bool) -> Self {
        // Reuse bounded, static diagnostics rather than growing every retained
        // Failure/event with a field solely for server instrumentation.
        let boundary = if channel && self.exit_status.is_some() {
            // Authentication completed and the command returned a status. Its
            // refusal is setup evidence, not a broken SSH command channel.
            self.log_tail
                .retain(|line| *line != "The SSH command did not finish.");
            "The command on the host could not finish."
        } else if channel {
            "The SSH command did not finish."
        } else {
            "The SSH connection could not be made."
        };
        if !self.log_tail.contains(&boundary) {
            self.log_tail.push(boundary);
        }
        self
    }

    /// A request or configuration that cannot be used.
    #[must_use]
    pub fn unsupported(message: &'static str) -> Self {
        Self::new(FailureKind::Unsupported, message)
    }
    /// A local helper or remote command that failed.
    #[must_use]
    pub fn install(message: &'static str) -> Self {
        Self::new(FailureKind::Install, message)
    }
}

/// Shows only the fixed sentence.
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}
impl std::error::Error for Failure {}

/// Mesh facts come from the caller's discovery, never from the SSH peer [141 H12].
#[derive(Clone, Copy, Debug, Default)]
pub struct MeshEvidence {
    /// The destination is a mesh peer.
    pub is_peer: bool,
    /// The peer is reachable over the mesh by other means.
    pub reachable_otherwise: bool,
}

#[cfg(test)]
mod failure_tests {
    //! Keeps the failure small enough that every `Result<_, Failure>` stays below the lint limit.
    use super::Failure;

    /// A size bound so `Result<_, Failure>` stays below the lint limit.
    #[test]
    fn failure_stays_small() {
        assert!(
            std::mem::size_of::<Failure>() <= 128,
            "{}",
            std::mem::size_of::<Failure>()
        );
    }
}
