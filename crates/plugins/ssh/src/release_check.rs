//! The signed release list a new host checks before it runs an uploaded program [184,224] (#721).
//!
//! `contracts/bootstrap.md` step 4: the host checks the SHA-256 and the release signature before
//! it uses the file. The digest check alone proves only that the bytes arrived as the server sent
//! them. This module adds the second half: every command that stages a program first proves, on the
//! host and with the host's own `ssh-keygen`, that
//!
//! 1. the release list (`SHA256SUMS`) is signed by one of the pinned release keys
//!    (`release/allowed_signers`) in the release namespace, and
//! 2. that list names the program's digest as one of the host programs.
//!
//! The digest check that follows ties the staged bytes to the digest, so nothing runs unless both
//! hold. A host without a `ssh-keygen` that verifies signatures (OpenSSH 8.1 or later) is
//! refused: skipping the check there would let any host opt out of it.
//!
//! **What this does not do.** The server writes these commands itself. The check stops a wrong,
//! damaged or replaced program file, not a server that sends other commands.
//!
//! The generated shell runs inside the setup programs, so it follows their rules: no here-documents,
//! no line continuations, no quoted string across lines, no single quotes (each nesting level would
//! multiply them inside the one kernel argument a root command must fit, #230), and nothing that
//! reads stdin, where payload bytes may already be waiting.

use crate::{model::Failure, probe::Architecture, transport::shell_quote};
use std::{fmt::Write as _, sync::Arc};

/// The largest release list sent to a host. A real list is about 3 KiB; the bound keeps the root
/// setup command inside the kernel's one-argument limit.
const MAX_LIST: usize = 8 * 1024;
/// The largest signature file, the same bound the server's own verifier uses.
const MAX_SIGNATURE: usize = 1024;
/// The pinned release keys are two lines today; a rotation adds one.
const MAX_SIGNERS: usize = 4;
/// The programs a host may be asked to run: the add-host images of both architectures and the
/// x86-64 server image, which a server of the same architecture sends as itself [225].
const PROGRAMS: [&str; 5] = [
    "infraternal",
    "infraternal-x86_64-musl",
    "infraternal-aarch64-musl",
    "infraternal-x86_64-session-musl",
    "infraternal-aarch64-session-musl",
];
/// Exit status: the program is not part of a correctly signed release.
pub(crate) const REJECTED: u8 = 82;
/// Exit status: the host cannot check release signatures.
pub(crate) const CANNOT_CHECK: u8 = 83;
/// The target could not fetch the requested public release.
pub(crate) const DOWNLOAD_FAILED: u8 = 84;

/// Stage the exact signed server version in the target's private transaction.
///
/// The CLI carries the verifier and its pinned public keys. Only the version
/// comes from the server. The target downloads the signed list and checks both
/// VERSION and the architecture-specific file before marking it executable.
pub(crate) fn direct_download(
    version: &str,
    architecture: Architecture,
) -> Result<String, Failure> {
    if infraternal_plugin_api::release_version::channel(version).is_none() {
        return Err(Failure::install(
            "The server has no published release for direct SSH setup.",
        ));
    }
    let artifact = match architecture {
        Architecture::X86_64 => "infraternal-x86_64-musl",
        Architecture::Aarch64 => "infraternal-aarch64-musl",
    };
    let signers = include_str!("../../../../release/allowed_signers");
    Ok(format!(
        "release_version={}\nrelease_base={}\nrelease_artifact={}\nrelease_signers={}\n{}",
        shell_quote(version),
        shell_quote(&format!("https://infraternal.com/releases/{version}")),
        shell_quote(artifact),
        shell_quote(signers),
        include_str!("direct_release.sh")
    ))
}

/// What a host must prove about a program before it runs it.
#[derive(Clone)]
pub enum HostTrust {
    /// A release server: the program must be named by this signed release.
    Release(Arc<SignedRelease>),
    /// A development build. No signature exists, so only the digest check applies [225].
    Unsigned,
    /// This installation accepts no streamed program. Cleanup uses no program,
    /// and direct setup verifies its own download on the target.
    NoPrograms,
}

impl HostTrust {
    /// The shell that must succeed before the program with SHA-256 `digest` (64 lowercase hex
    /// characters) is staged. Empty for a development build.
    pub(crate) fn admission(&self, digest: &str) -> String {
        match self {
            Self::Release(release) => release.admission(digest),
            Self::Unsigned => String::new(),
            Self::NoPrograms => format!("exit {REJECTED}\n"),
        }
    }
}

/// One release's public signed list, checked for characters that are safe to place in a shell
/// command. Holding one does not mean the signature was verified: the host does that.
pub struct SignedRelease {
    /// The shell that recreates the three files and verifies the signature in `$release_check`.
    verify: String,
}

impl SignedRelease {
    /// Take `sums` (`SHA256SUMS`), `signature` (`SHA256SUMS.sig`, OpenSSH armor) and `signers`,
    /// the pinned keys in the `allowed_signers` form the repository keeps.
    ///
    /// # Errors
    /// Refuses a list, signature or key file that is oversized or not in the canonical form, so no
    /// byte of them can change the meaning of the shell that carries them.
    pub fn new(sums: &[u8], signature: &[u8], signers: &str) -> Result<Self, Failure> {
        let list = parse_list(sums).ok_or_else(unusable)?;
        let armor = parse_armor(signature).ok_or_else(unusable)?;
        let keys = parse_signers(signers).ok_or_else(unusable)?;
        // Writing into a String cannot fail; the results are discarded on purpose.
        let mut verify = String::from("printf \"%s  %s\\n\"");
        for (digest, name) in list {
            let _ = write!(verify, " {digest} {name}");
        }
        verify.push_str(
            " > \"$release_check/list\"\nprintf \"%s\\n\" \"-----BEGIN SSH SIGNATURE-----\"",
        );
        for line in armor {
            let _ = write!(verify, " {line}");
        }
        verify.push_str(" \"-----END SSH SIGNATURE-----\" > \"$release_check/signature\"\nprintf \"%s %s %s\\n\"");
        for key in keys {
            let _ = write!(verify, " release@infraternal.com ssh-ed25519 {key}");
        }
        verify.push_str(" > \"$release_check/signers\"\n");
        Ok(Self { verify })
    }

    /// The whole check for the program with SHA-256 `digest`. It exits [`CANNOT_CHECK`] or
    /// [`REJECTED`] and leaves nothing behind either way.
    fn admission(&self, digest: &str) -> String {
        let mut named = String::new();
        for program in PROGRAMS {
            let _ = write!(named, " -e \"{digest}  {program}\"");
        }
        // A failed check asks why: an ssh-keygen without signature support names the unknown
        // option, and a missing one is "not found". Asking only then costs a good host nothing
        // (about 6 to 11 ms for each check, #721).
        format!(
            "release_check=$(mktemp -d \"${{TMPDIR:-/tmp}}/infraternal-release.XXXXXX\") || exit {CANNOT_CHECK}\n{verify}release_verdict=0\nssh-keygen -Y verify -f \"$release_check/signers\" -I release@infraternal.com -n infraternal-release -s \"$release_check/signature\" < \"$release_check/list\" >/dev/null 2>&1 || release_verdict={REJECTED}\ngrep -qxF{named} \"$release_check/list\" || release_verdict={REJECTED}\nrm -rf \"$release_check\"\nif [ \"$release_verdict\" != 0 ]; then\nrelease_probe=$(ssh-keygen -Y verify </dev/null 2>&1) || :\ncase $release_probe in *\"unknown option\"*|*\"illegal option\"*|*\"invalid option\"*|*\"not found\"*) release_verdict={CANNOT_CHECK};; esac\nexit \"$release_verdict\"\nfi\n",
            verify = self.verify,
        )
    }
}

/// `SHA256SUMS` as (digest, path) pairs: `<64 hex><two spaces><path>` lines, each ending in a
/// newline, with paths of letters, digits, `.`, `_`, `-` and `/`.
fn parse_list(bytes: &[u8]) -> Option<Vec<(&str, &str)>> {
    if bytes.len() > MAX_LIST {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    text.split('\n')
        .map(|line| {
            let (digest, name) = line.split_once("  ")?;
            let hex = digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            let plain = !name.is_empty()
                && !name.starts_with('-')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte));
            (hex && plain).then_some((digest, name))
        })
        .collect()
}

/// The base64 lines between the two armor lines of an OpenSSH signature.
fn parse_armor(bytes: &[u8]) -> Option<Vec<&str>> {
    if bytes.len() > MAX_SIGNATURE {
        return None;
    }
    let body = std::str::from_utf8(bytes)
        .ok()?
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")?
        .strip_suffix("-----END SSH SIGNATURE-----\n")?
        .strip_suffix('\n')?;
    body.split('\n')
        .map(|line| (!line.is_empty() && line.bytes().all(is_base64)).then_some(line))
        .collect()
}

/// The key blobs of the pinned release keys: every line that is not a comment must read
/// `release@infraternal.com namespaces="infraternal-release" ssh-ed25519 <key> <label>`. The
/// namespace limit is not repeated on the host, where `ssh-keygen -n` fixes the namespace.
fn parse_signers(text: &str) -> Option<Vec<&str>> {
    let keys: Option<Vec<_>> = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split_whitespace();
            let known = fields.next()? == "release@infraternal.com"
                && fields.next()? == "namespaces=\"infraternal-release\""
                && fields.next()? == "ssh-ed25519";
            let key = fields.next()?;
            (known && key.bytes().all(is_base64)).then_some(key)
        })
        .collect();
    keys.filter(|keys| (1..=MAX_SIGNERS).contains(&keys.len()))
}

/// A byte of standard base64, padding included. None of them means anything to a shell.
fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"+/=".contains(&byte)
}

/// The server's release data cannot be sent to a host.
fn unusable() -> Failure {
    Failure::install(
        "This server's release signature could not be used. Update the server, then try again.",
    )
}

/// The generated shell against real `ssh-keygen` signatures.
#[cfg(test)]
#[path = "release_check_tests.rs"]
mod tests;
