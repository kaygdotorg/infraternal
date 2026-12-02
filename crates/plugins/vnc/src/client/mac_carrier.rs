//! Carries account login over one OpenSSH connection with one pinned Mac host key.

use super::{MacLogin, MacSessionChoice, MacSessionOffer, apple, invalid, local::wait_for};
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::poll::PollFlags;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;
use zeroize::Zeroizing;

/// A Mac's exact SSH host public key as recorded by the holder.
#[derive(Clone, Eq, PartialEq)]
pub struct MacHostPin(String);

impl MacHostPin {
    /// Accepts a single canonical public host key without comments or patterns.
    /// # Errors
    /// Refuses an unsupported algorithm or a value that could add a trust entry.
    pub fn parse(text: &str) -> io::Result<Self> {
        let (algorithm, key) = text
            .split_once(' ')
            .ok_or_else(|| invalid("A Mac host key must contain its algorithm"))?;
        if !matches!(algorithm, "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa")
            || !(68..=2048).contains(&key.len())
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
        {
            return Err(invalid("Invalid pinned Mac host key"));
        }
        Ok(Self(text.to_owned()))
    }

    /// Specifies the algorithms that can prove the pinned public key.
    fn algorithms(&self) -> &'static str {
        if self.0.starts_with("ssh-ed25519 ") {
            "HostKeyAlgorithms=ssh-ed25519"
        } else if self.0.starts_with("ecdsa-sha2-nistp256 ") {
            "HostKeyAlgorithms=ecdsa-sha2-nistp256"
        } else {
            "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256"
        }
    }
}

/// Holder-owned inputs for the protected connection to this Mac.
pub struct MacSshTarget<'a> {
    /// A trusted OpenSSH executable from the holder configuration.
    pub executable: &'a Path,
    /// Address to dial. The Mac is identified by its pinned key.
    pub endpoint: SocketAddr,
    /// The account authorized for the dedicated SSH carrier.
    pub user: &'a str,
    /// Holder-owned SSH identity file. It is separate from the RFB account.
    pub identity_file: &'a Path,
    /// The enrolled host key required on this exact connection.
    pub pin: &'a MacHostPin,
}

/// Runs the Apple account probe through a single pinned SSH forward.
///
/// OpenSSH opens the loopback channel only after it authenticates the peer
/// against the single host key. Its stdout is the RFB stream. There is no
/// preflight socket or local listener that can be replaced between the
/// identity check and credential fetch.
///
/// # Errors
/// Fails closed on invalid configuration, unavailable transport, expired
/// startup, or refused login or session choice.
pub fn probe_mac_login(
    target: &MacSshTarget<'_>,
    deadline: Instant,
    credentials: impl FnOnce() -> io::Result<(Zeroizing<String>, Zeroizing<String>)>,
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<MacLogin> {
    probe_mac_with_guard(target, deadline, &InitialProbe, credentials, choose)
}

/// Authorizes the protected carrier without exposing the holder's lease state.
pub(super) trait MacProbeGuard {
    /// Checks that this carrier can still be used.
    fn check(&self) -> io::Result<()>;

    /// Authorizes one immediate write after the pipe becomes writable.
    fn write(&self, writer: &mut dyn Write, bytes: &[u8]) -> io::Result<usize> {
        self.check()?;
        writer.write(bytes)
    }
}

/// An initial probe is authorized by its pinned carrier rather than a redial lease.
struct InitialProbe;

impl MacProbeGuard for InitialProbe {
    /// Initial probes have no redial attempt to check.
    fn check(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Checks the attempt at the credential, session selection and carrier boundaries.
pub(super) fn probe_mac_with_guard(
    target: &MacSshTarget<'_>,
    deadline: Instant,
    guard: &dyn MacProbeGuard,
    credentials: impl FnOnce() -> io::Result<(Zeroizing<String>, Zeroizing<String>)>,
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<MacLogin> {
    guard.check()?;
    let mut carrier = Carrier::connect(target, deadline, guard)?;
    let login = apple::login(
        &mut carrier,
        || {
            guard.check()?;
            let credential = credentials()?;
            guard.check()?;
            Ok(credential)
        },
        |offer| guard.check().ok().and_then(|()| choose(offer)),
    )?;
    guard.check()?;
    Ok(login)
}

/// The owner of the single-entry trust file used by one OpenSSH child.
struct PinFile(PathBuf);

impl PinFile {
    /// Creates a private trust file so OpenSSH sees exactly one allowed key.
    fn new(key: &MacHostPin) -> io::Result<Self> {
        // A sticky root-owned parent protects the file from a different local user.
        let directory = Path::new("/tmp").canonicalize()?;
        let parent = directory.metadata()?;
        if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o1000 == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let template = directory.join("vnc-mac-pin-XXXXXX");
        let (descriptor, path) = nix::unistd::mkstemp(&template)?;
        let pin = Self(path);
        fcntl(&descriptor, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        let mut file = File::from(descriptor);
        writeln!(file, "infraternal-screen-target {}", key.0)?;
        Ok(pin)
    }
}

impl Drop for PinFile {
    /// The trust file is only valid for this carrier's lifetime.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A child with independent pipes and a single absolute handshake deadline.
struct Carrier<'a> {
    /// Retires the exact child even if setup fails before handing back the pipes.
    child: Child,
    /// Keeps the trust data available until the child is retired.
    _pin: PinFile,
    /// Reads forwarded bytes after successful SSH host verification.
    from_mac: Option<ChildStdout>,
    /// Writes forwarded bytes to the same SSH channel.
    to_mac: Option<ChildStdin>,
    /// One absolute deadline for the caller's handshake.
    deadline: Instant,
    /// A cancelled or superseded redial must stop using this connection.
    guard: &'a dyn MacProbeGuard,
}

impl<'a> Carrier<'a> {
    /// Starts the one child with a private pin and no alternate authentication paths.
    fn connect(
        target: &MacSshTarget<'_>,
        deadline: Instant,
        guard: &'a dyn MacProbeGuard,
    ) -> io::Result<Self> {
        if !target.executable.is_absolute()
            || !target.identity_file.is_absolute()
            || target.user.is_empty()
            || !target
                .user
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
        {
            return Err(invalid("Invalid Mac SSH carrier configuration"));
        }
        let pin = PinFile::new(target.pin)?;
        let mut command = pinned_command(target, &pin.0)?;
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut carrier = Self {
            child,
            _pin: pin,
            from_mac: None,
            to_mac: None,
            deadline,
            guard,
        };
        let from = carrier.child.stdout.take().ok_or_else(carrier_failed)?;
        let to = carrier.child.stdin.take().ok_or_else(carrier_failed)?;
        nonblocking(&from)?;
        nonblocking(&to)?;
        carrier.from_mac = Some(from);
        carrier.to_mac = Some(to);
        Ok(carrier)
    }
}

impl Drop for Carrier<'_> {
    /// Stops and reaps this SSH child before removing its trust file.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Read for Carrier<'_> {
    /// Waits for forwarded data under the common handshake deadline.
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let fd = self.from_mac.as_mut().ok_or_else(carrier_failed)?;
        loop {
            self.guard.check()?;
            wait_for(fd, PollFlags::POLLIN, self.deadline)?;
            self.guard.check()?;
            match fd.read(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }
}

impl Write for Carrier<'_> {
    /// Writes onto the same SSH carrier that produced the RFB greeting.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let fd = self.to_mac.as_mut().ok_or_else(carrier_failed)?;
        loop {
            self.guard.check()?;
            wait_for(fd, PollFlags::POLLOUT, self.deadline)?;
            match self.guard.write(fd, bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    /// Child stdin has no user-space buffer.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Configures the protected carrier with a single pin and a fixed loopback destination.
fn pinned_command(target: &MacSshTarget<'_>, pin: &Path) -> io::Result<Command> {
    let path = pin
        .to_str()
        .filter(|path| {
            path.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| invalid("The Mac SSH trust file path is unsupported"))?;
    let mut command = Command::new(target.executable);
    command
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS");
    command
        .args([
            "-F",
            "/dev/null",
            "-S",
            "none",
            "-T",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "HostKeyAlias=infraternal-screen-target",
            "-o",
            "CheckHostIP=no",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "ForwardAgent=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ConnectionAttempts=1",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "-o",
        ])
        .arg(format!("UserKnownHostsFile={path}"))
        .arg("-o")
        .arg(target.pin.algorithms())
        .arg("-i")
        .arg(target.identity_file)
        .arg("-l")
        .arg(target.user)
        .arg("-p")
        .arg(target.endpoint.port().to_string())
        .args(["-W", "127.0.0.1:5900", "--"])
        .arg(target.endpoint.ip().to_string());
    Ok(command)
}

/// Gives the holder ownership of timeout handling on both process pipes.
fn nonblocking(fd: &impl AsFd) -> io::Result<()> {
    let flags = OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

/// Returns a fixed problem without revealing process output or account data.
fn carrier_failed() -> io::Error {
    io::Error::other("The protected Mac carrier has closed")
}

#[cfg(test)]
mod tests {
    //! Verify that the only credential path uses one pinned forward.

    use super::*;
    use std::time::Duration;

    /// Builds a target descriptor for an executable that never contacts a host.
    fn target<'a>(pin: &'a MacHostPin, executable: &'a Path) -> MacSshTarget<'a> {
        MacSshTarget {
            executable,
            endpoint: ([127, 0, 0, 1], 22).into(),
            user: "fixture",
            identity_file: Path::new("/dev/null"),
            pin,
        }
    }

    /// The trust source contains exactly the enrolled key under a fixed alias.
    #[test]
    fn command_has_one_pin_and_one_loopback_forward() {
        let key = format!("ssh-ed25519 {}", "A".repeat(68));
        let pin = MacHostPin::parse(&key).unwrap();
        let file = PinFile::new(&pin).unwrap();
        let target = target(&pin, Path::new("/bin/false"));
        let command = pinned_command(&target, &file.0).unwrap();
        let args: Vec<_> = command
            .get_args()
            .map(|value| value.to_str().unwrap())
            .collect();
        for option in [
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "HostKeyAlias=infraternal-screen-target",
            "ProxyCommand=none",
            "127.0.0.1:5900",
        ] {
            assert!(args.contains(&option));
        }
        assert_eq!(
            std::fs::read_to_string(&file.0).unwrap(),
            format!("infraternal-screen-target {key}\n"),
        );
        assert_eq!(file.0.metadata().unwrap().mode() & 0o777, 0o600);
    }

    /// A malformed pin or a failed forward never reaches the credential supplier.
    #[test]
    fn failed_carrier_does_not_fetch_credentials() {
        let key = format!("ssh-ed25519 {}", "A".repeat(68));
        assert!(MacHostPin::parse(&format!("{key}\n* {key}")).is_err());
        let pin = MacHostPin::parse(&key).unwrap();
        let target = target(&pin, Path::new("/bin/false"));
        let result = probe_mac_login(
            &target,
            Instant::now() + Duration::from_secs(2),
            || panic!("unverified peer must not fetch credentials"),
            |_| panic!("unverified peer must not offer a session"),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
