//! Socket activation handover (D436, #892): sockets placed on descriptors 3
//! and up with the `LISTEN_*` variables set, the way the service manager starts
//! the server, and what `infraternal_shim::listen_fds` makes of them.
//!
//! Each test starts the `infraternal-shim-listen-fds-probe` binary
//! (`tests/fixtures/listen_fds_probe.rs`) through `/bin/sh`, which exports
//! `LISTEN_PID=$$` and then execs the probe, so the variable names the probe's
//! own process ID. Cargo builds the probe together with this test.
#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::process::Command;

/// The probe that cargo built for this test run.
const PROBE: &str = env!("CARGO_BIN_EXE_infraternal-shim-listen-fds-probe");

/// How `LISTEN_PID` is set for the probe.
enum Pid {
    /// The probe's own process ID, as the service manager sets it.
    Own,
    /// Another process's ID: the sockets are not meant for the probe.
    Other,
}

/// One probe run: the sockets for descriptors 3 and up, the variables, and
/// the `name=address` claims to make.
struct Run<'a> {
    sockets: Vec<OwnedFd>,
    /// `LISTEN_FDS`; `None` leaves every `LISTEN_*` variable unset.
    count: Option<usize>,
    names: Option<&'a str>,
    pid: Pid,
    activated: bool,
    claims: Vec<String>,
}

impl<'a> Run<'a> {
    /// A run that passes `sockets` with `names` and the probe's own PID.
    fn passing(sockets: Vec<OwnedFd>, names: &'a str) -> Self {
        Run {
            count: Some(sockets.len()),
            sockets,
            names: Some(names),
            pid: Pid::Own,
            activated: false,
            claims: Vec::new(),
        }
    }

    /// A run with no `LISTEN_*` variable at all.
    fn without_handover(activated: bool) -> Self {
        Run {
            sockets: Vec::new(),
            count: None,
            names: None,
            pid: Pid::Own,
            activated,
            claims: Vec::new(),
        }
    }

    /// Add one `name=address` claim.
    fn claim(mut self, name: &str, address: SocketAddr) -> Self {
        self.claims.push(format!("{name}={address}"));
        self
    }

    /// Start the probe and return its standard output.
    fn output(self) -> String {
        // Move every socket above the low descriptors first, so placing one on
        // 3+i in the child can never overwrite another that still waits.
        let high: Vec<OwnedFd> = self.sockets.iter().map(duplicate_high).collect();
        let targets: Vec<(RawFd, RawFd)> = high
            .iter()
            .enumerate()
            .map(|(index, fd)| (fd.as_raw_fd(), 3 + RawFd::try_from(index).unwrap()))
            .collect();
        let script = match (&self.count, &self.pid) {
            (None, _) => "exec \"$0\" \"$@\"",
            (Some(_), Pid::Own) => "export LISTEN_PID=$$; exec \"$0\" \"$@\"",
            (Some(_), Pid::Other) => "export LISTEN_PID=1; exec \"$0\" \"$@\"",
        };
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script, PROBE])
            .args(&self.claims)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_FDNAMES")
            .env_remove("INFRATERNAL_SOCKET_ACTIVATED");
        if let Some(count) = self.count {
            command.env("LISTEN_FDS", count.to_string());
        }
        if let Some(names) = self.names {
            command.env("LISTEN_FDNAMES", names);
        }
        if self.activated {
            command.env("INFRATERNAL_SOCKET_ACTIVATED", "1");
        }
        place_in_child(&mut command, targets);
        let output = command.output().expect("start the probe");
        drop(high);
        assert!(output.status.success(), "probe failed: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }
}

/// A close-on-exec duplicate of `fd` at descriptor 100 or above.
#[allow(unsafe_code)]
fn duplicate_high(fd: &OwnedFd) -> OwnedFd {
    // SAFETY: F_DUPFD_CLOEXEC on an owned, open descriptor returns a new
    // descriptor nobody else owns, or -1.
    let raw = unsafe { nix::libc::fcntl(fd.as_raw_fd(), nix::libc::F_DUPFD_CLOEXEC, 100) };
    assert!(raw >= 100, "duplicate {}", std::io::Error::last_os_error());
    // SAFETY: `raw` was just created for us and has no other owner.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

/// Make the child `dup2` each source onto its target before exec, then close
/// every other descriptor from the first free target up to 1023, so the probe
/// sees exactly the passed sockets on 3 and up and nothing the test runner
/// itself inherited. `dup2` clears close-on-exec on the target.
#[allow(unsafe_code)]
fn place_in_child(command: &mut Command, targets: Vec<(RawFd, RawFd)>) {
    use std::os::unix::process::CommandExt as _;
    let first_free = 3 + RawFd::try_from(targets.len()).unwrap();
    // SAFETY: the closure only calls dup2 and close, which are
    // async-signal-safe, on descriptor numbers; the sources stay open in the
    // parent until the child has exec'd, and nothing is allocated.
    unsafe {
        command.pre_exec(move || {
            for (source, target) in &targets {
                if nix::libc::dup2(*source, *target) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            for fd in first_free..1024 {
                nix::libc::close(fd);
            }
            Ok(())
        });
    }
}

/// A listening TCP socket on a free loopback port.
fn tcp() -> (OwnedFd, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener.into(), address)
}

/// A UDP socket on `address`.
fn udp(address: SocketAddr) -> (OwnedFd, SocketAddr) {
    let socket = UdpSocket::bind(address).unwrap();
    let address = socket.local_addr().unwrap();
    (socket.into(), address)
}

/// All three names reach their sockets; the UDP socket is accepted without
/// listening; the variables are removed, the activation flag kept; the
/// adopted descriptors are close-on-exec.
#[test]
fn listen_fds_names_map_to_their_sockets() {
    let (https, https_address) = tcp();
    let (remote_tcp, remote_address) = tcp();
    let (remote_udp, _) = udp(remote_address);
    let mut run = Run::passing(
        vec![https, remote_tcp, remote_udp],
        "https:remote-tcp:remote-udp",
    );
    run.activated = true;
    let output = run
        .claim("remote-udp", remote_address)
        .claim("https", https_address)
        .claim("remote-tcp", remote_address)
        .output();
    let expected = format!(
        "adopt ok\nenv unset unset unset\nactivated 1\ncloexec 3 true\ncloexec 4 true\n\
         cloexec 5 true\ntake remote-udp ok {remote_address}\ntake https ok {https_address}\n\
         take remote-tcp ok {remote_address}\n"
    );
    assert_eq!(output, expected);
}

/// The names may come in any order; port 0 in the configuration accepts the
/// bound port.
#[test]
fn listen_fds_order_follows_names_and_port_zero_accepts_any() {
    let (remote_tcp, remote_address) = tcp();
    let (https, https_address) = tcp();
    let output = Run::passing(vec![remote_tcp, https], "remote-tcp:https")
        .claim("https", SocketAddr::from(([127, 0, 0, 1], 0)))
        .claim("remote-tcp", remote_address)
        .output();
    assert!(
        output.contains(&format!("take https ok {https_address}\n")),
        "{output}"
    );
    assert!(
        output.contains(&format!("take remote-tcp ok {remote_address}\n")),
        "{output}"
    );
}

/// A `LISTEN_PID` for another process leaves the descriptors alone (still
/// inheritable, unclaimed) and the server binds itself; the variables are
/// still removed.
#[test]
fn listen_fds_pid_mismatch_is_ignored() {
    let (https, https_address) = tcp();
    let mut run = Run::passing(vec![https], "https");
    run.pid = Pid::Other;
    let output = run.claim("https", https_address).output();
    assert_eq!(
        output,
        "adopt ok\nenv unset unset unset\nactivated unset\ncloexec 3 false\ncloexec 4 closed\n\
         cloexec 5 closed\ntake https none\n"
    );
}

/// A UDP socket where a TCP listener is required is refused.
#[test]
fn listen_fds_wrong_type_is_refused() {
    let (socket, address) = udp(SocketAddr::from(([127, 0, 0, 1], 0)));
    let output = Run::passing(vec![socket], "https")
        .claim("https", address)
        .output();
    assert!(output.contains("take https err WrongType"), "{output}");
}

/// A TCP socket that is not listening is refused.
#[test]
fn listen_fds_unlistened_stream_is_refused() {
    let (_listener, address) = tcp();
    let accepting = TcpListener::bind("127.0.0.1:0").unwrap();
    let connected = TcpStream::connect(accepting.local_addr().unwrap()).unwrap();
    let output = Run::passing(vec![connected.into()], "https")
        .claim("https", address)
        .output();
    assert!(output.contains("take https err NotListening"), "{output}");
}

/// An IPv4 socket where the configuration names an IPv6 address is refused.
#[test]
fn listen_fds_wrong_family_is_refused() {
    let (https, address) = tcp();
    let output = Run::passing(vec![https], "https")
        .claim(
            "https",
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], address.port())),
        )
        .output();
    assert!(output.contains("take https err WrongFamily"), "{output}");
}

/// A socket on another port, or another address, than the configuration is
/// refused.
#[test]
fn listen_fds_wrong_address_is_refused() {
    let (https, address) = tcp();
    let (remote_tcp, remote_address) = tcp();
    let other_port = SocketAddr::from(([127, 0, 0, 1], address.port().wrapping_add(1).max(1)));
    let other_ip = SocketAddr::from(([127, 0, 0, 2], remote_address.port()));
    let output = Run::passing(vec![https, remote_tcp], "https:remote-tcp")
        .claim("https", other_port)
        .claim("remote-tcp", other_ip)
        .output();
    assert!(output.contains("take https err WrongAddress"), "{output}");
    assert!(
        output.contains("take remote-tcp err WrongAddress"),
        "{output}"
    );
}

/// Unknown and repeated names, a name count that does not match and a
/// descriptor that is not a socket all fail adoption itself.
#[test]
fn listen_fds_bad_handover_fails_closed() {
    let (socket, _) = tcp();
    let output = Run::passing(vec![socket], "web").output();
    assert!(
        output.starts_with("adopt err UnknownName(\"web\")"),
        "{output}"
    );

    let (first, _) = tcp();
    let (second, _) = tcp();
    let output = Run::passing(vec![first, second], "https:https").output();
    assert!(
        output.starts_with("adopt err DuplicateName(Https)"),
        "{output}"
    );

    let (first, _) = tcp();
    let (second, _) = tcp();
    let output = Run::passing(vec![first, second], "https").output();
    assert!(
        output.starts_with("adopt err NameCount { fds: 2, names: 1 }"),
        "{output}"
    );

    let null = std::fs::File::open("/dev/null").unwrap();
    let output = Run::passing(vec![null.into()], "https").output();
    assert!(output.starts_with("adopt err NotSocket(3)"), "{output}");

    let mut run = Run::passing(Vec::new(), "https");
    run.count = Some(1);
    let output = run.output();
    assert!(
        output.starts_with("adopt err Descriptor { fd: 3"),
        "{output}"
    );
}

/// Without any `LISTEN_*` variable the set is empty and the server binds
/// itself, unless the unit marked it socket-activated: then a missing socket
/// is an error.
#[test]
fn listen_fds_without_handover_falls_back_unless_activated() {
    let address = SocketAddr::from(([127, 0, 0, 1], 7443));
    let output = Run::without_handover(false)
        .claim("https", address)
        .output();
    assert!(
        output.starts_with("adopt ok\nenv unset unset unset\n"),
        "{output}"
    );
    assert!(output.ends_with("take https none\n"), "{output}");

    let output = Run::without_handover(true).claim("https", address).output();
    assert!(
        output.ends_with("take https err Missing(Https)\n"),
        "{output}"
    );
}

/// A handover that passes only some sockets still fails closed for the
/// missing one when the unit marked the server socket-activated.
#[test]
fn listen_fds_activated_missing_name_is_refused() {
    let (https, https_address) = tcp();
    let mut run = Run::passing(vec![https], "https");
    run.activated = true;
    let output = run
        .claim("https", https_address)
        .claim("remote-tcp", SocketAddr::from(([127, 0, 0, 1], 7444)))
        .output();
    assert!(
        output.contains(&format!("take https ok {https_address}\n")),
        "{output}"
    );
    assert!(
        output.ends_with("take remote-tcp err Missing(RemoteTcp)\n"),
        "{output}"
    );
}

/// The warm restart's hand-over (`exec_with_listeners`): a new image of the
/// same process adopts the very sockets the old one held, each under its
/// name, even when they first sat on each other's descriptor numbers.
#[test]
fn listen_fds_exec_with_listeners_hands_sockets_to_new_image() {
    let mut run = Run::without_handover(false);
    run.claims.push("exec-self".to_owned());
    let output = run.output();
    let bound = output.lines().next().unwrap();
    let mut addresses = bound.strip_prefix("bound ").unwrap().split(' ');
    let (tcp, udp) = (addresses.next().unwrap(), addresses.next().unwrap());
    let expected = format!(
        "{bound}\nadopt ok\nenv unset unset unset\nactivated unset\ncloexec 3 true\n\
         cloexec 4 true\ncloexec 5 closed\ntake https ok {tcp}\ntake remote-udp ok {udp}\n"
    );
    assert_eq!(output, expected);
}

/// A refused exec leaves every descriptor as it was: a slot that was free is
/// free again, a slot that held a socket holds it again, close-on-exec, and
/// no copy made for the hand-over is left open.
#[test]
fn listen_fds_exec_with_listeners_failure_restores_descriptors() {
    let mut run = Run::without_handover(false);
    run.claims.push("exec-fail".to_owned());
    let output = run.output();
    assert_eq!(
        output,
        "error PermissionDenied\nslot 3 closed\nslot 4 same true\nhighest 6\n"
    );
}

/// The relay's socket is optional (#892 plan r9): when it was not passed, an
/// optional claim is `none` even though the unit marked the server
/// socket-activated, so the server starts and only the relay stays off.
#[test]
fn listen_fds_relay_udp_absent_is_none_under_activation() {
    let relay = SocketAddr::from(([0, 0, 0, 0], 443));
    let output = Run::without_handover(true)
        .claim("?relay-udp", relay)
        .output();
    assert!(output.ends_with("take relay-udp none\n"), "{output}");

    let (https, https_address) = tcp();
    let mut run = Run::passing(vec![https], "https");
    run.activated = true;
    let output = run
        .claim("https", https_address)
        .claim("?relay-udp", relay)
        .output();
    assert!(
        output.contains(&format!("take https ok {https_address}\n")),
        "{output}"
    );
    assert!(output.ends_with("take relay-udp none\n"), "{output}");
}

/// A passed `relay-udp` socket on `0.0.0.0:<relay port>` is claimed and
/// close-on-exec, like the other names.
#[test]
fn listen_fds_relay_udp_passed_is_claimed() {
    let (relay, address) = udp(SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut run = Run::passing(vec![relay], "relay-udp");
    run.activated = true;
    let output = run.claim("?relay-udp", address).output();
    assert!(output.contains("cloexec 3 true\n"), "{output}");
    assert!(
        output.ends_with(&format!("take relay-udp ok {address}\n")),
        "{output}"
    );
}

/// A present `relay-udp` socket of the wrong type, on the wrong port or on
/// another address than `0.0.0.0` is still refused, so a broken socket unit
/// fails closed instead of being skipped.
#[test]
fn listen_fds_relay_udp_wrong_type_or_port_is_refused() {
    let (stream, stream_address) = tcp();
    let output = Run::passing(vec![stream], "relay-udp")
        .claim("?relay-udp", stream_address)
        .output();
    assert!(output.contains("take relay-udp err WrongType"), "{output}");

    let (relay, address) = udp(SocketAddr::from(([0, 0, 0, 0], 0)));
    let other_port = SocketAddr::from(([0, 0, 0, 0], address.port().wrapping_add(1).max(1)));
    let output = Run::passing(vec![relay], "relay-udp")
        .claim("?relay-udp", other_port)
        .output();
    assert!(
        output.contains("take relay-udp err WrongAddress"),
        "{output}"
    );

    let (loopback, loopback_address) = udp(SocketAddr::from(([127, 0, 0, 1], 0)));
    let output = Run::passing(vec![loopback], "relay-udp")
        .claim(
            "?relay-udp",
            SocketAddr::from(([0, 0, 0, 0], loopback_address.port())),
        )
        .output();
    assert!(
        output.contains("take relay-udp err WrongAddress"),
        "{output}"
    );
}

/// `relay-udp` is a known name: adoption accepts it next to the other three,
/// and an unknown name's refusal lists it.
#[test]
fn listen_fds_relay_udp_is_a_known_name() {
    let (relay, address) = udp(SocketAddr::from(([0, 0, 0, 0], 0)));
    let (https, https_address) = tcp();
    let output = Run::passing(vec![relay, https], "relay-udp:https")
        .claim("https", https_address)
        .claim("?relay-udp", address)
        .output();
    assert!(output.starts_with("adopt ok\n"), "{output}");
    assert!(
        output.ends_with(&format!(
            "take https ok {https_address}\ntake relay-udp ok {address}\n"
        )),
        "{output}"
    );
    let unknown = infraternal_shim::listen_fds::Error::UnknownName("web".to_owned()).to_string();
    assert!(unknown.contains("\"relay-udp\""), "{unknown}");
}
