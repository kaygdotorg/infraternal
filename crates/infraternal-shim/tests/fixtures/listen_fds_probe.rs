//! Single-threaded probe for `infraternal_shim::listen_fds` (D436, #892).
//!
//! `tests/listen_fds.rs` starts it with sockets already on descriptors 3 and
//! up and the `LISTEN_*` variables set, the way the service manager starts the
//! server. It must be its own process: `adopt` changes the environment, which
//! is only sound before a second thread exists, and the test harness runs
//! tests on threads.
//!
//! Arguments are `name=address` pairs to claim, in order, with `take`. A pair
//! written `?name=address` is claimed with `take_optional` instead, the way the
//! server claims the relay's socket. The probe writes one line per fact to
//! standard output:
//!
//! - `adopt ok` or `adopt err <Debug>` (then it stops);
//! - `env <LISTEN_PID> <LISTEN_FDS> <LISTEN_FDNAMES>`, each `set` or `unset`,
//!   after adoption;
//! - `activated <value>` or `activated unset`;
//! - `cloexec <fd> <true|false|closed>` for descriptors 3 to 5;
//! - `take <name> ok <bound address>`, `take <name> none` or
//!   `take <name> err <Debug>` per argument (the same words for an optional
//!   claim).
//!
//! Two first arguments instead exercise `exec_with_listeners`, the warm
//! restart's hand-over:
//!
//! - `exec-self` binds a TCP and a UDP socket on loopback, prints
//!   `bound <tcp address> <udp address>` and execs this probe again through
//!   `exec_with_listeners` as `https` and `remote-udp`, with claims for both.
//!   The new image prints the usual lines above. The UDP socket is bound first
//!   so it sits on a lower descriptor than its slot in name order, which makes
//!   the hand-over move both sockets.
//! - `exec-fail` hands two sockets to an image that cannot run (`/dev/null`)
//!   and prints, after the refused exec, `error <kind>`, `slot 3
//!   <same|other|closed>`, `slot 4 <same|other|closed> <cloexec>` and
//!   `highest <fd>`, so the test can check that every descriptor is back as
//!   it was.
#![forbid(unsafe_code)]

/// Adopt the passed sockets, report what adoption did, then claim each
/// `name=address` argument and report the result (format in the module doc).
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use infraternal_shim::listen_fds::{self, Kind, Name};
    use std::net::{SocketAddr, TcpListener, UdpSocket};

    match std::env::args().nth(1).as_deref() {
        Some("exec-self") => return exec_self(),
        Some("exec-fail") => return exec_fail(),
        _ => {}
    }
    let adopted = listen_fds::adopt();
    let mut set = match adopted {
        Ok(set) => {
            println!("adopt ok");
            set
        }
        Err(error) => {
            println!("adopt err {error:?}");
            return Ok(());
        }
    };
    let state = |variable: &str| {
        if std::env::var_os(variable).is_some() {
            "set"
        } else {
            "unset"
        }
    };
    println!(
        "env {} {} {}",
        state(listen_fds::PID_ENV),
        state(listen_fds::FDS_ENV),
        state(listen_fds::NAMES_ENV)
    );
    match std::env::var(listen_fds::ACTIVATED_ENV) {
        Ok(value) => println!("activated {value}"),
        Err(_) => println!("activated unset"),
    }
    for fd in 3..6 {
        println!("cloexec {fd} {}", cloexec(fd));
    }
    for argument in std::env::args().skip(1) {
        let (optional, argument) = match argument.strip_prefix('?') {
            Some(rest) => (true, rest.to_owned()),
            None => (false, argument),
        };
        let (name, address) = argument
            .split_once('=')
            .ok_or("argument is not name=address")?;
        let name = Name::ALL
            .into_iter()
            .find(|known| known.as_str() == name)
            .ok_or("unknown name argument")?;
        let address: SocketAddr = address.parse()?;
        let claimed = if optional {
            set.take_optional(name, address)
        } else {
            set.take(name, address)
        };
        match claimed {
            Ok(Some(fd)) => {
                let bound = match name.kind() {
                    Kind::Stream => TcpListener::from(fd).local_addr()?,
                    Kind::Datagram => UdpSocket::from(fd).local_addr()?,
                };
                println!("take {name} ok {bound}");
            }
            Ok(None) => println!("take {name} none"),
            Err(error) => println!("take {name} err {error:?}"),
        }
    }
    Ok(())
}

/// Whether descriptor `fd` is close-on-exec, read from the kernel's
/// `/proc/self/fdinfo` record so the probe needs no `unsafe`. `closed` when
/// the descriptor is not open.
#[cfg(target_os = "linux")]
fn cloexec(fd: i32) -> &'static str {
    /// `O_CLOEXEC` as the octal `flags:` field of fdinfo shows it.
    const O_CLOEXEC: u32 = 0o2_000_000;
    let Ok(info) = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) else {
        return "closed";
    };
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|value| u32::from_str_radix(value.trim(), 8).ok());
    match flags {
        Some(flags) if flags & O_CLOEXEC != 0 => "true",
        Some(_) => "false",
        None => "closed",
    }
}

/// The process environment as `KEY=value` strings for an exec.
#[cfg(target_os = "linux")]
fn environment() -> Result<Vec<std::ffi::CString>, Box<dyn std::error::Error>> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut entries = Vec::new();
    for (key, value) in std::env::vars_os() {
        let mut entry = key.as_bytes().to_vec();
        entry.push(b'=');
        entry.extend_from_slice(value.as_bytes());
        entries.push(std::ffi::CString::new(entry)?);
    }
    Ok(entries)
}

/// The `exec-self` mode (module doc): hand two fresh sockets to a new image
/// of this probe, which adopts and claims them. Returns only on failure.
#[cfg(target_os = "linux")]
fn exec_self() -> Result<(), Box<dyn std::error::Error>> {
    use infraternal_shim::listen_fds::{Name, exec_with_listeners};
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::AsFd as _;

    let udp = UdpSocket::bind("127.0.0.1:0")?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let (tcp_address, udp_address) = (tcp.local_addr()?, udp.local_addr()?);
    println!("bound {tcp_address} {udp_address}");
    let image = std::fs::File::open("/proc/self/exe")?;
    let argv = [
        std::ffi::CString::new("listen-fds-probe")?,
        std::ffi::CString::new(format!("https={tcp_address}"))?,
        std::ffi::CString::new(format!("remote-udp={udp_address}"))?,
    ];
    let error = exec_with_listeners(
        image.as_fd(),
        &argv,
        &environment()?,
        &[(Name::RemoteUdp, udp.as_fd()), (Name::Https, tcp.as_fd())],
    );
    Err(error.into())
}

/// The `exec-fail` mode (module doc): a refused exec must leave descriptors
/// 3 and up exactly as they were.
///
/// Layout before the call: 3 is free (the file opened there is closed again),
/// 4 is the TCP listener, 5 the UDP socket, 6 the image. The hand-over places
/// the sockets on 3 and 4, so afterwards 3 must be free again and 4 the TCP
/// listener, close-on-exec, and nothing may be left above 6.
#[cfg(target_os = "linux")]
fn exec_fail() -> Result<(), Box<dyn std::error::Error>> {
    use infraternal_shim::listen_fds::{Name, exec_with_listeners};
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::fs::MetadataExt as _;

    let placeholder = std::fs::File::open("/dev/null")?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let udp = UdpSocket::bind("127.0.0.1:0")?;
    let image = std::fs::File::open("/dev/null")?;
    let layout = (
        placeholder.as_raw_fd(),
        tcp.as_raw_fd(),
        udp.as_raw_fd(),
        image.as_raw_fd(),
    );
    if layout != (3, 4, 5, 6) {
        return Err("the probe did not start with descriptors 3 and up free".into());
    }
    drop(placeholder);
    let inode = |fd: i32| {
        std::fs::metadata(format!("/proc/self/fd/{fd}"))
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    };
    let tcp_inode = inode(4);
    let udp_inode = inode(5);
    let error = exec_with_listeners(
        image.as_fd(),
        &[std::ffi::CString::new("never")?],
        &environment()?,
        &[(Name::Https, tcp.as_fd()), (Name::RemoteUdp, udp.as_fd())],
    );
    println!("error {:?}", error.kind());
    // `metadata` follows the descriptor link without opening anything, so it
    // cannot itself take the free descriptor 3. Reading descriptor 4's flags
    // opens a file, which may land on 3, so that comes after.
    let state = |fd: i32, expected: Option<(u64, u64)>| match inode(fd) {
        None => "closed",
        Some(found) if Some(found) == expected => "same",
        Some(_) => "other",
    };
    println!("slot 3 {}", state(3, None));
    println!("slot 4 {} {}", state(4, tcp_inode), cloexec(4));
    let highest = std::fs::read_dir("/proc/self/fd")?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .max()
        .unwrap_or(-1);
    println!("highest {highest}");
    if inode(5) != udp_inode {
        return Err("the UDP socket moved".into());
    }
    Ok(())
}

/// Socket activation exists only on Linux; elsewhere the probe does nothing.
#[cfg(not(target_os = "linux"))]
fn main() {}
