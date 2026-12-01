//! Names the tests make up, answered in place of the system resolver, so a test can say
//! which family answers late and in which order the system prefers the addresses (#580).
//! Only builds for tests have this; a shipped program asks the system.

use super::{Answer, Family, Which};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

/// How one made-up name answers.
struct Name {
    /// Its addresses, in the order the combined question gives them.
    addresses: Vec<IpAddr>,
    /// How long the IPv4 question takes.
    ipv4: Duration,
    /// How long the IPv6 question takes; the combined one takes as long as the slower.
    ipv6: Duration,
    /// How many questions reached the resolver.
    asked: u32,
}

/// The made-up names of this process.
static NAMES: LazyLock<Mutex<BTreeMap<String, Name>>> = LazyLock::new(Mutex::default);

/// The names; a panic elsewhere leaves them usable.
fn names() -> MutexGuard<'static, BTreeMap<String, Name>> {
    NAMES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Answer for `host` from now on: `addresses` in the system's order, the IPv4 question
/// after `ipv4` and the IPv6 one after `ipv6`. Give each test its own name, one that no
/// real resolver knows.
pub fn answer_for(host: &str, addresses: &[IpAddr], ipv4: Duration, ipv6: Duration) {
    let name = Name {
        addresses: addresses.to_vec(),
        ipv4,
        ipv6,
        asked: 0,
    };
    names().insert(host.to_owned(), name);
}

/// How many questions for `host` reached the resolver.
#[must_use]
pub fn asked(host: &str) -> u32 {
    names().get(host).map_or(0, |name| name.asked)
}

/// The answer for a made-up name, after its delay; `None` for any other name. Blocks the
/// thread, as the system call does.
pub(super) fn answer(host: &str, port: u16, which: Which) -> Option<Answer> {
    let (addresses, delay) = {
        let mut names = names();
        let name = names.get_mut(host)?;
        name.asked += 1;
        let delay = match which {
            Some(Family::V4) => name.ipv4,
            Some(Family::V6) => name.ipv6,
            None => name.ipv4.max(name.ipv6),
        };
        let addresses: Vec<SocketAddr> = name
            .addresses
            .iter()
            .map(|address| SocketAddr::new(*address, port))
            .filter(|address| which.is_none_or(|family| family.holds(address)))
            .collect();
        (addresses, delay)
    };
    // sleep: the resolver's time for this question, as the test set it.
    std::thread::sleep(delay);
    Some(if addresses.is_empty() {
        Err(io::ErrorKind::NotFound.into())
    } else {
        Ok(addresses)
    })
}
