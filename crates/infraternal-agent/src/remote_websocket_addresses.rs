//! Remembers where the public origin was last reached, for when the resolver cannot say
//! (#580).
//!
//! A host that just woke or changed networks can get "unknown name" from its resolver long
//! after the network works again: the system keeps the failures of the outage. On macOS this
//! held the relay link and the server link down for more than 40 s in link tests.
//!
//! Only an address that completed the outer TLS handshake is remembered
//! ([`Addresses::reached`]), so a captive portal's answer never replaces it. An address that
//! refuses or fails TLS is forgotten ([`Addresses::failed`]); one that is merely unreachable
//! is kept, since that is what every address looks like during the outage. A lookup that
//! takes long goes on in the background, and the next dial tries its answer. The TLS
//! handshakes check the server's name and keys whatever address answers.

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

/// How long a lookup may hold up a dial when an earlier answer is at hand.
const WITH_ANSWER: Duration = Duration::from_millis(300);

/// What is known of one host and port.
#[derive(Clone, Default)]
struct Known {
    /// The addresses that last completed the outer TLS handshake.
    proven: Option<Vec<SocketAddr>>,
    /// A lookup's answer that finished after its dial went on without it.
    late: Option<Vec<SocketAddr>>,
}

/// The addresses of each origin, for the life of the process.
#[derive(Clone, Default)]
pub(super) struct Addresses(Arc<Mutex<BTreeMap<(String, u16), Known>>>);

impl Addresses {
    /// The addresses to dial for `host` and `port`: the answer of `lookup`; when it fails,
    /// is empty, or is not done after 300 ms, an earlier late answer, once, or else the
    /// proven one.
    /// With neither the lookup has `limit`. `None` when there is nothing to dial.
    pub(super) async fn resolve<I>(
        &self,
        host: &str,
        port: u16,
        lookup: impl Future<Output = io::Result<I>> + Send + 'static,
        limit: Duration,
    ) -> Option<Vec<SocketAddr>>
    where
        I: Iterator<Item = SocketAddr> + Send + 'static,
    {
        let key = (host.to_owned(), port);
        // A late answer is tried once: nothing has proven it, and a dial that only times
        // out on it would otherwise try nothing else for as long as the resolver fails.
        let fallback = self
            .lock()
            .get_mut(&key)
            .and_then(|known| known.late.take().or_else(|| known.proven.clone()));
        let limit = if fallback.is_some() {
            WITH_ANSWER
        } else {
            limit
        };
        let (found, mut answered) = tokio::sync::oneshot::channel();
        let (memory, kept) = (self.clone(), key.clone());
        let task = tokio::spawn(async move {
            let answer: Vec<_> = match lookup.await {
                Ok(answer) => answer.collect(),
                Err(_) => Vec::new(),
            };
            // The dial went on without this answer: keep it for the next one.
            if let Err(answer) = found.send(answer)
                && !answer.is_empty()
            {
                memory.lock().entry(kept).or_default().late = Some(answer);
            }
        });
        let answer = tokio::time::timeout(limit, &mut answered).await;
        match answer {
            Ok(Ok(answer)) if !answer.is_empty() => Some(answer),
            Ok(_) => fallback,
            Err(_) => {
                // Closing makes a later answer come back to the task, which keeps it.
                answered.close();
                if fallback.is_none() {
                    task.abort();
                }
                answered
                    .try_recv()
                    .ok()
                    .filter(|answer| !answer.is_empty())
                    .or(fallback)
            }
        }
    }

    /// `addresses` completed the outer TLS handshake for `host` and `port`.
    pub(super) fn reached(&self, host: &str, port: u16, addresses: &[SocketAddr]) {
        self.lock().insert(
            (host.to_owned(), port),
            Known {
                proven: Some(addresses.to_vec()),
                late: None,
            },
        );
    }

    /// Each of `addresses` answered and still failed (refused, or not this server):
    /// forget them, and only them.
    pub(super) fn failed(&self, host: &str, port: u16, addresses: &[SocketAddr]) {
        if let Some(known) = self.lock().get_mut(&(host.to_owned(), port)) {
            for kept in [&mut known.proven, &mut known.late] {
                if let Some(list) = kept {
                    list.retain(|address| !addresses.contains(address));
                    if list.is_empty() {
                        *kept = None;
                    }
                }
            }
        }
    }

    /// The map; a panic elsewhere leaves it usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, u16), Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    //! Which answer a dial gets, with lookups that succeed, fail and hang.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The time a first lookup gets in these tests.
    const LIMIT: Duration = Duration::from_secs(5);

    /// A lookup that gives `answer` at once.
    fn answers(
        answer: io::Result<Vec<SocketAddr>>,
    ) -> std::future::Ready<io::Result<std::vec::IntoIter<SocketAddr>>> {
        std::future::ready(answer.map(Vec::into_iter))
    }

    /// With no earlier answer a failed lookup has nothing to give.
    #[tokio::test]
    async fn a_first_failure_has_no_address() {
        let addresses = Addresses::default();
        let failed = answers(Err(io::ErrorKind::NotFound.into()));
        assert_eq!(
            addresses.resolve("w.example", 443, failed, LIMIT).await,
            None
        );
    }

    /// After an address was reached, a resolver that fails, answers nothing or hangs gives
    /// it; an answer alone is not remembered until it is reached.
    #[tokio::test(start_paused = true)]
    async fn the_reached_address_stands_in_for_a_resolver_that_cannot_say() {
        let addresses = Addresses::default();
        let first: SocketAddr = "192.0.2.7:443".parse().unwrap();
        let portal: SocketAddr = "192.0.2.99:443".parse().unwrap();
        let ask = |lookup| addresses.resolve("w.example", 443, lookup, LIMIT);
        let failed = || answers(Err(io::ErrorKind::NotFound.into()));
        assert_eq!(ask(answers(Ok(vec![first]))).await, Some(vec![first]));
        assert_eq!(ask(failed()).await, None, "an unreached answer is not kept");
        addresses.reached("w.example", 443, &[first]);
        assert_eq!(ask(failed()).await, Some(vec![first]));
        assert_eq!(ask(answers(Ok(Vec::new()))).await, Some(vec![first]));
        assert_eq!(ask(answers(Ok(vec![portal]))).await, Some(vec![portal]));
        // The portal's address never completed TLS.
        addresses.failed("w.example", 443, &[portal]);
        assert_eq!(ask(failed()).await, Some(vec![first]));
        // Another port is another question.
        let other = addresses.resolve("w.example", 8443, failed(), LIMIT).await;
        assert_eq!(other, None);
        // An address that answered and failed is forgotten.
        addresses.failed("w.example", 443, &[first]);
        assert_eq!(ask(failed()).await, None);
    }

    /// J1495-6: forgetting the address that failed keeps the others, which were only not
    /// reached.
    #[tokio::test]
    async fn only_the_address_that_failed_is_forgotten() {
        let addresses = Addresses::default();
        let unreached: SocketAddr = "192.0.2.7:443".parse().unwrap();
        let refusing: SocketAddr = "192.0.2.8:443".parse().unwrap();
        addresses.reached("w.example", 443, &[unreached, refusing]);
        addresses.failed("w.example", 443, &[refusing]);
        let failing = answers(Err(io::ErrorKind::NotFound.into()));
        let kept = addresses.resolve("w.example", 443, failing, LIMIT).await;
        assert_eq!(kept, Some(vec![unreached]));
    }

    /// J1481: a late answer that never completed TLS is tried once; then the proven
    /// address is dialed again while the resolver keeps failing.
    #[tokio::test(start_paused = true)]
    async fn an_unproven_late_answer_does_not_hide_the_proven_address() {
        let addresses = Addresses::default();
        let proven: SocketAddr = "192.0.2.7:443".parse().unwrap();
        let wrong: SocketAddr = "192.0.2.99:443".parse().unwrap();
        addresses.reached("w.example", 443, &[proven]);
        let slow = async move {
            // sleep: paused clock; a resolver that takes two seconds.
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(vec![wrong].into_iter())
        };
        addresses.resolve("w.example", 443, slow, LIMIT).await;
        // sleep: until the slow answer arrives.
        tokio::time::sleep(Duration::from_secs(3)).await;
        // The resolver fails from now on, and dials of the wrong address only time out,
        // so nothing reports them.
        let mut dialed = Vec::new();
        for _ in 0..3 {
            let failed = answers(Err(io::ErrorKind::NotFound.into()));
            dialed.push(addresses.resolve("w.example", 443, failed, LIMIT).await);
        }
        let proven = Some(vec![proven]);
        assert_eq!(dialed, [Some(vec![wrong]), proven.clone(), proven]);
    }

    /// A slow lookup does not hold up the dial, finishes in the background, and its answer
    /// is tried next.
    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_is_tried_by_the_next_dial() {
        let addresses = Addresses::default();
        let old: SocketAddr = "192.0.2.7:443".parse().unwrap();
        let moved: SocketAddr = "192.0.2.8:443".parse().unwrap();
        addresses.reached("w.example", 443, &[old]);
        let slow = async move {
            // sleep: paused clock; a resolver that takes two seconds.
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(vec![moved].into_iter())
        };
        let started = tokio::time::Instant::now();
        let answer = addresses.resolve("w.example", 443, slow, LIMIT).await;
        assert_eq!(answer, Some(vec![old]));
        assert_eq!(started.elapsed(), WITH_ANSWER);
        // sleep: until the slow answer arrives.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let failed = answers(Err(io::ErrorKind::NotFound.into()));
        let answer = addresses.resolve("w.example", 443, failed, LIMIT).await;
        assert_eq!(answer, Some(vec![moved]));
    }
}
