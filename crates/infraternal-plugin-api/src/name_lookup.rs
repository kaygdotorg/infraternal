//! Looks a host name up one address family at a time beside the system's combined
//! question, so a dial waits for the first family that answers and not for the slowest,
//! and dials the addresses without letting one that stays silent use up its time (#580).
//!
//! The system's combined lookup returns only when both the IPv4 and the IPv6 question
//! have an answer. A resolver that takes a second over one of them, even to say there is
//! no such address, then holds the dial up by that second: on a test Mac about one agent
//! restart in ten waited 1.05 s for the answer that the name has no IPv6 address. Here
//! each family is also asked on its own, and once one has an address this host has a
//! route to, the rest gets [`RESOLUTION_DELAY`] (RFC 8305, section 3).
//!
//! **Order.** When the combined question answers within the attempt, its addresses are
//! used in its order: the system's own preference, which an administrator may set.
//! Otherwise only what the families said is at hand, in the order it arrived.
//!
//! **Late answers.** A family's answer that comes after its attempt went on is kept for
//! [`KEPT_FOR`] and joins an attempt in which that family is late again, after the fresh
//! addresses. The answer of an older attempt never replaces that of a newer one.
//!
//! **Dials.** No order can say which address answers: one may stay silent, and the
//! family that came too late for the attempt may be the only one that works. A TCP dial
//! therefore goes through [`connect`], which starts the next address after
//! [`ATTEMPT_DELAY`] while the earlier ones go on, keeps the first that connects, and
//! asks both families again for further addresses.
//!
//! A question under way for less than [`JOIN_FOR`] is joined rather than asked again.
//! An older one may hang on a network that is gone, so the next caller asks anew. A
//! resolver that answers nothing holds at most [`THREADS_PER_QUESTION`] threads per
//! question.
//!
//! Linux resolves links through its native resolver, which keeps the host's split DNS policy.
//! On macOS, protected link names can bypass the tunnel through a known upstream scope.

use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpStream, sync::mpsc, task::JoinSet, time::Instant};

/// Names the tests make up, answered in place of the system resolver.
#[cfg(any(test, feature = "test-resolver"))]
pub mod test_names;

/// Direct upstream DNS lookup for protected server and relay names, bypassing split DNS (#580).
#[path = "name_lookup_bypass.rs"]
mod bypass;
pub use bypass::set_bypass_hosts;

/// How long the rest of a lookup may take after one family answered with addresses
/// (RFC 8305, section 3).
pub const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// How long a whole lookup may take. The system call runs on a blocking thread and cannot
/// be cancelled: after this the caller goes on and the thread finishes by itself.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`connect`] gives an address before it starts the next one beside it
/// (RFC 8305, section 5).
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How long [`connect`] waits for further addresses once every address it has failed.
const FURTHER_WAIT: Duration = Duration::from_secs(2);

/// How long a late answer is kept. Longer, and it would lead a dial on another network.
const KEPT_FOR: Duration = Duration::from_secs(5);

/// How many names may have a late answer kept; a host dials only a handful.
const KEPT_NAMES: usize = 64;

/// An address family to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    /// IPv4 addresses (the `A` question).
    V4,
    /// IPv6 addresses (the `AAAA` question).
    V6,
}

impl Family {
    /// Whether `address` belongs to this family.
    fn holds(self, address: &SocketAddr) -> bool {
        (self == Self::V4) == address.is_ipv4()
    }
}

/// What a question asks for: one family, or `None` for both at once.
type Which = Option<Family>;

/// What one question answered.
type Answer = io::Result<Vec<SocketAddr>>;

/// What is kept of one family of a name.
#[derive(Default)]
struct Kept {
    /// The newest attempt this was heard for; older ones no longer count.
    attempt: u64,
    /// A late answer and when it arrived.
    answer: Option<(Instant, Vec<SocketAddr>)>,
}

/// What is kept, by host name, port and family.
type KeptNames = BTreeMap<(String, u16, Family), Kept>;

/// The answers that arrived after their attempt had gone on, for the next ones.
#[derive(Clone, Default)]
struct LateAnswers {
    /// The answers.
    kept: Arc<Mutex<KeptNames>>,
    /// How many attempts have begun.
    attempts: Arc<AtomicU64>,
}

impl LateAnswers {
    /// A new attempt's number, higher than every earlier one's.
    fn begin(&self) -> u64 {
        self.attempts.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Replace what is kept of `family` for `name` with what `attempt` heard (no address
    /// forgets it), unless a newer attempt has been heard from.
    fn keep(&self, name: &(String, u16), family: Family, attempt: u64, addresses: &[SocketAddr]) {
        let key = (name.0.clone(), name.1, family);
        let mut kept = self.lock();
        if kept.len() >= 2 * KEPT_NAMES && !kept.contains_key(&key) {
            kept.clear();
        }
        let entry = kept.entry(key).or_default();
        if attempt >= entry.attempt {
            entry.attempt = attempt;
            entry.answer = (!addresses.is_empty()).then(|| (Instant::now(), addresses.to_vec()));
        }
    }

    /// What is kept of `family` for `name` and still young enough to try.
    fn of(&self, name: &(String, u16), family: Family) -> Vec<SocketAddr> {
        self.lock()
            .get(&(name.0.clone(), name.1, family))
            .and_then(|kept| kept.answer.as_ref())
            .filter(|(arrived, _)| arrived.elapsed() < KEPT_FOR)
            .map_or_else(Vec::new, |(_, addresses)| addresses.clone())
    }

    /// The map; a panic elsewhere leaves it usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, KeptNames> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The late answers of this process.
static LATE: LazyLock<LateAnswers> = LazyLock::new(LateAnswers::default);

/// The addresses of `host` with `port`, in the order to dial them. A host that is an
/// address literal is returned as it is.
/// # Errors
/// The name has no address, or [`LOOKUP_TIMEOUT`] passed. Must run inside a Tokio
/// runtime.
pub async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    lookup_name(host, port, bypass::is_bypassed(host), false).await
}

/// Resolves a configured relay or server endpoint using the host's protected lookup path.
/// # Errors
/// The name has no address, has no safe upstream scope, or exceeds its lookup budget.
pub async fn lookup_protected(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    lookup_name(host, port, true, false).await
}

/// Resolve through the protected path without joining an older in-flight native answer.
/// When the bounded native workers are all busy, the caller can retry its dial.
/// # Errors
/// Reports an unavailable address, unsafe scope, exhausted budget, or lookup timeout.
pub async fn lookup_protected_fresh(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    lookup_name(host, port, true, true).await
}

/// Uses the same address-family race for the native and protected lookup paths.
async fn lookup_name(host: &str, port: u16, protected: bool, fresh: bool) -> Answer {
    if let Some(literal) = literal(host, port) {
        return Ok(vec![literal]);
    }
    let name = host.to_owned();
    let ask = move |which| blocking(name.clone(), port, which, protected, fresh);
    let timeout = if protected && cfg!(any(target_os = "linux", target_os = "macos")) {
        Duration::from_millis(1500)
    } else {
        LOOKUP_TIMEOUT
    };
    let protected_answers;
    let late = if protected {
        // Keep protected answers for this race only. A redial may use a new DNS scope.
        protected_answers = LateAnswers::default();
        &protected_answers
    } else {
        &LATE
    };
    tokio::time::timeout(
        timeout,
        lookup_with((host.to_owned(), port), late, ask, routable),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// Why [`connect`] has no connection.
#[derive(Debug)]
pub struct ConnectError {
    /// The first failure.
    pub error: io::Error,
    /// The addresses that refused the connection. The others only did not answer, or
    /// could not be reached.
    pub refused: Vec<SocketAddr>,
}

/// Connect over TCP to `host` and `port`: to `first`, the addresses a [`lookup`] gave or
/// a memory kept, in their order, each [`ATTEMPT_DELAY`] after the one before or at once
/// when that one failed. When all of them have been started and none has connected, the
/// name is asked again for each family and what the answers add is tried the same way.
/// Returns the first connection with its address. The caller bounds the whole dial.
/// # Errors
/// No address connected and no further one came within 2 s of the last failure. Must run
/// inside a Tokio runtime.
pub async fn connect(
    host: &str,
    port: u16,
    first: &[SocketAddr],
) -> Result<(TcpStream, SocketAddr), ConnectError> {
    // A literal has no further address.
    let name = literal(host, port).is_none().then(|| host.to_owned());
    connect_or_ask(first, move || {
        let (answered, answers) = mpsc::channel(2);
        for (family, name) in [Family::V6, Family::V4]
            .into_iter()
            .filter_map(|family| Some((family, name.clone()?)))
        {
            let answered = answered.clone();
            tokio::spawn(async move {
                // Unheard once the dial has ended, which is fine.
                let _ = answered
                    .send(
                        blocking(
                            name.clone(),
                            port,
                            Some(family),
                            bypass::is_bypassed(&name),
                            false,
                        )
                        .await,
                    )
                    .await;
            });
        }
        answers
    })
    .await
}

/// [`connect`] with the further questions handed in.
async fn connect_or_ask(
    first: &[SocketAddr],
    ask: impl FnOnce() -> mpsc::Receiver<Answer>,
) -> Result<(TcpStream, SocketAddr), ConnectError> {
    let mut known = first.to_vec();
    let mut waiting: VecDeque<SocketAddr> = first.iter().copied().collect();
    let mut attempts = JoinSet::new();
    let mut ask = Some(ask);
    let mut further: Option<mpsc::Receiver<Answer>> = None;
    let mut failure = None;
    let mut refused = Vec::new();
    // When the next address may start beside those still trying.
    let mut next = Instant::now();
    loop {
        let due = attempts.is_empty() || Instant::now() >= next;
        if due && let Some(address) = waiting.pop_front() {
            attempts.spawn(async move { (address, TcpStream::connect(address).await) });
            next = Instant::now() + ATTEMPT_DELAY;
        } else if due && let Some(ask) = ask.take() {
            further = Some(ask());
        }
        let idle = attempts.is_empty() && waiting.is_empty();
        if idle && ask.is_none() && further.is_none() {
            break;
        }
        tokio::select! {
            Some(done) = attempts.join_next(), if !attempts.is_empty() => match done {
                Ok((address, Ok(stream))) => return Ok((stream, address)),
                Ok((address, Err(error))) => {
                    if error.kind() == io::ErrorKind::ConnectionRefused {
                        refused.push(address);
                    }
                    failure.get_or_insert(error);
                    next = Instant::now();
                }
                Err(_) => {}
            },
            Some(answer) = async { Some(further.as_mut()?.recv().await) } => match answer {
                Some(addresses) => {
                    for address in addresses.unwrap_or_default() {
                        if !known.contains(&address) {
                            known.push(address);
                            waiting.push_back(address);
                        }
                    }
                }
                None => further = None,
            },
            // sleep: until the next address, or the further question, is due.
            () = tokio::time::sleep_until(next), if !waiting.is_empty() || ask.is_some() => {}
            // sleep: the last wait for a further address, with nothing else to try.
            () = tokio::time::sleep(FURTHER_WAIT), if idle && ask.is_none() => break,
        }
    }
    Err(ConnectError {
        error: failure.unwrap_or_else(|| io::ErrorKind::NotFound.into()),
        refused,
    })
}

/// `host` as an address, if it is one.
fn literal(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<IpAddr>()
        .ok()
        .map(|address| SocketAddr::new(address, port))
}

/// Ask the system resolver one question, on Tokio's blocking threads. A recent one
/// under way is joined, not asked again.
async fn blocking(host: String, port: u16, which: Which, protected: bool, fresh: bool) -> Answer {
    if protected && cfg!(target_os = "macos") {
        if which.is_none() {
            return Ok(Vec::new());
        }
        let exchange = crate::upstream_dns::Exchange::admit().ok_or(io::ErrorKind::WouldBlock)?;
        return tokio::task::spawn_blocking(move || {
            // The fixture waits like a resolver, so it belongs on the blocking worker.
            #[cfg(any(test, feature = "test-resolver"))]
            if let Some(answer) = test_names::answer(&host, port, which) {
                return answer;
            }
            bypass::resolve_direct(&host, port, which, exchange)
        })
        .await
        .map_err(io::Error::other)?;
    }
    let key = (host.clone(), port, which);
    ASKING
        .join(key, fresh, move || system(&host, port, which))
        .await
}

/// What a joined question gets: the answer, or the failure's kind and message.
type Shared = Result<Vec<SocketAddr>, (io::ErrorKind, String)>;

/// How long a question under way is still joined. A call that has run longer may wait
/// for a resolver of a network that is gone, and would hold up every dial after a change.
const JOIN_FOR: Duration = Duration::from_secs(1);

/// The most threads one question holds, stuck ones included.
const THREADS_PER_QUESTION: usize = 2;

/// A question's name, port and what it asks for.
type Question = (String, u16, Which);

/// One thread asking a question.
struct UnderWay {
    /// When it was asked.
    began: Instant,
    /// Its answer, once there is one.
    answer: tokio::sync::watch::Receiver<Option<Shared>>,
}

/// The threads asking each question, the newest last.
type Questions = BTreeMap<Question, Vec<UnderWay>>;

/// Few blocking threads per question. The system call cannot be cancelled, so with a
/// resolver that answers nothing, callers that gave up and ask again would otherwise
/// pile up threads until the pool is full.
#[derive(Clone)]
struct SingleFlight {
    /// The threads under way.
    questions: Arc<Mutex<Questions>>,
    /// How long one is joined; [`JOIN_FOR`] outside tests.
    join_for: Duration,
}

impl Default for SingleFlight {
    fn default() -> Self {
        Self {
            questions: Arc::default(),
            join_for: JOIN_FOR,
        }
    }
}

/// The questions of this process.
static ASKING: LazyLock<SingleFlight> = LazyLock::new(SingleFlight::default);

/// Takes a thread's question out of the map when the thread ends, however it ends.
struct Asked {
    /// The map the question is in.
    flight: SingleFlight,
    /// Which question the thread asks.
    key: Question,
    /// The thread's answer channel, which tells its entry from the others.
    answer: tokio::sync::watch::Receiver<Option<Shared>>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        let mut questions = self.flight.lock();
        if let Some(under_way) = questions.get_mut(&self.key) {
            under_way.retain(|thread| !thread.answer.same_channel(&self.answer));
            if under_way.is_empty() {
                questions.remove(&self.key);
            }
        }
    }
}

impl SingleFlight {
    /// The answer of the question `key`: of the newest thread asking it, if that one is
    /// recent or no further thread is allowed, or else of `work`, run on a new blocking
    /// thread.
    async fn join(
        &self,
        key: Question,
        fresh: bool,
        work: impl FnOnce() -> Answer + Send + 'static,
    ) -> Answer {
        let mut answer = {
            let mut questions = self.lock();
            let under_way = questions.entry(key.clone()).or_default();
            let full = under_way.len() >= THREADS_PER_QUESTION;
            if fresh && full {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let joined = under_way
                .last()
                .filter(|_| !fresh)
                .filter(|newest| full || newest.began.elapsed() < self.join_for)
                .map(|newest| newest.answer.clone());
            if let Some(joined) = joined {
                joined
            } else {
                let (done, answer) = tokio::sync::watch::channel(None);
                under_way.push(UnderWay {
                    began: Instant::now(),
                    answer: answer.clone(),
                });
                let asked = Asked {
                    flight: self.clone(),
                    key,
                    answer: answer.clone(),
                };
                // The lock is free before the thread can end.
                drop(questions);
                tokio::task::spawn_blocking(move || {
                    let result = work().map_err(|error| (error.kind(), error.to_string()));
                    drop(asked);
                    done.send_replace(Some(result));
                });
                answer
            }
        };
        let shared = answer
            .wait_for(Option::is_some)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?
            .clone();
        match shared {
            Some(Ok(addresses)) => Ok(addresses),
            Some(Err((kind, message))) => Err(io::Error::new(kind, message)),
            None => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    /// The map; a panic elsewhere leaves it usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, Questions> {
        self.questions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One `getaddrinfo` call for the stream addresses `which` asks for, in the system's
/// order.
fn system(host: &str, port: u16, which: Which) -> Answer {
    #[cfg(any(test, feature = "test-resolver"))]
    if let Some(answer) = test_names::answer(host, port, which) {
        return answer;
    }
    let hints = dns_lookup::AddrInfoHints {
        address: match which {
            Some(Family::V4) => dns_lookup::AddrFamily::Inet.into(),
            Some(Family::V6) => dns_lookup::AddrFamily::Inet6.into(),
            None => 0,
        },
        socktype: dns_lookup::SockType::Stream.into(),
        ..dns_lookup::AddrInfoHints::default()
    };
    let mut found = Vec::new();
    let answers =
        dns_lookup::getaddrinfo(Some(host), None, Some(hints)).map_err(io::Error::from)?;
    for answer in answers {
        let mut address = answer?.sockaddr;
        address.set_port(port);
        if which.is_none_or(|family| family.holds(&address)) && !found.contains(&address) {
            found.push(address);
        }
    }
    Ok(found)
}

/// Whether this host has a route and a source address for `address`. Connecting a
/// datagram socket asks the kernel for both and sends nothing.
fn routable(address: &SocketAddr) -> bool {
    let any: IpAddr = match address {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    UdpSocket::bind((any, 0))
        .and_then(|socket| socket.connect(address))
        .is_ok()
}

/// [`lookup`] with the questions, the memory and the route check handed in.
///
/// Each question runs as its own task, so a family's that outlives the attempt still
/// finishes and leaves its answer in `late`.
async fn lookup_with<A, F>(
    name: (String, u16),
    late: &LateAnswers,
    ask: A,
    routable: impl Fn(&SocketAddr) -> bool,
) -> Answer
where
    A: Fn(Which) -> F,
    F: Future<Output = Answer> + Send + 'static,
{
    let attempt = late.begin();
    let (answered, mut answers) = mpsc::channel::<(Which, Answer)>(3);
    for which in [Some(Family::V6), Some(Family::V4), None] {
        let question = ask(which);
        let (answered, late, name) = (answered.clone(), late.clone(), name.clone());
        tokio::spawn(async move {
            let answer = question.await;
            // The attempt went on without this family: keep its answer for the next one.
            if let Err(unsent) = answered.send((which, answer)).await
                && let (Some(family), answer) = unsent.0
            {
                late.keep(&name, family, attempt, &answer.unwrap_or_default());
            }
        });
    }
    drop(answered);
    let mut arrived = Vec::with_capacity(3);
    // Wait for the whole answer, or for a family this host can reach and then a little.
    let mut deadline = None;
    loop {
        let next = match deadline {
            None => answers.recv().await,
            Some(deadline) => tokio::time::timeout_at(deadline, answers.recv())
                .await
                .unwrap_or(None),
        };
        let Some((which, answer)) = next else {
            break;
        };
        // An address this host has no route to is no reason to stop waiting: on a host
        // with IPv4 only, an IPv6 answer may come first, and the other way round behind
        // an IPv6-only network.
        let usable = matches!(&answer, Ok(found) if found.iter().any(&routable));
        let whole = which.is_none() && matches!(&answer, Ok(found) if !found.is_empty());
        arrived.push((which, answer));
        if whole {
            break;
        }
        if usable && deadline.is_none() {
            deadline = Some(Instant::now() + RESOLUTION_DELAY);
        }
    }
    // Anything already in the channel is in time; after this a send fails.
    answers.close();
    while let Ok(answer) = answers.try_recv() {
        arrived.push(answer);
    }
    let mut whole = None;
    let mut families = Vec::new();
    let mut found = Vec::new();
    let mut failure = None;
    for (which, answer) in arrived {
        match (which, answer) {
            (None, Ok(addresses)) if !addresses.is_empty() => whole = Some(addresses),
            (None, Ok(_)) => {}
            (Some(family), answer) => {
                // This family answered in time: what was kept of it is stale.
                late.keep(&name, family, attempt, &[]);
                families.push(family);
                match answer {
                    Ok(addresses) => found.extend(addresses),
                    Err(error) => failure = Some(error),
                }
            }
            (None, Err(error)) => failure = Some(error),
        }
    }
    if let Some(whole) = whole {
        for family in [Family::V6, Family::V4] {
            late.keep(&name, family, attempt, &[]);
        }
        return Ok(whole);
    }
    // After the fresh addresses, those of a family that is late again.
    for family in [Family::V6, Family::V4] {
        if !families.contains(&family) {
            found.extend(late.of(&name, family));
        }
    }
    if found.is_empty() {
        return Err(failure.unwrap_or_else(|| io::ErrorKind::NotFound.into()));
    }
    Ok(found)
}

/// Which addresses an attempt gets, and when, and how a dial goes through them.
#[cfg(test)]
#[path = "name_lookup_tests.rs"]
mod tests;
