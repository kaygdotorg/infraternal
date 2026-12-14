//! Which addresses an attempt gets, and when, with answers on a paused clock.
#![allow(clippy::unwrap_used)]
use super::*;
use tokio::time::Instant;

/// The IPv4 address the tests answer with.
const V4: &str = "192.0.2.4:443";
/// The IPv6 address the tests answer with.
const V6: &str = "[2001:db8::6]:443";

/// An answer after `millis`: `address`, or no such name.
#[derive(Clone, Copy)]
struct After(u64, Option<&'static str>);

/// Look up with each family answering as told, on a host with IPv4 and, as `ipv6_route`
/// says, IPv6; return the answer and how long it took.
async fn attempt(late: &LateAnswers, v4: After, v6: After, ipv6_route: bool) -> (Answer, u128) {
    attempt_on(late, v4, v6, [true, ipv6_route]).await
}

/// [`attempt`] on a host that has routes for IPv4 and IPv6 as `routes` says.
async fn attempt_on(late: &LateAnswers, v4: After, v6: After, routes: [bool; 2]) -> (Answer, u128) {
    attempt_ordered(late, v4, v6, routes, Family::V6).await
}

/// [`attempt_on`] with a system that puts `first` first in its combined answer, which
/// comes when both families have.
async fn attempt_ordered(
    late: &LateAnswers,
    v4: After,
    v6: After,
    routes: [bool; 2],
    first: Family,
) -> (Answer, u128) {
    let ask = move |which: Which| {
        let (millis, found) = match which {
            Some(Family::V4) => (v4.0, [v4.1, None]),
            Some(Family::V6) => (v6.0, [v6.1, None]),
            None if first == Family::V4 => (v4.0.max(v6.0), [v4.1, v6.1]),
            None => (v4.0.max(v6.0), [v6.1, v4.1]),
        };
        async move {
            // sleep: paused clock; the resolver's time for this question.
            tokio::time::sleep(Duration::from_millis(millis)).await;
            let found: Vec<SocketAddr> = found
                .into_iter()
                .flatten()
                .map(|address| address.parse().unwrap())
                .collect();
            if found.is_empty() {
                Err(io::ErrorKind::NotFound.into())
            } else {
                Ok(found)
            }
        }
    };
    let started = Instant::now();
    let routable = move |address: &SocketAddr| routes[usize::from(address.is_ipv6())];
    let answer = lookup_with(("w.example".to_owned(), 443), late, ask, routable).await;
    (answer, started.elapsed().as_millis())
}

/// The addresses, parsed.
fn addresses(of: &[&str]) -> Vec<SocketAddr> {
    of.iter().map(|address| address.parse().unwrap()).collect()
}

/// A silent IPv6 question holds the dial up by the resolution delay only.
#[tokio::test(start_paused = true)]
async fn a_silent_second_family_costs_fifty_milliseconds() {
    let late = LateAnswers::default();
    for silent in [After(2_000, None), After(2_000, Some(V6))] {
        let (answer, millis) = attempt(&late, After(30, Some(V4)), silent, true).await;
        assert_eq!(answer.unwrap(), addresses(&[V4]));
        assert!((80..=81).contains(&millis), "{millis}");
    }
}

/// IPv6 answering first starts the same clock for IPv4, and comes first in the dial.
#[tokio::test(start_paused = true)]
async fn the_first_family_may_be_ipv6() {
    let late = LateAnswers::default();
    let (answer, millis) = attempt(&late, After(2_000, Some(V4)), After(30, Some(V6)), true).await;
    assert_eq!(answer.unwrap(), addresses(&[V6]));
    assert!((80..=81).contains(&millis), "{millis}");
}

/// J1495-1: when the combined answer is in time its order is the system's preference,
/// which stays, whatever family comes first in it.
#[tokio::test(start_paused = true)]
async fn the_systems_order_is_kept() {
    let late = LateAnswers::default();
    let (v4, v6) = (After(30, Some(V4)), After(60, Some(V6)));
    for (first, order) in [(Family::V4, [V4, V6]), (Family::V6, [V6, V4])] {
        let (answer, millis) = attempt_ordered(&late, v4, v6, [true, true], first).await;
        assert_eq!(answer.unwrap(), addresses(&order));
        assert!((60..=61).contains(&millis), "{millis}");
    }
}

/// A family without addresses does not end the wait: the other one is the answer.
#[tokio::test(start_paused = true)]
async fn a_quick_no_waits_for_the_other_family() {
    let late = LateAnswers::default();
    let (answer, millis) = attempt(&late, After(400, Some(V4)), After(5, None), true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
    assert!((400..=401).contains(&millis), "{millis}");
}

/// J1481: an answer without a route does not end the wait. A host with IPv4 only still
/// gets its IPv4 address, and one behind an IPv6-only network its IPv6 address, however
/// early the other family answers.
#[tokio::test(start_paused = true)]
async fn the_attempt_waits_for_an_address_it_can_reach() {
    let late = LateAnswers::default();
    let (first, second) = (After(30, Some(V6)), After(900, Some(V4)));
    let (answer, millis) = attempt_on(&late, second, first, [true, false]).await;
    assert_eq!(answer.unwrap(), addresses(&[V6, V4]));
    assert!((900..=901).contains(&millis), "{millis}");
    let (first, second) = (After(30, Some(V4)), After(900, Some(V6)));
    let (answer, _) = attempt_on(&LateAnswers::default(), first, second, [false, true]).await;
    assert_eq!(answer.unwrap(), addresses(&[V6, V4]));
    // With no route at all the answers still come back, once both are in.
    let none = [false, false];
    let (answer, millis) = attempt_on(&LateAnswers::default(), first, second, none).await;
    assert_eq!(answer.unwrap().len(), 2);
    assert!((900..=901).contains(&millis), "{millis}");
}

/// With neither family the attempt fails once both have said so.
#[tokio::test(start_paused = true)]
async fn both_failing_fails() {
    let late = LateAnswers::default();
    let (answer, millis) = attempt(&late, After(20, None), After(700, None), true).await;
    assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::NotFound);
    assert!((700..=701).contains(&millis), "{millis}");
}

/// A late answer joins the next attempt while that family is late again, after the
/// fresh addresses, and a fresh answer replaces it.
#[tokio::test(start_paused = true)]
async fn a_late_answer_joins_the_next_attempt() {
    let late = LateAnswers::default();
    let (v4, slow) = (After(30, Some(V4)), After(900, Some(V6)));
    let (answer, _) = attempt(&late, v4, slow, true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
    // sleep: until the late answer arrives.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (answer, millis) = attempt(&late, v4, slow, true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4, V6]));
    assert!((80..=81).contains(&millis), "{millis}");
    // The family now says in time that there is no such address.
    let (answer, _) = attempt(&late, v4, After(10, None), true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
    let (answer, _) = attempt(&late, v4, After(900, None), true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
}

/// J1495-2: a late answer is of the network it came from; some seconds later it is no
/// longer tried.
#[tokio::test(start_paused = true)]
async fn a_kept_answer_expires() {
    let late = LateAnswers::default();
    let v4 = After(30, Some(V4));
    attempt(&late, v4, After(900, Some(V6)), true)
        .await
        .0
        .unwrap();
    // sleep: the answer arrives, and then stays younger than its limit.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let hung = After(600_000, None);
    let (answer, _) = attempt(&late, v4, hung, true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4, V6]));
    // sleep: past the limit.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (answer, _) = attempt(&late, v4, hung, true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
}

/// J1495-2: a question of an earlier attempt that ends late does not bring its address
/// back after a newer attempt heard that there is none.
#[tokio::test(start_paused = true)]
async fn an_older_attempts_answer_does_not_replace_a_newer_one() {
    let late = LateAnswers::default();
    let v4 = After(30, Some(V4));
    attempt(&late, v4, After(3_000, Some(V6)), true)
        .await
        .0
        .unwrap();
    attempt(&late, v4, After(10, None), true).await.0.unwrap();
    // sleep: the first attempt's question ends now.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (answer, _) = attempt(&late, v4, After(900, None), true).await;
    assert_eq!(answer.unwrap(), addresses(&[V4]));
}

/// J1481: while a question is under way, further callers wait for its answer on the one
/// thread, and a caller that gives up does not free the way for another thread.
#[tokio::test]
async fn a_question_under_way_is_not_asked_again() {
    // However slow the host runs this test, the question stays young enough to join.
    let flight = SingleFlight {
        join_for: Duration::from_secs(600),
        ..SingleFlight::default()
    };
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Arc::new(Mutex::new(held));
    let ask = || {
        let (calls, held) = (calls.clone(), held.clone());
        let key = ("w.example".to_owned(), 443, Some(Family::V4));
        flight.join(key, false, move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // A resolver that answers only when the test lets it.
            held.lock().unwrap().recv().unwrap();
            Ok(vec![V4.parse().unwrap()])
        })
    };
    for _ in 0..8 {
        assert!(
            tokio::time::timeout(Duration::from_millis(5), ask())
                .await
                .is_err()
        );
    }
    // Join before the release: a caller that comes after the answer asks anew.
    let joined = ask();
    tokio::pin!(joined);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut joined)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert_eq!(joined.await.unwrap(), addresses(&[V4]));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Answered: the next caller asks anew.
    release.send(()).unwrap();
    assert_eq!(ask().await.unwrap(), addresses(&[V4]));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// J1487: a question that has run longer than the join time is asked again, since it may
/// hang on a network that is gone. With two threads under way the next caller joins the
/// newer one, so no question holds more.
#[tokio::test]
async fn an_old_question_is_asked_again_on_at_most_two_threads() {
    let flight = SingleFlight {
        join_for: Duration::from_millis(50),
        ..SingleFlight::default()
    };
    let key = ("w.example".to_owned(), 443, Some(Family::V4));
    // Each caller brings a thread that answers once its gate opens; only a caller that
    // gets a thread of its own uses it.
    let ask = |gate: std::sync::mpsc::Receiver<()>| {
        flight.join(key.clone(), false, move || {
            gate.recv().unwrap();
            Ok(vec![V4.parse().unwrap()])
        })
    };
    let threads = || flight.lock().get(&key).map_or(0, Vec::len);
    let give_up = Duration::from_millis(10);
    let (open_first, first) = std::sync::mpsc::channel();
    assert!(tokio::time::timeout(give_up, ask(first)).await.is_err());
    assert_eq!(threads(), 1);
    // sleep: until the first question is older than the join time.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (open_second, second) = std::sync::mpsc::channel();
    assert!(tokio::time::timeout(give_up, ask(second)).await.is_err());
    assert_eq!(threads(), 2);
    // sleep: the second is old too now, and a third thread is not allowed.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (_unused, third) = std::sync::mpsc::channel();
    let joined = ask(third);
    tokio::pin!(joined);
    assert!(tokio::time::timeout(give_up, &mut joined).await.is_err());
    assert_eq!(threads(), 2);
    open_second.send(()).unwrap();
    // The caller gets the newer thread's answer while the first one still hangs.
    assert_eq!(joined.await.unwrap(), addresses(&[V4]));
    assert_eq!(threads(), 1);
    // Let the first thread end.
    open_first.send(()).unwrap();
}

/// Poll `work` once; it must still be waiting.
async fn begin<T>(work: &mut (impl Future<Output = T> + Unpin)) {
    tokio::select! {
        biased;
        _ = work => panic!("still waiting"),
        () = std::future::ready(()) => {}
    }
}

/// A fresh dial starts a different question and refuses to join at the thread cap.
#[tokio::test]
async fn a_fresh_question_cannot_reuse_a_blocked_answer() {
    let flight = SingleFlight::default();
    let key = ("fresh.example".to_owned(), 443, Some(Family::V4));
    let ask = |fresh| {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let work = Box::pin(flight.join(key.clone(), fresh, move || {
            let _ = held.recv();
            Ok(if fresh { Vec::new() } else { addresses(&[V4]) })
        }));
        (work, release)
    };
    let (mut first, _release_first) = ask(false);
    begin(&mut first).await;
    let (mut second, release_second) = ask(true);
    begin(&mut second).await;
    assert_eq!(
        flight
            .join(key.clone(), true, || panic!("third native worker"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock,
    );
    release_second.send(()).unwrap();
    assert_eq!(second.await.unwrap(), Vec::<SocketAddr>::new());
}

/// J1495-7: the process's questions are joined for one second and asked again after it.
#[tokio::test]
async fn a_question_is_joined_for_one_second_by_default() {
    let flight = SingleFlight::default();
    tokio::time::pause();
    let key = ("w.example".to_owned(), 443, None);
    let ask = || {
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let asked = Box::pin(flight.join(key.clone(), false, move || {
            let _ = gate.recv();
            Ok(Vec::new())
        }));
        (asked, open)
    };
    let threads = || flight.lock().get(&key).map_or(0, Vec::len);
    let (mut first, _first_gate) = ask();
    begin(&mut first).await;
    tokio::time::advance(Duration::from_millis(900)).await;
    let (mut second, _second_gate) = ask();
    begin(&mut second).await;
    assert_eq!(threads(), 1);
    tokio::time::advance(Duration::from_millis(200)).await;
    let (mut third, _third_gate) = ask();
    begin(&mut third).await;
    assert_eq!(threads(), 2);
}

/// J1495-7: lookups of this process share their questions: two at once ask the resolver
/// three times, for each family and for both.
#[tokio::test]
async fn lookups_share_the_questions_under_way() {
    let host = "shared.names.test";
    let slow = Duration::from_millis(200);
    test_names::answer_for(host, &[Ipv4Addr::LOCALHOST.into()], slow, slow);
    let (one, two) = tokio::join!(lookup(host, 7), lookup(host, 7));
    assert_eq!(one.unwrap(), two.unwrap());
    assert_eq!(test_names::asked(host), 3);
}

/// J1495-1: a lookup gives the system's order, and does not wait for a family that is
/// late.
#[tokio::test]
async fn a_lookup_keeps_the_order_and_leaves_a_late_family() {
    let both: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    let host = "order.names.test";
    test_names::answer_for(host, &both, Duration::ZERO, Duration::ZERO);
    let found = lookup(host, 7).await.unwrap();
    assert_eq!(found, addresses(&["127.0.0.1:7", "[::1]:7"]));
    let host = "late6.names.test";
    test_names::answer_for(host, &both, Duration::ZERO, Duration::from_secs(1));
    let started = Instant::now();
    assert_eq!(lookup(host, 7).await.unwrap(), addresses(&["127.0.0.1:7"]));
    assert!(started.elapsed() < Duration::from_millis(800));
}

/// What keeps a refusing address refusing: hold it until the dial is over.
type Refusal = Box<dyn std::any::Any + Send>;

/// An address on the loopback interface that refuses connections, and what keeps it
/// refusing.
///
/// What is held keeps the port in use. A port that was bound for a moment and then let go
/// could be taken by any listener on the host before the dial (#1038).
///
/// On Linux it is a socket that is bound but never listens. Linux answers a connection to
/// it with a reset. No other socket can listen on the port while it is held, not even one
/// asking to reuse the address, because this one doesn't ask.
///
/// macOS drops a connection to such a socket without answering, and a listener's queue
/// there is too long to fill. So on macOS the address is the local port of a connected
/// client. Nothing listens on that port, so macOS resets a connection to it. While the
/// client holds the port, a listener asking for any free port on the loopback address
/// won't be given it. A listener with address reuse could still take it, if it asks for
/// this exact port or listens on every address.
async fn refusing() -> (SocketAddr, Refusal) {
    if cfg!(target_os = "macos") {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        return (client.local_addr().unwrap(), Box::new((client, server)));
    }
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    (socket.local_addr().unwrap(), Box::new(socket))
}

/// What keeps a silent address silent, held while it is dialed.
type Held = Option<(tokio::net::TcpListener, Vec<TcpStream>)>;

/// An address on the loopback interface that stays silent.
async fn silent() -> (SocketAddr, Held) {
    // macOS gives the loopback interface one IPv4 address: another one of its block gets
    // no answer. There a listener with a full queue resets instead.
    if cfg!(target_os = "macos") {
        let address: SocketAddr = "127.0.0.2:9".parse().unwrap();
        let wait = Duration::from_millis(200);
        let answered = tokio::time::timeout(wait, TcpStream::connect(address)).await;
        assert!(answered.is_err(), "{address} answered: {answered:?}");
        return (address, None);
    }
    // Elsewhere a listener that takes no connection, its queue full.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let address = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        let wait = Duration::from_millis(200);
        match tokio::time::timeout(wait, TcpStream::connect(address)).await {
            Ok(connected) => queued.push(connected.unwrap()),
            Err(_) => return (address, Some((listener, queued))),
        }
    }
    panic!("the listener's queue never filled");
}

/// Further questions that answer `found` at once.
fn further(found: Vec<SocketAddr>) -> impl FnOnce() -> mpsc::Receiver<Answer> {
    move || {
        let (answered, answers) = mpsc::channel(1);
        answered.try_send(Ok(found)).unwrap();
        answers
    }
}

/// J1495-1: an address that stays silent delays the dial by the attempt delay only:
/// the next one starts beside it, or is asked for, and the first to connect wins.
#[tokio::test]
async fn a_silent_address_does_not_use_up_the_dial() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = server.local_addr().unwrap();
    let (quiet, _held) = silent().await;
    for (first, rest) in [(vec![quiet, open], vec![]), (vec![quiet], vec![open])] {
        let started = Instant::now();
        let dial = connect_or_ask(&first, further(rest));
        let (_stream, used) = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("the silent address is not waited out")
            .unwrap();
        assert_eq!(used, open);
        assert!(started.elapsed() >= ATTEMPT_DELAY);
    }
}

/// The family that came too late for the attempt can be the only one that works: when no
/// first address accepts, the dial asks for the rest and connects there.
#[tokio::test]
async fn a_dial_that_no_first_address_accepts_tries_the_further_ones() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = server.local_addr().unwrap();
    let (closed, _refusal) = refusing().await;
    let (stream, used) = connect_or_ask(&[closed], further(vec![closed, open]))
        .await
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), open);
    assert_eq!(used, open);
}

/// J1495-5: what one family adds is tried at once, while the other's question hangs.
#[tokio::test]
async fn a_hung_family_does_not_hide_the_other() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = server.local_addr().unwrap();
    let (held, answers) = mpsc::channel(2);
    held.try_send(Ok(vec![open])).unwrap();
    let (refused, _refusal) = refusing().await;
    let closed = [refused];
    let dial = connect_or_ask(&closed, || answers);
    let (_stream, used) = tokio::time::timeout(Duration::from_secs(1), dial)
        .await
        .expect("the hung question is not waited for")
        .unwrap();
    assert_eq!(used, open);
    drop(held);
}

/// J1495-6: a failed dial names the addresses that refused it.
#[tokio::test]
async fn a_failed_dial_names_the_refusals() {
    let ((one, _one_refusal), (other, _other_refusal)) = (refusing().await, refusing().await);
    let failed = connect_or_ask(&[one], further(vec![other]))
        .await
        .unwrap_err();
    assert_eq!(failed.error.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(failed.refused, [one, other]);
}

/// A first address that accepts ends the dial without another question; with nothing
/// further, or no answer in time, the first failure is the dial's.
#[tokio::test]
async fn a_dial_asks_further_only_after_a_failure_and_keeps_that_failure() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = server.local_addr().unwrap();
    let unasked = || -> mpsc::Receiver<Answer> { panic!("a connected dial asks nothing") };
    let (_stream, used) = connect_or_ask(&[open], unasked).await.unwrap();
    assert_eq!(used, open);
    let (closed, _refusal) = refusing().await;
    let same = connect_or_ask(&[closed], further(vec![closed])).await;
    assert_eq!(
        same.unwrap_err().error.kind(),
        io::ErrorKind::ConnectionRefused
    );
    let (_held, answers) = mpsc::channel(1);
    let started = Instant::now();
    let unanswered = connect_or_ask(&[closed], || answers).await;
    assert_eq!(
        unanswered.unwrap_err().error.kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert!(started.elapsed() >= FURTHER_WAIT);
}

/// The whole path: the attempt has only the family that answered in time, and the dial
/// asks again and connects over the late one.
#[tokio::test]
async fn a_dial_reaches_the_family_the_lookup_left_behind() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let host = "late4.names.test";
    let both: [IpAddr; 2] = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
    test_names::answer_for(host, &both, Duration::from_millis(400), Duration::ZERO);
    let first = lookup(host, port).await.unwrap();
    assert!(first.iter().all(SocketAddr::is_ipv6), "{first:?}");
    let (_stream, used) = connect(host, port, &first).await.unwrap();
    assert_eq!(used, server.local_addr().unwrap());
}

/// The system resolver answers each question; the port is the caller's.
#[tokio::test]
async fn the_system_resolver_answers_a_family_and_both() {
    for which in [Some(Family::V4), None] {
        let found = system("localhost", 7, which).unwrap();
        assert!(found.contains(&"127.0.0.1:7".parse().unwrap()), "{found:?}");
        assert!(which.is_none() || found.iter().all(SocketAddr::is_ipv4));
    }
    let both = lookup("localhost", 7).await.unwrap();
    assert!(both.contains(&"127.0.0.1:7".parse().unwrap()), "{both:?}");
    assert!(both.iter().all(|address| address.port() == 7));
    // Literals are not looked up.
    assert_eq!(lookup("::1", 9).await.unwrap(), addresses(&["[::1]:9"]));
    // A name that cannot exist (RFC 6761).
    assert!(lookup("absent.invalid", 7).await.is_err());
}
