//! Loopback fixtures for the shared DNS exchange and scope selection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use hickory_proto::rr::Record;
use std::{net::Ipv4Addr, thread};

/// One address question with an ID that belongs only to the downstream client.
fn question() -> Message {
    let mut request = Message::query();
    request.metadata.id = 42;
    request.queries.push(Query::query(
        Name::from_ascii("host.vpn.example.").unwrap(),
        RecordType::A,
    ));
    request
}

/// A reply carrying the same question as the specified request.
fn response(request: &Message) -> Message {
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.queries.clone_from(&request.queries);
    response
}

/// A correct ID cannot authorize the wrong question, answer owner or family.
#[test]
fn validates_question_and_answer_ownership() {
    let request = question();
    let mut reply = response(&request);
    let other = Name::from_ascii("unrelated.example.").unwrap();
    reply.queries = vec![Query::query(other.clone(), RecordType::A)];
    assert!(validate(&request, &reply).is_none());
    reply.queries.clone_from(&request.queries);
    reply.answers.push(Record::from_rdata(
        other,
        60,
        RData::A(Ipv4Addr::LOCALHOST.into()),
    ));
    assert!(validate(&request, &reply).is_none());
    reply.answers[0] = Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        RData::AAAA(std::net::Ipv6Addr::LOCALHOST.into()),
    );
    assert!(validate(&request, &reply).is_none());
}

/// A truncated UDP reply is replaced by a complete, validated TCP answer from the same server.
#[test]
fn retries_truncated_udp_over_tcp() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(address).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut buffer = [0; 512];
        let (len, peer) = udp.recv_from(&mut buffer).unwrap();
        let request = Message::from_vec(&buffer[..len]).unwrap();
        let mut reply = response(&request);
        reply.metadata.truncation = true;
        udp.send_to(&reply.to_vec().unwrap(), peer).unwrap();
        let (mut tcp, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let bytes = read_frame(&mut tcp, deadline).unwrap();
        let request = Message::from_vec(&bytes).unwrap();
        let mut reply = response(&request);
        reply.answers.push(Record::from_rdata(
            request.queries[0].name().clone(),
            60,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));
        write_frame(&reply.to_vec().unwrap(), |bytes| {
            tcp.set_write_timeout(Some(remaining(deadline)?))?;
            tcp.write(bytes)
        })
        .unwrap();
    });
    let request = question();
    let exchange = Exchange::admit().unwrap();
    let reply = exchange
        .against::<()>(&request, &[Endpoint::unbound(address)], None)
        .unwrap();
    assert_eq!(reply.metadata.id, request.metadata.id);
    assert_eq!(reply.answers.len(), 1);
    assert!(!reply.metadata.truncation);
    fixture.join().unwrap();
}

/// The process cannot queue more exchanges than its fixed admission limit.
#[test]
fn admission_stops_at_the_limit() {
    let active = AtomicUsize::new(0);
    let slots: Vec<_> = (0..MAX_ACTIVE)
        .map(|_| Slot::take(&active).unwrap())
        .collect();
    assert!(Slot::take(&active).is_none());
    drop(slots);
    assert!(Slot::take(&active).is_some());
}

/// A silent resolver is skipped without another network wait during its short backoff.
#[test]
fn dead_upstream_is_skipped_until_the_next_probe() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    silent.set_nonblocking(true).unwrap();
    let endpoint = Endpoint::unbound(silent.local_addr().unwrap());
    let start = Instant::now();
    assert!(
        Exchange::admit()
            .unwrap()
            .against::<()>(&question(), &[endpoint], None)
            .is_none()
    );
    let first = start.elapsed();
    let mut buf = [0; 512];
    assert!(silent.recv(&mut buf).is_ok());
    let start = Instant::now();
    assert!(
        Exchange::admit()
            .unwrap()
            .against::<()>(&question(), &[endpoint], None)
            .is_none()
    );
    let second = start.elapsed();
    assert_eq!(
        silent.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    eprintln!(
        "DNS_SILENT_FIRST_MS={} DNS_BACKOFF_NEXT_US={}",
        first.as_millis(),
        second.as_micros()
    );
}

/// A view retiring after planning cannot send a datagram at the write boundary.
#[test]
fn retired_snapshot_cannot_write_udp() {
    let stub = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    stub.set_nonblocking(true).unwrap();
    let endpoint = Endpoint::unbound(stub.local_addr().unwrap());
    let exchange = Exchange::admit().unwrap();
    let expected = Arc::new(());
    let published = RwLock::new(Some(Arc::clone(&expected)));
    let view = Snapshot::new(&published, &expected);
    assert!(exchange.is_active(Some(&view)));
    *published.write().unwrap() = None;
    let query = question();
    let error = exchange
        .exchange(endpoint, &query, &query.to_vec().unwrap(), Some(&view))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(
        stub.recv(&mut [0; 64]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

/// Retirement between short writes stops the rest of a TCP frame.
#[test]
fn retired_snapshot_cannot_continue_a_tcp_frame() {
    let exchange = Exchange::admit().unwrap();
    let expected = Arc::new(());
    let published = RwLock::new(Some(Arc::clone(&expected)));
    let view = Snapshot::new(&published, &expected);
    let mut writes = 0;
    let error = write_frame(&[1, 2, 3], |_| {
        let written = exchange.write_if_current(Some(&view), || {
            assert!(published.try_write().is_err());
            writes += 1;
            Ok(1)
        })?;
        *published.write().unwrap() = None;
        Ok(written)
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(writes, 1);
}
