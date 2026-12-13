//! Checks for the server's side of root's roll back: the line format and the decision
//! after `READY`, including a CLI that went away without a word (plan r7 J1).
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;

/// B, the release the server runs in these checks.
const B: &str = "edge-20261201T000000Z";
/// A, the release root's record names as `previous`.
const A: &str = "edge-20261101T000000Z";

/// A connected pair: the server's end and root's CLI end.
fn pair() -> (tokio::net::UnixStream, tokio::net::UnixStream) {
    tokio::net::UnixStream::pair().unwrap()
}

/// The decision after `READY` when root's CLI sends `line` (or closes, for `None`) and
/// root's record reads `record`. Also reports whether the record was read.
async fn decided(line: Option<&str>, record: (Option<&str>, Option<&str>)) -> (Decision, bool) {
    let (mut server, mut cli) = pair();
    if let Some(line) = line {
        cli.write_all(line.as_bytes()).await.unwrap();
    }
    drop(cli);
    let mut read = false;
    let decision = decide(&mut server, B, || {
        read = true;
        (record.0.map(str::to_owned), record.1.map(str::to_owned))
    })
    .await;
    (decision, read)
}

/// `GO` execs A and `ABORT` keeps B; neither needs root's record.
#[tokio::test]
async fn rollback_handshake_go_proceeds_and_abort_cancels() {
    assert_eq!(
        decided(Some("GO\n"), (Some(B), Some(B))).await,
        (Decision::Proceed, false)
    );
    assert_eq!(
        decided(Some("ABORT\n"), (Some(A), Some(A))).await,
        (Decision::Cancel, false)
    );
}

/// A CLI that died before flipping leaves root's link and record on B: the server keeps
/// serving B.
#[tokio::test]
async fn rollback_handshake_eof_before_the_flip_cancels() {
    assert_eq!(
        decided(None, (Some(B), Some(B))).await,
        (Decision::Cancel, true)
    );
}

/// A CLI that died after flipping the link (with or without the record) leaves root
/// starting A: the server goes on to A.
#[tokio::test]
async fn rollback_handshake_eof_after_the_flip_proceeds() {
    assert_eq!(
        decided(None, (Some(A), Some(B))).await,
        (Decision::Proceed, true)
    );
    assert_eq!(
        decided(None, (Some(A), Some(A))).await,
        (Decision::Proceed, true)
    );
}

/// Anything else than `GO` or `ABORT`, or a half line, counts as a closed connection and
/// is decided from root's record.
#[tokio::test]
async fn rollback_handshake_garbage_reads_roots_record() {
    assert_eq!(
        decided(Some("GOO\n"), (Some(B), Some(B))).await,
        (Decision::Cancel, true)
    );
    assert_eq!(
        decided(Some("GO"), (Some(A), Some(A))).await,
        (Decision::Proceed, true)
    );
}

/// Only a link and a record that both still name B prove nothing was flipped; an
/// unreadable one may start A next boot, so the server goes on.
#[test]
fn rollback_handshake_close_rule() {
    assert!(!proceed_after_close(B, Some(B), Some(B)));
    assert!(proceed_after_close(B, Some(A), Some(B)));
    assert!(proceed_after_close(B, Some(B), Some(A)));
    assert!(proceed_after_close(B, None, Some(B)));
    assert!(proceed_after_close(B, Some(B), None));
}

/// Lines round-trip one at a time; an over-long line is refused instead of buffered.
#[tokio::test]
async fn rollback_handshake_lines_are_bounded() {
    let (mut server, mut cli) = pair();
    write_line(&mut cli, PREPARE, Some(A)).await.unwrap();
    write_line(&mut cli, GO, None).await.unwrap();
    assert_eq!(
        read_line(&mut server).await.as_deref(),
        Some("PREPARE edge-20261101T000000Z")
    );
    assert_eq!(read_answer(&mut server).await, Answer::Go);
    cli.write_all(&[b'x'; MAX_LINE]).await.unwrap();
    cli.write_all(b"\n").await.unwrap();
    assert_eq!(read_line(&mut server).await, None);
}

/// A value cannot add a line of its own.
#[tokio::test]
async fn rollback_handshake_value_cannot_add_a_line() {
    let (mut server, mut cli) = pair();
    write_line(&mut cli, REFUSED, Some("no\nGO")).await.unwrap();
    drop(cli);
    assert_eq!(
        read_line(&mut server).await.as_deref(),
        Some("REFUSED no GO")
    );
    assert_eq!(read_line(&mut server).await, None);
}
