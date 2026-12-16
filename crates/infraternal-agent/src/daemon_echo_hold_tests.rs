//! Checks that a typed key's echo leaves the relay without waiting for the next key (#1114).
//!
//! The release latency test saw about 40% of keys over the web-port link echo only when the
//! next key arrived. These tests drive the real terminal relay against a fake shim that behaves
//! like `cat` in a cooked terminal: every key is acknowledged and then echoed as one byte. Each
//! key must reach the client, as raw output or inside a repaint, while no further key is typed.
//! The bound is the shared event guard, a causality bound rather than a speed measurement.

use super::*;

/// How many keys each typing session sends: far below the 16 KiB backlog mark, and enough to
/// cross every credit pattern below many times.
const SESSION_KEYS: u64 = 64;
/// The keys typed, in turn: the release latency kit's set.
const KEYS: &[u8] = b"abcdfghijklmnopqrtuvwxz0123456789";
/// The prompt a fresh shell prints before the first key.
const PROMPT: &[u8] = b"user@device:~$ cat > notes.txt\r\n";

/// How the fake client returns output credit while typing.
#[derive(Clone, Copy)]
enum Returns {
    /// Every echo's credit comes back right after it arrives, as on a fast page.
    AtOnce,
    /// An echo's credit comes back only after the next key's echo, as on a page whose paint
    /// callback runs a frame later.
    OneKeyLate,
}

/// How one key's echo reached the client.
#[derive(Debug, PartialEq, Eq)]
enum Echoed {
    /// In a raw Output frame at the key's cursor.
    Raw,
    /// Inside a key repaint taken after the echo.
    Repaint(usize),
}

/// Type `key` at input offset `seq` and answer as the shim of a quiet program: confirm the PTY
/// write, then echo the byte at output offset `cursor`. A repaint request is answered with
/// `screen` (which already ends with the echo) at the cursor after the echo.
///
/// Returns how the echo reached the client, or `None` when it did not within the guard while no
/// other key was typed: the hold #1114 describes.
async fn type_and_wait_for_echo(
    fixture: &mut RelayFixture,
    seq: u64,
    cursor: u64,
    key: u8,
    screen: &[u8],
) -> Option<Echoed> {
    fixture
        .commands
        .as_mut()
        .unwrap()
        .try_send(Command::Input(seq, vec![key]))
        .unwrap();
    assert_eq!(
        read_shim(&mut fixture.reader, &mut fixture.peer).await,
        Shim::SequencedInput(seq, vec![key])
    );
    sessions::send(&mut fixture.peer, &Shim::InputAck(seq + 1))
        .await
        .unwrap();
    sessions::send(&mut fixture.peer, &Shim::Output(cursor, vec![key]))
        .await
        .unwrap();
    let deadline = Instant::now() + EVENT_GUARD;
    loop {
        tokio::select! {
            message = tokio::time::timeout_at(deadline, fixture.messages.recv()) => {
                match message {
                    Err(_) | Ok(None) => return None,
                    Ok(Some(Message::Shim(stream, Shim::Output(at, bytes))))
                        if stream == fixture.stream
                            && at <= cursor
                            && cursor < at + bytes.len() as u64 =>
                    {
                        let index = usize::try_from(cursor - at).unwrap();
                        assert_eq!(bytes[index], key, "the echo byte is forwarded unchanged");
                        return Some(Echoed::Raw);
                    }
                    Ok(Some(Message::Shim(stream, Shim::Snapshot(at, bytes))))
                        if stream == fixture.stream && at > cursor && bytes.ends_with(screen) =>
                    {
                        return Some(Echoed::Repaint(bytes.len()));
                    }
                    Ok(Some(_)) => {}
                }
            }
            frame = fixture.reader.read(&mut fixture.peer) => {
                match frame.unwrap() {
                    Shim::SnapshotRequest => {
                        let repaint = Shim::Snapshot(cursor + 1, screen.to_vec());
                        sessions::send(&mut fixture.peer, &repaint).await.unwrap();
                    }
                    Shim::InputStateRequest => {
                        sessions::send(&mut fixture.peer, &Shim::InputState(seq + 1, seq + 1))
                            .await
                            .unwrap();
                    }
                    other => panic!("unexpected relay request while typing: {other:?}"),
                }
            }
        }
    }
}

/// The key typed at input offset `seq`.
fn key_at(seq: u64) -> u8 {
    KEYS[usize::try_from(seq).unwrap() % KEYS.len()]
}

/// Return `bytes` of output credit, as the client does once it has painted them.
fn return_credit(fixture: &mut RelayFixture, bytes: usize) {
    if bytes == 0 {
        return;
    }
    fixture
        .commands
        .as_mut()
        .unwrap()
        .try_send(Command::Credit(u32::try_from(bytes).unwrap()))
        .unwrap();
}

/// The credit one echo costs the client: its byte, or the whole repaint that carried it.
fn echo_cost(echoed: &Echoed) -> usize {
    match echoed {
        Echoed::Raw => 1,
        Echoed::Repaint(length) => *length,
    }
}

/// Type a quiet session of [`SESSION_KEYS`] keys from input offset 0 and output offset
/// `cursor`, returning credit as `returns` says. Returns each key's outcome, in order.
async fn type_quiet_session(
    fixture: &mut RelayFixture,
    mut cursor: u64,
    returns: Returns,
) -> Vec<Option<Echoed>> {
    let mut screen = PROMPT.to_vec();
    let mut outcomes = Vec::new();
    let mut owed = 0;
    for seq in 0..SESSION_KEYS {
        let key = key_at(seq);
        screen.push(key);
        let echoed = type_and_wait_for_echo(fixture, seq, cursor, key, &screen).await;
        let Some(echoed) = echoed else {
            outcomes.push(None);
            break;
        };
        cursor += 1;
        match returns {
            Returns::AtOnce => return_credit(fixture, echo_cost(&echoed)),
            Returns::OneKeyLate => {
                return_credit(fixture, owed);
                owed = echo_cost(&echoed);
            }
        }
        outcomes.push(Some(echoed));
    }
    outcomes
}

/// Open a funded relay whose shell has printed its prompt and had its credit returned.
async fn start_quiet_relay() -> (RelayFixture, u64) {
    let mut fixture = start_relay(2).await;
    fixture
        .commands
        .as_mut()
        .unwrap()
        .try_send(Command::Credit(INITIAL_CREDIT))
        .unwrap();
    sessions::send(&mut fixture.peer, &Shim::Output(0, PROMPT.to_vec()))
        .await
        .unwrap();
    assert!(matches!(
        next_message(&mut fixture).await,
        Message::Shim(2, Shim::Output(0, bytes)) if bytes == PROMPT
    ));
    return_credit(&mut fixture, PROMPT.len());
    (fixture, PROMPT.len() as u64)
}

/// Assert every key of a session echoed without a next key, and as raw output: a quiet stream
/// has no output waiting for credit, so D381's repaint must never start.
fn assert_every_key_echoed_raw(outcomes: &[Option<Echoed>], case: &str) {
    let held = outcomes.iter().position(Option::is_none);
    assert_eq!(
        held, None,
        "{case}: key {held:?} did not echo until another key was typed (#1114)"
    );
    let repainted = outcomes
        .iter()
        .position(|outcome| matches!(outcome, Some(Echoed::Repaint(_))));
    assert_eq!(
        repainted, None,
        "{case}: key {repainted:?} of a quiet stream was echoed by a repaint (D381)"
    );
    assert_eq!(outcomes.len() as u64, SESSION_KEYS, "{case}: every key ran");
}

/// One key at a time into a quiet program: each echo reaches the client with no next key.
#[tokio::test]
async fn a_quiet_keys_echo_leaves_without_the_next_key() {
    for (returns, case) in [
        (Returns::AtOnce, "credit returned at once"),
        (Returns::OneKeyLate, "credit returned one key late"),
    ] {
        let (mut fixture, cursor) = start_quiet_relay().await;
        let outcomes = type_quiet_session(&mut fixture, cursor, returns).await;
        stop_relay(&mut fixture).await;
        assert_every_key_echoed_raw(&outcomes, case);
    }
}

/// Two keys typed before either echo: both echoes reach the client, with no third key.
#[tokio::test]
async fn two_quick_keys_both_echo_without_a_third() {
    let (mut fixture, cursor) = start_quiet_relay().await;
    for (seq, key) in [(0, b'a'), (1, b'b')] {
        fixture
            .commands
            .as_mut()
            .unwrap()
            .try_send(Command::Input(seq, vec![key]))
            .unwrap();
        assert_eq!(
            read_shim(&mut fixture.reader, &mut fixture.peer).await,
            Shim::SequencedInput(seq, vec![key])
        );
    }
    sessions::send(&mut fixture.peer, &Shim::InputAck(2))
        .await
        .unwrap();
    sessions::send(&mut fixture.peer, &Shim::Output(cursor, b"ab".to_vec()))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    while echoed.len() < 2 {
        match tokio::time::timeout(EVENT_GUARD, fixture.messages.recv()).await {
            Ok(Some(Message::Shim(2, Shim::Output(at, bytes)))) if at == cursor => {
                echoed.extend_from_slice(&bytes);
            }
            Ok(Some(Message::Shim(2, Shim::Output(at, bytes)))) if at == cursor + 1 => {
                echoed.extend_from_slice(&bytes);
            }
            Ok(Some(Message::Shim(2, Shim::InputAck(_)) | Message::Event(2, _))) => {}
            other => {
                stop_relay(&mut fixture).await;
                panic!(
                    "both echoes must leave without a third key (#1114), got {:?} after {echoed:?}",
                    other.ok().flatten().map(|_| "another message")
                );
            }
        }
    }
    stop_relay(&mut fixture).await;
    assert_eq!(echoed, b"ab");
}

/// After a flood ends and its key repaint is painted, typing into the now quiet program echoes
/// every key without waiting for the next one, and as raw output once all credit is back.
#[tokio::test]
async fn quiet_typing_after_a_flood_repaint_echoes_each_key() {
    let mut fixture = start_relay(2).await;
    fill_bulk_window(&mut fixture).await;
    let flood_end = u64::from(BULK_CREDIT) + STARVING_OUTPUT as u64;
    assert!(type_key_and_wait_for_repaint_request(&mut fixture, 0).await);
    let screen = b"\x1b[Hflood ... k".to_vec();
    sessions::send(
        &mut fixture.peer,
        &Shim::Snapshot(flood_end, screen.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        wait_for_repaint(&mut fixture).await,
        Some((flood_end, screen.clone()))
    );
    // The client paints the flood it received and the repaint, and returns all of it.
    return_credit(&mut fixture, usize::try_from(BULK_CREDIT).unwrap());
    return_credit(&mut fixture, screen.len());

    let mut cursor = flood_end;
    let mut screen = screen;
    let mut outcomes = Vec::new();
    for seq in 1..=SESSION_KEYS {
        let key = key_at(seq);
        screen.push(key);
        let echoed = type_and_wait_for_echo(&mut fixture, seq, cursor, key, &screen).await;
        let Some(echoed) = echoed else {
            outcomes.push(None);
            break;
        };
        cursor += 1;
        return_credit(&mut fixture, echo_cost(&echoed));
        outcomes.push(Some(echoed));
    }
    stop_relay(&mut fixture).await;
    assert_every_key_echoed_raw(&outcomes, "after a flood repaint");
}
