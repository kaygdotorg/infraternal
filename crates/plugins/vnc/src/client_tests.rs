//! Synthetic RFB peers exercise framing and resource limits [D292].

use super::*;
use std::io::Cursor;

/// Supplies scripted server bytes and records all client writes.
#[derive(Default)]
struct Peer {
    /// Bytes available from the server.
    input: Cursor<Vec<u8>>,
    /// Bytes written by the client.
    output: Vec<u8>,
    /// A live stream returns control to the holder when no bytes are ready.
    idle: bool,
    /// Bytes the peer can accept before the output side returns pending.
    write_budget: Option<usize>,
    /// Maximum fragment supplied per read.
    read_chunk: usize,
}

impl Read for Peer {
    /// Splits all reads to prove the protocol does not rely on packet boundaries.
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let length = output.len().min(self.read_chunk);
        let count = self.input.read(&mut output[..length])?;
        if count == 0 && self.idle {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(count)
    }
}

impl Write for Peer {
    /// Collects client bytes for comparison with the protocol.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let length = if let Some(budget) = &mut self.write_budget {
            let length = data.len().min(*budget);
            *budget -= length;
            if length == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            length
        } else {
            data.len()
        };
        self.output.extend_from_slice(&data[..length]);
        Ok(length)
    }

    /// The recorder has no buffered writes.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Makes an RFB 3.8 server with a two-by-one screen and no desktop name.
fn peer(messages: &[u8]) -> Peer {
    let mut input = b"RFB 003.008\n\x01\x01\x00\x00\x00\x00".to_vec();
    input.extend([0, 2, 0, 1]);
    input.extend([0; 20]);
    input.extend(messages);
    Peer {
        input: Cursor::new(input),
        output: Vec::new(),
        idle: false,
        write_budget: None,
        read_chunk: 1,
    }
}

/// Opens the fixture with all actions granted for protocol checks.
fn open_allowed(io: Peer) -> io::Result<Client<Peer>> {
    let mut client = Client::open(io)?;
    client.set_access(Access {
        control: true,
        clipboard_from_target: true,
        clipboard_to_target: true,
    })?;
    Ok(client)
}

/// An incremental request can stay idle while views join and input is released.
#[test]
fn idle_update_keeps_snapshot_and_input_available() {
    let full = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0, 6, 5, 4, 0,
    ];
    let mut client = open_allowed(peer(&full)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    client.io.idle = true;
    client.request_incremental().unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        client.frame().unwrap().bgra(),
        &[3, 2, 1, 255, 6, 5, 4, 255]
    );
    client.key(0x41, false).unwrap();
    assert!(client.io.output.ends_with(&[4, 0, 0, 0, 0, 0, 0, 0x41]));
}

/// A partial update never takes away the last complete frame or blocks input.
#[test]
fn partial_update_resumes_at_its_saved_boundary() {
    let first = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0, 6, 5, 4, 0,
    ];
    let partial = [0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 9];
    let mut client = open_allowed(peer(&[first.as_slice(), &partial].concat())).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    client.io.idle = true;
    client.request_incremental().unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        client.frame().unwrap().bgra(),
        &[3, 2, 1, 255, 6, 5, 4, 255]
    );
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 0)
        .unwrap();
    client.io.input.get_mut().extend([8, 7, 0]);
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(
        client.frame().unwrap().bgra(),
        &[3, 2, 1, 255, 9, 8, 7, 255]
    );
}

/// Only a started reply has a deadline. Redial begins with a fresh framebuffer.
#[test]
fn stalled_message_expires_and_redial_starts_fresh() {
    let full = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0, 6, 5, 4, 0,
    ];
    let mut client = Client::open(peer(&full)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    client.request_incremental().unwrap();
    client.io.idle = true;
    let now = Instant::now();
    let later = now + packet::MESSAGE_TIMEOUT;
    assert_eq!(
        client.receive_at(|| now).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        client.receive_at(|| later).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(client.receive_deadline().is_none());
    client.io.input.get_mut().extend([0]);
    assert_eq!(
        client.receive_at(|| later).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        client.receive_deadline(),
        Some(later + packet::MESSAGE_TIMEOUT)
    );
    assert!(client.frame().is_some());
    assert_eq!(
        client
            .receive_at(|| later + packet::MESSAGE_TIMEOUT)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(Client::open(peer(&[])).unwrap().frame().is_none());
}

/// Detach closes a stream before any suffix of a revoked partial packet can escape.
#[test]
fn detach_retires_partial_viewer_packet() {
    let mut client = open_allowed(peer(&[2])).unwrap();
    let start = client.io.output.len();
    client.io.write_budget = Some(2);
    client.key(0x41, true).unwrap();
    assert!(client.has_pending_output());
    assert!(matches!(client.receive().unwrap(), Event::Bell));
    assert_eq!(
        client.detach().unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        client.flush_output().unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    client.io.write_budget = None;
    assert!(client.flush_output().is_err());
    assert!(!client.has_pending_output());
    assert_eq!(&client.io.output[start..], &[4, 1]);
}

/// Blocks an attachment with delivered holds and unsent key, pointer and clipboard actions.
fn blocked_attachment() -> (Client<Peer>, usize) {
    let mut client = open_allowed(peer(&[])).unwrap();
    client.key(65, true).unwrap();
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 1)
        .unwrap();
    let boundary = client.io.output.len();
    client.io.write_budget = Some(0);
    client.key(65, false).unwrap();
    client.key(66, true).unwrap();
    client
        .pointer(client.frame.geometry_revision(), 0, 0, 2)
        .unwrap();
    client.send_clipboard("old").unwrap();
    (client, boundary)
}

/// Exact releases for the key and pointer state already sent by the fixture.
const DELIVERED_RELEASES: &[u8] = &[4, 0, 0, 0, 0, 0, 0, 65, 5, 0, 0, 1, 0, 0];

/// Detach drops whole unsent input and sends releases for delivered holds alone.
#[test]
fn detach_drops_blocked_actions_and_releases_delivered_holds() {
    let (mut client, boundary) = blocked_attachment();
    client.detach().unwrap();
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert_eq!(&client.io.output[boundary..], DELIVERED_RELEASES);
}

/// Revocation purges the blocked queue and denies further actions.
#[test]
fn revoke_drops_blocked_actions() {
    let (mut client, boundary) = blocked_attachment();
    client.set_access(Access::default()).unwrap();
    assert_eq!(
        client.key(67, true).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert_eq!(&client.io.output[boundary..], DELIVERED_RELEASES);
}

/// Handover puts old releases before any new controller traffic.
#[test]
fn handover_drops_blocked_actions_before_new_input() {
    let (mut client, boundary) = blocked_attachment();
    client
        .set_access(Access {
            control: true,
            ..Access::default()
        })
        .unwrap();
    client.key(67, true).unwrap();
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert_eq!(
        &client.io.output[boundary..],
        &[DELIVERED_RELEASES, &[4, 1, 0, 0, 0, 0, 0, 67]].concat()
    );
}

/// Uses kernel backpressure to test all three attachment transitions.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn attachment_transitions_drop_actions_on_a_blocked_unix_socket() {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    /// Scripts the target's reads while writes use a real Unix socket.
    struct SocketPeer {
        /// Handshake bytes.
        fixture: Peer,
        /// Kernel transport for holder outputs.
        socket: UnixStream,
    }

    impl Read for SocketPeer {
        /// Supplies the known handshake.
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.fixture.read(bytes)
        }
    }

    impl Write for SocketPeer {
        /// Lets the kernel enforce socket backpressure.
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.socket.write(bytes)
        }

        /// A Unix socket has no userspace output to flush.
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Reads the bytes already accepted by the kernel.
    fn drain(socket: &mut UnixStream) -> Vec<u8> {
        let mut received = Vec::new();
        assert_eq!(
            socket.read_to_end(&mut received).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        received
    }

    for transition in 0..3 {
        let (socket, mut target) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        target.set_nonblocking(true).unwrap();
        let mut client = Client::open(SocketPeer {
            fixture: peer(&[]),
            socket,
        })
        .unwrap();
        client.close_transport = |transport| {
            let _ = transport.socket.shutdown(Shutdown::Both);
        };
        client
            .set_access(Access {
                control: true,
                clipboard_to_target: true,
                ..Access::default()
            })
            .unwrap();
        client.key(65, true).unwrap();
        client
            .pointer(client.frame.geometry_revision(), 1, 0, 1)
            .unwrap();
        assert!(drain(&mut target).ends_with(&[4, 1, 0, 0, 0, 0, 0, 65, 5, 1, 0, 1, 0, 0]));

        let mut padding = 0;
        for block in [&[0; 4096][..], &[0][..]] {
            loop {
                match client.io.socket.write(block) {
                    Ok(count) => {
                        assert!(count != 0);
                        padding += count;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("{error}"),
                }
            }
        }
        client.key(66, true).unwrap();
        client
            .pointer(client.frame.geometry_revision(), 0, 0, 2)
            .unwrap();
        client.send_clipboard("old").unwrap();
        match transition {
            0 => client.detach().unwrap(),
            1 => client.set_access(Access::default()).unwrap(),
            _ => {
                client
                    .set_access(Access {
                        control: true,
                        ..Access::default()
                    })
                    .unwrap();
                client.key(67, true).unwrap();
            }
        }
        assert_eq!(drain(&mut target).len(), padding);
        client.flush_output().unwrap();
        let mut expected = DELIVERED_RELEASES.to_vec();
        if transition == 2 {
            expected.extend([4, 1, 0, 0, 0, 0, 0, 67]);
        }
        assert_eq!(drain(&mut target), expected);
    }
}

/// Each action is denied by default. Detach releases held input before a new controller.
#[test]
fn grants_separate_control_and_clipboard_and_detach_releases_input() {
    let clipboard = [3, 0, 0, 0, 0, 0, 0, 1, b'x'];
    let mut client = Client::open(peer(&[clipboard, clipboard].concat())).unwrap();
    assert_eq!(
        client.key(0x41, true).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        client
            .pointer(client.frame.geometry_revision(), 1, 0, 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        client.send_clipboard("a").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(matches!(client.receive().unwrap(), Event::ClipboardIgnored));

    client
        .set_access(Access {
            control: true,
            clipboard_from_target: true,
            clipboard_to_target: false,
        })
        .unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Clipboard(text) if text == "x"));
    assert_eq!(
        client.send_clipboard("a").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    client.key(0x41, true).unwrap();
    client.key(0x41, true).unwrap();
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 1)
        .unwrap();
    client.detach().unwrap();
    assert!(
        client
            .io
            .output
            .ends_with(&[4, 0, 0, 0, 0, 0, 0, 0x41, 5, 0, 0, 1, 0, 0])
    );
    assert_eq!(
        client.key(0x42, true).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    client
        .set_access(Access {
            clipboard_to_target: true,
            ..Access::default()
        })
        .unwrap();
    client.send_clipboard("a").unwrap();
    assert!(client.io.output.ends_with(&[6, 0, 0, 0, 0, 0, 0, 1, b'a']));
    assert_eq!(
        client
            .pointer(client.frame.geometry_revision(), 1, 0, 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

/// Compares the first full picture and input messages at the RFB boundary.
#[test]
fn reads_fragmented_raw_frame_and_writes_input() {
    let first_frame = [
        0, 0, 0, 1, // FramebufferUpdate, one rectangle
        0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, // Raw rectangle at (0,0), 2x1
        3, 2, 1, 0, 6, 5, 4, 0,
    ];
    let mut client = open_allowed(peer(&first_frame)).unwrap();
    assert!(client.frame().is_none());
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(
        client.frame().unwrap().bgra(),
        &[3, 2, 1, 255, 6, 5, 4, 255]
    );
    client.key(0x41, true).unwrap();
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 1)
        .unwrap();
    assert_eq!(
        &client.io.output[client.io.output.len() - 14..],
        &[4, 1, 0, 0, 0, 0, 0, 0x41, 5, 1, 0, 1, 0, 0],
    );
}

/// Verifies that a short update retires the connection and its partial picture.
#[test]
fn truncated_update_invalidates_the_frame() {
    let messages = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0, 6, 5, 4, 0, 0, 0, 0, 1, 0, 0,
        0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 9, 8, 7, 0,
    ];
    let mut client = open_allowed(peer(&messages)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert!(client.frame().is_some());
    client.request_incremental().unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(client.frame().is_none());
    assert!(client.key(0x41, true).is_err());
}

/// Verifies that out-of-bounds rows are rejected before their payload is read.
#[test]
fn refuses_rectangle_outside_framebuffer() {
    let mut client = open_allowed(peer(&[0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0])).unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(client.frame().is_none());
}

/// Verifies that a resize requires a fresh full frame before publishing new dimensions.
#[test]
fn resize_requests_a_new_full_frame() {
    let messages = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 255, 255, 255, 33, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1,
        0, 0, 0, 0, 3, 2, 1, 0,
    ];
    let mut client = open_allowed(peer(&messages)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Resize));
    assert!(client.frame().is_none());
    assert_eq!(
        &client.io.output[client.io.output.len() - 10..],
        &[3, 0, 0, 0, 0, 0, 0, 1, 0, 1]
    );
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(client.frame().unwrap().size(), (1, 1));
}

/// Startup expires even if the target sends progress without a full picture.
#[test]
fn first_refresh_uses_the_startup_deadline() {
    let mut client = Client::open(peer(&[2, 2])).unwrap();
    let deadline = client.receive_deadline().unwrap();
    let before = deadline.checked_sub(packet::MESSAGE_TIMEOUT / 2).unwrap();
    assert!(matches!(client.receive_at(|| before).unwrap(), Event::Bell));
    assert_eq!(client.receive_deadline(), Some(deadline));
    assert_eq!(
        client.receive_at(|| deadline).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(client.frame().is_none());
}

/// Resize reserves one control packet when viewer traffic fills the entire queue.
#[test]
fn resize_survives_a_full_output_queue() {
    let resize = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 255, 255, 255, 33];
    let frame = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0];
    let mut client = open_allowed(peer(&[resize.as_slice(), &frame].concat())).unwrap();
    client.io.write_budget = Some(0);
    client.send_clipboard(&"x".repeat(MAX_TEXT_BYTES)).unwrap();
    client
        .send_clipboard(&"y".repeat(MAX_OUTPUT_BYTES - MAX_TEXT_BYTES - 16))
        .unwrap();
    assert_eq!(
        client.key(65, true).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(matches!(client.receive().unwrap(), Event::Resize));
    assert!(client.frame().is_none());
    assert!(client.receive_deadline().is_some());
    client.request_incremental().unwrap();
    client.request_incremental().unwrap();
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert!(client.io.output.ends_with(&[3, 0, 0, 0, 0, 0, 0, 1, 0, 1]));
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(client.frame().unwrap().size(), (1, 1));
}

/// Resizing discards queued pointer coordinates from the previous framebuffer.
#[test]
fn resize_fences_stale_pointer_packets() {
    let resize = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 255, 255, 255, 33];
    let mut client = open_allowed(peer(&resize)).unwrap();
    let start = client.io.output.len();
    client.io.write_budget = Some(0);
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 1)
        .unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Resize));
    assert_eq!(
        client
            .pointer(client.frame.geometry_revision(), 0, 0, 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert_eq!(&client.io.output[start..], &[3, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
}

/// A queued resize release cannot hide a key that still needs releasing on detach.
#[test]
fn detach_releases_keys_behind_a_resize_button_release() {
    let resize = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 255, 255, 255, 33];
    let mut client = open_allowed(peer(&resize)).unwrap();
    client.key(65, true).unwrap();
    client
        .pointer(client.frame.geometry_revision(), 1, 0, 1)
        .unwrap();
    client.io.write_budget = Some(0);
    assert!(matches!(client.receive().unwrap(), Event::Resize));
    client.detach().unwrap();
    client.io.write_budget = None;
    client.flush_output().unwrap();
    assert!(client.io.output.ends_with(&key_packet(65, false)));
}

/// Coordinates calculated from the old frame stay fenced after the new frame is ready.
#[test]
fn stale_geometry_stays_fenced_after_refresh() {
    let resize = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 255, 255, 255, 33];
    let picture = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0];
    let mut client = open_allowed(peer(&[resize.as_slice(), &picture].concat())).unwrap();
    let old = client.frame.geometry_revision();
    assert!(matches!(client.receive().unwrap(), Event::Resize));
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    let output = client.io.output.len();
    assert_eq!(
        client.pointer(old, 0, 0, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
    );
    assert_eq!(client.io.output.len(), output);
    let current = client.frame().unwrap().geometry_revision();
    client.pointer(current, 0, 0, 0).unwrap();
    assert!(client.io.output.ends_with(&pointer_packet(0, 0, 0)));
}

/// A held key release must arm a finite deadline when the target stops taking writes.
#[test]
fn blocked_held_release_arms_a_deadline() {
    let frame = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 1, 2, 3, 0, 4, 5, 6, 0,
    ];
    let mut client = open_allowed(peer(&frame)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    client.key(65, true).unwrap();
    client.io.write_budget = Some(0);
    client.detach().unwrap();
    let deadline = client.receive_deadline().unwrap();
    assert_eq!(
        client.receive_at(|| deadline).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!client.has_pending_output());
}

/// A large update yields between reads and a first full rectangle needs no pixel scratch.
#[test]
fn capped_update_yields_and_reports_memory() {
    let header = [0, 0, 0, 1, 0, 0, 0, 0, 8, 0, 8, 0, 0, 0, 0, 0];
    let picture_bytes = MAX_PIXELS * 4;
    let mut stream = peer(&[]);
    stream.read_chunk = usize::MAX;
    let bytes = stream.input.get_mut();
    bytes[18..22].copy_from_slice(&[8, 0, 8, 0]);
    for color in [7, 8] {
        bytes.extend(header);
        bytes.resize(bytes.len() + picture_bytes, color);
    }
    let mut client = open_allowed(stream).unwrap();
    let mut yields = 0;
    while let Err(error) = client.receive() {
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(client.frame().is_none());
        yields += 1;
        assert!(yields <= 65);
    }
    assert!(yields >= 64);
    let initial_scratch = client.pending.capacity();
    assert!(initial_scratch <= header.len());
    client.request_incremental().unwrap();
    let start = Instant::now();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    client.key(65, true).unwrap();
    let mut input_service = start.elapsed();
    assert_eq!(&client.frame().unwrap().bgra()[..4], &[7, 7, 7, 255]);
    for _ in 0..65 {
        let service_start = Instant::now();
        let event = client.receive();
        client.key(65, false).unwrap();
        input_service = input_service.max(service_start.elapsed());
        match event {
            Ok(Event::Frame) => {
                assert_eq!(&client.frame().unwrap().bgra()[..4], &[8, 8, 8, 255]);
                let retained = client.frame.pixels.capacity();
                let staged = client.pending.capacity();
                assert_eq!(retained, picture_bytes);
                assert!(staged <= packet::MAX_PACKET_BYTES);
                eprintln!(
                    "frame={retained} first_scratch={initial_scratch} incremental_scratch={staged} peak_input_service_us={}",
                    input_service.as_micros()
                );
                return;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            _ => panic!("expected the complete incremental frame"),
        }
    }
    panic!("the frame exceeded the bounded number of polls");
}

/// Refuses a peer whose declared dimensions would exceed the framebuffer cap.
#[test]
fn rejects_oversize_desktop_at_handshake() {
    let mut server = peer(&[]);
    server.input.get_mut()[18..22].copy_from_slice(&[255, 255, 255, 255]);
    assert!(
        matches!(open_allowed(server), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
}

/// An incomplete first reply must never become the retained snapshot.
#[test]
fn first_update_must_cover_the_desktop() {
    let messages = [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0];
    let mut client = open_allowed(peer(&messages)).unwrap();
    assert!(matches!(client.receive(), Err(error) if error.kind() == io::ErrorKind::InvalidData));
    assert!(client.frame().is_none());
}

/// Makes an independent zlib stream for a bounded synthetic rectangle or clipboard message.
fn compressed(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Sends an encoding-6 rectangle with fixed two-by-one geometry.
fn zlib_rect(data: &[u8]) -> Vec<u8> {
    zlib_wire(&compressed(data))
}

/// Frames compressed bytes independently of how the server produced them.
fn zlib_wire(body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 6];
    packet.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

/// Expands zlib pixels into BGRA and refuses output outside the rectangle.
#[test]
fn zlib_rectangles_are_bounded_by_their_geometry() {
    let pixels = [3, 2, 1, 0, 6, 5, 4, 0];
    let mut client = Client::open(peer(&zlib_rect(&pixels))).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(
        client.frame().unwrap().bgra(),
        &[3, 2, 1, 255, 6, 5, 4, 255]
    );
    let oversized = [0; 9];
    let mut client = Client::open(peer(&zlib_rect(&oversized))).unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(client.frame().is_none());
}

/// Two updates may use the same zlib stream with sync flushes between rectangles.
#[test]
fn zlib_rectangles_keep_the_connection_dictionary() {
    use flate2::{Compress, Compression, FlushCompress};

    let mut stream = Compress::new(Compression::fast(), true);
    let mut updates = Vec::new();
    for value in [7, 8] {
        let mut wire = Vec::with_capacity(128);
        stream
            .compress_vec(&[value; 8], &mut wire, FlushCompress::Sync)
            .unwrap();
        updates.extend(zlib_wire(&wire));
    }
    let mut client = Client::open(peer(&updates)).unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(&client.frame().unwrap().bgra()[..4], &[7, 7, 7, 255]);
    client.request_incremental().unwrap();
    assert!(matches!(client.receive().unwrap(), Event::Frame));
    assert_eq!(&client.frame().unwrap().bgra()[..4], &[8, 8, 8, 255]);
}

/// Builds an extended text offer without exposing it to a viewer.
fn extended_offer(expanded: &[u8]) -> Vec<u8> {
    let body = compressed(expanded);
    let count = -i32::try_from(body.len() + 4).unwrap();
    let mut packet = vec![3, 0, 0, 0];
    packet.extend(count.to_be_bytes());
    packet.extend(0x1000_0001_u32.to_be_bytes());
    packet.extend(body);
    packet
}

/// Requests only supported framebuffer encodings and rejects oversized text from either framing.
#[test]
fn clipboard_limits_hold_without_advertising_the_extension() {
    let mut text = vec![b'x'; MAX_TEXT_BYTES + 1];
    let length = u32::try_from(text.len()).unwrap().to_be_bytes();
    let mut standard = vec![3, 0, 0, 0];
    standard.extend(length);
    standard.extend_from_slice(&text);
    text.splice(..0, length);
    let extended = extended_offer(&text);

    for message in [standard, extended] {
        let mut stream = peer(&message);
        stream.read_chunk = 8192;
        let mut client = open_allowed(stream).unwrap();
        let expected = [
            2, 0, 0, 3, // SetEncodings with three entries.
            255, 255, 255, 33, // DesktopSize.
            0, 0, 0, 6, // Zlib.
            0, 0, 0, 0, // Raw.
            3, 0, 0, 0, 0, 0, 0, 2, 0, 1, // First full refresh.
        ];
        assert!(client.io.output.ends_with(&expected));
        assert_eq!(
            client.receive().unwrap_err().kind(),
            io::ErrorKind::InvalidData,
        );
    }
}

/// Clipboard decoding checks the grant before expansion and bounds allowed output.
#[test]
fn extended_clipboard_checks_permission_before_bounded_expansion() {
    let payload = extended_offer(&[0, 0, 0, 3, 0xc3, 0xa9, 0]);
    let expanded_past_cap = extended_offer(&vec![0; MAX_TEXT_BYTES + 5]);
    let mut allowed = open_allowed(peer(&payload)).unwrap();
    assert!(matches!(allowed.receive().unwrap(), Event::Clipboard(text) if text == "é"));
    let mut denied = Client::open(peer(&expanded_past_cap)).unwrap();
    assert!(matches!(denied.receive().unwrap(), Event::ClipboardIgnored));
    let mut allowed = open_allowed(peer(&expanded_past_cap)).unwrap();
    assert_eq!(
        allowed.receive().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

/// Incomplete flags are rejected when the signed length is read.
#[test]
fn extended_clipboard_rejects_short_negative_lengths() {
    for size in [-1_i32, -2, -3, i32::MIN] {
        let mut message = vec![3, 0, 0, 0];
        message.extend(size.to_be_bytes());
        let mut client = Client::open(peer(&message)).unwrap();
        assert_eq!(
            client.receive().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

/// The Apple login selects the account mechanism and reaches a redacted framebuffer description.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_uses_the_account_exchange() {
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::hash::{MessageDigest, hash};
    use openssl::symm::{Cipher, Crypter, Mode};
    use zeroize::Zeroizing;

    let mut input = b"RFB 003.889\n".to_vec();
    input.extend([2, 2, 30, 0, 2, 0, 128]);
    let modulus_bytes = mac_test_modulus_bytes();
    input.extend_from_slice(&modulus_bytes);
    input.extend([0; 127]);
    input.push(8);
    input.extend([0, 0, 0, 0, 0, 2, 0, 1]);
    input.extend(crate::wire::PixelFormat::XRGB8888_LE.to_wire());
    input.extend([0, 0, 0, 3, 0x1b, b'[', b'm']);
    let mut peer = peer(&[]);
    peer.input = Cursor::new(input);
    let login = super::apple::login(
        &mut peer,
        || {
            Ok((
                Zeroizing::new("fixture".into()),
                Zeroizing::new("test-only".into()),
            ))
        },
        |_| panic!("no session choice was offered"),
    )
    .unwrap();
    assert_eq!(
        login,
        MacLogin {
            width: 2,
            height: 1
        }
    );
    assert_eq!(&peer.output[..13], b"RFB 003.889\n\x1e");
    assert_eq!(peer.output.len(), 13 + 128 + 128 + 1);
    assert_eq!(peer.output.last(), Some(&0xc1));

    let public = BigNum::from_slice(&peer.output[141..269]).unwrap();
    let exponent = BigNum::from_u32(3).unwrap();
    let modulus = BigNum::from_slice(&modulus_bytes).unwrap();
    let mut shared = BigNum::new().unwrap();
    shared
        .mod_exp(
            &public,
            &exponent,
            &modulus,
            &mut BigNumContext::new().unwrap(),
        )
        .unwrap();
    let key = hash(MessageDigest::md5(), &shared.to_vec_padded(128).unwrap()).unwrap();
    let mut unseal = Crypter::new(Cipher::aes_128_ecb(), Mode::Decrypt, &key, None).unwrap();
    unseal.pad(false);
    let mut fields = [0; 144];
    assert_eq!(
        unseal.update(&peer.output[13..141], &mut fields).unwrap(),
        128
    );
    assert_eq!(&fields[..8], b"fixture\0");
    assert_eq!(&fields[64..74], b"test-only\0");
}

/// Builds a Mac login offer with the given key group and server public value,
/// followed by an accepted account and a two-by-one `ServerInit`.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
fn mac_group_peer(generator: u16, modulus: &[u8], public: &[u8]) -> Peer {
    let mut input = b"RFB 003.889\n".to_vec();
    input.extend([2, 2, 30]);
    input.extend(generator.to_be_bytes());
    input.extend(u16::try_from(modulus.len()).unwrap().to_be_bytes());
    input.extend_from_slice(modulus);
    input.extend_from_slice(public);
    input.extend([0, 0, 0, 0, 0, 2, 0, 1]);
    input.extend(crate::wire::PixelFormat::XRGB8888_LE.to_wire());
    input.extend([0, 0, 0, 0]);
    let mut peer = peer(&[]);
    peer.input = Cursor::new(input);
    peer
}

/// Runs the Mac login with throwaway credentials and no session choice.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
fn mac_group_login(peer: &mut Peer) -> io::Result<MacLogin> {
    super::apple::login(
        peer,
        || Ok(fixture_mac_credentials()),
        |_| panic!("no session choice was offered"),
    )
}

/// A larger published group (RFC 3526, 2048 bits) completes the same exchange.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_accepts_a_larger_standard_group() {
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::hash::{MessageDigest, hash};
    use openssl::symm::{Cipher, Crypter, Mode};

    let modulus = BigNum::get_rfc3526_prime_2048().unwrap().to_vec();
    assert_eq!(modulus.len(), 256);
    let mut public = [0; 256];
    public[255] = 8;
    let mut peer = mac_group_peer(2, &modulus, &public);
    assert_eq!(
        mac_group_login(&mut peer).unwrap(),
        MacLogin {
            width: 2,
            height: 1
        }
    );
    assert_eq!(peer.output.len(), 13 + 128 + 256 + 1);

    // The fixture's secret is 3 and its public value is 2^3, so the shared
    // value is the client's public value cubed.
    let client_public = BigNum::from_slice(&peer.output[141..397]).unwrap();
    let mut shared = BigNum::new().unwrap();
    shared
        .mod_exp(
            &client_public,
            &BigNum::from_u32(3).unwrap(),
            &BigNum::from_slice(&modulus).unwrap(),
            &mut BigNumContext::new().unwrap(),
        )
        .unwrap();
    let key = hash(MessageDigest::md5(), &shared.to_vec_padded(256).unwrap()).unwrap();
    let mut unseal = Crypter::new(Cipher::aes_128_ecb(), Mode::Decrypt, &key, None).unwrap();
    unseal.pad(false);
    let mut fields = [0; 144];
    unseal.update(&peer.output[13..141], &mut fields).unwrap();
    assert_eq!(&fields[..8], b"fixture\0");
    assert_eq!(&fields[64..74], b"test-only\0");
}

/// Groups outside the allow-list are refused before any account field is sent.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_refuses_unlisted_key_groups() {
    let prime = mac_test_modulus_bytes();
    let mut padded = vec![0];
    padded.extend_from_slice(&prime);
    let mut eight = [0; 129];
    eight[128] = 8;
    let cases: [(&str, u16, &[u8], &[u8]); 4] = [
        ("composite 2^1024 - 1", 2, &[255; 128], &eight[1..]),
        ("generator 5", 5, &prime, &eight[1..]),
        ("generator 0", 0, &prime, &eight[1..]),
        ("zero-padded prime", 2, &padded, &eight),
    ];
    for (name, generator, modulus, public) in cases {
        let mut peer = mac_group_peer(generator, modulus, public);
        let error = mac_group_login(&mut peer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}");
        assert_eq!(
            error.to_string(),
            "The Mac offered an unsupported Screen Sharing key group",
            "{name}"
        );
        assert_eq!(
            peer.output, b"RFB 003.889\n\x1e",
            "{name} sent account bytes"
        );
    }
}

/// Server public values outside 2..=p-2 are refused even in a listed group.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_refuses_out_of_range_public_values() {
    let prime = mac_test_modulus_bytes();
    let mut minus_one = prime;
    minus_one[127] -= 1;
    let mut one = [0; 128];
    one[127] = 1;
    for (name, public) in [
        ("zero", [0; 128]),
        ("one", one),
        ("p - 1", minus_one),
        ("p", prime),
    ] {
        let mut peer = mac_group_peer(2, &prime, &public);
        let error = mac_group_login(&mut peer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}");
        assert_eq!(
            error.to_string(),
            "Invalid Screen Sharing exchange parameters",
            "{name}"
        );
        assert_eq!(
            peer.output, b"RFB 003.889\n\x1e",
            "{name} sent account bytes"
        );
    }
}

/// Adds a scripted session exchange after a valid Apple login and extended name.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
fn mac_choice_peer(exchange: &[u8]) -> Peer {
    let mut input = b"RFB 003.889\n\x01\x1e".to_vec();
    input.extend([0, 2, 0, 128]);
    input.extend_from_slice(&mac_test_modulus_bytes());
    input.extend([0; 127]);
    input.push(8);
    input.extend([0, 0, 0, 0, 0, 2, 0, 1]);
    input.extend(PixelFormat::XRGB8888_LE.to_wire());
    input.extend(22_u32.to_be_bytes());
    let mut capabilities = [0; 22];
    capabilities[5] = 4;
    input.extend(capabilities);
    input.extend(exchange);
    let mut peer = peer(&[]);
    peer.input = Cursor::new(input);
    peer
}

/// The 1024-bit MODP Group 2 prime keeps the Apple login peers in a prime field.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
const MAC_TEST_MODULUS_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381",
    "FFFFFFFFFFFFFFFF",
);

/// Converts the fixed RFC 2409 Group 2 prime to the wire bytes used by login fixtures.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
fn mac_test_modulus_bytes() -> [u8; 128] {
    use openssl::bn::BigNum;

    BigNum::from_hex_str(MAC_TEST_MODULUS_HEX)
        .unwrap()
        .to_vec_padded(128)
        .unwrap()
        .try_into()
        .expect("the 1024-bit group prime is exactly 128 bytes")
}

/// Supplies only throwaway credentials to the scripted session exchanges.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
fn fixture_mac_credentials() -> (zeroize::Zeroizing<String>, zeroize::Zeroizing<String>) {
    (
        zeroize::Zeroizing::new("fixture".into()),
        zeroize::Zeroizing::new("test-only".into()),
    )
}

/// A full Apple offer must get an explicit selection before login finishes.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_answers_the_post_init_offer() {
    let mut peer = mac_choice_peer(&[
        0, 10, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, // Only the login session is offered.
        0, 6, 0, 1, 0, 0, 0, 2, // Pending approval.
        0, 6, 0, 1, 0, 0, 0, 4, // Granted.
    ]);
    super::apple::login(
        &mut peer,
        || Ok(fixture_mac_credentials()),
        |offer| {
            assert!(!offer.share_display);
            assert!(offer.login_session);
            Some(MacSessionChoice::LoginSession)
        },
    )
    .unwrap();
    let mut command = [0; 74];
    command[..10].copy_from_slice(&[0, 72, 0, 1, 0, 0, 0, 0, 2, 0]);
    assert_eq!(peer.output.len(), 270 + command.len());
    assert!(peer.output.ends_with(&command));
}

/// Console requests preserve the Mac's denial and never retry as a different choice.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_does_not_retry_a_refused_share() {
    let mut peer = mac_choice_peer(&[
        0, 12, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, b'x', 0, // Request-only share.
        0, 6, 0, 1, 0, 0, 0, 1, // Denied.
    ]);
    assert_eq!(
        super::apple::login(
            &mut peer,
            || Ok(fixture_mac_credentials()),
            |offer| {
                assert!(offer.request_share);
                assert!(!offer.share_display);
                assert!(!offer.login_session);
                Some(MacSessionChoice::RequestShare)
            }
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied,
    );
    let request = &peer.output[270..];
    assert_eq!(request.len(), 74);
    assert_eq!(&request[..12], &[0, 72, 0, 1, 0, 0, 0, 0, 0, 0, b'x', 0]);
}

/// Oversized offers, unoffered actions, and cancellation send no selection bytes.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_rejects_invalid_or_cancelled_choices_before_writing() {
    let mut bad = mac_choice_peer(&[0, 75]);
    let no_prompt = |_| panic!("oversized offer must not reach the selector");
    assert_eq!(
        super::apple::login(&mut bad, || Ok(fixture_mac_credentials()), no_prompt)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(bad.output.len(), 270);
    for choice in [None, Some(MacSessionChoice::ShareDisplay)] {
        let mut peer = mac_choice_peer(&[0, 10, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0]);
        assert_eq!(
            super::apple::login(&mut peer, || Ok(fixture_mac_credentials()), |_| choice)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
        );
        assert_eq!(peer.output.len(), 270);
    }
}

/// A short extended name that declares session choice cannot bypass that choice.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_rejects_a_truncated_choice_marker() {
    let mut peer = mac_choice_peer(&[]);
    let input = peer.input.get_mut();
    let size = input.len() - 26;
    input[size..size + 4].copy_from_slice(&6_u32.to_be_bytes());
    input.truncate(size + 10);
    let result = super::apple::login(
        &mut peer,
        || Ok(fixture_mac_credentials()),
        |_| panic!("truncated extension must not ask for selection"),
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(peer.output.len(), 270);
}

/// Unavailable Apple account login refuses before asking for stored credentials.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_refuses_a_password_only_downgrade() {
    for banner in [b"RFB 003.889\n", b"RFB 003.008\n"] {
        let mut peer = peer(&[]);
        peer.input = Cursor::new([&banner[..], b"\x01\x02"].concat());
        assert_eq!(
            super::apple::login(
                &mut peer,
                || panic!("credentials must not be requested"),
                |_| panic!("selector must not be called")
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(&peer.output, banner);
    }
}

/// Similar or malformed banners cannot select the Apple account exchange.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[test]
fn mac_login_rejects_unknown_banners_before_credential_fetch() {
    for banner in [
        b"RFB 003.888\n",
        b"RFB 003.890\n",
        b"RFB 003.889\r",
        b"RFB 003.007\n",
    ] {
        let mut peer = peer(&[]);
        peer.input = Cursor::new([&banner[..], b"\x01\x1e"].concat());
        assert_eq!(
            super::apple::login(
                &mut peer,
                || panic!("credentials must not be requested"),
                |_| panic!("selector must not be called")
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(peer.output, [] as [u8; 0]);
    }
}

/// The standard console path refuses the Apple banner even if the peer offers None.
#[test]
fn standard_console_rejects_the_apple_banner() {
    let mut stream = peer(&[]);
    stream.input.get_mut()[..12].copy_from_slice(b"RFB 003.889\n");
    assert!(
        matches!(Client::open(&mut stream), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
    assert_eq!(stream.output, [] as [u8; 0]);
}

/// Uses Latin-1 for base clipboard messages and keeps contents out of debug output.
#[test]
fn clipboard_uses_latin1_and_redacts_debug() {
    let mut client = open_allowed(peer(&[3, 0, 0, 0, 0, 0, 0, 2, b'a', 233])).unwrap();
    let event = client.receive().unwrap();
    assert_eq!(format!("{event:?}"), "Clipboard");
    assert!(matches!(event, Event::Clipboard(text) if text == "aé"));
    assert!(client.send_clipboard("snowman ☃").is_err());
    client.send_clipboard("aé").unwrap();
    assert!(
        client
            .io
            .output
            .ends_with(&[6, 0, 0, 0, 0, 0, 0, 2, b'a', 233])
    );
}

/// Runs the fuzz entry point on known complete and truncated updates.
#[test]
fn streaming_fuzz_entry_exercises_fragmented_frames() {
    let bytes = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 3, 2, 1, 0, 6, 5, 4, 0,
    ];
    assert_eq!(exercise_client(&bytes, 1), 1);
    assert_eq!(exercise_client(&bytes[..23], 1), 0);
}

/// A different local process cannot enter the None handshake or receive any RFB bytes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn refuses_wrong_console_process_before_handshake() {
    use std::fs::{self, DirBuilder};
    use std::os::unix::{fs::DirBuilderExt as _, net::UnixListener};

    let directory = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("vnc-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let trial = || {
        let path = directory.join("console");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let result = Client::connect_local(
            &path,
            nix::unistd::geteuid().as_raw(),
            std::process::id() + 1,
        );
        let (mut peer, _) = listener.accept().unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).unwrap();
        (result, bytes)
    };
    let (result, bytes) = trial();
    fs::remove_dir_all(directory).unwrap();
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(bytes, [] as [u8; 0]);
}

/// An admitted OS socket yields while idle and still delivers authorized input.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn admitted_console_stream_stays_nonblocking_after_handshake() {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::fs::{self, DirBuilder};
    use std::os::unix::{fs::DirBuilderExt as _, net::UnixListener};

    let directory = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("vnc-idle-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let path = directory.join("console");
    let listener = UnixListener::bind(&path).unwrap();
    let console = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(peer(&[]).input.get_ref()).unwrap();
        let mut messages = Vec::new();
        socket.read_to_end(&mut messages).unwrap();
        messages
    });
    let deadline = Instant::now() + packet::MESSAGE_TIMEOUT;
    let mut client = Client::connect_local_before(
        &path,
        nix::unistd::geteuid().as_raw(),
        std::process::id(),
        deadline,
    )
    .unwrap();
    let flags = OFlag::from_bits_truncate(fcntl(&client, FcntlArg::F_GETFL).unwrap());
    client
        .set_access(Access {
            control: true,
            ..Access::default()
        })
        .unwrap();
    assert_eq!(
        client.receive().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(client.receive_deadline(), Some(deadline));
    client.key(65, true).unwrap();
    client.detach().unwrap();
    assert_eq!(
        client.receive_at(|| deadline).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    drop(client);
    let messages = console.join().unwrap();
    fs::remove_dir_all(directory).unwrap();
    assert!(flags.contains(OFlag::O_NONBLOCK));
    assert!(messages.ends_with(&[4, 1, 0, 0, 0, 0, 0, 65, 4, 0, 0, 0, 0, 0, 0, 65]));
}
