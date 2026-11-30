//! Capture cancellation must release both native pipe writes and reply waits before worker joins [D203,#146].
#![cfg(feature = "desktop")]
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]
use infraternal_plugin_desktop::protocol;
#[allow(dead_code)]
#[path = "../src/native.rs"]
mod native;

// A sibling fork can inherit another test's still-open executable writer until
// exec closes CLOEXEC descriptors. Publish and spawn under one lock, then release
// it before exercising cancellation/deadlines so those operations stay parallel.
static FIXTURE_PUBLICATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Cancellation must release native writes and reply waits before their worker joins.
#[test]
fn cancelled_capture_releases_native_write_and_reply_waits() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };
    let root =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| PathBuf::from("target"), PathBuf::from);
    for mode in ["write", "reply", "clock"] {
        let publication = FIXTURE_PUBLICATION.lock().unwrap();
        let dir = root.join(format!(
            "desktop-native-cancel-{mode}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let executable = dir.join("native-fixture.py");
        let read = if mode == "write" {
            "source.read(1)"
        } else {
            "length, = struct.unpack('>I', source.read(4))\nsource.read(length)"
        };
        fs::write(
            &executable,
            format!(
                "#!/usr/bin/env python3\n{}# Role: block at a known native write or reply boundary.\nimport signal, struct, sys\npublish_marker(sys.argv[0] + '.started', b'started')\nsource = sys.stdin.buffer\n{read}\npublish_marker(sys.argv[0] + '.ready', b'ready')\nsignal.pause()\n",
                include_str!("fixtures/atomic_marker.py")
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let mut companion = native::Native::spawn(&executable).unwrap();
        drop(publication);
        // Wait for the Python interpreter to start before opening the timed
        // encode/call worker. Under heavy CPU load interpreter startup can
        // exceed the three-second product operation deadline and retire the
        // companion before the fixture ever reaches its read boundary (#682).
        let started_marker = executable.with_extension("py.started");
        let start_deadline = Instant::now() + Duration::from_secs(60);
        while !started_marker.exists() && Instant::now() < start_deadline {
            // sleep: poll for the fixture's startup marker; the loop is bounded above.
            std::thread::sleep(Duration::from_millis(5));
        }
        let was_started = started_marker.exists();
        if !was_started {
            drop(companion);
            fs::remove_dir_all(&dir).unwrap();
            panic!("fixture did not start before {mode} boundary");
        }
        let cancellation = Arc::new(AtomicBool::new(false));
        companion.cancel_on(Arc::clone(&cancellation));
        let (sent, received) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let reply = if mode == "clock" {
                companion.call(protocol::Kind::Status, b"{}")
            } else {
                companion.encode(&vec![0; 512 * 512 * 4], 512, 512, 1, true)
            };
            // Include the native owner's teardown in the completion proof.
            drop(companion);
            sent.send(reply).unwrap();
        });
        let ready = executable.with_extension("py.ready");
        // Event wait for the fixture to reach its blocking boundary. Break
        // early if the worker already returned so a failure does not wait 60 s.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut early = None;
        while !ready.exists() && Instant::now() < deadline {
            if let Ok(reply) = received.try_recv() {
                early = Some(reply);
                break;
            }
            // sleep: poll for the fixture's ready marker; the loop is bounded above.
            std::thread::sleep(Duration::from_millis(5));
        }
        let started = Instant::now();
        cancellation.store(true, Ordering::Release);
        // A cancelled worker returns `ConnectionAborted`; one that ignored the
        // cancellation would return `TimedOut` after the three-second deadline, which
        // the kind assertion below still rejects. The bound therefore only needs to
        // survive load, not to separate the two outcomes.
        let completed = match early {
            Some(reply) => Ok(reply),
            None => received.recv_timeout(Duration::from_secs(20)),
        };
        // A failed assertion still joins after the ordinary three-second deadline
        // and native retirement, so this fixture cannot leave a worker behind.
        worker.join().unwrap();
        let was_ready = ready.exists();
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            was_ready,
            "fixture did not reach {mode} boundary (worker={completed:?})"
        );
        assert!(
            completed.is_ok(),
            "{mode} cancellation did not retire the native worker: {:?}",
            started.elapsed()
        );
        assert_eq!(
            completed.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
    }
}

/// A slow control companion must share one bounded deadline across write and reply waits.
#[test]
fn slow_write_and_reply_share_one_operation_deadline() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{Duration, Instant},
    };
    let root =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| PathBuf::from("target"), PathBuf::from);
    let publication = FIXTURE_PUBLICATION.lock().unwrap();
    let dir = root.join(format!("desktop-native-budget-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let executable = dir.join("native-fixture.py");
    fs::write(
        &executable,
        r"#!/usr/bin/env python3
# Role: delay both drain and reply; each delay alone fits the operation budget.
import struct, sys, time
time.sleep(1.7)
source = sys.stdin.buffer
length, = struct.unpack('>I', source.read(4))
source.read(length)
time.sleep(1.7)
payload = bytes(8) + b'\x01e'
sys.stdout.buffer.write(struct.pack('>IBB', len(payload)+2, 1, 70) + payload)
sys.stdout.buffer.flush()
",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let mut companion = native::Native::spawn(&executable).unwrap();
    drop(publication);
    let started = Instant::now();
    let reply = companion.encode(&vec![0; 512 * 512 * 4], 512, 512, 1, true);
    let elapsed = started.elapsed();
    drop(companion);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(reply.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_secs(4),
        "write and reply exceeded their shared deadline: {elapsed:?}"
    );
}

/// EOF cleanup must finish before the native control companion retires.
#[test]
fn timed_out_control_companion_gets_eof_cleanup_before_retirement() {
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
    let root =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| PathBuf::from("target"), PathBuf::from);
    let publication = FIXTURE_PUBLICATION.lock().unwrap();
    let dir = root.join(format!("desktop-native-eof-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let executable = dir.join("native-fixture.py");
    fs::write(
        &executable,
        concat!(
            "#!/usr/bin/env python3\n",
            include_str!("fixtures/atomic_marker.py"),
            r#"# Role: acknowledge cleanup only after the controller closes its input.
import struct, sys
# Tell the test the interpreter is up before the call's deadline starts.
publish_marker(sys.argv[0] + '.ready', b'ready')
source = sys.stdin.buffer
length, = struct.unpack('>I', source.read(4))
source.read(length)
if source.read(4) == b'':
    publish_marker(sys.argv[0] + '.restored', b'restored')
"#,
        ),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let mut companion = native::Native::spawn(&executable).unwrap();
    drop(publication);
    // Event wait: interpreter start-up is load-stretched. The call below must
    // time out against a running companion, and retirement's three-second grace
    // for EOF cleanup must not also pay for the interpreter's start-up.
    let ready = executable.with_extension("py.ready");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture did not start"
        );
        // sleep: poll for the fixture's ready marker; the loop is bounded above.
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let reply = companion.call(protocol::Kind::List, b"{}");
    // Drop joins retirement, so this assertion observes completed child cleanup.
    drop(companion);
    let restored = executable.with_extension("py.restored").exists();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(reply.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(
        restored,
        "timed-out control companion was stopped before its EOF cleanup"
    );
}
