//! Integration tests and real TCP loopback benchmark for Secrets 64 KiB binary streams (#609).
//!
//! Verifies:
//! 1. `PluginDescriptor.streams` declares read/write streams while `MAX_ACTION_BYTES` (8 KiB)
//!    is unchanged and `get_chunk`/`put_chunk` fallback actions remain available.
//! 2. Snapshot isolation: a concurrent conditional write (`rename`) while a `VaultReadStream`
//!    is mid-flight never tears or aborts the open download.
//! 3. Bounded staged-file limits: per-actor and global stream/byte caps, frame/size bounds,
//!    idle + grant expiry, role-disable refusal, and temp-file cleanup on `Drop`.
//! 4. End-to-end 15 MiB vault streaming over a real `TcpListener`/`TcpStream` loopback socket
//!    (also runnable inside a `tc netem` 50 ms RTT namespace with `SECRETS_NETEM_BENCH=1`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_api::{AgentPlugin as _, MAX_ACTION_BYTES};
use infraternal_plugin_secrets::test_support::seal_vault_envelope;
use infraternal_plugin_secrets::{
    auth::{TransferAction, TransferAuthority, TransferGrant},
    envelope::{VaultEnvelope, VaultId, VaultKey, verify_and_open_vault_envelope},
    plugin::{
        DESCRIPTOR, MAX_VAULT_CHUNK_BYTES, OpenReadStreamRequest, OpenWriteStreamRequest,
        OpenWriteStreamResponse, PutChunkRequest, SecretsAgentPlugin, VAULT_GET_CHUNK_ACTION,
        VAULT_OPEN_READ_STREAM_ACTION, VAULT_OPEN_WRITE_STREAM_ACTION, VAULT_PUT_CHUNK_ACTION,
        VAULT_READ_STREAM_ID, VAULT_WRITE_STREAM_ID,
    },
    store::{SecretsNodeStore, StorageError},
    stream::{
        MAX_STREAM_ENVELOPE_BYTES, MAX_STREAM_STAGED_BYTES_PER_ACTOR, STREAM_FRAME_BYTES,
        STREAM_WRITE_IDLE_SECS, VaultReadStream, VaultReadStreamHeader, VaultWriteStream,
        active_write_stream_stats, read_stream_frame, write_stream_frame,
    },
};
// Only the Linux-only sweep tests use these at file scope; elsewhere they would be unused.
#[cfg(target_os = "linux")]
use infraternal_plugin_secrets::stream::{
    MAX_ACTIVE_READ_STREAMS_PER_ACTOR, STREAM_READ_IDLE_SECS, active_read_stream_count,
};
use std::{
    io::{BufReader, BufWriter, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    thread,
    time::Instant,
};

/// Creates a temporary Secrets node store with the `secrets` role enabled for stream tests.
///
/// The store is rooted at the temporary folder itself, so that folder is made
/// `0700` as a host's vault folder is: the store refuses a vault folder that
/// group or others may enter (it no longer chmods one into shape), and a
/// temporary folder starts with the umask's wider mode.
fn test_store(prefix: &str) -> (tempfile::TempDir, TransferAuthority, SecretsNodeStore) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("tempdir");
    let auth = TransferAuthority::from_bytes([0x5au8; 32]);
    let store = SecretsNodeStore::new("node-stream-test", dir.path().to_path_buf(), auth.clone());
    store.set_role_enabled(true);
    (dir, auth, store)
}

/// Issues a signed write [`TransferGrant`] for `actor_id` and `vault_id`.
fn issue_write_grant(
    auth: &TransferAuthority,
    actor_id: &str,
    vault_id: &VaultId,
    expected_generation: u64,
    request_id: &str,
    expires_at: i64,
) -> TransferGrant {
    auth.issue(
        "node-stream-test",
        vault_id,
        TransferAction::Write,
        Some(expected_generation),
        actor_id,
        request_id,
        expires_at,
    )
    .expect("issue write grant")
}

/// Issues a signed read [`TransferGrant`] for `actor_id` and `vault_id`.
fn issue_read_grant(
    auth: &TransferAuthority,
    actor_id: &str,
    vault_id: &VaultId,
    request_id: &str,
    expires_at: i64,
) -> TransferGrant {
    auth.issue(
        "node-stream-test",
        vault_id,
        TransferAction::Read,
        None,
        actor_id,
        request_id,
        expires_at,
    )
    .expect("issue read grant")
}

/// Verifies `PluginDescriptor.streams` declares read/write streams while `MAX_ACTION_BYTES` stays 8 KiB.
#[test]
fn descriptor_declares_read_and_write_streams_within_8k_action_limit() {
    // Global MAX_ACTION_BYTES stays 8 KiB unchanged.
    assert_eq!(MAX_ACTION_BYTES, 8 * 1024);

    // Descriptor declares both streams on PluginDescriptor.streams.
    assert!(
        DESCRIPTOR
            .streams
            .iter()
            .any(|stream| stream.id == VAULT_READ_STREAM_ID)
    );
    assert!(
        DESCRIPTOR
            .streams
            .iter()
            .any(|stream| stream.id == VAULT_WRITE_STREAM_ID)
    );

    // open_read_stream and open_write_stream link to their StreamDef IDs.
    let open_read = DESCRIPTOR
        .actions
        .iter()
        .find(|action| action.id == VAULT_OPEN_READ_STREAM_ACTION)
        .expect("open_read_stream action");
    assert_eq!(open_read.opens, Some(VAULT_READ_STREAM_ID));

    let open_write = DESCRIPTOR
        .actions
        .iter()
        .find(|action| action.id == VAULT_OPEN_WRITE_STREAM_ACTION)
        .expect("open_write_stream action");
    assert_eq!(open_write.opens, Some(VAULT_WRITE_STREAM_ID));

    // Chunked fallback actions remain present.
    assert!(
        DESCRIPTOR
            .actions
            .iter()
            .any(|action| action.id == VAULT_GET_CHUNK_ACTION)
    );
    assert!(
        DESCRIPTOR
            .actions
            .iter()
            .any(|action| action.id == VAULT_PUT_CHUNK_ACTION)
    );

    // Control request and response messages stay well below MAX_ACTION_BYTES.
    let (_dir, issuer, store) = test_store("secrets-stream-desc-");
    let vault_id = VaultId::generate().expect("os random");
    let dek = VaultKey::from_bytes([0x41u8; 32]);
    let env = seal_vault_envelope(&vault_id, 1, &dek, "req-init", b"hello stream").expect("seal");
    let raw = serde_json::to_vec(&env).expect("json");
    let now = 1_700_000_000i64;
    let wgrant = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-init", now + 120);
    store.put_conditional(&wgrant, 0, &env, now).expect("seed");

    let mut plugin = SecretsAgentPlugin::new(store);
    let rgrant = issue_read_grant(&issuer, "actor-a", &vault_id, "req-r1", now + 120);
    let read_req = serde_json::to_vec(&OpenReadStreamRequest {
        grant: rgrant,
        vault_id: vault_id.clone(),
    })
    .expect("read req");
    assert!(read_req.len() <= MAX_ACTION_BYTES);
    let read_resp = plugin
        .call_at(VAULT_OPEN_READ_STREAM_ACTION, &read_req, now)
        .expect("open read stream");
    assert!(read_resp.len() <= MAX_ACTION_BYTES);
    let header: VaultReadStreamHeader = serde_json::from_slice(&read_resp).expect("header");
    assert_eq!(header.generation, 1);
    assert_eq!(header.total_bytes, raw.len());

    let wgrant2 = issue_write_grant(&issuer, "actor-a", &vault_id, 1, "req-w2", now + 120);
    let write_req = serde_json::to_vec(&OpenWriteStreamRequest {
        grant: wgrant2,
        vault_id,
        expected_generation: 1,
        request_id: "req-w2".to_owned(),
        total_bytes: raw.len(),
    })
    .expect("write req");
    assert!(write_req.len() <= MAX_ACTION_BYTES);
    let write_resp = plugin
        .call_at(VAULT_OPEN_WRITE_STREAM_ACTION, &write_req, now)
        .expect("open write stream");
    assert!(write_resp.len() <= MAX_ACTION_BYTES);
    let ack: OpenWriteStreamResponse = serde_json::from_slice(&write_resp).expect("ack");
    assert_eq!(ack.max_frame_bytes, STREAM_FRAME_BYTES);
    assert_eq!(ack.total_bytes, raw.len());
    assert!(
        plugin
            .present(VAULT_OPEN_READ_STREAM_ACTION, &read_resp, 80)
            .is_ok()
    );
    assert!(
        plugin
            .present(VAULT_OPEN_WRITE_STREAM_ACTION, &write_resp, 80)
            .is_ok()
    );
}

/// Verifies a concurrent conditional write (`rename`) never tears or aborts an open read stream.
#[test]
fn read_stream_is_snapshot_isolated_across_concurrent_write() {
    let (_dir, issuer, store) = test_store("secrets-stream-iso-");
    let vault_id = VaultId::generate().expect("os random");
    let dek = VaultKey::from_bytes([0x52u8; 32]);
    let now = 1_700_000_000i64;

    // Seed generation 1 (> 3 frames of 64 KiB).
    let gen1_plain = vec![0x11u8; 200 * 1024];
    let gen1_env = seal_vault_envelope(&vault_id, 1, &dek, "req-g1", &gen1_plain).expect("seal g1");
    let wgrant1 = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-g1", now + 120);
    store
        .put_conditional(&wgrant1, 0, &gen1_env, now)
        .expect("put g1");

    // Open read stream on generation 1 and read only the first 64 KiB frame.
    let plugin = SecretsAgentPlugin::new(store.clone());
    let rgrant1 = issue_read_grant(&issuer, "actor-a", &vault_id, "req-r1", now + 120);
    let read_req = serde_json::to_vec(&OpenReadStreamRequest {
        grant: rgrant1,
        vault_id: vault_id.clone(),
    })
    .expect("read req");
    let (mut stream, header_json) = plugin
        .open_read_stream(&read_req, now)
        .expect("open read stream");
    let header: VaultReadStreamHeader = serde_json::from_slice(&header_json).expect("header");
    assert_eq!(header.generation, 1);

    let first_frame = stream
        .next_frame(now)
        .expect("frame 1")
        .expect("non-empty frame 1");
    assert_eq!(first_frame.len(), STREAM_FRAME_BYTES);
    let mut assembled = first_frame;

    // Concurrently commit generation 2 via atomic rename while read stream is mid-flight.
    let gen2_plain = vec![0x22u8; 260 * 1024];
    let gen2_env = seal_vault_envelope(&vault_id, 2, &dek, "req-g2", &gen2_plain).expect("seal g2");
    let wgrant2 = issue_write_grant(&issuer, "actor-b", &vault_id, 1, "req-g2", now + 120);
    store
        .put_conditional(&wgrant2, 1, &gen2_env, now)
        .expect("put g2");

    // Finish draining the original read stream: must complete with exact gen 1 bytes, no tear or abort.
    while let Some(frame) = stream.next_frame(now).expect("next frame") {
        assert!(frame.len() <= STREAM_FRAME_BYTES);
        assembled.extend_from_slice(&frame);
    }
    assert_eq!(assembled.len(), header.total_bytes);
    let decoded_g1: VaultEnvelope = serde_json::from_slice(&assembled).expect("decode g1");
    assert_eq!(decoded_g1.generation, 1);
    let opened_g1 =
        verify_and_open_vault_envelope(&decoded_g1, &vault_id, 0, &dek).expect("open g1");
    assert_eq!(opened_g1.as_slice(), gen1_plain.as_slice());

    // A fresh read stream opened after the rename sees generation 2 cleanly.
    let rgrant2 = issue_read_grant(&issuer, "actor-a", &vault_id, "req-r2", now + 120);
    let mut stream2 = VaultReadStream::open(&store, &rgrant2, &vault_id, now).expect("open g2");
    assert_eq!(stream2.header().generation, 2);
    let mut assembled_g2 = Vec::with_capacity(stream2.header().total_bytes);
    while let Some(frame) = stream2.next_frame(now).expect("frame g2") {
        assembled_g2.extend_from_slice(&frame);
    }
    let decoded_g2: VaultEnvelope = serde_json::from_slice(&assembled_g2).expect("decode g2");
    assert_eq!(decoded_g2.generation, 2);
    assert_eq!(
        verify_and_open_vault_envelope(&decoded_g2, &vault_id, 1, &dek)
            .expect("open g2")
            .as_slice(),
        gen2_plain.as_slice()
    );
}

/// Verifies `VaultReadStream::next_frame` enforces mid-stream role disable, grant expiry,
/// idle stall timeout, hard lifetime deadline, and per-actor read concurrency caps (J1468 P1-2).
#[test]
fn read_stream_enforces_mid_stream_role_disable_expiry_timeouts_and_concurrency() {
    use infraternal_plugin_secrets::stream::{
        MAX_ACTIVE_READ_STREAMS_PER_ACTOR, MAX_STREAM_READ_LIFETIME_SECS, STREAM_READ_IDLE_SECS,
        active_read_stream_count,
    };

    let (_dir, issuer, store) = test_store("secrets-stream-read-lim-");
    let vault_id = VaultId::generate().expect("os random");
    let dek = VaultKey::from_bytes([0x61u8; 32]);
    let now = 1_700_000_000i64;
    let plain = vec![0x44u8; 256 * 1024];
    let env = seal_vault_envelope(&vault_id, 1, &dek, "req-rlim", &plain).expect("seal");
    let wgrant = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-rlim", now + 600);
    store.put_conditional(&wgrant, 0, &env, now).expect("seed");

    // 1. Mid-stream role disable immediately refuses next_frame.
    let g1 = issue_read_grant(&issuer, "actor-a", &vault_id, "req-r1", now + 600);
    let mut rs1 = VaultReadStream::open(&store, &g1, &vault_id, now).expect("open rs1");
    assert!(rs1.next_frame(now).expect("frame 1").is_some());
    store.set_role_enabled(false);
    assert!(matches!(
        rs1.next_frame(now),
        Err(StorageError::RoleDisabled)
    ));
    drop(rs1);
    store.set_role_enabled(true);

    // 2. Mid-stream grant expiry (< idle timeout) refuses next_frame.
    let g_short = issue_read_grant(&issuer, "actor-a", &vault_id, "req-short", now + 10);
    let mut rs_short =
        VaultReadStream::open(&store, &g_short, &vault_id, now).expect("open rs_short");
    assert!(rs_short.next_frame(now).expect("frame 1").is_some());
    assert!(matches!(
        rs_short.next_frame(now + 11),
        Err(StorageError::Unauthorized(_))
    ));
    drop(rs_short);

    // 3. Idle stall timeout (30 s) and hard lifetime deadline (120 s) refuse next_frame.
    let g_long = issue_read_grant(&issuer, "actor-a", &vault_id, "req-long", now + 600);
    let mut rs_idle = VaultReadStream::open(&store, &g_long, &vault_id, now).expect("open rs_idle");
    assert!(rs_idle.next_frame(now).expect("frame 1").is_some());
    assert!(matches!(
        rs_idle.next_frame(now + STREAM_READ_IDLE_SECS + 1),
        Err(StorageError::Unauthorized(_))
    ));
    drop(rs_idle);

    let mut rs_life = VaultReadStream::open(&store, &g_long, &vault_id, now).expect("open rs_life");
    // Touch every 25 s; past MAX_STREAM_READ_LIFETIME_SECS (120 s) it must still expire.
    assert!(rs_life.next_frame(now + 25).expect("f1").is_some());
    assert!(rs_life.next_frame(now + 50).expect("f2").is_some());
    assert!(rs_life.next_frame(now + 75).expect("f3").is_some());
    assert!(rs_life.next_frame(now + 100).expect("f4").is_some());
    assert!(matches!(
        rs_life.next_frame(now + MAX_STREAM_READ_LIFETIME_SECS + 1),
        Err(StorageError::Unauthorized(_))
    ));
    drop(rs_life);

    // 4. Per-actor concurrency cap (4) blocks 5th concurrent read stream for same actor;
    // another actor succeeds, and dropping releases slots back to 0.
    let mut held = Vec::new();
    for i in 0..MAX_ACTIVE_READ_STREAMS_PER_ACTOR {
        let g = issue_read_grant(
            &issuer,
            "actor-a",
            &vault_id,
            &format!("req-c-{i}"),
            now + 600,
        );
        held.push(VaultReadStream::open(&store, &g, &vault_id, now).expect("open slot"));
    }
    assert_eq!(
        active_read_stream_count(&store),
        MAX_ACTIVE_READ_STREAMS_PER_ACTOR
    );
    let g_extra = issue_read_grant(&issuer, "actor-a", &vault_id, "req-c-extra", now + 600);
    assert!(matches!(
        VaultReadStream::open(&store, &g_extra, &vault_id, now),
        Err(StorageError::ConditionalMismatch)
    ));
    let g_other = issue_read_grant(&issuer, "actor-b", &vault_id, "req-other", now + 600);
    let rs_other =
        VaultReadStream::open(&store, &g_other, &vault_id, now).expect("other actor succeeds");
    assert_eq!(
        active_read_stream_count(&store),
        MAX_ACTIVE_READ_STREAMS_PER_ACTOR + 1
    );
    drop(held);
    drop(rs_other);
    assert_eq!(active_read_stream_count(&store), 0);
}

/// Verifies staged-file slot/byte caps, anti-drip expiry, role-disable refusal, and temp cleanup on drop.
#[test]
fn write_stream_enforces_staged_file_limits_expiry_and_drop_cleanup() {
    let (_dir, issuer, store) = test_store("secrets-stream-limits-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;

    // 1. Zero and oversized total_bytes are rejected before creating any staging file.
    let g_zero = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-0", now + 120);
    assert!(matches!(
        VaultWriteStream::open(&store, &g_zero, &vault_id, 0, "req-0", 0, now),
        Err(StorageError::ConditionalMismatch)
    ));
    assert!(matches!(
        VaultWriteStream::open(
            &store,
            &g_zero,
            &vault_id,
            0,
            "req-0",
            MAX_STREAM_ENVELOPE_BYTES + 1,
            now
        ),
        Err(StorageError::ConditionalMismatch)
    ));
    assert_eq!(active_write_stream_stats(&store), (0, 0));

    // 2. Per-actor stream count cap (2) and reserve-as-data-arrives (no 1-byte DoS).
    let g_a1 = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-a1", now + 600);
    let g_a2 = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-a2", now + 600);
    let g_a3 = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-a3", now + 600);
    let mut s_a1 =
        VaultWriteStream::open(&store, &g_a1, &vault_id, 0, "req-a1", 20 * 1024 * 1024, now)
            .expect("a1");
    let s_a1_path = s_a1.staging_path().to_path_buf();
    assert!(s_a1_path.exists());
    // Writing 1 byte with declared 20 MiB only charges 1 byte against quota (no DoS).
    s_a1.write_frame(&[0x11u8], now).expect("1 byte a1");
    assert_eq!(active_write_stream_stats(&store), (1, 1));

    // A 1-byte drip at now + 29 does not refresh the 30 s idle timer; now + 31 fails expired.
    s_a1.write_frame(&[0x11u8], now + STREAM_WRITE_IDLE_SECS - 1)
        .expect("drip at t+29");
    assert!(matches!(
        s_a1.write_frame(&[0x11u8], now + STREAM_WRITE_IDLE_SECS + 1),
        Err(StorageError::Unauthorized(_))
    ));

    // Second concurrent stream for actor-a succeeds; 3rd is rejected by per-actor count cap (2).
    let s_a2 = VaultWriteStream::open(&store, &g_a2, &vault_id, 0, "req-a2", 16 * 1024 * 1024, now)
        .expect("a2");
    assert!(matches!(
        VaultWriteStream::open(&store, &g_a3, &vault_id, 0, "req-a3", 1024, now),
        Err(StorageError::ConditionalMismatch)
    ));

    // 3. Another actor is not blocked by actor-a's 1-byte streams.
    let grant_other = issue_write_grant(&issuer, "actor-b", &vault_id, 0, "req-b1", now + 600);
    let stream_other = VaultWriteStream::open(
        &store,
        &grant_other,
        &vault_id,
        0,
        "req-b1",
        20 * 1024 * 1024,
        now,
    )
    .expect("b1 not blocked by actor-a");
    assert_eq!(active_write_stream_stats(&store), (3, 2));

    // Dropping abandoned streams deletes their temp files and releases slots and bytes.
    drop(s_a1);
    assert!(
        !s_a1_path.exists(),
        "abandoned staging file must be deleted"
    );
    drop(s_a2);
    drop(stream_other);
    assert_eq!(active_write_stream_stats(&store), (0, 0));

    // 4. Frame bounds, idle expiry (30 s), and grant-expiry bound (< 30 s).
    let g_short = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-short", now + 10);
    let mut s_short =
        VaultWriteStream::open(&store, &g_short, &vault_id, 0, "req-short", 1024, now)
            .expect("short stream");
    // Frame > 64 KiB rejected.
    assert!(matches!(
        s_short.write_frame(&vec![0u8; STREAM_FRAME_BYTES + 1], now),
        Err(StorageError::ConditionalMismatch)
    ));
    // Frame exceeding total_bytes rejected.
    assert!(matches!(
        s_short.write_frame(&vec![0u8; 1025], now),
        Err(StorageError::ConditionalMismatch)
    ));
    // Grant expiry at now + 10 (< STREAM_WRITE_IDLE_SECS = 30) expires the stream at now + 11.
    assert!(matches!(
        s_short.write_frame(b"x", now + 11),
        Err(StorageError::Unauthorized(_))
    ));
    drop(s_short);

    let g_idle = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-idle", now + 600);
    let mut s_idle = VaultWriteStream::open(&store, &g_idle, &vault_id, 0, "req-idle", 1024, now)
        .expect("idle stream");
    assert!(matches!(
        s_idle.write_frame(b"x", now + STREAM_WRITE_IDLE_SECS + 1),
        Err(StorageError::Unauthorized(_))
    ));
    drop(s_idle);

    // 5. Role-disable mid-stream refuses writes and cleans up on drop.
    let g_role = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-role", now + 120);
    let mut s_role = VaultWriteStream::open(&store, &g_role, &vault_id, 0, "req-role", 1024, now)
        .expect("role stream");
    let role_tmp = s_role.staging_path().to_path_buf();
    store.set_role_enabled(false);
    assert!(matches!(
        s_role.write_frame(b"abc", now),
        Err(StorageError::RoleDisabled)
    ));
    drop(s_role);
    assert!(!role_tmp.exists());
    store.set_role_enabled(true);

    // 6. Full 64 KiB write stream commits atomically, supports idempotent retry, and rejects stale gen.
    // A stream never creates a vault (#830, contracts/secrets-create.md section 7), so generation 1
    // is written first through a grant and the stream writes generation 2.
    let dek = VaultKey::from_bytes([0x63u8; 32]);
    let seed = seal_vault_envelope(&vault_id, 1, &dek, "req-seed", b"seed").expect("seal");
    let g_seed = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-seed", now + 120);
    store
        .put_conditional(&g_seed, 0, &seed, now)
        .expect("seed gen 1");
    let plain = vec![0x33u8; 180 * 1024];
    let env = seal_vault_envelope(&vault_id, 2, &dek, "req-commit", &plain).expect("seal");
    let raw = serde_json::to_vec(&env).expect("json");
    let g_commit = issue_write_grant(&issuer, "actor-a", &vault_id, 1, "req-commit", now + 120);

    let mut ws = VaultWriteStream::open(
        &store,
        &g_commit,
        &vault_id,
        1,
        "req-commit",
        raw.len(),
        now,
    )
    .expect("open commit");
    for chunk in raw.chunks(STREAM_FRAME_BYTES) {
        ws.write_frame(chunk, now).expect("write frame");
    }
    let receipt = ws.finish(now).expect("finish gen 2");
    assert_eq!(receipt.generation, 2);
    assert!(!receipt.idempotent_retry);
    assert_eq!(active_write_stream_stats(&store), (0, 0));

    // Idempotent retry succeeds and leaves no stray temp file.
    let mut ws_retry = VaultWriteStream::open(
        &store,
        &g_commit,
        &vault_id,
        1,
        "req-commit",
        raw.len(),
        now,
    )
    .expect("open retry");
    let retry_tmp = ws_retry.staging_path().to_path_buf();
    for chunk in raw.chunks(STREAM_FRAME_BYTES) {
        ws_retry.write_frame(chunk, now).expect("write frame retry");
    }
    let retry_receipt = ws_retry.finish(now).expect("finish retry");
    assert!(retry_receipt.idempotent_retry);
    assert!(!retry_tmp.exists());

    // Different ciphertext at stale expected_generation=1 is rejected with StaleGeneration.
    let env_conflict =
        seal_vault_envelope(&vault_id, 2, &dek, "req-conflict", b"different").expect("seal");
    let raw_conflict = serde_json::to_vec(&env_conflict).expect("json");
    let g_conflict = issue_write_grant(&issuer, "actor-a", &vault_id, 1, "req-conflict", now + 120);
    let mut ws_conflict = VaultWriteStream::open(
        &store,
        &g_conflict,
        &vault_id,
        1,
        "req-conflict",
        raw_conflict.len(),
        now,
    )
    .expect("open conflict");
    let conflict_tmp = ws_conflict.staging_path().to_path_buf();
    for chunk in raw_conflict.chunks(STREAM_FRAME_BYTES) {
        ws_conflict.write_frame(chunk, now).expect("write frame");
    }
    assert!(matches!(
        ws_conflict.finish(now),
        Err(StorageError::StaleGeneration { current: 2 })
    ));
    assert!(!conflict_tmp.exists());
    assert_eq!(active_write_stream_stats(&store), (0, 0));
}

/// Verifies crash-orphaned `.stream.*.tmp` files are swept on role enable, expired write-stream
/// temp files are removed immediately on sweep before `Drop`, and `put_chunk` + `VaultWriteStream`
/// share one 22 MiB/actor staging cap (J1468 P2-1).
#[test]
fn write_stream_sweeps_crash_orphans_expired_temps_and_shares_chunk_budget() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};

    let (dir, issuer, store) = test_store("secrets-stream-p2-1-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;

    // 1. Crash-orphaned `.stream.*.tmp` file is swept automatically when `set_role_enabled(true)` runs.
    let orphan = dir.path().join(".stream.orphan.0123456789abcdef.tmp");
    std::fs::write(&orphan, b"stale crash bytes").expect("write orphan");
    assert!(orphan.exists());
    store.set_role_enabled(true);
    assert!(
        !orphan.exists(),
        "crash-orphaned temp file must be swept on role enable"
    );

    // 2. Expired write stream's temp file is deleted immediately on sweep even before `Drop`.
    let g_exp = issue_write_grant(&issuer, "actor-a", &vault_id, 0, "req-exp", now + 600);
    let s_exp =
        VaultWriteStream::open(&store, &g_exp, &vault_id, 0, "req-exp", 1024, now).expect("open");
    let exp_path = s_exp.staging_path().to_path_buf();
    assert!(exp_path.exists());
    // Opening a new stream after STREAM_WRITE_IDLE_SECS triggers sweep_expired and deletes exp_path.
    let g_new = issue_write_grant(&issuer, "actor-b", &vault_id, 0, "req-new", now + 600);
    let s_new = VaultWriteStream::open(
        &store,
        &g_new,
        &vault_id,
        0,
        "req-new",
        1024,
        now + STREAM_WRITE_IDLE_SECS + 1,
    )
    .expect("open after expiry");
    assert!(
        !exp_path.exists(),
        "expired stream temp file must be removed on sweep before Drop"
    );
    drop(s_exp);
    drop(s_new);

    // 3. Shared 22 MiB/actor staging cap between VaultWriteStream and put_chunk:
    // stage 22 MiB via two write streams (or one 22 MiB-minus-16KiB write stream), then verify
    // put_chunk for the same actor is rejected once combined staged bytes would exceed 22 MiB.
    let t_cap = now + 200;
    let max_actor = MAX_STREAM_STAGED_BYTES_PER_ACTOR;
    let g_big1 = issue_write_grant(&issuer, "actor-shared", &vault_id, 0, "req-s1", t_cap + 600);
    let mut ws1 = VaultWriteStream::open(
        &store,
        &g_big1,
        &vault_id,
        0,
        "req-s1",
        21 * 1024 * 1024,
        t_cap,
    )
    .expect("open ws1");
    let frame = vec![0xAAu8; STREAM_FRAME_BYTES];
    // Write 21 MiB (336 x 64 KiB frames) into ws1.
    for _ in 0..336 {
        ws1.write_frame(&frame, t_cap).expect("write 64k");
    }
    let g_big2 = issue_write_grant(&issuer, "actor-shared", &vault_id, 0, "req-s2", t_cap + 600);
    let mut ws2 = VaultWriteStream::open(
        &store,
        &g_big2,
        &vault_id,
        0,
        "req-s2",
        2 * 1024 * 1024,
        t_cap,
    )
    .expect("open ws2");
    // Write 1 MiB (16 x 64 KiB frames) into ws2 -> actor-shared is now at exactly 22 MiB.
    for _ in 0..16 {
        ws2.write_frame(&frame, t_cap).expect("write 64k ws2");
    }
    assert_eq!(active_write_stream_stats(&store), (2, max_actor));

    // A put_chunk for actor-shared must now be rejected by the shared 22 MiB per-actor cap.
    let mut plugin = SecretsAgentPlugin::new(store.clone());
    let g_chunk = issue_write_grant(&issuer, "actor-shared", &vault_id, 0, "req-c1", t_cap + 600);
    let chunk_req = serde_json::to_vec(&PutChunkRequest {
        grant: g_chunk,
        vault_id,
        expected_generation: 0,
        request_id: "req-c1".to_owned(),
        total_bytes: MAX_VAULT_CHUNK_BYTES * 2,
        offset: 0,
        data_b64: B64.encode([0xBBu8; MAX_VAULT_CHUNK_BYTES]),
    })
    .expect("chunk req");
    assert!(matches!(
        plugin.call_at(VAULT_PUT_CHUNK_ACTION, &chunk_req, t_cap),
        Err(infraternal_plugin_api::PluginError::Rejected)
    ));
    drop(ws1);
    drop(ws2);
}

/// Streams a 15 MiB encrypted vault over a real TCP loopback socket (and optional `tc netem` 50 ms RTT bench).
#[test]
fn tcp_loopback_15mib_stream_round_trip_and_bench() {
    let (_dir, issuer, store) = test_store("secrets-stream-tcp-");
    let vault_id = VaultId::generate().expect("os random");
    let dek = VaultKey::from_bytes([0x74u8; 32]);
    let now = 1_700_000_000i64;

    // A stream never creates a vault (#830), so a small generation 1 is written first through a
    // grant, and the stream carries generation 2.
    let seed = seal_vault_envelope(&vault_id, 1, &dek, "req-tcp-seed", b"seed").expect("seal");
    let seed_grant = issue_write_grant(
        &issuer,
        "actor-tcp",
        &vault_id,
        0,
        "req-tcp-seed",
        now + 600,
    );
    store
        .put_conditional(&seed_grant, 0, &seed, now)
        .expect("seed gen 1");

    // 15 MiB ciphertext payload (~20 MiB serialized envelope JSON, ~321 x 64 KiB frames).
    let plain = vec![0x5Au8; 15 * 1024 * 1024];
    let env = seal_vault_envelope(&vault_id, 2, &dek, "req-tcp-15m", &plain).expect("seal 15 MiB");
    let raw = serde_json::to_vec(&env).expect("serialize 15 MiB envelope");
    let total_bytes = raw.len();

    // 1. Stream write over a real TCP loopback socket (open_write_stream + 64 KiB frames).
    let write_listener = TcpListener::bind("127.0.0.1:0").expect("bind write listener");
    let write_addr = write_listener.local_addr().expect("write addr");
    let server_store = store.clone();
    let write_grant =
        issue_write_grant(&issuer, "actor-tcp", &vault_id, 1, "req-tcp-15m", now + 600);
    let write_req_bytes = serde_json::to_vec(&OpenWriteStreamRequest {
        grant: write_grant,
        vault_id: vault_id.clone(),
        expected_generation: 1,
        request_id: "req-tcp-15m".to_owned(),
        total_bytes,
    })
    .expect("write req");
    assert!(write_req_bytes.len() <= MAX_ACTION_BYTES);

    let write_server = thread::spawn(move || {
        let (stream, _) = write_listener.accept().expect("accept write");
        stream.set_nodelay(true).expect("nodelay");
        let mut reader =
            BufReader::with_capacity(STREAM_FRAME_BYTES, stream.try_clone().expect("clone"));
        let mut writer = BufWriter::new(stream);
        let req_frame = read_stream_frame(&mut reader)
            .expect("read req")
            .expect("req bytes");
        let plugin = SecretsAgentPlugin::new(server_store);
        let (mut ws, ack_bytes) = plugin
            .open_write_stream(&req_frame, now)
            .expect("open write stream");
        write_stream_frame(&mut writer, &ack_bytes).expect("send ack");
        writer.flush().expect("flush ack");

        let mut frames = 0usize;
        while let Some(frame) = read_stream_frame(&mut reader).expect("read data frame") {
            ws.write_frame(&frame, now).expect("write frame");
            frames += 1;
        }
        let receipt = ws.finish(now).expect("commit streamed 15 MiB");
        let receipt_bytes = serde_json::to_vec(&receipt).expect("receipt json");
        write_stream_frame(&mut writer, &receipt_bytes).expect("send receipt");
        writer.flush().expect("flush receipt");
        frames
    });

    let write_start = Instant::now();
    let client = TcpStream::connect(write_addr).expect("connect write");
    client.set_nodelay(true).expect("nodelay");
    let mut client_reader =
        BufReader::with_capacity(STREAM_FRAME_BYTES, client.try_clone().expect("clone"));
    let mut client_writer = BufWriter::with_capacity(STREAM_FRAME_BYTES, client);
    write_stream_frame(&mut client_writer, &write_req_bytes).expect("send open_write");
    client_writer.flush().expect("flush open_write");
    let _ack = read_stream_frame(&mut client_reader)
        .expect("read ack")
        .expect("ack bytes");
    for chunk in raw.chunks(STREAM_FRAME_BYTES) {
        write_stream_frame(&mut client_writer, chunk).expect("send chunk");
    }
    write_stream_frame(&mut client_writer, &[]).expect("send eof");
    client_writer.flush().expect("flush eof");
    let receipt_frame = read_stream_frame(&mut client_reader)
        .expect("read receipt")
        .expect("receipt bytes");
    let write_elapsed_ms = write_start.elapsed().as_secs_f64() * 1000.0;
    let write_frames = write_server.join().expect("write server join");
    let receipt: infraternal_plugin_secrets::store::WriteReceipt =
        serde_json::from_slice(&receipt_frame).expect("parse receipt");
    assert_eq!(receipt.generation, 2);

    // 2. Stream read over a real TCP loopback socket (open_read_stream + 64 KiB frames).
    let read_listener = TcpListener::bind("127.0.0.1:0").expect("bind read listener");
    let read_addr = read_listener.local_addr().expect("read addr");
    let server_store_r = store.clone();
    let read_grant = issue_read_grant(&issuer, "actor-tcp", &vault_id, "req-tcp-r1", now + 600);
    let read_req_bytes = serde_json::to_vec(&OpenReadStreamRequest {
        grant: read_grant,
        vault_id: vault_id.clone(),
    })
    .expect("read req");
    assert!(read_req_bytes.len() <= MAX_ACTION_BYTES);

    let read_server = thread::spawn(move || {
        let (stream, _) = read_listener.accept().expect("accept read");
        stream.set_nodelay(true).expect("nodelay");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = BufWriter::with_capacity(STREAM_FRAME_BYTES, stream);
        let req_frame = read_stream_frame(&mut reader)
            .expect("read req")
            .expect("req bytes");
        let plugin = SecretsAgentPlugin::new(server_store_r);
        let (mut rs, header_bytes) = plugin
            .open_read_stream(&req_frame, now)
            .expect("open read stream");
        write_stream_frame(&mut writer, &header_bytes).expect("send header");
        let mut frames = 0usize;
        while let Some(frame) = rs.next_frame(now).expect("next frame") {
            write_stream_frame(&mut writer, &frame).expect("send data frame");
            frames += 1;
        }
        write_stream_frame(&mut writer, &[]).expect("send eof");
        writer.flush().expect("flush read stream");
        frames
    });

    let read_start = Instant::now();
    let rclient = TcpStream::connect(read_addr).expect("connect read");
    rclient.set_nodelay(true).expect("nodelay");
    let mut rclient_reader =
        BufReader::with_capacity(STREAM_FRAME_BYTES, rclient.try_clone().expect("clone"));
    let mut rclient_writer = BufWriter::new(rclient);
    write_stream_frame(&mut rclient_writer, &read_req_bytes).expect("send open_read");
    rclient_writer.flush().expect("flush open_read");
    let header_frame = read_stream_frame(&mut rclient_reader)
        .expect("read header")
        .expect("header bytes");
    let header: VaultReadStreamHeader =
        serde_json::from_slice(&header_frame).expect("parse header");
    assert_eq!(header.generation, 2);
    assert_eq!(header.total_bytes, total_bytes);

    let mut received = Vec::with_capacity(header.total_bytes);
    while let Some(frame) = read_stream_frame(&mut rclient_reader).expect("read data frame") {
        received.extend_from_slice(&frame);
    }
    let read_elapsed_ms = read_start.elapsed().as_secs_f64() * 1000.0;
    let read_frames = read_server.join().expect("read server join");
    assert_eq!(received.len(), total_bytes);
    assert_eq!(received, raw);

    println!(
        "REAL_TCP_STREAM_15MIB_BENCH: raw_bytes={total_bytes} write_frames={write_frames} \
         write_ms={write_elapsed_ms:.2} read_frames={read_frames} read_ms={read_elapsed_ms:.2}"
    );

    // Optional real-RTT comparison against sequential 4 KiB chunks over TCP when SECRETS_NETEM_BENCH=1.
    if std::env::var("SECRETS_NETEM_BENCH").ok().as_deref() == Some("1") {
        let sample_chunks = 40usize;
        let chunk_listener = TcpListener::bind("127.0.0.1:0").expect("bind chunk listener");
        let chunk_addr = chunk_listener.local_addr().expect("chunk addr");
        let server_store_c = store.clone();
        let chunk_server = thread::spawn(move || {
            let (mut stream, _) = chunk_listener.accept().expect("accept chunk");
            stream.set_nodelay(true).expect("nodelay");
            let mut plugin = SecretsAgentPlugin::new(server_store_c);
            for _ in 0..sample_chunks {
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).expect("req len");
                let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("usize");
                let mut req_buf = vec![0u8; len];
                stream.read_exact(&mut req_buf).expect("req body");
                let resp = plugin
                    .call_at(VAULT_GET_CHUNK_ACTION, &req_buf, now)
                    .expect("get_chunk");
                let rlen = u32::try_from(resp.len()).expect("u32");
                stream.write_all(&rlen.to_be_bytes()).expect("resp len");
                stream.write_all(&resp).expect("resp body");
            }
        });

        let cgrant = issue_read_grant(&issuer, "actor-tcp", &vault_id, "req-tcp-c1", now + 600);
        let mut cstream = TcpStream::connect(chunk_addr).expect("connect chunk");
        cstream.set_nodelay(true).expect("nodelay");
        let chunk_start = Instant::now();
        let mut offset = 0usize;
        for _ in 0..sample_chunks {
            let req = serde_json::to_vec(&infraternal_plugin_secrets::plugin::GetChunkRequest {
                grant: cgrant.clone(),
                vault_id: vault_id.clone(),
                offset,
                max_bytes: infraternal_plugin_secrets::plugin::MAX_VAULT_CHUNK_BYTES,
            })
            .expect("chunk req");
            let len = u32::try_from(req.len()).expect("u32");
            cstream.write_all(&len.to_be_bytes()).expect("write len");
            cstream.write_all(&req).expect("write body");
            let mut rlen_buf = [0u8; 4];
            cstream.read_exact(&mut rlen_buf).expect("read rlen");
            let rlen = usize::try_from(u32::from_be_bytes(rlen_buf)).expect("usize");
            let mut rbuf = vec![0u8; rlen];
            cstream.read_exact(&mut rbuf).expect("read rbody");
            offset += infraternal_plugin_secrets::plugin::MAX_VAULT_CHUNK_BYTES;
        }
        let sample_ms = chunk_start.elapsed().as_secs_f64() * 1000.0;
        chunk_server.join().expect("chunk server join");
        let per_chunk_ms = sample_ms / f64::from(u32::try_from(sample_chunks).expect("u32"));
        let total_chunks =
            total_bytes.div_ceil(infraternal_plugin_secrets::plugin::MAX_VAULT_CHUNK_BYTES);
        let projected_full_chunk_ms =
            per_chunk_ms * f64::from(u32::try_from(total_chunks).expect("u32"));
        println!(
            "REAL_TCP_CHUNK_4KIB_SAMPLE: sample_chunks={sample_chunks} sample_ms={sample_ms:.2} \
             per_chunk_rtt_ms={per_chunk_ms:.2} total_chunks_15mib={total_chunks} \
             projected_full_15mib_ms={projected_full_chunk_ms:.2}"
        );
    }
}

/// Counts this process's open file descriptors whose target path starts with `prefix`.
///
/// Includes unlinked files (shown as `<path> (deleted)`). Each test uses its own
/// temp directory, so parallel tests never match each other's descriptors.
#[cfg(target_os = "linux")]
fn open_descriptors_under(prefix: &std::path::Path) -> usize {
    let prefix = prefix.canonicalize().expect("canonical temp dir");
    std::fs::read_dir("/proc/self/fd")
        .expect("list descriptors")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.starts_with(&prefix))
        .count()
}

/// Commits a small generation-1 vault so read streams have a file to pin.
fn commit_small_vault(
    issuer: &TransferAuthority,
    store: &SecretsNodeStore,
    vault_id: &VaultId,
    now: i64,
) {
    let dek = VaultKey::from_bytes([0x21u8; 32]);
    let env = seal_vault_envelope(vault_id, 1, &dek, "req-small", &vec![0x42u8; 200 * 1024])
        .expect("seal small vault");
    let grant = issue_write_grant(issuer, "actor-seed", vault_id, 0, "req-small", now + 60);
    store
        .put_conditional(&grant, 0, &env, now)
        .expect("commit small vault");
}

/// A stalled read stream loses its file descriptor when its slot expires, so a
/// caller cannot pin more than the per-actor cap by waiting out the idle timer.
#[cfg(target_os = "linux")]
#[test]
fn expired_read_stream_releases_its_file_descriptor() {
    let (dir, issuer, store) = test_store("secrets-read-fd-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;
    commit_small_vault(&issuer, &store, &vault_id, now);
    let grant = issue_read_grant(&issuer, "actor-r", &vault_id, "req-r", now + 600);

    let mut stalled: Vec<VaultReadStream> = (0..MAX_ACTIVE_READ_STREAMS_PER_ACTOR)
        .map(|_| VaultReadStream::open(&store, &grant, &vault_id, now).expect("open"))
        .collect();
    assert_eq!(
        open_descriptors_under(dir.path()),
        MAX_ACTIVE_READ_STREAMS_PER_ACTOR
    );

    let later = now + STREAM_READ_IDLE_SECS + 1;
    let fresh = VaultReadStream::open(&store, &grant, &vault_id, later).expect("open after idle");
    assert_eq!(
        open_descriptors_under(dir.path()),
        1,
        "expired streams must not keep their descriptors"
    );
    assert!(matches!(
        stalled[0].next_frame(later),
        Err(StorageError::Unauthorized(_))
    ));
    drop(fresh);
    drop(stalled);
    assert_eq!(open_descriptors_under(dir.path()), 0);
}

/// `secrets.role.status` sweeps stalled read streams, and disabling the role closes
/// every read descriptor at once without waiting for the next frame.
#[cfg(target_os = "linux")]
#[test]
fn status_sweep_and_role_disable_close_read_stream_descriptors() {
    let (dir, issuer, store) = test_store("secrets-read-close-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;
    commit_small_vault(&issuer, &store, &vault_id, now);
    let grant = issue_read_grant(&issuer, "actor-r", &vault_id, "req-r", now + 600);
    let plugin = SecretsAgentPlugin::new(store.clone());

    let swept = VaultReadStream::open(&store, &grant, &vault_id, now).expect("open swept");
    plugin.sweep_staged(now + STREAM_READ_IDLE_SECS + 1);
    assert_eq!(open_descriptors_under(dir.path()), 0, "status sweep");
    assert_eq!(active_read_stream_count(&store), 0);
    drop(swept);

    let disabled = VaultReadStream::open(&store, &grant, &vault_id, now).expect("open disabled");
    store.set_role_enabled(false);
    assert_eq!(open_descriptors_under(dir.path()), 0, "role disable");
    assert_eq!(active_read_stream_count(&store), 0);
    drop(disabled);
}

/// An expired or role-disabled write stream loses its temp file and descriptor at
/// once, so the released quota matches the disk space that is really free.
#[cfg(target_os = "linux")]
#[test]
fn status_sweep_and_role_disable_close_write_stream_files() {
    let (dir, issuer, store) = test_store("secrets-write-close-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;
    let plugin = SecretsAgentPlugin::new(store.clone());

    let grant = issue_write_grant(&issuer, "actor-w", &vault_id, 0, "req-w1", now + 600);
    let mut swept =
        VaultWriteStream::open(&store, &grant, &vault_id, 0, "req-w1", 1024, now).expect("open");
    swept.write_frame(b"abc", now).expect("write");
    let swept_path = swept.staging_path().to_path_buf();
    plugin.sweep_staged(now + STREAM_WRITE_IDLE_SECS + 1);
    assert!(!swept_path.exists(), "status sweep removes the temp file");
    assert_eq!(open_descriptors_under(dir.path()), 0, "status sweep");
    assert_eq!(active_write_stream_stats(&store), (0, 0));
    drop(swept);

    let grant = issue_write_grant(&issuer, "actor-w", &vault_id, 0, "req-w2", now + 600);
    let disabled =
        VaultWriteStream::open(&store, &grant, &vault_id, 0, "req-w2", 1024, now).expect("open");
    let disabled_path = disabled.staging_path().to_path_buf();
    store.set_role_enabled(false);
    assert!(
        !disabled_path.exists(),
        "role disable removes the temp file"
    );
    assert_eq!(open_descriptors_under(dir.path()), 0, "role disable");
    assert_eq!(active_write_stream_stats(&store), (0, 0));
    drop(disabled);
}

/// Stages `chunks` full 4 KiB chunks of one `put_chunk` upload through `plugin`.
fn stage_chunks(
    plugin: &mut SecretsAgentPlugin,
    issuer: &TransferAuthority,
    actor_id: &str,
    request_id: &str,
    chunks: usize,
    now: i64,
) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let vault_id = VaultId::generate().expect("os random");
    let grant = issue_write_grant(issuer, actor_id, &vault_id, 0, request_id, now + 600);
    for index in 0..chunks {
        let request = serde_json::to_vec(&PutChunkRequest {
            grant: grant.clone(),
            vault_id: vault_id.clone(),
            expected_generation: 0,
            request_id: request_id.to_owned(),
            total_bytes: MAX_VAULT_CHUNK_BYTES * (chunks + 1),
            offset: index * MAX_VAULT_CHUNK_BYTES,
            data_b64: B64.encode([0xCDu8; MAX_VAULT_CHUNK_BYTES]),
        })
        .expect("chunk request");
        plugin
            .call_at(VAULT_PUT_CHUNK_ACTION, &request, now)
            .expect("stage chunk");
    }
}

/// Opens two write streams for `actor_id` and returns how many 64 KiB frames fit
/// before the shared staging budget refuses the next one.
fn stream_frames_until_refused(
    issuer: &TransferAuthority,
    store: &SecretsNodeStore,
    actor_id: &str,
    now: i64,
) -> usize {
    let vault_id = VaultId::generate().expect("os random");
    let frame = vec![0xAAu8; STREAM_FRAME_BYTES];
    let mut streams: Vec<VaultWriteStream> = ["req-fill-1", "req-fill-2"]
        .into_iter()
        .map(|request_id| {
            let grant = issue_write_grant(issuer, actor_id, &vault_id, 0, request_id, now + 600);
            VaultWriteStream::open(
                store,
                &grant,
                &vault_id,
                0,
                request_id,
                20 * 1024 * 1024,
                now,
            )
            .expect("open fill stream")
        })
        .collect();
    let mut accepted = 0usize;
    for stream in &mut streams {
        for _ in 0..(20 * 1024 * 1024 / STREAM_FRAME_BYTES) {
            if stream.write_frame(&frame, now).is_err() {
                return accepted;
            }
            accepted += 1;
        }
    }
    accepted
}

/// Chunked uploads staged through every plugin handle of one node count against one budget.
#[test]
fn staging_budget_counts_every_plugin_instance() {
    let (_dir, issuer, store) = test_store("secrets-budget-instances-");
    let now = 1_700_000_000i64;
    let mut first = SecretsAgentPlugin::new(store.clone());
    let mut second = first.clone();
    stage_chunks(&mut first, &issuer, "actor-s", "req-c1", 16, now);
    stage_chunks(&mut second, &issuer, "actor-s", "req-c2", 1, now);

    let free = MAX_STREAM_STAGED_BYTES_PER_ACTOR - 17 * MAX_VAULT_CHUNK_BYTES;
    assert_eq!(
        stream_frames_until_refused(&issuer, &store, "actor-s", now),
        free / STREAM_FRAME_BYTES
    );
}

/// An idle chunked upload stops counting once it expires, even if no chunk or
/// status request arrives to sweep it.
#[test]
fn expired_chunk_upload_frees_the_shared_budget() {
    let (_dir, issuer, store) = test_store("secrets-budget-expiry-");
    let now = 1_700_000_000i64;
    let mut plugin = SecretsAgentPlugin::new(store.clone());
    stage_chunks(&mut plugin, &issuer, "actor-s", "req-c1", 32, now);

    assert_eq!(
        stream_frames_until_refused(&issuer, &store, "actor-s", now + 31),
        MAX_STREAM_STAGED_BYTES_PER_ACTOR / STREAM_FRAME_BYTES
    );
}

/// Stops the re-enabling thread in
/// [`reenabling_role_never_removes_an_active_write_stream_temp`] when the test
/// body ends, a panic included: the scope joins that thread before it reports
/// the panic, so without this a failed open would hang the run instead of
/// failing the test.
struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopOnDrop<'_> {
    /// Tells the spinning thread to stop.
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Re-running the orphan sweep never deletes the temp file of a stream that is opening.
#[test]
fn reenabling_role_never_removes_an_active_write_stream_temp() {
    let (_dir, issuer, store) = test_store("secrets-sweep-race-");
    let vault_id = VaultId::generate().expect("os random");
    let now = 1_700_000_000i64;
    let done = std::sync::atomic::AtomicBool::new(false);
    let missing = thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Acquire) {
                store.set_role_enabled(true);
            }
        });
        let _stop = StopOnDrop(&done);
        let grant = issue_write_grant(&issuer, "actor-w", &vault_id, 0, "req-race", now + 600);
        (0..4_000)
            .filter(|_| {
                let stream =
                    VaultWriteStream::open(&store, &grant, &vault_id, 0, "req-race", 1024, now)
                        .expect("open");
                !stream.staging_path().exists()
            })
            .count()
    });
    assert_eq!(missing, 0, "the sweep removed active staging files");
}

/// Enabling the role removes temp files a crash left from a plain conditional
/// write, and keeps committed vaults and unrelated files.
#[test]
fn role_enable_sweeps_leftover_write_temp_files() {
    let (dir, issuer, store) = test_store("secrets-temp-sweep-");
    let vault_id = VaultId::generate().expect("os random");
    commit_small_vault(&issuer, &store, &vault_id, 1_700_000_000);
    let leftover = dir
        .path()
        .join(format!(".{}.gen2.0123456789abcdef.tmp", vault_id.as_str()));
    let unrelated = dir.path().join("notes.tmp");
    std::fs::write(&leftover, b"partial").expect("write leftover");
    std::fs::write(&unrelated, b"not ours").expect("write unrelated");
    store.set_role_enabled(true);
    assert!(!leftover.exists(), "leftover write temp is swept");
    assert!(unrelated.exists());
    assert!(store.envelope_path(&vault_id).exists());
}
