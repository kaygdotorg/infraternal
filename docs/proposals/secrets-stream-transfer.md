<!-- Streamed encrypted vault transfer design and real 50 ms tc-netem measurements (#609). -->
# Streamed Vault Transfer Over `PluginDescriptor.streams` (`secrets.vault.read_stream` / `write_stream`)

Status: **Implemented** in `crates/plugins/secrets/src/stream.rs` and `plugin.rs` (keeps `MAX_ACTION_BYTES = 8,192` unchanged; keeps `get_chunk`/`put_chunk` as fallback).

## 1. Problem measured

`PluginRegistry` enforces `MAX_ACTION_BYTES = 8,192` on every control action request and reply. With 4 KiB base64url-encoded action chunks (`secrets.vault.get_chunk` / `secrets.vault.put_chunk`):

- A 15 MiB encrypted vault (`20,971,868 B` serialized `<vault_id>.env.json`) requires **5,121 sequential action round trips**, each adding a second base64 layer and JSON framing.
- Measured over a real **50 ms RTT** TCP loopback link (`unshare -Urn` + `tc qdisc add dev lo root netem delay 25ms`, measured `50.12 ms` per round trip), 40 sequential `get_chunk` round trips took `2,004.93 ms` (`50.12 ms/chunk`), projecting **`256.7 s` (4 min 17 s)** for all 5,121 chunks.
- In addition, stateless `get_chunk` downloads abort if another client commits a newer generation mid-download.

## 2. Design (zero change to `MAX_ACTION_BYTES`)

Uses the existing `PluginDescriptor.streams` (`StreamDef`) and `ActionDef.opens` mechanism from `contracts/plugin.md`:

1. **Control action (`<= 8 KiB`):** Client sends a single `secrets.vault.open_read_stream` or `secrets.vault.open_write_stream` action carrying the `TransferGrant` and `vault_id` (plus `expected_generation`, `request_id`, and `total_bytes` for writes). Both requests and replies stay well under `MAX_ACTION_BYTES = 8,192`.
2. **Data stream (64 KiB raw binary frames, 4-byte length prefix):**
   - **Wire encoding note:** The stored `<vault_id>.env.json` file is base64url JSON (`20,971,868 B` = `20.00 MiB` binary / `20.97 MB` decimal for 15 MiB ciphertext, ~33% larger than raw ciphertext). Streaming `<vault_id>.env.json` in raw 64 KiB binary frames eliminates the **second** base64 layer and per-chunk JSON framing that `get_chunk`/`put_chunk` paid (stream framing overhead is `4 B` per 64 KiB frame = `1,284 B`, `< 0.01%`). A future binary envelope format could also remove the outer JSON base64 layer (~25% smaller wire payload) without changing the stream framing.
   - **Read stream (`VaultReadStream`):** The Secrets node verifies the `TransferGrant`, opens `<vault_id>.env.json` **once** (pinning that exact committed file descriptor/inode so concurrent atomic `rename` writes never tear or abort an in-flight download), emits `VaultReadStreamHeader { vault_id, generation, total_bytes }`, and streams 64 KiB binary frames back-to-back.
   - **Write stream (`VaultWriteStream`):** Client streams 64 KiB binary frames into a private staged temp file (`O_EXCL`, `0600`), then `finish()` fsyncs, validates the envelope structure and `expected_generation`, commits atomically (`rename` + `sync_dir`), and returns `WriteReceipt`.

## 3. Staging limits and resumability

- **Concurrency & disk-staging limits (`VaultWriteStream`):**
  - Max **2** concurrent write streams per caller (`actor_id`), max **16** globally.
  - Max **22 MiB** staged bytes per caller and **32 MiB** per node, **shared with `put_chunk` uploads** and **charged as data actually arrives** (a caller sending 0–1 bytes with a large `total_bytes` cannot pin quota or block other actors).
  - **30 s idle timeout** (refreshed only after `>= 64 KiB` of real progress or completion), **120 s hard wall-clock deadline**, and always bounded by `grant.expires_at`.
  - Drop, expiry and role disable close the `0600` temp file, delete it and release its slot and byte quota. Enabling the role deletes temp files a crash left behind.
- **Read limits (`VaultReadStream`):** max **4** concurrent read streams per caller and **32** per node, the same 30 s idle and 120 s limits, and a role check on every frame. Expiry and role disable close the pinned file.
- **When expiry runs:** on the next stream or upload call, and on a role status request. Nothing runs on a timer (no idle wakeups). The node transport must call `sweep_expired_transfers` at the next deadline when it is wired.
- **Known limit:** the 120 s deadline needs about **1.4 Mbit/s** to move a `20.00 MiB` vault. On a slower link, a stream or a chunked upload of that size cannot finish (a chunked download has no deadline of its own).
- **`StreamDef.resumable = false` (v1):** Writes stage to one atomic temp file and dropped mobile transfers restart cleanly from frame 0 (with `get_chunk`/`put_chunk` retained as fallback). Offset-resumable write streams remain a future option if real mobile telemetry shows frequent mid-transfer drops on large vaults.

## 4. Measured results (`--release`, 15 MiB ciphertext = `20,971,868 B` JSON)

Measured on `dev-02` (`crates/plugins/secrets/tests/stream_transfer.rs`, `tcp_loopback_15mib_stream_round_trip_and_bench`) over real TCP loopback sockets, both unthrottled (0 ms) and inside `unshare -Urn` with kernel `tc qdisc add dev lo root netem delay 25ms` (`50.12 ms` measured RTT, including real Linux TCP slow start):

| Transfer path (15 MiB vault / `20.00 MiB` JSON) | `MAX_ACTION_BYTES` | Frames / RTTs | Measured 0 ms TCP loopback | Measured real 50 ms RTT (`tc netem`) | Mid-download write safety |
| --- | --- | --- | --- | --- | --- |
| Sequential 4 KiB `get_chunk` (fallback) | Unchanged (8 KiB) | 5,121 sequential RTTs | — | **`256.7 s`** (40 real chunks = `2,004.93 ms`, `50.12 ms/chunk`) | Aborts on concurrent write |
| **64 KiB `VaultReadStream` (TCP)** | **Unchanged (8 KiB)** | **321 frames, 1 stream** | **`10.64 ms`** | **`707.90 ms` (`0.71 s`)** (**362× faster**) | **Snapshot-isolated via open fd** |
| **64 KiB `VaultWriteStream` + commit (TCP)** | **Unchanged (8 KiB)** | **321 frames, 1 stream** | **`72.25 ms`** | **`2,606.58 ms` (`2.61 s`)** (**98× faster**) | **Atomic `O_EXCL` temp + `rename`** |
