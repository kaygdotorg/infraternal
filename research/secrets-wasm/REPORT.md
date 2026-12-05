# QR unlock core in WebAssembly: size and time

Measured 2026-12-01 for #609 on dev-02 (arm64 build VM, 10 cores, shared and
loaded: load average 11 to 12, so treat the times as indicative). Rust 1.99.1,
`wasm-bindgen` 0.2.130, binaryen `wasm-opt -Os`, `ring` compiled by the pinned
Zig. The module holds the envelope and unlock code only, not the vault file code.

## Download size (bytes)

| `opt-level` | module raw | module gzip | module brotli | loader raw | loader brotli |
| --- | --- | --- | --- | --- | --- |
| 3 | 258,838 | 109,454 | 88,313 | 25,996 | 4,273 |
| **s (used)** | **216,563** | **90,688** | **76,047** | **25,996** | **4,273** |
| z | 218,456 | 92,194 | 77,675 | 25,996 | 4,273 |

`s` is 12 KB (14%) smaller over brotli than the release default and costs under
0.02 ms per step, so `scripts/build-secrets-wasm` uses it.

## Time in Chromium 159.0.8154.6, headless (mean of 500 exchanges, ms)

| Step | Device | `s` (used) | 3 | z |
| --- | --- | --- | --- | --- |
| load and compile the module (once, from this machine) | both | 3.7 | 7.2 | 3.9 |
| unlock with passkey output | phone | 0.007 | 0.005 | 0.009 |
| start request (new key pair and secret) | new | 0.082 | 0.076 | 0.081 |
| accept record | new | 0.003 | 0.002 | 0.003 |
| QR text | new | 0.002 | 0.002 | 0.002 |
| scan | phone | 0.002 | 0.002 | 0.002 |
| review | phone | 0.004 | 0.003 | 0.004 |
| approve (key pair, ECDH, seal) | phone | 0.282 | 0.278 | 0.285 |
| open answer (ECDH, open) | new | 0.204 | 0.196 | 0.206 |

The one load measurement moves with the host: an earlier run at load 2 to 8 gave
2.4 to 2.5 ms for all three settings. Drawing or scanning the QR image is not
part of the core and was not measured.

Every run also checked that the exchange unlocks, that no relayed message holds
the QR secret, and that a changed answer, another server's code, a locked phone
and a short passkey output are refused.

## Time in Safari 26.5.2 on macOS 26.5.2 (mean of 500 exchanges, ms)

The real Safari through `safaridriver`, on the macOS build VM (4 cores, load
average 3 to 4), module built with `s`.

| Step | Device | Time |
| --- | --- | --- |
| load and compile the module (once, from this machine) | both | 35.4 |
| unlock with passkey output | phone | 0.008 |
| start request (new key pair and secret) | new | 0.080 |
| accept record | new | 0.004 |
| QR text | new | 0.002 |
| scan | phone | 0.003 |
| review | phone | 0.004 |
| approve (key pair, ECDH, seal) | phone | 0.280 |
| open answer (ECDH, open) | new | 0.206 |

The steps cost what they do in Chromium. The first load is about ten times
longer, in one measurement.

## Not measured

- An iPhone, and any real phone.
- Download over a network.
- The vault file code in WebAssembly.

## A fault these runs found

`wasm-opt --all-features` wrote a compact import section that Chromium refuses
(`Invalid import kind 127`). The build script names the features instead.
