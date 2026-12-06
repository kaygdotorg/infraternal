# How a browser reaches a node directly (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** design note. Nothing here is
built. The direction (path 1) is decided by D163; one owner question remains.

Slice 2 built one way into a node: the service listener of
`contracts/node-service.md`. A native client on the mesh uses it today. A
browser cannot yet: it has no mesh. This note says how it can use the same door
later, and what must be decided first.

## Decided already

| Decision | What it says |
|---|---|
| D10 (amended), D416 | Terminal traffic goes client to node by default. The server route stays until every client has a direct path. |
| D163 (amended 2026-12-01) | A browser page and the extension become real mesh peers. The Rust engine runs as WebAssembly and sends encrypted packets over WebTransport or a WebSocket to a relay. The page comes first. |
| D128, D192 | The direct browser path is WebRTC (str0m). Not built. |
| D88, D238 | No WebAssembly bridge for client logic in the web app. |
| D188 | Load budgets. Code for a user action loads on demand, with its own budget. |

## What stays the same

A browser client uses the node service **unchanged**:

- the same `session.permit` call, on the signed-in browser socket it already has;
- the same permission, checked by the node alone;
- the same TLS 1.3, ALPN, node certificate and `node.admit` call;
- the same terminal frames, resume and query reply rules.

The listener needs a byte stream. Today that stream is a TCP connection on the
mesh interface. Another carrier (a relay tunnel, a data channel) can feed the
same admission code. The permission and the TLS inside the stream give the same
checks on every carrier, so no carrier is trusted.

The client key can be a WebCrypto Ed25519 key that cannot be exported, one for
each terminal window, kept for reconnects. Browser support for it must be
checked on the target devices.

## Path 1: WebAssembly mesh peer (D163, decided direction, built first)

D163 as amended on 2026-12-01 makes the browser page a mesh peer and builds the
WebAssembly peer first. J1529 measured it and J1556 builds it.

```
page: terminal ─ TLS (WASM) ─ TCP (user-space stack) ─ WireGuard (WASM)
        ─ WebSocket or WebTransport ─▶ relay ─▶ node mesh address :7445
```

Parts that do not exist:

1. the mesh engine's protocol core for WebAssembly (a browser clock; the crypto
   library's browser support);
2. a TCP stack in the page;
3. a TLS 1.3 client in the page that exports keying material and accepts the
   node's certificate by its URI name;
4. a browser entrance on the relay, with a short ticket from the coordinator
   (the relay today needs a client certificate);
5. membership: the browser joins as a short-lived `device` node, and the
   coordinator adds it only to the nodes the person may reach.

The node needs no change for terminals. It sees an ordinary mesh peer.

## Path 2: relay tunnel without a mesh in the page

```
page: terminal ─ TLS (WASM) ─ WebSocket ─▶ relay ─ forwards bytes ─▶ node :7445
```

The page needs only parts 3 and 4. It needs no TCP stack and no WireGuard. The
relay sees ciphertext, because TLS ends in the page and on the node. The node
needs a new way for a relay to hand it a stream, and the relay needs to forward
streams, not only mesh packets. This does **not** make the browser a mesh peer,
so it does not meet D163 by itself. It could be the first step of path 1 (the
same relay ticket and the same TLS client).

## Path 3: WebRTC data channel (D128, D192)

The browser's own WebRTC reaches the node through a data channel, with the
server's relay as TURN. The node runs str0m and feeds the channel into the same
admission. The page needs part 3 only if it keeps TLS inside the channel (one
admission for every path). It can open a direct path with no relay.

## Until a browser path exists

The browser keeps using the server route. Nothing changes for it.

## Measure before choosing

On the owner's iPhone and one desktop browser, for each path:

- key echo p50 and p99, against the server route and against the native direct
  numbers on #580;
- time from tap to a usable terminal;
- download size (gzip and brotli) against the D188 on-demand budget;
- memory with 1 and 20 terminals;
- behaviour after the page was in the background;
- CPU cost of TLS inside WireGuard in WebAssembly.

## Open owner questions

**Q-B1 is answered.** D163 (amended 2026-12-01) makes the browser page a mesh
peer, WebAssembly peer first. WebRTC (D128, D192) is not built first; whether it
stays as a second path is not decided here.

**Q-B2. May the web app carry a WebAssembly TLS client and mesh engine?**
D88 and D238 say no WebAssembly bridge for client logic. A mesh peer in the page
is transport, not product logic, but terminal bytes would cross the boundary,
which D88 rejected for the codec on cost grounds.
wasm-bindgen was accepted for Secrets; that does not settle D88 and D238 for a
mesh peer that carries terminal bytes.
Recommendation: allow it for the transport only, loaded on demand, if the
measured cost per frame stays inside the D375 budgets. This amends D88 and D238.
