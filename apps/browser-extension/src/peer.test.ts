// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the extension's stop guarantees independently of relay timing. */
import { expect, test } from "bun:test";
import { ExtensionPeer, type PeerSocket } from "./peer";
import { OpenRefused } from "./refusal";

/** Track close and send without loading the mesh engine in unit tests. */
function socket() {
  const sent: ArrayBuffer[] = [];
  let closed = 0;
  const peer: PeerSocket = {
    readyState: 1, onmessage: null, onclose: null, onerror: null,
    send(data) { sent.push(data); },
    close() { closed++; },
  };
  return { peer, sent, closed: () => closed };
}

test("pause aborts admission and disposes a late socket without publishing ready", async () => {
  const result = Promise.withResolvers<PeerSocket>();
  const events: string[] = [];
  let signal: AbortSignal | undefined;
  const peer = new ExtensionPeer((stop) => {
    signal = stop;
    return result.promise;
  }, (event) => events.push(event.type));
  const open = peer.open();
  peer.stop();
  const stale = socket();
  result.resolve(stale.peer);
  await open;
  expect(signal?.aborted).toBe(true);
  expect(stale.closed()).toBe(1);
  expect(events).toEqual(["closed"]);
});

test("a closed channel cannot send or deliver queued mesh data", async () => {
  const live = socket();
  const events: string[] = [];
  const peer = new ExtensionPeer(async () => live.peer, (event) => events.push(event.type));
  await peer.open();
  const received = live.peer.onmessage!;
  const bytes = new ArrayBuffer(4);
  peer.send(bytes);
  peer.stop();
  peer.send(bytes);
  received(new MessageEvent("message", { data: bytes }));
  expect(live.sent).toEqual([bytes]);
  expect(events).toEqual(["ready", "closed"]);
  expect(live.closed()).toBe(1);
});

test("admission errors close once and return control to the tab", async () => {
  const events: string[] = [];
  const peer = new ExtensionPeer(async () => { throw new Error("lease refused"); }, (event) => events.push(event.type));
  await peer.open();
  peer.stop();
  expect(events).toEqual(["closed"]);
});

test("a refused open tells the tab why; any other failure reads unavailable; the owner's stop gives no reason (#893)", async () => {
  const refused: unknown[] = [];
  await new ExtensionPeer(async () => { throw new OpenRefused("session_gone"); }, (event) => refused.push(event)).open();
  expect(refused).toEqual([{ type: "closed", reason: "session_gone" }]);

  const broken: unknown[] = [];
  await new ExtensionPeer(async () => { throw new Error("relay dropped"); }, (event) => broken.push(event)).open();
  expect(broken).toEqual([{ type: "closed", reason: "unavailable" }]);

  const notOpen: unknown[] = [];
  const closed = { ...socket().peer, readyState: 3 };
  await new ExtensionPeer(async () => closed, (event) => notOpen.push(event)).open();
  expect(notOpen).toEqual([{ type: "closed", reason: "unavailable" }]);

  const owned: unknown[] = [];
  const live = new ExtensionPeer(async () => socket().peer, (event) => owned.push(event));
  await live.open();
  live.stop();
  expect(owned).toEqual([{ type: "ready" }, { type: "closed" }]);
});
