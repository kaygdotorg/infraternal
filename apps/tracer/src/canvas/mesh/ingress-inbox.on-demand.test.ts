/** Outside reachability results (#705): how `mesh.list` carries them, and which become Inbox lines. */
import { expect, test } from "bun:test";
import { ingressItem } from "./ingress-inbox.on-demand";
import { parseSnapshot, type WireIngress, type WireNode } from "./protocol";

/** One node row as serde writes it, with the given `ingress` list. */
const row = (id: number, host: string, ingress: unknown) => ({
  node: { id, public_key: Array.from({ length: 32 }, () => id), host, tags: [] },
  live: true, last_seen: 1_700_000_000, last_rtt_us: null, ingress,
});

/** A snapshot of the server node (1) and the probe source (2). */
const snapshot = (ingress: unknown) => ({
  revision: 3,
  nodes: [row(1, "hub", ingress), row(2, "edge", undefined)],
  tags: [], grants: [],
});

test("the server's ingress list becomes typed results, and malformed entries are dropped", () => {
  const s = parseSnapshot(snapshot([
    { listener: "https", protocol: "tcp", address: "8.8.8.8:443", port: 443, status: { state: "blocked" }, source: 2 },
    { listener: "ssh", protocol: "tcp", port: 22, status: { state: "blocked" } },
    { listener: "mesh", protocol: "udp", port: 70000, status: { state: "blocked" } },
    { listener: "mesh", protocol: "udp", port: 10254, status: { state: "not_checked", reason: "no_outside_machine" } },
  ]))!;
  const hub = s.nodes.find((n) => n.name === "hub")!;
  expect(hub.ingress).toEqual([
    { listener: "https", protocol: "tcp", port: 443, address: "8.8.8.8:443", state: "blocked", reason: undefined, source: 2 },
    { listener: "mesh", protocol: "udp", port: 10254, address: undefined, state: "not_checked", reason: "no_outside_machine", source: undefined },
  ]);
  expect(s.nodes.find((n) => n.name === "edge")!.ingress).toBeUndefined();
  // More entries than a node has listeners is not a list the server sends: all of it is dropped.
  const long = Array.from({ length: 5 }, () => ({ listener: "mesh", protocol: "udp", port: 1, status: { state: "blocked" } }));
  expect(parseSnapshot(snapshot(long))!.nodes.find((n) => n.name === "hub")!.ingress).toBeUndefined();
});

/** A node with one ingress result in `state`. */
const node = (state: WireIngress["state"]): [WireNode, WireIngress] => {
  const ingress: WireIngress = { listener: "mesh", protocol: "udp", port: 10254, address: "8.8.8.8:10254", state, reason: undefined, source: 2 };
  return [{ id: 1, name: "hub", tags: [], state: "online", rttMs: undefined, os: undefined, address: undefined, path: undefined, via: undefined, ingress: [ingress] }, ingress];
};

test("only a blocked or refused listener becomes an Inbox line, with its port and protocol", () => {
  for (const state of ["checking", "reachable", "not_checked"] as const) {
    const [n, i] = node(state);
    expect(ingressItem(n, i, "edge", () => undefined)).toBeUndefined();
  }
  const [n, blocked] = node("blocked");
  const item = ingressItem(n, blocked, "edge", () => undefined)!;
  expect(item.title).toBe("hub: 10254/udp blocked from outside");
  expect(item.body).toContain("Reachable on this machine, blocked before it (cloud firewall or NAT?).");
  expect(item.body).toContain("edge, outside this network, got no answer from 8.8.8.8:10254.");
  expect(item.actions.map((a) => a.label)).toEqual(["Dismiss"]);
  const [, refused] = node("refused");
  expect(ingressItem(n, refused, undefined, () => undefined)!.title).toBe("hub: 10254/udp refused from outside");
});
