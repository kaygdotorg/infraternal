/**
 * A change the server refuses because the passkey tap is older than the 15-minute admin window (D333, #733) says to
 * sign in again. The server's own words for that are "confirm with your passkey again", not "forbidden".
 */
import { expect, test } from "bun:test";
import { createMeshApi } from "./api";
import { ACTION, ActionRefused, parseSnapshot, type MeshTransport } from "./protocol";
import { routesSource } from "./networks";
import { FakeMeshServer, seedMesh } from "../mock/mesh-server";

/** The server's answer to a change whose passkey tap is too old. */
const STALE = "confirm with your passkey again";
/** Fake timers: the adapter needs `window.setTimeout` and no DOM. */
function timers(): () => void {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "window", { configurable: true, value: { setTimeout: () => 1, clearTimeout: () => undefined, setInterval: () => 1, clearInterval: () => undefined } });
  return () => { if (prior) Object.defineProperty(globalThis, "window", prior); else Reflect.deleteProperty(globalThis, "window"); };
}
/** Lets the fake server's microtask answers and the adapter's follow-up lists run. */
const settle = async (): Promise<void> => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
/** The fake server, except that `refused` answers as the real one does when the tap is too old. */
const staleFor = (server: FakeMeshServer, refused: string): MeshTransport => ({
  call: (action, input) => (action === refused ? Promise.reject(new ActionRefused(undefined, STALE)) : server.call(action, input)),
  onReady: (listener) => server.onReady(listener),
  subscribe: (topic, onEvent, onOpen) => server.subscribe(topic, onEvent, onOpen),
});

test("a new arrow refused for an old tap asks the person to sign in again, and leaves no arrow", async () => {
  const restore = timers();
  const server = new FakeMeshServer(seedMesh([]));
  const source = createMeshApi({ transport: staleFor(server, ACTION.create), prime: parseSnapshot(server.listJson())! });
  const failures: string[] = [];
  source.onFailure((message) => failures.push(message));
  try {
    await settle();
    const before = source.grants().length;
    source.addGrant("build-01", "edge-arm");
    await settle();
    expect(failures).toEqual(["Could not let build-01 reach edge-arm. Your account may not allow it, or it needs a fresh passkey check first. Sign in again and try once more."]);
    expect(source.grants().length).toBe(before);
  } finally { source.dispose(); server.dispose(); restore(); }
});

test("a route approval refused for an old tap says the same", async () => {
  const restore = timers();
  const server = new FakeMeshServer(seedMesh([]));
  server.routeOwner = true;
  server.setRoutes([{ network: "10.20.0.0/16", node: "edge-arm", advertised: true, approved: false, declined: false, masquerade: true }]);
  const source = createMeshApi({ transport: staleFor(server, ACTION.routeApprove), prime: parseSnapshot(server.listJson())! });
  try {
    await settle();
    const routes = routesSource()!;
    await expect(routes.approve(routes.list()[0]!.id)).rejects.toThrow("Could not approve 10.20.0.0/16. Only the server's owner can, with a fresh passkey check. Sign in again and try once more.");
  } finally { source.dispose(); server.dispose(); restore(); }
});
