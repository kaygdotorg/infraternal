/**
 * Loopback tunnel to a disposable server on the Linux build VM.
 * No endpoint, setup capability, browser credential or WebSocket body is logged.
 */
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer, type AddressInfo } from "node:net";
import { createInterface } from "node:readline";
import { setTimeout as wait } from "node:timers/promises";
import type { TrafficTotals, WireTotals } from "./j1566-wire";

/** Connect to a fresh fixture and request cumulative wire counts without inspecting payloads. */
export async function remoteFixture(host: string) {
  if (!/^[a-z0-9-]+@[a-z0-9.-]+\.vpn\.kayg\.org$/.test(host)) throw new Error("Expected a build VM host");
  const scratch = process.env.BATTERY_REMOTE_SCRATCH ?? ".cache/codex-scratch/j1566";
  if (!/^\.cache\/codex-scratch\/[a-zA-Z0-9_-]+$/.test(scratch)) throw new Error("Expected a private fixture directory");
  const base = '$HOME/' + scratch;
  const probe = createServer();
  await new Promise<void>((resolve, reject) => { probe.once("error", reject); probe.listen(0, "127.0.0.1", resolve); });
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  const command = 'cd "' + base + '/source/apps/tracer" && ' +
    'export INFRATERNAL_BIN="' + base + '/infraternal" ' +
    'TRACER_DIST="' + base + '/web" && ' +
    'nix develop ../.. -c bun real/j1566-fixture.ts ' + port;
  const child = spawn("netbird", ["ssh", "--no-browser", "-L", `127.0.0.1:${port}:127.0.0.1:${port}`, host, command],
    { stdio: ["pipe", "pipe", "ignore"] });
  const launched = Promise.race([once(child, "spawn"), once(child, "error").then(() => { throw new Error("Could not open fixture tunnel"); })]);
  const lines = createInterface({ input: child.stdout, terminal: false })[Symbol.asyncIterator]();

  /** Read one private control reply and fail if the remote command ends before answering. */
  async function reply<T>(): Promise<T> {
    const controller = new AbortController();
    try {
      const result = await Promise.race([
        lines.next(),
        wait(60_000, undefined, { signal: controller.signal }).then(() => { throw new Error("Remote fixture timed out"); }),
      ]);
      if (result.done) throw new Error("Remote fixture stopped before sending its reply");
      try { return JSON.parse(result.value) as T; }
      catch { throw new Error("Remote fixture sent an invalid control reply"); }
    } finally { controller.abort(); }
  }

  /** Tell the remote owner to dispose its own server and wait for tunnel exit. */
  async function close(): Promise<void> {
    if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
    child.stdin.end("close\n");
    const exited = once(child, "exit");
    const controller = new AbortController();
    try {
      await Promise.race([exited, wait(10_000, undefined, { signal: controller.signal }).then(() => child.kill("SIGTERM"))]);
      await exited;
    } finally { controller.abort(); }
  }
  try {
    await launched;
    const identity = await reply<{ origin: string; person: string; token: string }>();
    if (identity.origin !== "https://localhost:" + port || !/^[A-Za-z0-9_-]{43}$/.test(identity.token)) {
      throw new Error("Remote fixture returned an unexpected identity");
    }
    return {
      ...identity, close,
      async stats(): Promise<{ wire: WireTotals; traffic: TrafficTotals }> {
        child.stdin.write("stats\n");
        return reply();
      },
    };
  } catch (error) {
    await close();
    throw error;
  }
}
