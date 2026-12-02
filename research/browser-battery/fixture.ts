/**
 * Owns the Linux-side browser fixture for clients that measure another machine.
 * Run over a loopback SSH forward. The private setup capability travels in the
 * session pipe to the driver and is consumed by the browser driver.
 */
import { createInterface } from "node:readline";
import { personName, startRealServer } from "./server";
import { openWireFront } from "./j1566-wire";

/** Private port forwarded from the measurement device. */
const port = Number(process.argv[2]);
if (!Number.isInteger(port) || port < 1024 || port > 65_535) throw new Error("Expected a private unprivileged port");
/** The disposable real server carrying the production bundle, agent, and PTY. */
const server = await startRealServer({ port, address: "127.0.0.2", latencyMs: 0, lean: true, remoteListen: "127.0.0.1:0" });
/** The loopback TLS relay, kept here so startup failures can also dispose it. */
let front: Awaited<ReturnType<typeof openWireFront>> | undefined;
try {
  front = await openWireFront(server.origin, server.backend);
  const input = createInterface({ input: process.stdin, terminal: false });
  process.stdout.write(JSON.stringify({ origin: server.origin, person: personName("battery"), token: server.token }) + "\n");
  for await (const line of input) {
    if (line === "close") break;
    if (line === "stats") process.stdout.write(JSON.stringify({ wire: front.totals, traffic: front.traffic }) + "\n");
  }
  input.close();
} finally {
  try { await front?.close(); }
  finally { await server.dispose(); }
}
