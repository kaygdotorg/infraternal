/**
 * Counts complete WebSocket frames passing through a loopback TLS front.
 * The normal functional-test relay terminates WebSockets and answers native Ping frames itself.
 * This front forwards raw bytes, so the browser handles native Ping and Pong.
 */
import { spawnSync } from "node:child_process";
import { createConnection } from "node:net";
import { createServer, type TLSSocket } from "node:tls";

/** One direction and opcode of the measured stream. Counts exclude TCP, IP and TLS. */
export type WireTotals = Record<string, { frames: number; payloadBytes: number; framingBytes: number }>;

/** Plaintext traffic at the TLS front. A burst starts after 100 ms without any traffic. */
export interface TrafficTotals { bytesToBrowser: number; bytesFromBrowser: number; bursts: number }

/** Keep only a partial frame header and the number of unread payload bytes. */
class Frames {
  private header = Buffer.alloc(14);
  private used = 0;
  private needed = 2;
  private remaining = 0;
  private length = 0;
  private opcode = 0;

  /** Sum frames into the shared totals for this connection's direction. */
  constructor(private readonly direction: string, private readonly totals: WireTotals) {}

  /** Skip payload bytes and count the frame once all of its bytes have crossed the proxy. */
  feed(chunk: Buffer): void {
    let position = 0;
    while (position < chunk.length) {
      if (this.remaining > 0) {
        const take = Math.min(this.remaining, chunk.length - position);
        this.remaining -= take;
        position += take;
        if (this.remaining === 0) this.complete();
        continue;
      }
      const take = Math.min(this.needed - this.used, chunk.length - position);
      chunk.copy(this.header, this.used, position, position + take);
      this.used += take;
      position += take;
      if (this.used < this.needed) continue;
      const size = this.header[1]! & 127;
      const extra = size === 127 ? 8 : size === 126 ? 2 : 0;
      this.needed = 2 + extra + ((this.header[1]! & 128) === 0 ? 0 : 4);
      if (this.used < this.needed) continue;
      this.opcode = this.header[0]! & 15;
      this.length = extra === 8 ? Number(this.header.readBigUInt64BE(2)) : extra === 2 ? this.header.readUInt16BE(2) : size;
      this.remaining = this.length;
      if (this.remaining === 0) this.complete();
    }
  }

  /** Add metadata to the aggregate and move to the next frame header. */
  private complete(): void {
    const key = this.direction + ":" + this.opcode;
    const count = this.totals[key] ??= { frames: 0, payloadBytes: 0, framingBytes: 0 };
    count.frames++;
    count.payloadBytes += this.length;
    count.framingBytes += this.needed;
    this.used = 0;
    this.needed = 2;
  }
}

/** Read one HTTP preamble in memory and pass only upgrade traffic to the frame counter. */
function afterUpgrade(prefix: string, frames: Frames) {
  let header: Buffer | undefined = Buffer.alloc(0);
  let upgraded = false;
  return (chunk: Buffer): void => {
    if (upgraded) { frames.feed(chunk); return; }
    if (!header) return;
    const bytes = Buffer.concat([header, chunk]);
    const end = bytes.indexOf("\r\n\r\n");
    if (end === -1) {
      header = bytes.length < 65_536 ? bytes : undefined;
      return;
    }
    upgraded = bytes.subarray(0, prefix.length).toString("ascii") === prefix &&
      /\r\nupgrade:[ \t]*websocket\r\n/i.test(bytes.subarray(0, end + 2).toString("ascii"));
    header = undefined;
    if (upgraded) frames.feed(bytes.subarray(end + 4));
  };
}

/** Bind IPv4 localhost only. The fixture reserves the same port on 127.0.0.2 for its public origin. */
export async function openWireFront(origin: string, backend: string) {
  const port = Number(new URL(origin).port);
  const target = new URL(backend);
  const pem = spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", "-", "-out", "-"],
  { stdio: ["ignore", "pipe", "ignore"] });
  if (pem.status !== 0) throw new Error("Fixture TLS certificate generation failed");
  const material = pem.stdout.toString();
  const key = material.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/)?.[0];
  const cert = material.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0];
  if (!key || !cert) throw new Error("Fixture TLS material was incomplete");
  const totals: WireTotals = {};
  const traffic: TrafficTotals = { bytesToBrowser: 0, bytesFromBrowser: 0, bursts: 0 };
  let lastData = -Infinity;
  /** Record all traffic at the browser-facing TLS boundary, including non-WebSocket requests. */
  const countTraffic = (direction: "bytesToBrowser" | "bytesFromBrowser", size: number) => {
    const now = performance.now();
    if (now - lastData >= 100) traffic.bursts++;
    lastData = now;
    traffic[direction] += size;
  };
  const sockets = new Set<TLSSocket>();
  const server = createServer({ key, cert, ALPNProtocols: ["http/1.1"] }, (client) => {
    sockets.add(client);
    const upstream = createConnection({ host: target.hostname, port: Number(target.port) });
    client.on("data", (chunk) => countTraffic("bytesFromBrowser", chunk.length));
    upstream.on("data", (chunk) => countTraffic("bytesToBrowser", chunk.length));
    client.on("data", afterUpgrade("GET ", new Frames("sent", totals)));
    upstream.on("data", afterUpgrade("HTTP/1.1 101 ", new Frames("received", totals)));
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    client.on("close", () => { sockets.delete(client); upstream.destroy(); });
    upstream.on("close", () => client.destroy());
    client.pipe(upstream);
    upstream.pipe(client);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  return {
    totals, traffic,
    async close(): Promise<void> {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    },
  };
}
