// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The test link's HTTPS front: it lets the browser specs reach the test double over HTTP/2, as production serves the app
 * (#580, JLOAD).
 *
 * The chain is browser → latency proxy (`scripts/latency_proxy.py`, delays the TCP bytes) → this front → test double. The
 * front sits behind the proxy, so the link's round trip applies to the TLS handshake and to the HTTP/2 frames themselves,
 * just as on a phone link to the hosted server. Over HTTP/1.1 a browser opens at most six connections to one origin, so a
 * page that asks for 35 chunks queues them six at a time and pays a round trip per wave. HTTP/2 sends them all on one
 * connection. Measuring load time over the HTTP/1.1 link alone overstated what a person waits for.
 *
 * What arrives on the one port:
 * - a TLS hello (the first byte is 0x16): ALPN `h2` is served as HTTP/2 and anything else as HTTP/1.1. Both are proxied
 *   to the test double with `X-Forwarded-Proto: https`, so its same-origin checks compare against the `https:` origin.
 *   WebSockets use HTTP/1.1: this front, like the hosted server's, does not offer WebSockets over HTTP/2 (RFC 8441),
 *   so the browser opens a separate HTTP/1.1 connection for each socket.
 * - anything else: plain HTTP/1.1, piped to the test double untouched. The specs that build `http://localhost:<port>`
 *   addresses, and the web server's health check, keep working unchanged.
 *
 * Usage: `TRACER_BACKEND_PORT=<double> TRACER_TLS_DIR=<dir with cert.pem and key.pem> bun run test/tls-front.ts`. The
 * front listens on an ephemeral loopback port and prints `tls-front port=<n>` once it accepts connections.
 */
import { readFileSync } from "node:fs";
import { Agent, createServer as createHttpServer, request as httpRequest, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from "node:http";
import { createServer as createHttp2Server, type Http2ServerRequest, type Http2ServerResponse } from "node:http2";
import { connect, createServer as createNetServer, type Socket } from "node:net";
import { join } from "node:path";
import { TLSSocket, createSecureContext } from "node:tls";

/** The first byte of a TLS record that carries a handshake. A plain HTTP request starts with a method's letter. */
const TLS_HANDSHAKE = 0x16;

/**
 * Headers that describe one hop and never cross a proxy (RFC 9110 §7.6.1), plus those HTTP/2 forbids in a response.
 * `host` is set from the request's authority instead.
 */
const HOP_HEADERS = new Set(["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "host", "http2-settings"]);

/** Starts the front; resolves with the port it listens on. */
export async function startTlsFront(options: { backendPort: number; cert: Buffer; key: Buffer; host?: string }): Promise<{ port: number; close(): void }> {
  const backendHost = options.host ?? "localhost";
  const context = createSecureContext({ cert: options.cert, key: options.key });
  // Every in-flight stream of an HTTP/2 connection needs its own upstream request; a pool without a cap keeps loopback from
  // becoming the six-connection queue this front exists to remove.
  const agent = new Agent({ keepAlive: true, maxSockets: Infinity });

  /** Forwards one request (HTTP/2 or HTTPS HTTP/1.1) to the test double and streams its answer back. */
  const forward = (request: IncomingMessage | Http2ServerRequest, reply: ServerResponse | Http2ServerResponse): void => {
    // Both response kinds take a status with headers, a piped body and `end`; one shape keeps the two paths one function.
    const response = reply as unknown as NodeJS.WritableStream & { headersSent: boolean; writeHead(status: number, headers?: OutgoingHttpHeaders): unknown };
    const headers: OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(request.headers as IncomingHttpHeaders)) {
      if (name.startsWith(":") || HOP_HEADERS.has(name) || value === undefined) continue;
      headers[name] = value;
    }
    const authority = request.headers[":authority"] ?? request.headers.host;
    if (typeof authority === "string") headers.host = authority;
    headers["x-forwarded-proto"] = "https";
    const upstream = httpRequest({ host: backendHost, port: options.backendPort, method: request.method, path: request.url, headers, agent }, (answer) => {
      const out: OutgoingHttpHeaders = {};
      for (const [name, value] of Object.entries(answer.headers)) if (!HOP_HEADERS.has(name) && value !== undefined) out[name] = value;
      response.writeHead(answer.statusCode ?? 502, out);
      answer.pipe(response);
    });
    upstream.on("error", () => {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    });
    request.pipe(upstream);
  };

  const http2 = createHttp2Server({ settings: { maxConcurrentStreams: 256 } });
  http2.on("request", forward);
  // A browser drops a stream it no longer needs (a navigation away); that is not an error of the front.
  http2.on("sessionError", () => undefined);
  const http1 = createHttpServer(forward);
  http1.keepAliveTimeout = 0;
  // A WebSocket over HTTPS: replay its request head with the forwarded scheme, then join the two sockets.
  http1.on("upgrade", (request: IncomingMessage, socket: Socket, head: Buffer) => {
    const upstream = connect(options.backendPort, backendHost, () => {
      const lines = [`${request.method} ${request.url} HTTP/1.1`];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        if (request.rawHeaders[index]!.toLowerCase() !== "x-forwarded-proto") lines.push(`${request.rawHeaders[index]}: ${request.rawHeaders[index + 1]}`);
      }
      lines.push("X-Forwarded-Proto: https", "", "");
      upstream.write(lines.join("\r\n"));
      if (head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    const end = (): void => { upstream.destroy(); socket.destroy(); };
    upstream.on("error", end);
    socket.on("error", end);
    upstream.on("close", end);
    socket.on("close", end);
  });

  /** Gives a decrypted connection to the server its negotiated protocol names. */
  const serveTls = (raw: Socket): void => {
    const tls = new TLSSocket(raw, { isServer: true, secureContext: context, ALPNProtocols: ["h2", "http/1.1"] });
    tls.once("secure", () => {
      if (tls.alpnProtocol === "h2") http2.emit("connection", tls);
      else http1.emit("connection", tls);
    });
    tls.on("error", () => raw.destroy());
  };

  /** Pipes a plain HTTP connection to the test double byte for byte, as the link did before this front existed. */
  const servePlain = (raw: Socket, first: Buffer): void => {
    const upstream = connect(options.backendPort, backendHost, () => {
      upstream.setNoDelay(true);
      upstream.write(first);
      upstream.pipe(raw);
      raw.pipe(upstream);
      raw.resume();
    });
    const end = (): void => { upstream.destroy(); raw.destroy(); };
    upstream.on("error", end);
    raw.on("error", end);
    upstream.on("close", end);
    raw.on("close", end);
  };

  const listener = createNetServer({ pauseOnConnect: false }, (raw) => {
    raw.setNoDelay(true);
    raw.once("data", (first: Buffer) => {
      raw.pause();
      if (first[0] === TLS_HANDSHAKE) {
        // Hand the hello back to the stream the TLS layer reads from.
        raw.unshift(first);
        serveTls(raw);
      } else servePlain(raw, first);
    });
    raw.on("error", () => raw.destroy());
  });
  await new Promise<void>((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, backendHost, () => resolve());
  });
  const address = listener.address();
  if (address === null || typeof address === "string") throw new Error("the TLS front has no TCP address");
  return {
    port: address.port,
    close() { listener.close(); http2.close(); http1.close(); agent.destroy(); },
  };
}

if (import.meta.main) {
  const backendPort = Number(process.env.TRACER_BACKEND_PORT);
  if (!Number.isInteger(backendPort) || backendPort < 1 || backendPort > 65535) throw new Error("TRACER_BACKEND_PORT must be an integer TCP port");
  const dir = process.env.TRACER_TLS_DIR;
  if (!dir) throw new Error("TRACER_TLS_DIR must name the folder with cert.pem and key.pem");
  const front = await startTlsFront({
    backendPort, host: process.env.TRACER_BIND_HOST ?? "localhost",
    cert: readFileSync(join(dir, "cert.pem")), key: readFileSync(join(dir, "key.pem")),
  });
  process.stdout.write(`tls-front port=${front.port}\n`);
  const stop = (): void => { front.close(); process.exit(0); };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
