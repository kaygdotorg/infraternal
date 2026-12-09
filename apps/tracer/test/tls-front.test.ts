// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the test link's HTTPS front (test/tls-front.ts): each way in reaches the test double with the right scheme. */
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, get, type Server } from "node:http";
import { connect as connectHttp2 } from "node:http2";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect as connectTls } from "node:tls";
import { startTlsFront } from "./tls-front";
import { testCertificate } from "./tls-cert";

/** The stand-in for the test double behind the front. */
let backend: Server;
/** The front under test. */
let front: Awaited<ReturnType<typeof startTlsFront>>;
/** The run's certificate folder, removed after the tests. */
let dir: string;
/** The run's certificate, which the clients trust as their only authority. */
let ca: Buffer;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "tls-front-"));
  testCertificate(dir);
  ca = readFileSync(join(dir, "cert.pem"));
  // The double's stand-in answers with what it was asked and the scheme the front forwarded.
  backend = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => { body += chunk.toString(); });
    request.on("end", () => {
      response.setHeader("content-type", "text/plain");
      response.end(`${request.method} ${request.url} ${request.headers["x-forwarded-proto"] ?? "plain"} ${body}`);
    });
  });
  backend.on("upgrade", (request, socket) => {
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Seen-Proto: ${request.headers["x-forwarded-proto"]}\r\n\r\n`);
    socket.on("data", (data: Buffer) => socket.write(data));
  });
  await new Promise<void>((resolve) => backend.listen(0, "localhost", resolve));
  const address = backend.address();
  if (address === null || typeof address === "string") throw new Error("no backend port");
  front = await startTlsFront({ backendPort: address.port, cert: ca, key: readFileSync(join(dir, "key.pem")) });
});

afterAll(() => {
  front.close();
  backend.close();
  rmSync(dir, { recursive: true, force: true });
});

test("HTTP/2 over TLS carries many streams on one connection and says https", async () => {
  const session = connectHttp2(`https://localhost:${front.port}`, { ca });
  try {
    const one = (path: string): Promise<string> => new Promise((resolve, reject) => {
      const stream = session.request({ ":path": path });
      let text = "";
      stream.on("data", (chunk: Buffer) => { text += chunk.toString(); });
      stream.on("end", () => resolve(text));
      stream.on("error", reject);
    });
    const answers = await Promise.all(Array.from({ length: 40 }, (_, index) => one(`/chunk-${index}.js`)));
    expect(answers[0]).toBe("GET /chunk-0.js https ");
    expect(answers[39]).toBe("GET /chunk-39.js https ");
  } finally {
    session.close();
  }
});

test("HTTP/1.1 over TLS forwards the body and says https", async () => {
  const text = await new Promise<string>((resolve, reject) => {
    const request = httpsRequest(`https://localhost:${front.port}/auth/x`, { method: "POST", ca }, (response) => {
      let body = "";
      response.on("data", (chunk: Buffer) => { body += chunk.toString(); });
      response.on("end", () => resolve(body));
    });
    request.on("error", reject);
    request.end("hello");
  });
  expect(text).toBe("POST /auth/x https hello");
});

test("plain HTTP passes through untouched", async () => {
  const text = await new Promise<string>((resolve, reject) => {
    get({ host: "localhost", port: front.port, path: "/health" }, (response) => {
      let body = "";
      response.on("data", (chunk: Buffer) => { body += chunk.toString(); });
      response.on("end", () => resolve(body));
    }).on("error", reject);
  });
  expect(text).toBe("GET /health plain ");
});

test("a WebSocket upgrade over TLS reaches the double with https and then carries bytes both ways", async () => {
  const socket = connectTls({ host: "localhost", port: front.port, ca, ALPNProtocols: ["http/1.1"], servername: "localhost" });
  try {
    let received = "";
    const until = (needle: string): Promise<void> => new Promise((resolve) => {
      const check = (): void => { if (received.includes(needle)) { socket.off("data", onData); resolve(); } };
      const onData = (chunk: Buffer): void => { received += chunk.toString(); check(); };
      socket.on("data", onData);
      check();
    });
    await new Promise<void>((resolve) => socket.once("secureConnect", () => resolve()));
    socket.write("GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Forwarded-Proto: http\r\n\r\n");
    await until("\r\n\r\n");
    expect(received).toContain("101 Switching Protocols");
    // A forwarded scheme the browser sent is replaced, never trusted.
    expect(received).toContain("X-Seen-Proto: https");
    socket.write("ping");
    await until("ping");
  } finally {
    socket.destroy();
  }
});
