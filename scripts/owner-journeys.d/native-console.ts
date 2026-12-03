// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises the deployed native sign-in handoff and a disposable terminal. */

import { createHash, randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import type { Page } from "../../apps/tracer/node_modules/playwright";
import { WebSocket } from "../../apps/tracer/node_modules/ws";
import { encodeMuxedFrame, WebSocketFrameDecoder, type WireFrame } from "../../packages/protocol/src/codec";
import { origin, until } from "./browser";

/** Retain only the most recent output needed to match fixture markers. */
const outputLimit = 64 * 1024;

/** Auth calls keep cookies and one-use values out of the browser helper's state. */
async function auth(action: string, body: object, cookie?: string): Promise<Response> {
  return fetch(new URL(`/auth/${action}`, origin), {
    method: "POST",
    redirect: "error",
    cache: "no-store",
    headers: { Origin: origin, "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}) },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
}

/** A bounded, single-terminal mux probe using the product wire codec. */
class TerminalProbe {
  /** The server's connection ID and resume token are private to this run. */
  welcome?: Extract<WireFrame, { type: "Welcome" }>;
  /** The last result for this one outstanding call. */
  result?: Extract<WireFrame, { type: "Result" }>;
  /** Session output at the next byte boundary and its bounded decoded tail. */
  cursor: bigint;
  /** Recent output, retained across a reconnect. */
  tail: string;
  /** Input acknowledged by the current writer. */
  ack = 0n;
  /** The host accepted the current attach and finished replaying. */
  ready = false;
  /** The socket unexpectedly failed before a fixture action could complete. */
  broken = false;
  /** The shell closed after the last fixture action. */
  ended = false;
  /** The authenticated transport. */
  private readonly socket: WebSocket;
  /** Carries UTF-8 decoder state between adjacent PTY chunks. */
  private readonly utf8 = new TextDecoder();

  /** Connect on the test origin, optionally bringing the previous writer and output forward. */
  constructor(cookie: string, previous?: TerminalProbe) {
    this.cursor = previous?.cursor ?? 0n;
    this.tail = previous?.tail ?? "";
    const url = new URL("/v1/ws", origin);
    url.protocol = "wss:";
    this.socket = new WebSocket(url, { headers: { Origin: origin, Cookie: cookie }, handshakeTimeout: 15_000 });
    const decoder = new WebSocketFrameDecoder();
    this.socket.on("open", () => {
      const prior = previous?.welcome;
      const hello = encodeMuxedFrame(0, { type: "Hello", version: 1, clientInfo: "native-sign-in-journey", caps: prior ? 1n : 0n });
      this.socket.send(prior ? Buffer.concat([hello, encodeMuxedFrame(0, {
        type: "Resume", connectionId: prior.connectionId, resumeToken: prior.resumeToken,
      })]) : hello);
    });
    this.socket.on("error", () => { this.broken = true; });
    this.socket.on("message", (bytes: Buffer) => {
      try {
        decoder.feed(bytes, (stream, frame) => { this.receive(stream, frame, previous); });
      } catch {
        this.broken = true;
        this.socket.terminate();
      }
    });
  }

  /** Decode only this probe's session and acknowledge output as it is consumed. */
  private receive(stream: number, frame: WireFrame, previous?: TerminalProbe): void {
    if (frame.type === "Ping") this.send(stream, { ...frame, type: "Pong" });
    if (stream === 0) {
      if (frame.type === "Welcome") {
        this.welcome = { ...frame, connectionId: frame.connectionId.slice(), resumeToken: frame.resumeToken.slice() };
        if (previous?.welcome && Buffer.from(previous.welcome.connectionId).equals(frame.connectionId)) this.ack = previous.ack;
      }
      if (frame.type === "Result") this.result = { ...frame, json: frame.json.slice() };
      return;
    }
    if (frame.type === "Ack") this.ack = frame.inSeqAcked;
    if (frame.type === "Output" || frame.type === "Snapshot") {
      if (frame.outSeq < this.cursor || (frame.type === "Output" && frame.outSeq !== this.cursor)) throw new Error("Output gap");
      this.cursor = frame.outSeq + (frame.type === "Output" ? BigInt(frame.bytes.length) : 0n);
      this.tail = (this.tail + this.utf8.decode(frame.bytes, { stream: true })).slice(-outputLimit);
      if (frame.bytes.length) this.send(stream, { type: "Credit", bytes: frame.bytes.length });
    }
    if (frame.type === "Event") {
      const notice = JSON.parse(new TextDecoder().decode(frame.eventJson));
      if (notice.type === "terminal.replay_complete" && BigInt(notice.out_seq) === this.cursor) this.ready = true;
      if (notice.type === "terminal.exited") this.ended = true;
    }
    if (frame.type === "Close" && frame.code === 4404) this.ended = true;
  }

  /** Wait for an observable protocol receipt, bounded on broken or quiet links. */
  private async wait<T>(check: () => T): Promise<NonNullable<T>> {
    return until(() => {
      if (this.broken) throw new Error("Terminal transport failed");
      return check();
    }, "No terminal receipt");
  }

  /** Issue one action after Welcome and return its result. */
  async call(actionId: string, input: object): Promise<Extract<WireFrame, { type: "Result" }>> {
    await this.wait(() => this.welcome);
    delete this.result;
    this.send(0, { type: "Call", callId: 1, actionId, inputJson: Buffer.from(JSON.stringify(input)) });
    return this.wait(() => this.result);
  }

  /** Attach to a shell using the current output cursor and the acknowledged writer cursor. */
  async attach(id: string): Promise<void> {
    await this.wait(() => this.welcome);
    this.send(1, { type: "AttachTerm", sessionId: Buffer.from(id.replaceAll("-", ""), "hex"), lastOutSeq: this.cursor, lastInSeq: this.ack });
    this.send(1, { type: "Credit", bytes: 1024 * 1024 + 64 * 1024 });
    await this.wait(() => this.ready);
  }

  /** Send the intended grid and confirm the remote tty applies it. */
  async resize(): Promise<void> {
    this.send(1, { type: "Resize", cols: 101, rows: 37, pxW: 808, pxH: 666 });
    await this.type("stty size", /\n37 101\r?\n/);
  }

  /** Check both input acknowledgement and the real PTY output. */
  async type(command: string, output: RegExp): Promise<void> {
    const bytes = Buffer.from(command + "\r");
    const end = this.ack + BigInt(bytes.length);
    this.send(1, { type: "Input", inSeq: this.ack, bytes });
    await this.wait(() => this.ack === end && output.test(this.tail));
  }

  /** End just the fixture shell and wait for its exit receipt. */
  async end(): Promise<void> {
    this.send(1, { type: "Input", inSeq: this.ack, bytes: Buffer.from("exit\r") });
    await this.wait(() => this.ended);
  }

  /** Send one binary frame using the real mux codec. */
  private send(stream: number, frame: WireFrame): void {
    this.socket.send(encodeMuxedFrame(stream, frame));
  }

  /** Close the socket promptly, with a hard fallback on a missing close receipt. */
  async close(): Promise<void> {
    if (this.socket.readyState === WebSocket.CLOSED) return;
    this.socket.close();
    try { await until(() => this.socket.readyState === WebSocket.CLOSED, "Close timed out", 3_000); }
    catch { this.socket.terminate(); }
  }
}

/** Use the test helper's passkey without touching the owner's account or system Keychain. */
async function browserAuthorization(page: Page, verifier: string): Promise<string> {
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  await page.goto(`${origin}/?native-journey=1#native-sign-in=${challenge}`);
  await page.getByRole("heading", { name: "Sign in to the app" }).waitFor({ timeout: 8_000 });
  const [response] = await Promise.all([
    page.waitForResponse(`${origin}/auth/native-authorize`, { timeout: 15_000 }),
    page.getByRole("button", { name: "Continue with passkey" }).click(),
  ]);
  if (!response.ok()) throw new Error("Passkey handoff refused");
  const { code } = await response.json();
  if (typeof code !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(code)) throw new Error("Missing handoff code");
  return code;
}

/** Run one disposable test on the agreed server and print only fixed phase names. */
async function main(host: string): Promise<void> {
  if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(host)) {
    console.error("Supply the UUID of the disposable test host.");
    process.exitCode = 2;
    return;
  }
  const helper = await import(join(homedir(), "infraternal-ops/test-admin-signin.ts"));
  let phase = "test-helper sign-in";
  let browser: { page: Page; close(): Promise<void> } | undefined;
  let cookie: string | undefined;
  let session: string | undefined;
  let socket: TerminalProbe | undefined;
  try {
    browser = await helper.signIn({ width: 393, height: 852 });
    phase = "passkey handoff";
    const verifier = randomBytes(32).toString("base64url");
    const code = await browserAuthorization(browser!.page, verifier);
    const response = await auth("native-redeem", { code, verifier });
    if (!response.ok) throw new Error("Code was refused");
    ({ cookie } = await response.json());
    if (!cookie || (await auth("native-redeem", { code, verifier })).status !== 401) throw new Error("Code was not one-use");
    if (!(await auth("session", {}, cookie)).ok) throw new Error("Refresh refused");
    console.log("PASS passkey handoff, one-use code, refresh");

    phase = "shell open and resize";
    socket = new TerminalProbe(cookie);
    const opened = await socket.call("ssh.session.open", { host_id: host });
    if (!opened.ok) throw new Error("Shell open refused");
    ({ session_id: session } = JSON.parse(new TextDecoder().decode(opened.json)));
    if (!session || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(session)) throw new Error("Missing session");
    await socket.attach(session);
    // The marker is split in the command so echoing the typed command cannot satisfy the output check.
    await socket.type("NATIVE_PROBE=attached; printf '%s%s\\n' 'native-' \"$NATIVE_PROBE\"", /\nnative-attached\r?\n/);
    await socket.resize();
    console.log("PASS open, attach, input, output, resize");

    phase = "reconnect and resume";
    await socket.close();
    socket = new TerminalProbe(cookie, socket);
    await socket.attach(session);
    await socket.type("printf '%s%s\\n' 'resumed-' \"$NATIVE_PROBE\"", /\nresumed-attached\r?\n/);
    if (!socket.tail.includes("native-attached")) throw new Error("Missing retained transcript");
    await socket.end();
    session = undefined;
    console.log("PASS reconnect, shell state, retained output, exit");

    phase = "sign-out";
    await socket.close();
    if (!(await auth("logout", {}, cookie)).ok || (await auth("session", {}, cookie)).status !== 401) throw new Error("Sign-out failed");
    cookie = undefined;
    console.log("PASS sign-out and revocation");
  } catch {
    console.error(`FAIL ${phase}`);
    process.exitCode = 1;
  } finally {
    await socket?.close();
    if (cookie) {
      if (session) {
        const cleanup = new TerminalProbe(cookie);
        try {
          if (!(await cleanup.call("terminal.end", { session_id: session })).ok) console.error("FAIL fixture shell cleanup");
        } catch { console.error("FAIL fixture shell cleanup"); }
        finally { await cleanup.close(); }
      }
      await auth("logout", {}, cookie).catch(() => {});
    }
    await browser?.close();
  }
}

if (import.meta.main) {
  await main(process.argv[2] ?? "").catch(() => {
    console.error("FAIL native journey setup");
    process.exitCode = 1;
  });
}
