// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The tab's first-anchor reader (`first-anchor.ts`, #897 FA2) against the first-anchor vectors.
 *
 * The record reader and the copy-then-check order run everywhere. The whole answer check through
 * the real codec needs a vendor build that has `checkFirstAnchorAnswer`. On an older vendor
 * build it is skipped, unless `INFRATERNAL_REQUIRE_PAIR_CODEC=1` is set; then a missing export
 * fails, as in `pair-open.test.ts`.
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import * as peer from "../vendor/infraternal_browser_peer";
import { fromHex, toHex, vectorField } from "../../../contracts/vectors/first-anchor/sealed";
import {
  formatFirstAnchorLink,
  readAnchorRecord,
  verifyFirstAnchorAnswer,
  type FirstAnchorCodec,
  type FirstAnchorLinkCodec,
} from "./first-anchor";

/** `vectors.txt`, FA1's generator output. */
const vectors = readFileSync(join(import.meta.dir, "../../../contracts/vectors/first-anchor/vectors.txt"), "utf8");
/** A top-level field of `vectors.txt` (before any section). */
const top = (key: string) => vectorField(vectors, "", key);
/** The vector record and its tag. */
const record = () => fromHex(vectorField(vectors, "anchor_record", "anchor_record"));
/** The vector answer: record ‖ tag_browser. */
function vectorAnswer(): Uint8Array<ArrayBuffer> {
  const tag = fromHex(vectorField(vectors, "anchor_record", "tag_browser"));
  const out = new Uint8Array(record().length + tag.length);
  out.set(record(), 0);
  out.set(tag, record().length);
  return out;
}

/** The lines of one `[section]` of `vectors.txt`, comments dropped. */
function sectionLines(section: string): string[] {
  const out: string[] = [];
  let current = "";
  for (const line of vectors.split("\n")) {
    const header = /^\[(.+)\]$/.exec(line);
    if (header) {
      current = header[1] ?? "";
      continue;
    }
    if (current === section && line !== "" && !line.startsWith("#")) out.push(line);
  }
  return out;
}

/** The value after `name=` in one vector line. */
const field = (line: string, name: string) =>
  line.split(" ").find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1) ?? "";

describe("first anchor: the record reader and the order", () => {
  test("the vector record reads as the vector's deployment, generation, head and genesis digest", () => {
    const fields = readAnchorRecord(record());
    expect(toHex(fields.deployment)).toBe(top("deployment"));
    expect(fields.generation).toBe(BigInt(top("generation")));
    expect(toHex(fields.head)).toBe(top("head"));
    expect(toHex(fields.genesisDigest)).toBe(top("genesis_digest"));
    expect(toHex(fields.bytes)).toBe(vectorField(vectors, "anchor_record", "anchor_record"));
  });

  test("the reader takes exactly 240 bytes and copies them", () => {
    expect(() => readAnchorRecord(new Uint8Array(239))).toThrow("input: ");
    expect(() => readAnchorRecord(new Uint8Array(241))).toThrow("input: ");
    const bytes = record();
    const fields = readAnchorRecord(bytes);
    bytes.fill(0);
    expect(toHex(fields.head)).toBe(top("head"));
  });

  test("the codec checks a copy, and the fields come from that copy", () => {
    const seen: Uint8Array[] = [];
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer(_secret, _origin, answer) {
        seen.push(answer);
      },
    };
    const answer = vectorAnswer();
    const fields = verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), answer);
    expect(seen.length).toBe(1);
    expect(seen[0]).not.toBe(answer);
    expect(toHex(seen[0]!)).toBe(toHex(answer));
    expect(fields.generation).toBe(BigInt(top("generation")));
  });

  test("a refusal is the codec's text, and nothing is read", () => {
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer() {
        throw "tag_mismatch";
      },
    };
    expect(() => verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), vectorAnswer())).toThrow();
    let thrown: unknown;
    try {
      verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), vectorAnswer());
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBe("tag_mismatch");
  });
});

/**
 * Make every `Uint8Array`'s `buffer` and `byteLength` lie, as a hostile script in the page could,
 * and return the undo. The lie points at storage full of 0xee.
 */
function lieAboutBuffers(): () => void {
  const other = new ArrayBuffer(8192);
  new Uint8Array(other).fill(0xee);
  Object.defineProperty(Uint8Array.prototype, "buffer", { configurable: true, get: () => other });
  Object.defineProperty(Uint8Array.prototype, "byteLength", { configurable: true, get: () => 8192 });
  return () => {
    Reflect.deleteProperty(Uint8Array.prototype, "buffer");
    Reflect.deleteProperty(Uint8Array.prototype, "byteLength");
  };
}

/** The thrown value of `call`, or "returned" when it did not throw. */
function thrownBy(call: () => unknown): unknown {
  try {
    call();
  } catch (error) {
    return error;
  }
  return "returned";
}

/** Fail unless `fields` are exactly the vector record's. */
function expectVectorFields(fields: ReturnType<typeof readAnchorRecord>): void {
  expect(toHex(fields.bytes)).toBe(vectorField(vectors, "anchor_record", "anchor_record"));
  expect(toHex(fields.deployment)).toBe(top("deployment"));
  expect(fields.generation).toBe(BigInt(top("generation")));
  expect(toHex(fields.head)).toBe(top("head"));
  expect(toHex(fields.genesisDigest)).toBe(top("genesis_digest"));
}

describe("first anchor: what is read is what was checked", () => {
  test("buffer and byteLength getters changed after the check do not change the fields", () => {
    let undo: (() => void) | undefined;
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer() {
        undo = lieAboutBuffers();
      },
    };
    let fields: ReturnType<typeof readAnchorRecord>;
    try {
      fields = verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), vectorAnswer());
    } finally {
      undo?.();
    }
    expect(undo).toBeDefined();
    expectVectorFields(fields);
  });

  test("the record reader ignores lying getters too", () => {
    const record = vectorAnswer().slice(0, 240);
    const undo = lieAboutBuffers();
    let fields: ReturnType<typeof readAnchorRecord>;
    try {
      fields = readAnchorRecord(record);
    } finally {
      undo();
    }
    expectVectorFields(fields);
  });

  test("an answer over shared memory is copied: changing it during the check changes nothing read", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(272));
    shared.set(vectorAnswer());
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer(_secret, _origin, answer) {
        shared.fill(0xee);
        expect(toHex(answer)).toBe(toHex(vectorAnswer()));
      },
    };
    expectVectorFields(verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), shared as unknown as Uint8Array));
  });

  test("a raw ArrayBuffer, SharedArrayBuffer or DataView answer or secret is an input error, before the codec", () => {
    let called = 0;
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer() {
        called += 1;
      },
    };
    const raw = vectorAnswer().buffer;
    const shared = new SharedArrayBuffer(272);
    new Uint8Array(shared).set(vectorAnswer());
    for (const answer of [raw, shared, new DataView(raw)]) {
      const error = thrownBy(() => verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), answer as unknown as Uint8Array));
      expect(String(error)).toContain("input: ");
    }
    const secretBuffer = fromHex(top("secret")).buffer;
    for (const secret of [secretBuffer, new SharedArrayBuffer(32), new DataView(secretBuffer)]) {
      const error = thrownBy(() => verifyFirstAnchorAnswer(codec, secret as unknown as Uint8Array, top("origin"), vectorAnswer()));
      expect(String(error)).toContain("input: ");
    }
    expect(called).toBe(0);
  });

  test("an origin that is not a primitive string is an input error, before the codec", () => {
    let called = 0;
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer() {
        called += 1;
      },
    };
    const twoFaced = { toString: () => top("origin"), length: 3, 0: "x" };
    for (const origin of [new String(top("origin")), twoFaced]) {
      const error = thrownBy(() => verifyFirstAnchorAnswer(codec, fromHex(top("secret")), origin as unknown as string, vectorAnswer()));
      expect(String(error)).toContain("input: origin is not a string");
    }
    expect(called).toBe(0);
  });
});

/** `view` with its prototype set to `Uint8Array.prototype`: it passes every prototype test. */
function disguised(view: object): Uint8Array {
  return Object.setPrototypeOf(view, Uint8Array.prototype) as Uint8Array;
}

/** A plain array whose buffer has been detached (transferred away). */
function detached(bytes: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
  return bytes;
}

describe("first anchor: only real Uint8Arrays, only private copies reach the codec", () => {
  test("a DataView, Uint16Array, Int8Array or Uint8ClampedArray disguised as a Uint8Array is refused", () => {
    let called = 0;
    const codec: FirstAnchorCodec & FirstAnchorLinkCodec = {
      checkFirstAnchorAnswer() {
        called += 1;
      },
      checkFirstAnchorLinkParts() {
        called += 1;
      },
    };
    const views = (bytes: number) => [
      disguised(new DataView(new ArrayBuffer(bytes))),
      disguised(new Uint16Array(bytes / 2).fill(257)),
      disguised(new Int8Array(bytes)),
      disguised(new Uint8ClampedArray(bytes)),
    ];
    for (const secret of views(32)) {
      expect(String(thrownBy(() => formatFirstAnchorLink(codec, top("origin"), top("code"), secret)))).toContain(
        "input: secret is not a plain Uint8Array",
      );
      expect(String(thrownBy(() => verifyFirstAnchorAnswer(codec, secret, top("origin"), vectorAnswer())))).toContain(
        "input: secret is not a plain Uint8Array",
      );
    }
    for (const answer of views(272)) {
      expect(String(thrownBy(() => verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), answer)))).toContain(
        "input: answer is not a plain Uint8Array",
      );
    }
    for (const record of views(240)) {
      expect(String(thrownBy(() => readAnchorRecord(record)))).toContain("input: anchor record is not a plain Uint8Array");
    }
    expect(called).toBe(0);
  });

  test("the codec gets a private copy of the secret: another writer at codec entry changes nothing it sees", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(32));
    shared.set(fromHex(top("secret")));
    const seen: { same: boolean; hex: string }[] = [];
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer(secret) {
        shared.fill(0xee);
        seen.push({ same: secret === (shared as unknown as Uint8Array), hex: toHex(secret) });
      },
    };
    expectVectorFields(verifyFirstAnchorAnswer(codec, shared as unknown as Uint8Array, top("origin"), vectorAnswer()));
    expect(seen).toEqual([{ same: false, hex: top("secret") }]);
  });

  test("detached bytes are the static input refusal, never the platform's error", () => {
    let called = 0;
    const codec: FirstAnchorCodec = {
      checkFirstAnchorAnswer() {
        called += 1;
      },
    };
    const cases: [string, () => unknown][] = [
      ["answer", () => verifyFirstAnchorAnswer(codec, fromHex(top("secret")), top("origin"), detached(vectorAnswer()))],
      ["secret", () => verifyFirstAnchorAnswer(codec, detached(fromHex(top("secret"))), top("origin"), vectorAnswer())],
      ["record", () => readAnchorRecord(detached(vectorAnswer().slice(0, 240)))],
      ["link secret", () => formatFirstAnchorLink({ checkFirstAnchorLinkParts() {} }, top("origin"), top("code"), detached(fromHex(top("secret"))))],
    ];
    for (const [name, call] of cases) {
      const error = thrownBy(call);
      expect([name, error instanceof Error ? error.message : String(error)]).toEqual([name, "input: bytes are detached"]);
    }
    expect(called).toBe(0);
  });
});

describe("first anchor: the link", () => {
  test("the vector origin, code and secret format as the vector link, after the codec's check", () => {
    const seen: string[][] = [];
    const codec: FirstAnchorLinkCodec = {
      checkFirstAnchorLinkParts(origin, code) {
        seen.push([origin, code]);
      },
    };
    expect(formatFirstAnchorLink(codec, top("origin"), top("code"), fromHex(top("secret")))).toBe(top("link"));
    expect(seen).toEqual([[top("origin"), top("code")]]);
  });

  test("a secret that is not 32 bytes is an input error, and a refused part writes nothing", () => {
    const quiet: FirstAnchorLinkCodec = { checkFirstAnchorLinkParts() {} };
    expect(() => formatFirstAnchorLink(quiet, top("origin"), top("code"), new Uint8Array(31))).toThrow("input: ");
    expect(() => formatFirstAnchorLink(quiet, top("origin"), top("code"), new Uint8Array(33))).toThrow("input: ");
    const refusing: FirstAnchorLinkCodec = {
      checkFirstAnchorLinkParts() {
        throw "link_shape";
      },
    };
    let thrown: unknown;
    try {
      formatFirstAnchorLink(refusing, top("origin"), top("code"), fromHex(top("secret")));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBe("link_shape");
  });

  test("strings that are not primitive, and secrets that are not plain bytes, are input errors before the codec", () => {
    let called = 0;
    const counting: FirstAnchorLinkCodec = {
      checkFirstAnchorLinkParts() {
        called += 1;
      },
    };
    const twoFaced = { toString: () => "https://evil.example", length: 1, 0: "h" };
    const secret = fromHex(top("secret"));
    const cases: [unknown, unknown, unknown, string][] = [
      [new String(top("origin")), top("code"), secret, "input: origin is not a string"],
      [twoFaced, top("code"), secret, "input: origin is not a string"],
      [top("origin"), new String(top("code")), secret, "input: code is not a string"],
      [top("origin"), top("code"), secret.buffer, "input: secret is not a plain Uint8Array"],
      [top("origin"), top("code"), new SharedArrayBuffer(32), "input: secret is not a plain Uint8Array"],
      [top("origin"), top("code"), new DataView(secret.buffer), "input: secret is not a plain Uint8Array"],
    ];
    for (const [origin, code, bytes, reason] of cases) {
      const error = thrownBy(() => formatFirstAnchorLink(counting, origin as string, code as string, bytes as Uint8Array));
      expect(String(error)).toContain(reason);
    }
    expect(called).toBe(0);
  });

  test("a secret over shared memory is copied before it is written", () => {
    const shared = new Uint8Array(new SharedArrayBuffer(32));
    shared.set(fromHex(top("secret")));
    const codec: FirstAnchorLinkCodec = {
      checkFirstAnchorLinkParts() {
        shared.fill(0);
      },
    };
    expect(formatFirstAnchorLink(codec, top("origin"), top("code"), shared as unknown as Uint8Array)).toBe(top("link"));
  });

  test("every byte value encodes as unpadded base64url", () => {
    const quiet: FirstAnchorLinkCodec = { checkFirstAnchorLinkParts() {} };
    const secret = new Uint8Array(32).map((_, i) => 0xff - i * 3);
    const k = formatFirstAnchorLink(quiet, "https://a", "AAAAAAAAAAAAAAAA", secret).split("&k=")[1] ?? "";
    expect(k).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(toHex(Buffer.from(k, "base64url"))).toBe(toHex(secret));
  });
});

/** The vendor module, looked at by name so an older vendor build still loads. */
const vendor = peer as unknown as Partial<FirstAnchorCodec & FirstAnchorLinkCodec> & Pick<typeof peer, "default">;
/** Whether this vendor build has the answer check that returns nothing (FA2 r3). */
const hasCodec = typeof vendor.checkFirstAnchorAnswer === "function" && typeof (peer as Record<string, unknown>).VerifiedAnchor !== "function";
/** Whether this vendor build exports the link-part check instead of the whole link (FA2 r3). */
const hasLinkCheck = typeof vendor.checkFirstAnchorLinkParts === "function";
/** Set by the build host after it rebuilds the vendor files: a missing export is then a failure. */
const required = process.env.INFRATERNAL_REQUIRE_PAIR_CODEC === "1";

test("the real first-anchor codec is in the vendor build when the build host requires it", () => {
  if (required) expect(hasCodec).toBe(true);
});

test("the real link-part check is in the vendor build when the build host requires it", () => {
  if (required) expect(hasLinkCheck).toBe(true);
});

/** HMAC-SHA256 tag_browser for `bytes` (§4), with Web Crypto: to give refused records a valid tag. */
async function tagFor(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey("raw", fromHex(top("secret")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const label = new TextEncoder().encode("infraternal/first-anchor/browser/v1");
  const digest = fromHex(top("origin_digest"));
  const message = new Uint8Array(label.length + 1 + bytes.length + digest.length);
  message.set(label, 0);
  message.set(bytes, label.length + 1);
  message.set(digest, label.length + 1 + bytes.length);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
}

describe.skipIf(!hasCodec)("first anchor: the whole answer check with the real codec", () => {
  /** The real export, bound once the module is initialised. */
  let real: FirstAnchorCodec;

  beforeAll(async () => {
    const wasm = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
    await vendor.default({ module_or_path: wasm });
    real = vendor as FirstAnchorCodec;
  });

  /** The text a refused check throws. */
  function reason(answer: Uint8Array, origin = top("origin")): string {
    try {
      verifyFirstAnchorAnswer(real, fromHex(top("secret")), origin, answer);
    } catch (error) {
      return String(error);
    }
    return "accepted";
  }

  test("the vector answer is accepted and reads as the vector record", () => {
    const fields = verifyFirstAnchorAnswer(real, fromHex(top("secret")), top("origin"), vectorAnswer());
    expect(toHex(fields.bytes)).toBe(vectorField(vectors, "anchor_record", "anchor_record"));
    expect(fields.generation).toBe(BigInt(top("generation")));
  });

  test("my own tag helper reproduces the vector tag", async () => {
    expect(toHex(await tagFor(record()))).toBe(vectorField(vectors, "anchor_record", "tag_browser"));
  });

  test("every refused tag is refused with its reason", () => {
    const lines = sectionLines("refused_tags");
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      const answer = new Uint8Array([...record(), ...fromHex(field(line, "tag"))]);
      expect([line.split(" ")[0], reason(answer)]).toEqual([line.split(" ")[0], field(line, "reason")]);
    }
  });

  test("every refused record, with a valid tag over its bytes, is refused with its §2 reason", async () => {
    const lines = sectionLines("refused_anchor_records");
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      const bytes = fromHex(field(line, "bytes"));
      const answer = new Uint8Array([...bytes, ...(await tagFor(bytes))]);
      // A record of the wrong length moves where the tag sits, so §4 refuses on the tag's length
      // before the record is read.
      const expected = bytes.length === 240 ? field(line, "reason") : "tag_length";
      expect([line.split(" ")[0], reason(answer)]).toEqual([line.split(" ")[0], expected]);
    }
  });

  test("an origin that is not canonical is this side's input error", () => {
    expect(reason(vectorAnswer(), "https://Mesh.example.org:8443")).toStartWith("input: ");
  });
});

describe.skipIf(!hasLinkCheck)("first anchor: the link with the real codec", () => {
  /** The real export, bound once the module is initialised. */
  let real: FirstAnchorLinkCodec;

  beforeAll(async () => {
    const wasm = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
    await vendor.default({ module_or_path: wasm });
    real = vendor as FirstAnchorLinkCodec;
  });

  /** The text a refused format throws. */
  function reason(origin: string, code: string): string {
    try {
      formatFirstAnchorLink(real, origin, code, fromHex(top("secret")));
    } catch (error) {
      return String(error);
    }
    return "accepted";
  }

  test("the vector parts format as the vector link", () => {
    expect(formatFirstAnchorLink(real, top("origin"), top("code"), fromHex(top("secret")))).toBe(top("link"));
  });

  test("a non-canonical origin or a wrong code is refused as link_shape", () => {
    expect(reason("https://Mesh.example.org:8443", top("code"))).toBe("link_shape");
    expect(reason("http://mesh.example.org", top("code"))).toBe("link_shape");
    expect(reason(top("origin"), "short")).toBe("link_shape");
    expect(reason(top("origin"), "AnChOrCoDe-_012=")).toBe("link_shape");
  });
});
