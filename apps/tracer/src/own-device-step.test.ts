// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's last step, "Add your server's computer" (#901 G4, paper r4 §6.6 and §7.2, D512, D533).
 *
 * - The step takes only an exact join link for this page's own origin, read with slice b's parser. The old
 *   `<origin>/join#…` form, another server's link and any other shape are refused.
 * - Under a genuine link, an offer the server swapped in fails the tag check in the real browser-peer WebAssembly,
 *   before any field of it, the name included, reaches the page. The link's secret is zeroed either way.
 * - The step asks the server nothing: no request, no list of waiting joins, nothing it could preselect.
 * - Its words say device, never host or machine, and use no middle dot.
 */
import { beforeAll, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import initPeer from "../../../packages/browser-peer/vendor/infraternal_browser_peer";
import { readStepLink } from "./own-device-link";

/** The contract's join-link vectors (contracts/vectors/join-link/vectors.txt), section by section. */
const VECTORS = (() => {
  const text = readFileSync(join(import.meta.dir, "../../../contracts/vectors/join-link/vectors.txt"), "utf8");
  const sections = new Map<string, Map<string, string>>([["", new Map()]]);
  let current = sections.get("")!;
  for (const line of text.split("\n")) {
    if (line.startsWith("#") || !line.trim()) continue;
    const header = /^\[(.+)\]$/.exec(line);
    if (header) { current = new Map(); sections.set(header[1]!, current); continue; }
    const at = line.indexOf("=");
    current.set(line.slice(0, at), line.slice(at + 1));
  }
  return sections;
})();
/** A value from the vectors' top section, or from `section`. */
const vector = (key: string, section = ""): string => {
  const value = VECTORS.get(section)?.get(key);
  if (value === undefined) throw new Error(`no vector ${section}.${key}`);
  return value;
};
/** Bytes of a hex vector. */
const hex = (text: string): Uint8Array => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
/** The identity key the vectors describe: byte i is (7 + i) mod 256, 1,984 bytes. */
const IDENTITY_KEY = Uint8Array.from({ length: 1984 }, (_, i) => (7 + i) % 256);

/** The vectors' origin, the page the link is for. */
const ORIGIN = vector("origin");
/** The genuine link the device's terminal printed. */
const LINK = vector("link");

test("the step reads the genuine link: its code, and its secret as bytes", () => {
  const link = readStepLink(LINK, ORIGIN);
  expect(link?.code).toBe(vector("user_code"));
  expect(link?.secret).toEqual(hex(vector("secret")));
});

test("the field is read exactly: whitespace around the link is refused too (contract §3, review P3)", () => {
  expect(readStepLink(`  ${LINK}`, ORIGIN)).toBeUndefined();
  expect(readStepLink(`${LINK}\n`, ORIGIN)).toBeUndefined();
  expect(readStepLink(`${LINK} `, ORIGIN)).toBeUndefined();
  expect(readStepLink(LINK.replace("&k=", " &k="), ORIGIN)).toBeUndefined();
  expect(readStepLink(LINK.replace("#join", "# join"), ORIGIN)).toBeUndefined();
});

test("only an exact join link for this page's origin is taken (review P2-6)", () => {
  const fragment = LINK.slice(LINK.indexOf("#"));
  for (const wrong of [
    // The old form the r4 copy showed: a `/join` path. Links are `<origin>/#join=…&k=…`, never `/join#…`.
    `${ORIGIN}/join${fragment}`,
    // Another server's link, and the same server over another scheme or port.
    `https://other.example.org/${fragment}`,
    LINK.replace("https://", "http://"),
    LINK.replace(":8443", ""),
    // A query, an extra part, a changed order or case, a missing or short key.
    LINK.replace("/#", "/?x=1#"),
    `${LINK}&x=1`,
    `${ORIGIN}/#k=${LINK.slice(LINK.indexOf("&k=") + 3)}&join=${vector("user_code")}`,
    LINK.replace("#join=", "#JOIN="),
    LINK.slice(0, LINK.indexOf("&k=")),
    LINK.slice(0, -1),
    "",
    "infraternal up mesh.example.org",
  ]) {
    expect(readStepLink(wrong, ORIGIN)).toBeUndefined();
  }
});

/** The browser peer's `JoinRequest`, once its WebAssembly is in. */
let JoinRequest: new (secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array) => { free(): void };

beforeAll(async () => {
  const wasm = await Bun.file(new URL("../../../packages/browser-peer/vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
  const peer = await import("../../../packages/browser-peer/vendor/infraternal_browser_peer");
  await initPeer({ module_or_path: wasm });
  JoinRequest = (peer as unknown as { JoinRequest: typeof JoinRequest }).JoinRequest;
});

/** What the browser peer throws for `new JoinRequest(...)`, as text ("kind: detail"), or "" when it opened. */
function refusalOf(open: () => { free(): void }): string {
  try {
    open().free();
    return "";
  } catch (error: unknown) {
    return typeof error === "string" ? error : String(error);
  }
}

test("under a genuine link, the device's own offer passes the tag check", () => {
  const link = readStepLink(LINK, ORIGIN)!;
  const refusal = refusalOf(() => new JoinRequest(link.secret, hex(vector("offer", "offer_system_mesh")), IDENTITY_KEY, hex(vector("tag_machine", "offer_system_mesh"))));
  // The vectors' identity key is a stand-in pattern, not a composite key, so the request stops at the next check, the
  // key itself. A real device's key passes it (crates/infraternal-browser-peer tests that). The tag did pass.
  expect(refusal).toBe("offer: join offer identity key refused: not a composite key");
  expect([...link.secret].every((byte) => byte === 0)).toBe(true);
});

test("an attacker's offer that the server puts under a genuine link is refused before any field shows (review P2-5)", () => {
  // The server answers the genuine link's code with an offer of its own: tagged with a secret it chose, or with the
  // genuine tag over other bytes, or with another of the vectors' offers and its own tag. None checks under `s`.
  const genuine = hex(vector("offer", "offer_system_mesh"));
  const attempts: Array<[string, Uint8Array, Uint8Array]> = [
    ["tag under another secret", genuine, hex(vector("wrong_secret", "refused_machine_tags"))],
    ["genuine tag over other bytes", hex(vector("offer", "offer_user_mesh")), hex(vector("tag_machine", "offer_system_mesh"))],
    ["approver tag passed off as the device's", genuine, hex(vector("swapped_direction", "refused_machine_tags"))],
    ["anchor tag passed off as the device's", genuine, hex(vector("anchor_as_machine", "refused_machine_tags"))],
    ["a short tag", genuine, hex(vector("truncated", "refused_machine_tags"))],
    ["no tag", genuine, new Uint8Array()],
  ];
  for (const [why, offer, tag] of attempts) {
    const link = readStepLink(LINK, ORIGIN)!;
    // Refused at the tag, the first check: no request object exists, so no name or mode can show. The engine maps
    // `offer:` refusals to "This link doesn't match the request" (join-engine.ts `wasmFailure`).
    const refusal = refusalOf(() => new JoinRequest(link.secret, offer, IDENTITY_KEY, tag));
    expect({ why, refusal }).toEqual({ why, refusal: expect.stringMatching(/^offer: join tag (does not match|is not 32 bytes)$/) });
    expect([...link.secret].every((byte) => byte === 0)).toBe(true);
  }
});

/** The step's card module, as source. */
const STEP = readFileSync(join(import.meta.dir, "own-device-step.on-demand.ts"), "utf8");
/** The step's link reader, as source. */
const LINK_SOURCE = readFileSync(join(import.meta.dir, "own-device-link.ts"), "utf8");

test("setup's approval asks the server to record the infraternal agent on your server", () => {
  const main = readFileSync(join(import.meta.dir, "main.ts"), "utf8");
  const start = main.indexOf("async function showOwnDeviceStep");
  const end = main.indexOf("function showWelcome", start);
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  expect(main.slice(start, end)).toContain("ownDevice: true,");
});

test("the step asks the server nothing, so it can't approve, suggest or preselect a join the server lists (§7.2)", () => {
  for (const source of [STEP, LINK_SOURCE]) {
    const imports = [...source.matchAll(/^import .* from "(.+)";$/gm)].map((match) => match[1]);
    expect(imports.every((path) => ["./own-device-link", "./join-link", "./auth-marks", "./setup-steps"].includes(path!))).toBe(true);
    for (const call of ["fetch(", "post(", "XMLHttpRequest", "WebSocket", "device-inspect", "link-status", "pending"]) {
      expect(source.includes(call)).toBe(false);
    }
  }
  // The setup step row (#1105) only draws: it imports nothing but the shared tick, so it can't ask the server either.
  const steps = readFileSync(join(import.meta.dir, "setup-steps.ts"), "utf8");
  expect([...steps.matchAll(/^import .* from "(.+)";$/gm)].map((match) => match[1])).toEqual(["../../../packages/ui/src/tick"]);
  // The link is taken from the person (the field, or a fragment opened in this tab) and from nowhere else.
  expect(STEP).toContain("readStepLink(field.value, location.origin)");
  expect(STEP).toContain("takeStrictJoinFragment(location, history)");
});

test("the step's words say device, never host or machine, and use no middle dot", async () => {
  const words = await import("./own-device-step.on-demand");
  const strings = [words.OWN_DEVICE_TITLE, words.OWN_DEVICE_BODY, words.OWN_DEVICE_NOTE, words.OWN_DEVICE_NOT_A_LINK, words.OWN_DEVICE_EXPIRED, words.ownDeviceAdded("atlas"), words.ownDeviceBack("atlas"), "Device back", "Join link", "Paste the link", "Add it", "Not now", "Open infraternal"];
  for (const text of strings) {
    expect(text).not.toMatch(/\b(hosts?|machines?)\b/i);
    expect(text).not.toContain("\u00b7");
  }
  expect(words.OWN_DEVICE_BODY).toContain("device");
  // The expired state asks for a fresh link from the terminal (review P2-4).
  expect(words.OWN_DEVICE_EXPIRED).toContain("new link");
});
