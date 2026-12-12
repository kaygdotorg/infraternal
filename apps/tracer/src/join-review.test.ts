/** The browser reviews a join request only in the exact shape the server promises, for the link form that opened it (#263). */
import { afterEach, expect, test } from "bun:test";
import { AuthError, JOIN_LINK_REQUIRED, approveDeviceApproval, inspectDeviceApproval } from "./auth";
import { shortFingerprint } from "./key-fingerprint";

const FINGERPRINT = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde";
const CODE = "AbCdEfGhIjKlMnOp";
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function server(answer: unknown, status = 200): Array<{ url: string; body: unknown }> {
  const seen: Array<{ url: string; body: unknown }> = [];
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    seen.push({ url, body: JSON.parse(String(init?.body ?? "null")) });
    return new Response(JSON.stringify(answer), { status, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  return seen;
}

const join = { kind: "join_machine", hostname: "build-01", mode: "system", key_fingerprint: FINGERPRINT };

test("a join request is read as hostname, mode and key fingerprint, and the code goes in the body", async () => {
  const seen = server(join);
  expect(await inspectDeviceApproval(CODE, "join_machine")).toEqual({
    kind: "join_machine", hostname: "build-01", mode: "system", keyFingerprint: FINGERPRINT, link: null,
  });
  expect(seen).toEqual([{ url: "/auth/device-inspect", body: { code: CODE } }]);
});

test("a join link never opens a sign-in answer, and a sign-in link never opens a join answer", async () => {
  server({ device: "kayg-laptop", scopes: ["hosts:read", "terminal:connect", "actions:dry-run"], lifetime_seconds: 86400 });
  await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toBeInstanceOf(AuthError);
  server(join);
  await expect(inspectDeviceApproval(CODE, "sign_in")).rejects.toBeInstanceOf(AuthError);
});

test("the sign-in answer without a kind is still accepted", async () => {
  // The server always sends the key lifetime the tap approves (D333).
  server({ device: "kayg-laptop", scopes: ["hosts:read", "terminal:connect", "actions:dry-run"], lifetime_seconds: 86400 });
  expect(await inspectDeviceApproval(CODE, "sign_in")).toMatchObject({ kind: "sign_in", device: "kayg-laptop" });
});

test("a join answer with a bad field is refused whole", async () => {
  for (const bad of [
    { ...join, mode: "root" },
    { ...join, hostname: "" },
    { ...join, hostname: "a\nb" },
    { ...join, hostname: "x".repeat(129) },
    // J134 P3-3: bidi overrides, zero-width and other non-ASCII characters make one name read as another.
    { ...join, hostname: "build-\u202e10-dliub" },
    { ...join, hostname: "build\u200b-01" },
    { ...join, hostname: "build\u2066-01" },
    { ...join, hostname: "bu\u0456ld-01" },
    { ...join, hostname: "build 01" },
    { ...join, key_fingerprint: "SHA256:short" },
    { ...join, key_fingerprint: "MD5:00:11" },
    { ...join, key_fingerprint: undefined },
  ]) {
    server(bad);
    await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toBeInstanceOf(AuthError);
  }
});

test("a sign-in device name with a format character is refused", async () => {
  const scopes = ["hosts:read", "terminal:connect", "actions:dry-run"];
  // A valid sign-in answer in every other field (D333: it always carries the key lifetime), so
  // only the device name can be the reason for the refusal.
  const lifetime_seconds = 86400;
  for (const device of ["kayg-\u202elaptop", "kayg\u200blaptop", "kayg\ufefflaptop", "kayg\u2028laptop"]) {
    server({ device, scopes, lifetime_seconds });
    await expect(inspectDeviceApproval(CODE, "sign_in")).rejects.toBeInstanceOf(AuthError);
  }
  server({ device: "Kayg's laptop", scopes, lifetime_seconds });
  expect(await inspectDeviceApproval(CODE, "sign_in")).toMatchObject({ device: "Kayg's laptop" });
});

test("an expired join request tells the person to run up again", async () => {
  server({ error: "x" }, 401);
  await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toThrow("infraternal up");
  server({ error: "x" }, 404);
  await expect(approveDeviceApproval(CODE, "join_machine")).rejects.toThrow("Upgrade the server");
});

test("a malformed code is refused before any request", async () => {
  const seen = server(join);
  await expect(inspectDeviceApproval("short", "join_machine")).rejects.toThrow("infraternal up");
  expect(seen).toEqual([]);
});

test("the short fingerprint is the first sixteen characters in groups of four", () => {
  expect(shortFingerprint(FINGERPRINT)).toBe("AbCd EfGh IjKl MnOp");
});

/** A waiting phone as the server reviews it: no match words (Q-U5DEV (b), contracts/join-link.md §10). */
const phone = { kind: "join_machine", hostname: "iphone", mode: "device", key_fingerprint: FINGERPRINT, account: "Fixture owner" };
/** An entry of the waiting list: a 32-byte digest in unpadded base64url. */
const ENTRY = "E".repeat(43);

test("a phone is read with its account, by its code or by its waiting-list entry", async () => {
  const expected = { kind: "join_machine", hostname: "iphone", mode: "device", keyFingerprint: FINGERPRINT, account: "Fixture owner" } as const;
  let seen = server(phone);
  expect(await inspectDeviceApproval(CODE, "join_machine")).toEqual(expected);
  expect(seen).toEqual([{ url: "/auth/device-inspect", body: { code: CODE } }]);
  seen = server(phone);
  expect(await inspectDeviceApproval(ENTRY, "join_machine", true)).toEqual(expected);
  expect(seen).toEqual([{ url: "/auth/device-inspect", body: { request: ENTRY } }]);
});

test("a phone answer without its account, and a host behind a waiting-list entry, are refused", async () => {
  for (const bad of [
    { ...phone, account: undefined },
    { ...phone, account: "" },
    { ...phone, account: "evil\u202ename" },
  ]) {
    server(bad);
    await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toBeInstanceOf(AuthError);
  }
  server(join);
  await expect(inspectDeviceApproval(ENTRY, "join_machine", true)).rejects.toBeInstanceOf(AuthError);
});

test("a code is never taken for an entry, nor an entry for a code, and neither reaches the server", async () => {
  const seen = server(phone);
  await expect(inspectDeviceApproval(CODE, "join_machine", true)).rejects.toBeInstanceOf(AuthError);
  await expect(inspectDeviceApproval(ENTRY, "join_machine")).rejects.toBeInstanceOf(AuthError);
  await expect(approveDeviceApproval(ENTRY, "join_machine")).rejects.toBeInstanceOf(AuthError);
  expect(seen).toEqual([]);
});

/** Unpadded base64url of `length` bytes of `fill`. */
function b64(length: number, fill = 7): string {
  return Buffer.from(new Uint8Array(length).fill(fill)).toString("base64url");
}

/** Whole join-link start fields as the server returns them. */
const link = { offer: b64(80), identity_key: b64(1984), tag_machine: b64(32) };

test("a host's join-link fields are read as bytes, exactly as the server returned them (#801)", async () => {
  server({ ...join, link });
  const review = await inspectDeviceApproval(CODE, "join_machine");
  expect(review.link?.offer).toEqual(new Uint8Array(80).fill(7));
  expect(review.link?.identityKey.length).toBe(1984);
  expect(review.link?.tagMachine.length).toBe(32);
});

test("a host review without link fields says so, and malformed fields are no review at all (#801)", async () => {
  server({ ...join, link: null });
  expect((await inspectDeviceApproval(CODE, "join_machine")).link).toBeNull();
  for (const bad of [
    { ...link, offer: b64(57) },
    { ...link, offer: b64(222) },
    { ...link, identity_key: b64(1983) },
    { ...link, tag_machine: b64(31) },
    { ...link, tag_machine: `${b64(32)}=` },
    { offer: link.offer, identity_key: link.identity_key },
    "link",
  ]) {
    server({ ...join, link: bad });
    await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toBeInstanceOf(AuthError);
  }
});

test("an untagged host's approval is refused with the scan sentence (#801)", async () => {
  server({ error: "scan the code on the host's screen to approve", code: "join_link_required" }, 409);
  await expect(approveDeviceApproval(CODE, "join_machine")).rejects.toMatchObject({ message: JOIN_LINK_REQUIRED, status: 409 });
});

test("the page has no way to answer a host's join link: web never (kayg 2026-12-11 18:20, #801)", async () => {
  const auth = await import("./auth");
  for (const name of ["proposeJoinAnswer", "readJoinLinkStatus"]) expect(name in auth).toBe(false);
});
