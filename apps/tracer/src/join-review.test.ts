/** The browser reviews a join request only in the exact shape the server promises, for the link form that opened it (#263). */
import { afterEach, expect, test } from "bun:test";
import { AuthError, JOIN_LINK_REQUIRED, JOIN_NO_SIGNER, approveDeviceApproval, approveJoinLinkTap, inspectDeviceApproval } from "./auth";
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

/** A deadline well ahead, for taps that aren't about the deadline. */
const LATER = Date.now() + 60 * 60 * 1000;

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

test("an untagged device's approval is refused with the scan sentence (#801)", async () => {
  server({ error: "scan the code on the device's screen to approve", code: "join_link_required" }, 409);
  await expect(approveDeviceApproval(CODE, "join_machine")).rejects.toMatchObject({ message: JOIN_LINK_REQUIRED, status: 409 });
});

test("the page answers a join link only through the engine's signer (D533, #801 L1 b)", async () => {
  // The tab approves with its admin key (D533), and the answer is signed only inside the roster signer WebAssembly:
  // auth.ts has the Approve tap, never a call that sends a proposal or a tag it made itself.
  const auth = await import("./auth");
  for (const name of ["proposeJoinAnswer", "readJoinLinkStatus"]) expect(name in auth).toBe(false);
  expect(typeof auth.approveJoinLinkTap).toBe("function");
});

test("the Approve tap refuses a malformed code before any request (#801 L1 b)", async () => {
  const seen = server({});
  await expect(approveJoinLinkTap("short", undefined, LATER)).rejects.toBeInstanceOf(AuthError);
  await expect(approveJoinLinkTap("E".repeat(43), undefined, LATER)).rejects.toBeInstanceOf(AuthError);
  expect(seen).toEqual([]);
});

test("the Approve tap opens nothing when no passkey holds the signing key (#801 L1 b)", async () => {
  const answers: Record<string, unknown> = {
    "/auth/session": { user_id: "11111111-1111-4111-8111-111111111111", username: "u", display_name: "U", device: "Browser", fresh: 0 },
    "/auth/wraps": [{ kind: "passkey", key_id: "AQID", prf_input: "AAAA" }],
  };
  const seen: string[] = [];
  globalThis.fetch = (async (url: string) => {
    seen.push(url);
    return new Response(JSON.stringify(answers[url] ?? {}), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  await expect(approveJoinLinkTap(CODE, undefined, LATER)).rejects.toMatchObject({ message: JOIN_NO_SIGNER });
  // No ceremony started: the person is told before any passkey prompt.
  expect(seen).toEqual(["/auth/session", "/auth/wraps"]);
});


test("an Approve tap whose session the server no longer accepts ends on that, not on \"no signer\"", async () => {
  for (const status of [401, 403]) {
    const seen: string[] = [];
    globalThis.fetch = (async (url: string) => {
      seen.push(url);
      if (url === "/auth/session") {
        return new Response(JSON.stringify({ user_id: "11111111-1111-4111-8111-111111111111", username: "u", display_name: "U", device: "Browser", fresh: 0 }),
          { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return new Response("{}", { status, headers: { "Content-Type": "application/json" } });
    }) as unknown as typeof fetch;
    const failure = await approveJoinLinkTap(CODE, undefined, LATER).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(AuthError);
    expect((failure as AuthError).status).toBe(status);
    expect((failure as AuthError).message).not.toBe(JOIN_NO_SIGNER);
    expect(seen).toEqual(["/auth/session", "/auth/wraps"]);
  }
});

test("approval calls never follow a redirect", async () => {
  const redirects: Record<string, RequestRedirect | undefined> = {};
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    redirects[url] = init?.redirect;
    return new Response(JSON.stringify({ ...join, link: null }), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  await inspectDeviceApproval(CODE, "join_machine");
  await approveDeviceApproval(CODE, "join_machine").catch(() => undefined);
  expect(redirects["/auth/device-inspect"]).toBe("error");
  expect(redirects["/auth/device-approve-start"]).toBe("error");
});

test("an Approve tap past the join link's deadline sends nothing, and one that outlives it starts no ceremony", async () => {
  // Already past: not even the session is asked.
  const seen: string[] = [];
  globalThis.fetch = (async (url: string) => {
    seen.push(url);
    return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  const past = await approveJoinLinkTap(CODE, undefined, Date.now() - 1).catch((error: unknown) => error);
  expect(past).toMatchObject({ status: 401 });
  expect(seen).toEqual([]);

  // The deadline passes while the wraps are read (a frozen page, no timer): device-approve-start is never sent.
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 1000;
  Date.now = () => now;
  try {
    const asked: string[] = [];
    globalThis.fetch = (async (url: string) => {
      asked.push(url);
      if (url === "/auth/session") {
        return new Response(JSON.stringify({ user_id: "11111111-1111-4111-8111-111111111111", username: "u", display_name: "U", device: "Browser", fresh: 0 }),
          { status: 200, headers: { "Content-Type": "application/json" } });
      }
      now = deadline + 1;
      return new Response("[]", { status: 200, headers: { "Content-Type": "application/json" } });
    }) as unknown as typeof fetch;
    const late = await approveJoinLinkTap(CODE, undefined, deadline).catch((error: unknown) => error);
    expect(late).toMatchObject({ status: 401 });
    expect(asked).toEqual(["/auth/session", "/auth/wraps"]);
  } finally {
    Date.now = realNow;
  }
});


test("a host review carries the owner choice flag only when the server says the session is the owner", async () => {
  server({ ...join, link: null, owner: true });
  expect((await inspectDeviceApproval(CODE, "join_machine")).owner).toBe(true);
  server({ ...join, link: null, owner: false });
  expect((await inspectDeviceApproval(CODE, "join_machine")).owner).toBeUndefined();
  server({ ...join, link: null, owner: "yes" });
  await expect(inspectDeviceApproval(CODE, "join_machine")).rejects.toBeInstanceOf(AuthError);
});
