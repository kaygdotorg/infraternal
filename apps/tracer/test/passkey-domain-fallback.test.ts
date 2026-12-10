/**
 * The first registration offers the parent domain and falls back to the host only when the
 * browser refuses the parent (#580; kayg 2026-12-09 "Browser decides"): one prompt either way.
 */
import { expect, test } from "bun:test";
import { recoveryAuth as auth, type AuthStart } from "../src/auth";

/** Registration options for `rpId` with the fields `creationOptions` decodes. */
function offer(rpId: string, challenge: string): { publicKey: Record<string, unknown> } {
  return { publicKey: {
    challenge, rp: { id: rpId, name: "infraternal" },
    user: { id: "AQ", name: "owner", displayName: "Owner" },
    extensions: { prf: { eval: { first: auth.base64url(new Uint8Array(32).fill(6)) } } },
  } };
}

/** Run `createOffered` against a browser whose `create` answers with `answer`. */
async function run(start: AuthStart, answer: (rpId: string) => Promise<Credential | null>): Promise<{ rpIds: string[]; result: Awaited<ReturnType<typeof auth.createOffered>> | Error }> {
  const saved = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const rpIds: string[] = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, writable: true, value: { credentials: {
    create: async ({ publicKey }: { publicKey: PublicKeyCredentialCreationOptions }) => {
      rpIds.push(publicKey.rp.id!);
      return answer(publicKey.rp.id!);
    },
  } } });
  try {
    return { rpIds, result: await auth.createOffered(start).catch((error: Error) => error) };
  } finally {
    if (saved) Object.defineProperty(globalThis, "navigator", saved);
  }
}

/** A credential the fake browser hands back. */
const created = { id: "AQ", type: "public-key" } as unknown as Credential;
/** How a browser refuses a public-suffix RP ID: before any prompt. */
const refused = () => Promise.reject(new DOMException("The RP ID is a public suffix.", "SecurityError"));

test("the parent is used when the browser accepts it", async () => {
  const start = { ceremony: "c", options: offer("example.test", "AQ"), fallback_options: offer("a.example.test", "Ag") };
  const { rpIds, result } = await run(start, async () => created);
  expect(rpIds).toEqual(["example.test"]);
  expect(result instanceof Error ? result : result.publicKey.rp.id).toBe("example.test");
});

test("a refused parent falls back to the host, whose options the PRF then uses", async () => {
  const start = { ceremony: "c", options: offer("github.io", "AQ"), fallback_options: offer("foo.github.io", "Ag") };
  const { rpIds, result } = await run(start, (rpId) => rpId === "github.io" ? refused() : Promise.resolve(created));
  expect(rpIds).toEqual(["github.io", "foo.github.io"]);
  if (result instanceof Error) throw result;
  expect(result.created).toBe(created);
  expect(result.publicKey.rp.id).toBe("foo.github.io");
  expect([...new Uint8Array(result.publicKey.challenge as ArrayBuffer)]).toEqual([2]);
});

test("a refusal with no fallback, or a cancelled prompt, is not retried", async () => {
  const alone = { ceremony: "c", options: offer("example.test", "AQ") };
  const noFallback = await run(alone, refused);
  expect(noFallback.rpIds).toEqual(["example.test"]);
  expect((noFallback.result as DOMException).name).toBe("SecurityError");

  const both = { ceremony: "c", options: offer("example.test", "AQ"), fallback_options: offer("a.example.test", "Ag") };
  const cancelled = await run(both, () => Promise.reject(new DOMException("The user cancelled.", "NotAllowedError")));
  expect(cancelled.rpIds).toEqual(["example.test"]);
  expect((cancelled.result as DOMException).name).toBe("NotAllowedError");
});
