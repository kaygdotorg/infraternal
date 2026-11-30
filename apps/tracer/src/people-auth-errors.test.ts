// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the typed People responses before they reach a card or join page. */
import { expect, test } from "bun:test";
import { changePeople, previewInvite } from "./auth";

test("People refusals distinguish the server code even on the same HTTP status", async () => {
  const fetchBefore = globalThis.fetch;
  try {
    for (const [status, code, message] of [
      [400, "people_username_invalid", "That username is invalid or reserved by the system. Choose another username."],
      [409, "people_username_taken", "That username is already in use. Choose another username."],
      [409, "people_full", "All six places are taken. Remove someone or cancel an invite to free one."],
      [409, "invite_signed_in", "You're already signed in."],
    ] as const) {
      globalThis.fetch = Object.assign(() => Promise.resolve(Response.json({ code }, { status })), {
        preconnect: fetchBefore.preconnect,
      });
      await expect(previewInvite("example")).rejects.toMatchObject({ code, message, status });
    }
  } finally {
    globalThis.fetch = fetchBefore;
  }
});

test("a reserved name reaches the People window with its own message", async () => {
  const fetchBefore = globalThis.fetch;
  const asked: string[] = [];
  try {
    globalThis.fetch = Object.assign((input: Parameters<typeof fetch>[0]) => {
      asked.push(input instanceof Request ? input.url : String(input));
      return Promise.resolve(Response.json({ error: "invalid request", code: "people_username_invalid" }, { status: 400 }));
    }, { preconnect: fetchBefore.preconnect });
    const message = await changePeople("00000000-0000-4000-8000-000000000000", "probe",
      { kind: "people.invite", username: "root", role: "member" }).then(() => "accepted", (error: Error) => error.message);
    expect(asked).toEqual(["/auth/login-start"]);
    expect(message).toContain("reserved");
  } finally {
    globalThis.fetch = fetchBefore;
  }
});
