// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the typed People responses before they reach a card or join page. */
import { expect, test } from "bun:test";
import { changePeople, post, previewInvite, SERVER_AGENT_REMOVAL } from "./auth";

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

test("an open removal approval for the infraternal agent on your server answers its tap with the plain reason (#901)", async () => {
  const fetchBefore = globalThis.fetch;
  const failure = async (body: object, status: number) => {
    globalThis.fetch = Object.assign(() => Promise.resolve(Response.json(body, { status })), { preconnect: fetchBefore.preconnect });
    return await post("action-approve-finish", { token: "t", ceremony: "c", proof: {} }).then(() => undefined, (error: unknown) => error);
  };
  try {
    expect(await failure({ error: SERVER_AGENT_REMOVAL, code: "server_agent" }, 409))
      .toMatchObject({ status: 409, code: "server_agent", message: SERVER_AGENT_REMOVAL });
    // Any other 409 keeps the generic answer: the sentence is only for the server's own code.
    expect(await failure({ error: "conflict" }, 409))
      .toMatchObject({ status: 409, message: "Couldn't complete sign-in. Check your passkey or reload the page." });
  } finally {
    globalThis.fetch = fetchBefore;
  }
});
