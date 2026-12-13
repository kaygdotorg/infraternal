/** Action refusals retain validated resource counters while legacy and malformed replies remain safe. */
import { expect, test } from "bun:test";
import { ActionRefused, MuxConnection } from "../../connection";
import type { WireFrame } from "../../../../../packages/protocol/src/codec";

async function refusal(body: unknown): Promise<ActionRefused> {
  const connection = new MuxConnection();
  const pending = connection.call("ssh.session.open", {}).catch((error: unknown) => error);
  (connection as unknown as { control(frame: WireFrame): void }).control({ type: "Result", callId: 1, ok: false, json: new TextEncoder().encode(JSON.stringify(body)) });
  const error = await pending;
  expect(error).toBeInstanceOf(ActionRefused);
  return error as ActionRefused;
}

test("memory refusal retains the reason and current counters", async () => {
  const error = await refusal({ error: "terminal unavailable", reason: "host_memory_low", available_mib: 180, session_count: 212 });
  expect(error.reason).toBe("host_memory_low");
  expect((error as unknown as { memory: unknown }).memory).toEqual({ availableMiB: 180, sessionCount: 212 });
});

test("legacy refusals still work and malformed counters never reach the message", async () => {
  expect((await refusal({ error: "forbidden" })).reason).toBe("forbidden");
  for (const available of [-1, 1.5, "180", Number.MAX_SAFE_INTEGER + 1]) {
    const error = await refusal({ reason: "host_memory_low", available_mib: available, session_count: 212 });
    expect((error as unknown as { memory?: unknown }).memory).toBeUndefined();
  }
  const missing = await refusal({ reason: "host_memory_low", available_mib: 180 });
  expect((missing as unknown as { memory?: unknown }).memory).toBeUndefined();
});

test("product copy names the host and counters and never renders untrusted server text", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  expect(terminalRefusal(new ActionRefused(undefined, "unavailable"), "code")).toEqual({
    message: "code can't open a shell right now.", sessionList: false, action: "retry",
  });
  expect(terminalRefusal(await refusal({ reason: "host_memory_low", available_mib: 180, session_count: 212 }), "monitor01")).toEqual({
    message: "monitor01 is low on memory (180 MiB free, 212 sessions running). Close sessions you no longer need.", sessionList: true, action: "sessions",
  });
  expect(terminalRefusal(new ActionRefused(undefined, "internal input: do not render"), "monitor01")).toEqual({
    message: "Couldn't open this terminal. Check your connection.", sessionList: false, action: "retry",
  });
  expect(terminalRefusal(new ActionRefused(undefined, "invalid")).sessionList).toBe(false);
});

test("a rootless server says why it cannot open a shell and what to do (#327)", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  const permission = terminalRefusal(await refusal({ error: "terminal unavailable", reason: "permission" }), "test");
  const noLogin = terminalRefusal(await refusal({ error: "terminal unavailable", reason: "no_login" }), "test");
  expect(permission).toEqual({
    message: "This server runs without root, so it can't open shells as other accounts. Install the infraternal agent on this device, or add another device.",
    sessionList: false, action: "add-host",
  });
  expect(noLogin).toEqual({
    message: "This server runs without root, so it can't open shells as other accounts. Install the infraternal agent on this device, or add another device.",
    sessionList: false, action: "add-host",
  });
  // A genuinely malformed request keeps its own wording.
  expect(terminalRefusal(await refusal({ reason: "invalid" })).message).toBe("This terminal request is not valid. Try opening a new window.");
});

/** A routed refusal names the Mac and the execution account, with a recovery step. */
test("a remote user-mode refusal identifies the host and missing account", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  expect(terminalRefusal(await refusal({ reason: "no_login", execution_uid: 501 }), "mac-build", true)).toEqual({
    message: "mac-build couldn't open a shell as the account with user ID 501. Check the account on mac-build.",
    sessionList: false, action: "retry",
  });
  expect(terminalRefusal(await refusal({ reason: "no_login", execution_uid: "untrusted text" }), "mac-build", true)).toEqual({
    message: "mac-build couldn't open a shell as its own account. Check the account on mac-build.",
    sessionList: false, action: "retry",
  });
  expect(terminalRefusal(await refusal({ reason: "permission" }), "mac-build", true)).toEqual({
    message: "mac-build can't open a shell as the requested account. Check which account runs infraternal on mac-build.",
    sessionList: false, action: "retry",
  });
});

test("a root host without systemd says why it opens no logins and what works instead (D354)", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  expect(terminalRefusal(await refusal({ error: "terminal unavailable", reason: "no_systemd" }), "build-01")).toEqual({
    message: "build-01 has no systemd, so infraternal can't open logins there as root. Reinstall infraternal there without root, or add a device with systemd.",
    sessionList: false, action: "add-host",
  });
});

test("a host too busy to start a shell says so and offers to try again", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  expect(terminalRefusal(await refusal({ error: "terminal unavailable", reason: "probe_timeout" }), "build-01")).toEqual({
    message: "build-01 is too busy to start a shell right now.", sessionList: false, action: "retry",
  });
});

test("a denied account is told so, with nothing to retry", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  for (const reason of ["forbidden", "denied"]) {
    expect(terminalRefusal(new ActionRefused(undefined, reason), "build-01")).toEqual({
      message: "You do not have access to build-01. Ask an admin for access.", sessionList: false, action: "none",
    });
  }
});

test("oversized refusal JSON is ignored before parsing", async () => {
  expect((await refusal({ reason: "host_memory_low", available_mib: 180, session_count: 212, extra: "x".repeat(32768) })).reason).toBeUndefined();
});

test("a host being upgraded to root says it will be back, with no address (D393)", async () => {
  const { terminalRefusal } = await import("../../terminal-refusal");
  const upgrading = terminalRefusal(await refusal({ error: "terminal unavailable", reason: "host_upgrading" }), "build-01");
  expect(upgrading).toEqual({
    message: "build-01 is being upgraded and will be back shortly.",
    sessionList: false, action: "retry", calm: true,
  });
  // Only this self-clearing state is calm; an offline host is still a failure with the red cross.
  expect((await import("../../terminal-refusal")).terminalRefusal(await refusal({ reason: "unavailable" }), "x").calm).toBeUndefined();
  expect(upgrading.message).not.toContain("offline");
  expect(terminalRefusal(await refusal({ reason: "host_upgrading" })).message).toStartWith("This device is being upgraded");
});

test("a host whose identity doesn't match names the host and offers adding it again, never a retry or approval (#580 JPIN B)", async () => {
  const { identityChangedRefusal } = await import("../../terminal-refusal");
  expect(identityChangedRefusal("build-01")).toEqual({
    message: "Connection stopped: build-01's identity doesn't match. Reinstalled it?",
    sessionList: false, action: "add-again",
  });
  expect(identityChangedRefusal(" ").message).toBe("Connection stopped: this device's identity doesn't match. Reinstalled it?");
  // Outcome words only (COPY.md §2a): no mechanism in the sentence.
  expect(identityChangedRefusal("x").message).not.toMatch(/roster|key|sign|seal|certificate|server|approve/i);
});

test("a host this browser could not confirm stops with one plain line and nothing to retry (#580 JPIN review P1.4, D491)", async () => {
  const { identityUnconfirmedRefusal } = await import("../../terminal-refusal");
  expect(identityUnconfirmedRefusal("build-01")).toEqual({
    message: "Connection stopped: couldn't confirm this is the real build-01.",
    sessionList: false, action: "none",
  });
  expect(identityUnconfirmedRefusal(undefined).message).toBe("Connection stopped: couldn't confirm this is the real device.");
  expect(identityUnconfirmedRefusal("x").message).not.toMatch(/roster|key|sign|seal|certificate|server|approve|mesh/i);
});

test("a refused window's strip goes once it attaches again to the same session (#893 Neon r1 P1)", async () => {
  const { refusalStillShows } = await import("../../terminal-refusal");
  const session = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11";
  // Refused and still not attached: the strip stays, for a shown session and for a window with none.
  expect(refusalStillShows(session, session, false)).toBe(true);
  expect(refusalStillShows(undefined, undefined, undefined)).toBe(true);
  // An `unverified` window that gained an anchor reconnects to the very same session: the strip goes.
  expect(refusalStillShows(session, session, true)).toBe(false);
  // Another session or a new shell: the refusal no longer applies.
  expect(refusalStillShows(session, "7c1e0b63-72e3-4a48-8b54-3a8d1e5f9b22", false)).toBe(false);
  expect(refusalStillShows(undefined, session, false)).toBe(false);
});
