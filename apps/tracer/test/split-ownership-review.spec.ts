/** Captures the actual bytes and destination streams when a desktop split opens. */
import { expect, test, type Page } from "playwright/test";
import { decodeMuxedFrame, encodeMuxedFrame, type WireFrame } from "../../../packages/protocol/src/codec";

/** Decodes input bytes for destination and sequence assertions. */
const decode = new TextDecoder();
/** Encodes the control results and replay fences sent by the double. */
const encode = new TextEncoder();

/** Runs the signed-in test double. Hold open calls until the test releases them in a chosen order. */
async function scenario(page: Page, remote = false) {
  const opens: Array<(result?: { account?: string; reason?: string }) => void> = [];
  const attachments: number[] = [];
  const input: Array<{ streamId: number; seq: bigint; text: string }> = [];
  let hold = false;
  let holdReplay = false;
  let primaryStream: number | undefined;
  const issuedSessions = new Map<number, string>();
  const attachedSessions: string[] = [];
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    const reply = (streamId: number, frame: WireFrame) => socket.send(Buffer.from(encodeMuxedFrame(streamId, frame)));
    socket.onMessage((message) => {
      if (typeof message !== "string") {
        const { streamId, frame } = decodeMuxedFrame(message);
        if (hold && frame.type === "Call" && frame.actionId === "ssh.session.open") {
          const attempt = opens.length + 1;
          const id = `a1234567-abcd-4abc-8abc-${String(attempt).padStart(12, "0")}`;
          opens.push(({ account, reason } = {}) => reply(0, {
            type: "Result", callId: frame.callId, ok: !reason, json: encode.encode(JSON.stringify(reason ? { reason } : { session_id: id, account })),
          }));
          return;
        }
        if (frame.type === "AttachTerm") {
          primaryStream ??= streamId;
          attachments.push(streamId);
          if (streamId !== primaryStream) {
            // The shared test double has one stream per socket. Script only the split's stream.
            const suffix = [...frame.sessionId.subarray(10)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
            const id = `a1234567-abcd-4abc-8abc-${suffix}`;
            attachedSessions.push(id);
            issuedSessions.set(streamId, id);
            return;
          }
        }
        if (frame.type === "Input" && frame.replyTo === undefined) input.push({ streamId, seq: frame.inSeq, text: decode.decode(frame.bytes) });
        const id = issuedSessions.get(streamId);
        if (id !== undefined) {
          if (frame.type === "Credit" && frame.bytes > 100_000) {
            if (holdReplay) holdReplay = false;
            else reply(streamId, {
              type: "Event", subId: 0, eventJson: encode.encode(JSON.stringify({ type: "terminal.replay_complete", session_id: id, out_seq: "0" })),
            });
          }
          if (frame.type === "Input" && frame.replyTo === undefined) reply(streamId, { type: "Ack", inSeqAcked: frame.inSeq + BigInt(frame.bytes.length) });
          return;
        }
      }
      server.send(message);
    });
  });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/open-terminal");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?theme=ink&bg=none" + (remote ? "&host=6f1d0a52-7c3e-4b8a-9d21-0a5e4c7b1f30" : ""));
  const windows = page.locator(".ui-window[data-kind='terminal']");
  await expect(windows).toHaveCount(1);
  await windows.first().locator(".terminal-host textarea").focus();
  await expect(windows.first()).toHaveAttribute("data-status", "live");
  expect(attachments).toHaveLength(1);
  const old = attachments[0]!;
  return {
    old, input, opens, attachments, attachedSessions, windows,
    /** Holds the next split stream before its first replay confirmation. */
    holdNextReplay() { holdReplay = true; },
    /** Opens a split and waits for the visible window while leaving the shell pending. */
    async split() {
      hold = true;
      await page.keyboard.press("Control+Shift+D");
      await expect(windows).toHaveCount(2);
      return windows.last();
    },
  };
}

test("warm split buffers keyboard, paste and composition once on its own stream", async ({ page }) => {
  const shot = await scenario(page);
  const target = await shot.split();
  const textarea = target.locator(".terminal-host textarea").last();
  await expect(textarea).toBeFocused();
  await expect.poll(() => shot.opens.length).toBe(1);
  await page.keyboard.press("x");
  await textarea.evaluate((node) => {
    const clipboard = new DataTransfer();
    clipboard.setData("text/plain", "paste");
    node.dispatchEvent(new ClipboardEvent("paste", { clipboardData: clipboard, bubbles: true, cancelable: true }));
    node.dispatchEvent(new InputEvent("beforeinput", { inputType: "insertFromPaste", data: "paste", bubbles: true, cancelable: true }));
    node.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true }));
    node.dispatchEvent(new CompositionEvent("compositionend", { data: "漢", bubbles: true }));
    node.dispatchEvent(new InputEvent("beforeinput", { inputType: "insertText", data: "漢", bubbles: true, cancelable: true }));
  });
  expect(shot.input).toEqual([]);
  shot.opens[0]!();
  await expect(target).toHaveAttribute("data-status", "live");
  expect(shot.attachments).toHaveLength(2);
  expect(shot.attachments[1]).not.toBe(shot.old);
  expect(shot.input).toEqual([{ streamId: shot.attachments[1], seq: 0n, text: "xpaste漢" }]);
});

test("the split keeps buffered typing when Try again replaces a pending open", async ({ page }) => {
  const shot = await scenario(page);
  const target = await shot.split();
  await expect(target.locator(".terminal-host textarea").last()).toBeFocused();
  await expect.poll(() => shot.opens.length).toBe(1);
  await page.keyboard.type("held");
  const retry = target.getByRole("button", { name: "Try again" });
  await retry.click({ timeout: 18_000 });
  await expect.poll(() => shot.opens.length).toBe(2);
  shot.opens[1]!();
  await expect(target).toHaveAttribute("data-status", "live");
  expect(shot.attachments).toHaveLength(2);
  expect(shot.input).toEqual([]);
  await target.getByRole("button", { name: "Send again" }).click();
  await expect.poll(() => shot.input.map(({ text }) => text).join("")).toBe("held");
  expect(shot.input.filter(({ streamId }) => streamId === shot.old)).toEqual([]);
  expect(shot.input.filter(({ streamId }) => streamId === shot.attachments[1]).map(({ text }) => text).join("")).toBe("held");
});

for (const stale of [{ account: "previous-login" }, { reason: "no_login" }]) {
  for (const staleFirst of [true, false]) {
    test(`Retry retires the prior ${stale.account ? "success" : "refusal"} ${staleFirst ? "before" : "after"} the current reply`, async ({ page }) => {
      const shot = await scenario(page);
      const target = await shot.split();
      await expect.poll(() => shot.opens.length).toBe(1);
      await page.keyboard.type("before");
      await target.getByRole("button", { name: "Try again" }).click({ timeout: 18_000 });
      await expect.poll(() => shot.opens.length).toBe(2);
      await target.locator(".terminal-host textarea").last().focus();
      await page.keyboard.type("after");
      if (staleFirst) shot.opens[0]!(stale);
      shot.opens[1]!({ account: "replacement-login" });
      await expect(target).toHaveAttribute("data-status", "live");
      if (!staleFirst) shot.opens[0]!(stale);
      const received = shot.input.filter(({ streamId }) => streamId === shot.attachments[1]).map(({ text }) => text).join("");
      expect({ sessions: shot.attachedSessions, text: received }).toEqual({
        sessions: ["a1234567-abcd-4abc-8abc-000000000002"], text: "after",
      });
      await target.getByRole("button", { name: "Send again" }).click();
      await expect(target.getByRole("button", { name: "Send again" })).toHaveCount(0);
      await expect.poll(() => shot.input.map(({ text }) => text).join("")).toBe("afterbefore");
      expect(shot.attachedSessions).toEqual(["a1234567-abcd-4abc-8abc-000000000002"]);
      expect(shot.input.every(({ streamId }) => streamId === shot.attachments[1])).toBe(true);
    });
  }
}

test("Retry keeps typing when the same shell has not finished its first replay", async ({ page }) => {
  const shot = await scenario(page);
  const target = await shot.split();
  await expect.poll(() => shot.opens.length).toBe(1);
  shot.holdNextReplay();
  shot.opens[0]!({ account: "original-login" });
  await expect.poll(() => shot.attachedSessions.length).toBe(1);
  await expect(target.locator(".terminal-host textarea").last()).toBeFocused();
  await page.keyboard.type("before-replay");
  expect(shot.input).toEqual([]);
  await target.getByRole("button", { name: "Try again" }).click({ timeout: 18_000 });
  await expect(target).toHaveAttribute("data-status", "live");
  expect(shot.attachedSessions).toEqual([shot.attachedSessions[0], shot.attachedSessions[0]]);
  expect(shot.opens).toHaveLength(1);
  expect(shot.input).toEqual([{ streamId: shot.attachments[2], seq: 0n, text: "before-replay" }]);
});

for (const reason of ["no_login", "permission", "resource_unavailable", "unavailable"]) {
  test(`Retry after ${reason} requires consent before sending old typing`, async ({ page }) => {
    const shot = await scenario(page, true);
    const target = await shot.split();
    await expect.poll(() => shot.opens.length).toBe(1);
    await expect(target.locator(".terminal-host textarea").last()).toBeFocused();
    await page.keyboard.type("before-refusal");
    shot.opens[0]!({ reason });
    await target.getByRole("button", { name: "Try again" }).click();
    await expect.poll(() => shot.opens.length).toBe(2);
    shot.opens[1]!({ account: "another-login" });
    await expect(target).toHaveAttribute("data-status", "live");
    expect(shot.input).toEqual([]);
    const consent = target.getByRole("button", { name: "Send again" });
    await expect(consent).toBeVisible();
    await target.locator(".terminal-host textarea").last().focus();
    await page.keyboard.type("x");
    await expect.poll(() => shot.input.map(({ text }) => text).join("")).toBe("x");
    await consent.click();
    await expect.poll(() => shot.input.map(({ text }) => text).join("")).toBe("xbefore-refusal");
    expect(shot.input.every(({ streamId }) => streamId === shot.attachments[1])).toBe(true);
  });
}

test("a refused replacement keeps the earlier saved batch through the next Retry", async ({ page }) => {
  const shot = await scenario(page, true);
  const target = await shot.split();
  await expect.poll(() => shot.opens.length).toBe(1);
  await page.keyboard.type("first");
  shot.opens[0]!({ reason: "resource_unavailable" });
  const retry = target.getByRole("button", { name: "Try again" });
  await retry.click();
  await expect.poll(() => shot.opens.length).toBe(2);
  await target.locator(".terminal-host textarea").last().focus();
  await page.keyboard.type("second");
  shot.opens[1]!({ reason: "no_login" });
  await retry.click();
  await expect.poll(() => shot.opens.length).toBe(3);
  shot.opens[2]!({ account: "replacement-login" });
  await expect(target).toHaveAttribute("data-status", "live");
  expect(shot.input).toEqual([]);
  await target.getByRole("button", { name: "Send again" }).click();
  await expect.poll(() => shot.input.map(({ text }) => text).join("")).toBe("firstsecond");
  expect(shot.input.every(({ streamId }) => streamId === shot.attachments[1])).toBe(true);
});

test("closing a pending split drops its bytes despite a late open result", async ({ page }) => {
  const shot = await scenario(page);
  const split = await shot.split();
  await expect(split.locator(".terminal-host textarea").last()).toBeFocused();
  await expect.poll(() => shot.opens.length).toBe(1);
  await page.keyboard.type("discarded");
  await page.keyboard.press("Control+Shift+X");
  await expect(shot.windows).toHaveCount(1);
  await shot.windows.first().locator(".terminal-host textarea").focus();
  shot.opens[0]!();
  const other = await shot.split();
  await expect.poll(() => shot.opens.length).toBe(2);
  shot.opens[1]!();
  await expect(other).toHaveAttribute("data-status", "live");
  expect(shot.attachedSessions).toEqual(["a1234567-abcd-4abc-8abc-000000000002"]);
  expect(shot.input).toEqual([]);
});
