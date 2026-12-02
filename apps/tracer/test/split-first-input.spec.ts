/** A new desktop split takes keys before it has attached to its shell (#420). */
import { expect, test } from "playwright/test";
import { decodeMuxedFrame } from "../../../packages/protocol/src/codec";

test("the new split takes keyboard focus before the shell opens", async ({ page }) => {
  let holdOpen = false;
  let waitingForShell = false;
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    socket.onMessage((message) => {
      if (holdOpen && typeof message !== "string") {
        const { frame } = decodeMuxedFrame(message);
        if (frame.type === "Call" && frame.actionId === "ssh.session.open") {
          waitingForShell = true;
          return;
        }
      }
      server.send(message);
    });
  });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/open-terminal");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?theme=ink&bg=none");
  const windows = page.locator(".ui-window[data-kind='terminal']");
  await expect(windows).toHaveCount(1);
  await windows.first().locator(".terminal-host textarea").focus();
  await expect(windows.first()).toHaveAttribute("data-status", "live");

  await page.evaluate(() => {
    const schedule = window.setTimeout.bind(window);
    const callbacks: Array<() => void> = [];
    Reflect.set(window, "releaseRendererYields", () => {
      window.setTimeout = schedule;
      for (const callback of callbacks) callback();
    });
    // Hold zero-delay promise resolvers to force the input task ahead of a deferred renderer.
    window.setTimeout = ((callback: TimerHandler, delay?: number, ...args: unknown[]) => {
      if (delay === 0 && typeof callback === "function" && Function.prototype.toString.call(callback).includes("[native code]")) {
        callbacks.push(callback as () => void);
        return 0;
      }
      return schedule(callback, delay, ...args);
    }) as typeof window.setTimeout;
  });
  holdOpen = true;
  try {
    await page.keyboard.press("Control+Shift+D");
    await expect(windows).toHaveCount(2);
    const target = windows.last();
    expect(await target.evaluate((node) => node.contains(document.activeElement)), "focus when the new window appears").toBe(true);
    await expect.poll(() => waitingForShell).toBe(true);
    await page.keyboard.press("x");
    await expect(target.locator(".terminal-host textarea").last()).toBeFocused();
    await expect(target).toHaveAttribute("data-status", "connecting");
  } finally {
    await page.evaluate(() => Reflect.get(window, "releaseRendererYields")());
  }
});
