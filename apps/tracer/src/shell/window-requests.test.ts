/** Guards D491 on the device side: a window request places the window and never moves the keys. */
import { afterAll, beforeAll, expect, test } from "bun:test";
import type { MuxConnection } from "../connection";
import { createShellLayout, windowOrder } from "./layout";
import { terminalTarget } from "./sections/console-targets";
import { offscreenSide, startWindowRequests } from "./window-requests.on-demand";

/** The server's own host, as terminal targets name it. */
const HOST = "embedded";
/** The session the command runs in. */
const FIRST = "11111111-1111-4111-8111-111111111111";
/** The session the command puts on screen. */
const SIDE = "22222222-2222-4222-8222-222222222222";

/** A stage and document that accept listeners; the module needs nothing else from the DOM. */
const quiet = { addEventListener() {}, removeEventListener() {} };
// Set only while this file runs, so other test files still see no DOM.
beforeAll(() => { Object.assign(globalThis, { document: { ...quiet, visibilityState: "visible" }, requestAnimationFrame: (run: () => void) => { run(); return 0; } }); });
afterAll(() => { delete (globalThis as Record<string, unknown>).document; delete (globalThis as Record<string, unknown>).requestAnimationFrame; });

/** A connection that delivers events by hand and records what the device answers. */
function fixture() {
  let deliver: ((event: Record<string, unknown>) => void) | undefined;
  const calls: Array<{ action: string; input: Record<string, unknown> }> = [];
  const connection = {
    subscribe(_filter: { topic: string }, onEvent: (event: Record<string, unknown>) => void) { deliver = onEvent; return Object.assign(() => undefined, { resync() {} }); },
    call(action: string, input: Record<string, unknown>) { calls.push({ action, input }); return Promise.resolve({}); },
  } as unknown as MuxConnection;
  const layout = createShellLayout();
  layout.open(terminalTarget(HOST, FIRST));
  const focused: string[] = [];
  const said: string[] = [];
  const stop = startWindowRequests({
    connection, layout, stage: quiet as unknown as HTMLElement, focus: (id) => focused.push(id), tile: () => undefined, reveal: () => undefined,
    say: (message) => said.push(message), title: () => "session",
  });
  const request = (fields: Record<string, unknown>) => {
    deliver!({ type: "windows.request", id: calls.length + 1, host: HOST, session: SIDE, name: "side", ...fields });
    return calls.at(-1)!.input.reply as { code: number; message: string; data: Record<string, unknown> };
  };
  return { layout, request, focused, said, stop };
}

test("open beside places the window after the caller's column and keeps the keys where they were", () => {
  const { layout, request, focused, said, stop } = fixture();
  const keys = layout.active().focus;
  const reply = request({ verb: "open", place: { side: "beside", session: FIRST }, note: "tests running" });
  expect(reply.code).toBe(0);
  const order = windowOrder(layout.active());
  expect(order.map(({ target }) => target.ref)).toEqual([`${HOST}/${FIRST}`, `${HOST}/${SIDE}`]);
  expect(layout.active().columns).toHaveLength(2);
  expect(layout.active().focus).toBe(keys);
  expect(focused).toEqual([]);
  expect(said).toEqual(["side: tests running"]);
  stop();
});

test("open below stacks under the caller, and only focus moves the keys", () => {
  const { layout, request, focused, stop } = fixture();
  const keys = layout.active().focus;
  expect(request({ verb: "open", place: { side: "below", session: FIRST } }).code).toBe(0);
  expect(layout.active().columns).toHaveLength(1);
  expect(layout.active().focus).toBe(keys);
  expect(request({ verb: "focus" }).code).toBe(0);
  expect(focused).toHaveLength(1);
  expect(focused[0]).not.toBe(keys);
  stop();
});

test("list, close and a missing window answer in the CLI shape", () => {
  const { layout, request, stop } = fixture();
  expect(request({ verb: "close" }).code).toBe(4);
  request({ verb: "open" });
  const listed = request({ verb: "list", session: "" });
  expect(listed.code).toBe(0);
  expect((listed.data.windows as unknown[]).length).toBe(2);
  expect(request({ verb: "close" }).code).toBe(0);
  expect(windowOrder(layout.active())).toHaveLength(1);
  expect(request({ verb: "open", workspace: "nowhere" }).code).toBe(4);
  stop();
});

test("a window counts as out of sight only when most of it is past an edge, and the badge points at that edge", () => {
  const row = { left: 100, width: 1000 };
  expect(offscreenSide({ left: 300, width: 400 }, row)).toBeUndefined();
  // Half inside still counts as seen; the person can see where it went.
  expect(offscreenSide({ left: 900, width: 400 }, row)).toBeUndefined();
  expect(offscreenSide({ left: 1000, width: 400 }, row)).toBe("right");
  expect(offscreenSide({ left: 1200, width: 400 }, row)).toBe("right");
  expect(offscreenSide({ left: -500, width: 400 }, row)).toBe("left");
  // A window on another phone page has no box: nothing to point at.
  expect(offscreenSide({ left: 0, width: 0 }, row)).toBeUndefined();
});
