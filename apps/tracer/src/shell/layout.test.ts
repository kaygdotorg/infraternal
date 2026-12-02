/** Guards the separation of live mounts, saved IDs and preview geometry. */
import { expect, test } from "bun:test";
import { arrangement, createShellLayout, windowOrder, type ShellTarget } from "./layout";
import { previewStrip, projectStrip } from "./layout-geometry";
import { createWorkspaceCommands } from "./workspaces";

/** Addresses of real window kinds without mounting a browser or a terminal. */
const terminal = (ref: string): ShellTarget => ({ section: "console", kind: "terminal", ref });

test("promoting a terminal saves its real reference with the same mounted ID", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  const first = layout.active().focus!;
  const before = layout.saved();
  const draft = layout.provisional(terminal("pending"))!;
  expect(layout.active().focus).toBe(draft);
  expect(layout.saved()).toBe(before);
  expect(windowOrder(layout.active()).map(({ id }) => id)).toEqual([first, draft]);
  expect(layout.promote(draft, terminal("created"))).toEqual({ changed: true });
  expect(windowOrder(layout.active())).toEqual([{ id: draft, target: terminal("created"), share: 1 }]);
});

test("closing a draft restores the original window without a session close", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  const saved = layout.saved();
  const draft = layout.provisional(terminal("pending"))!;
  const place = layout.current().current;
  expect(layout.commit({ type: "arrange", place, operation: { type: "close", id: draft } })).toEqual({ changed: true });
  expect(layout.current()).toBe(saved);
  expect(layout.promote(draft, terminal("late"))).toEqual({ changed: false });
});

test("leaving Console does not create a pending terminal again on return", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  const draft = layout.provisional(terminal("pending"), "beside")!;
  layout.commit({ type: "open", place: { section: "settings" } });
  expect(layout.promote(draft, terminal("late"))).toEqual({ changed: false });
  layout.commit({ type: "open", place: { section: "console" } });
  expect(windowOrder(layout.active()).map(({ target }) => target)).toEqual([terminal("first")]);
});

test("a live-only window never appears in any saved stack or commit", () => {
  const layout = createShellLayout();
  layout.open(terminal("source"));
  const saved = layout.saved();
  let commits = 0;
  layout.onCommit(() => { commits++; });
  const screen = { section: "app-windows", kind: "screen", ref: "live" };
  layout.open(screen, "beside", { persist: false });
  const slot = layout.active().focus!;
  expect(windowOrder(layout.active()).find(({ id }) => id === slot)?.target).toEqual(screen);
  expect(layout.saved()).toBe(saved);
  expect(commits).toBe(0);
  expect(layout.step(false)).toBe(true);
  expect(layout.active().focus).toBe(arrangement(saved).focus);
  expect(layout.step(true)).toBe(true);
  expect(layout.active().focus).toBe(slot);
  expect(commits).toBe(0);
});

test("a guided local flow becomes its durable result at the same window ID", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  layout.open({ section: "mesh", kind: "add-host", ref: "" }, "current", { persist: false });
  const flow = layout.active().focus!;
  expect(windowOrder(layout.active())).toHaveLength(1);
  expect(windowOrder(layout.saved().sections.console!)[0]?.target).toEqual(terminal("first"));
  expect(layout.promote(flow, terminal("joined"))).toEqual({ changed: true });
  expect(windowOrder(layout.active())).toEqual([{ id: flow, target: terminal("joined"), share: 1 }]);
});

test("in-place review steps preserve the saved target until a durable handoff", () => {
  const layout = createShellLayout();
  const details = { section: "settings", kind: "rule", ref: "one" };
  layout.open(details);
  const id = layout.active().focus!;
  const saved = layout.saved();
  let commits = 0;
  layout.onCommit(() => { commits++; });
  for (const kind of ["review", "review-more"]) {
    const step = { ...details, kind };
    expect(layout.replaceTarget(id, step, false).changed).toBe(true);
    expect(windowOrder(layout.active())).toEqual([{ id, target: step, share: 1 }]);
    expect(layout.saved()).toBe(saved);
    expect(commits).toBe(0);
  }
  const list = { ...details, kind: "list", ref: "" };
  expect(layout.replaceTarget(id, list, true)).toEqual({ changed: true });
  expect(windowOrder(arrangement(layout.saved()))).toEqual([{ id, target: list, share: 1 }]);
  expect(commits).toBe(1);
  expect(layout.replaceTarget(id, details, true)).toEqual({ changed: true });
  expect(windowOrder(layout.active())).toEqual([{ id, target: details, share: 1 }]);
});

test("saving a layout copies widths and stack order and keeps phone focus stable", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  layout.open(terminal("second"), "split-down");
  layout.open(terminal("third"), "split-right");
  const before = layout.active();
  const workspace = createWorkspaceCommands({
    layout, canSave: () => true, canPersist: () => true,
    refuse(message) { throw new Error(message); },
  }).saveCurrent("Project");
  expect(workspace).toBeDefined();
  const copy = layout.saved().workspaces[workspace!]!.layout;
  expect(copy.columns.map(({ width, windows }) => [width, windows.map(({ target, share }) => [target, share])]))
    .toEqual(before.columns.map(({ width, windows }) => [width, windows.map(({ target, share }) => [target, share])]));
  expect(copy.focus).not.toBe(before.focus);
  expect(windowOrder(copy).find(({ id }) => id === copy.focus)?.target).toEqual(terminal("third"));
});

test("phone projection shows one focused slot while desktop drop keeps a stable anchor", () => {
  const layout = createShellLayout();
  layout.open(terminal("first"));
  layout.open(terminal("second"), "split-down");
  const active = layout.active();
  const viewport = { width: 500, height: 400, gap: 12, inset: 12, minHeight: 54, compact: false, minWidth: () => 200 };
  const desktop = projectStrip(active, viewport);
  const [, slot] = desktop.columns[0]!.windows;
  expect(slot?.window.id).toBe(active.focus!);
  const { x, y, width, height } = slot!.rect;
  expect(previewStrip(desktop, x + width / 2, y + height / 2, 0, () => 0)?.drop)
    .toEqual({ type: "layout", destination: { type: "centre", anchor: active.focus! } });
  const phone = projectStrip(active, { ...viewport, compact: true });
  expect(phone.columns).toHaveLength(0);
  expect(phone.covering?.window.id).toBe(active.focus!);
});
