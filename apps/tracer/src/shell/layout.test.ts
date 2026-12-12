/** Guards the separation of live mounts, saved IDs and preview geometry. */
import { expect, test } from "bun:test";
import { arrangement, createShellLayout, windowOrder, type ShellTarget } from "./layout";
import { hasTrailingHandle, previewStrip, projectStrip } from "./layout-geometry";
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
  const viewport = { width: 500, height: 400, minHeight: 54, compact: false, minWidth: () => 200 };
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

/** A row of columns with the given saved widths, one list window each, for the geometry tests below. */
const row = (...widths: number[]) => ({
  columns: widths.map((width, index) => ({ id: `c${index}`, width, windows: [{ id: `w${index}`, target: terminal(`t${index}`), share: 1 }] })),
  focus: null, maximised: null, scroll: null,
});

test("a row a little wider than the screen widens its last window to fill the last screen, for display only (#830)", () => {
  // Vaults, a vault and its new login at 1440 px with the sidebar pinned: 1176 px of row for 0.3 + 0.3 + 0.5 of a screen.
  const layout = row(0.3, 0.3, 0.5);
  const frame = projectStrip(layout, { width: 1176, height: 900, minHeight: 140, compact: false, minWidth: () => 260 });
  // The layout is not touched: the widening is in the drawn boxes only.
  expect(layout.columns.map(({ width }) => width)).toEqual([0.3, 0.3, 0.5]);
  // Every column but the last is drawn at its layout width; the last takes the rest of its screen.
  const [vaults, vault, login] = frame.columns;
  expect(vaults!.rect.width).toBe(0.3 * 1176);
  expect(vault!.rect.width).toBe(0.3 * 1176);
  expect(login!.widened).toBeCloseTo(1176 - 0.8 * 1176, 6);
  expect(login!.rect.width).toBeCloseTo(0.5 * 1176 + login!.widened, 6);
  expect(vaults!.widened + vault!.widened).toBe(0);
  // The row's end is the vault's left edge, so the last rest shows the vault and the new login whole and no backdrop.
  expect(frame.overflow).toBeCloseTo(vault!.rect.x, 6);
  for (const column of frame.columns) expect(frame.columns.some(({ rect }) => Math.abs(rect.x - column.snap) < 1e-6)).toBe(true);
  expect(login!.rect.x + login!.rect.width - frame.overflow).toBeCloseTo(1176, 6);
});

test("a row that fits, or whose last column is wider than the screen, is drawn as before (#830)", () => {
  const viewport = { width: 1000, height: 800, minHeight: 140, compact: false, minWidth: () => 200 };
  const fits = projectStrip(row(0.5, 0.5), viewport);
  expect(fits.overflow).toBe(0);
  expect(fits.columns.map(({ rect }) => rect.width)).toEqual([500, 500]);
  expect(fits.columns.map(({ widened }) => widened)).toEqual([0, 0]);
  const wide = projectStrip(row(0.4, 1.2), viewport);
  expect(wide.columns.map(({ rect }) => rect.width)).toEqual([400, 1200]);
  expect(wide.columns.map(({ snap }) => snap)).toEqual([0, 400]);
  expect(wide.overflow).toBe(600);
  // Two columns of 0.6: the second is alone on the last screen and fills it (the owner's "Widen to fill", #830).
  const pair = projectStrip(row(0.6, 0.6), viewport);
  expect(pair.columns.map(({ rect }) => rect.width)).toEqual([600, 1000]);
  expect(pair.columns.map(({ snap }) => snap)).toEqual([0, 600]);
});

test("a drag on an edge other than the last window's draws that column at the dragged width (#830)", () => {
  // The vault's edge in the 1176 px row, dragged to 280 and to 430 px: the vault is drawn at exactly that width, and only the
  // last window's drawn width changes with it, so the edge stays under the pointer and nothing moves on release.
  const viewport = { width: 1176, height: 900, minHeight: 140, compact: false, minWidth: () => 260 };
  for (const px of [280, 352.8, 430]) {
    const frame = projectStrip(row(0.3, 0.3, 0.5), viewport, { divider: { type: "column", first: "c1" }, first: px / 1176 });
    expect(frame.columns[1]!.rect.width).toBeCloseTo(px, 6);
    expect(frame.columns[0]!.rect.width).toBeCloseTo(0.3 * 1176, 6);
    const released = projectStrip(row(0.3, px / 1176, 0.5), viewport);
    expect(released.columns.map(({ rect }) => rect.width)).toEqual(frame.columns.map(({ rect }) => rect.width));
  }
});

test("only a last window a screen wide or wider has a right handle of its own, so no edge jumps (#830)", () => {
  // Three half-screen columns at 1176 px: the vault and the new login share the last screen exactly, nothing widened. A
  // handle on the new login's right edge would jump: one step wider and it sits alone, widened to the whole screen.
  const viewport = { width: 1176, height: 900, minHeight: 140, compact: false, minWidth: () => 260 };
  const exact = projectStrip(row(0.5, 0.5, 0.5), viewport);
  expect(exact.columns.map(({ rect }) => rect.width)).toEqual([588, 588, 588]);
  expect(exact.columns.at(-1)!.widened).toBe(0);
  expect(hasTrailingHandle(exact)).toBe(false);
  // Widening the vault, the edge that does have a handle, draws it at exactly the new width (one 16 px key step and a
  // drag), and the new login takes the rest of its screen: the vault's edge follows, then and after release.
  for (const px of [604, 700]) {
    const frame = projectStrip(row(0.5, 0.5, 0.5), viewport, { divider: { type: "column", first: "c1" }, first: px / 1176 });
    expect(frame.columns[1]!.rect.width).toBeCloseTo(px, 6);
    expect(frame.columns[2]!.rect.x + frame.columns[2]!.rect.width - frame.overflow).toBeCloseTo(1176, 6);
    expect(hasTrailingHandle(frame)).toBe(false);
    const released = projectStrip(row(0.5, px / 1176, 0.5), viewport);
    expect(released.columns.map(({ rect }) => rect.width)).toEqual(frame.columns.map(({ rect }) => rect.width));
  }
  // A widened last window has none either; one a screen wide or wider has one, and dragging it draws it one to one.
  expect(hasTrailingHandle(projectStrip(row(0.3, 0.3, 0.5), viewport))).toBe(false);
  expect(hasTrailingHandle(projectStrip(row(0.5, 0.5), viewport))).toBe(false);
  const wide = projectStrip(row(0.4, 1.2), viewport);
  expect(hasTrailingHandle(wide)).toBe(true);
  for (const px of [1176, 1300, 1500]) {
    const frame = projectStrip(row(0.4, 1.2), viewport, { divider: { type: "column", first: "c1" }, first: px / 1176 });
    expect(frame.columns[1]!.rect.width).toBeCloseTo(px, 6);
    expect(hasTrailingHandle(frame)).toBe(true);
  }
});
