/** Dispatches canvas palette actions on first selection; inventory rows stay synchronous and current at sign-in (D188). */
import type { Ctx, WinRec } from "../context";
import type { NavCheck } from "../camera/lock";
import { beginRename } from "../mesh/rename.on-demand";
import type { ViewId } from "../model/types";
import { isTerminal } from "../views/body";
import { onDemand } from "../../on-demand";
import { triggeredByKeyboard } from "../../../../../packages/ui/src/input-source";

/**
 * Flies to a Settings window (canvas-locked, snapped to its column). `current` is the request's navigation check (Nav.begin):
 * finding the target waits for an on-demand chunk, and a newer navigation sent during that wait wins, so this one then
 * does nothing (#775).
 */
export async function openSettings(cx: Ctx, section: string, source?: string, current: NavCheck = () => true): Promise<void> {
  const c = cx.views.get("settings");
  // Settings as rows of windows (#304): a target is `component`, `component.group` or `component.group.setting`, and the
  // sections of the old Settings are mapped to where they went. A target it does not know opens the first window.
  const outline = cx.adapters.settings.outline;
  const target = outline && ((await outline.locate(section)) ?? (await outline.locate(outline.rows()[0]?.id ?? "")));
  const rec = (target ? c?.wins.get(target.windowId) : undefined) ?? c?.wins.get(`s-${section}`) ?? [...(c?.wins.values() ?? [])][0];
  if (!rec || !current()) return;
  cx.win.setActive(rec);
  cx.nav.focusWindow(rec);
  // The row is shown once the camera has mostly arrived (a keyboard jump is instant, so it need not wait); not when the person went elsewhere meanwhile.
  if (outline && target?.settingId) window.setTimeout(() => { if (current()) outline.reveal(target.windowId, target.settingId!); }, source === "keyboard" ? 80 : 420);
}

export interface CanvasAction { action?: string; source?: string }

/**
 * The kinds that only take the person somewhere (`canvas:<kind>:…`) and create nothing. When a newer navigation started before
 * one of them applies, it is dropped: the person has already asked to be elsewhere (#775). An action that creates something
 * (a window, an app window, a window's docs, a rename) always runs, so nothing the person asked for is lost.
 */
const GO_ONLY = new Set(["view", "overview", "settings", "win", "access"]);

/**
 * Runs a `canvas:` palette action (open a view, split, remove a host, and so on); `selected` is the window that was active when
 * the palette opened. `current` is the navigation check taken when an action that moves the camera was sent (Nav.begin). A
 * {@link GO_ONLY} action is dropped when a newer navigation started while its chunk loaded, and one that waits again (a
 * Settings lookup, the Access popover) asks again before it acts (#775). A create action
 * always makes its window; when its check is false by the time it does, the camera does not move to it (Nav.hold). Actions that
 * move nothing have no check.
 */
export function dispatchCanvasAction(cx: Ctx, detail: CanvasAction, selected: WinRec | undefined, current?: NavCheck): void {
  const { core, views } = cx;
  const [, kind, value] = (detail?.action ?? "").split(":");
  // Focus can change while the chunk loads; a closed selection must never redirect to another window.
  const active = selected?.owner.wins.get(selected.model.id) === selected ? selected : undefined;
  const still: NavCheck = current ?? (() => true);
  // A create action whose navigation is no longer the newest still makes its window, but the camera, the active window and the
  // keyboard focus stay with the newer navigation (#775).
  const placed = (run: () => void): void => {
    if (still()) { run(); return; }
    const was = cx.state.activeWin, focused = typeof document === "undefined" ? null : document.activeElement as HTMLElement | null;
    cx.nav.hold(run);
    if (cx.state.activeWin !== was && (!was || was.owner.wins.get(was.model.id) === was)) cx.win.setActive(was);
    if (focused && document.activeElement !== focused && focused.isConnected) focused.focus?.({ preventScroll: true });
  };
  if (GO_ONLY.has(kind ?? "") && !still()) return;
  if (kind === "view" && value) { cx.nav.flyView(value as ViewId); }
  else if (kind === "overview") cx.nav.showOverview();
  else if (kind === "settings") void openSettings(cx, value ?? "appearance", detail?.source, still);
  else if (kind === "windowdocs") { if (active) void onDemand(() => import("../windows/docs-action.on-demand")).then((m) => { m.openWindowDocs(cx, active); }); }
  else if (kind === "share") void cx.sharing?.open();
  else if (kind === "unlink") cx.sharing?.unlinkCurrent();
  else if (kind === "split") { if (active && isTerminal(active)) void cx.win.split(active, value === "right" ? "right" : "down", still); }
  else if (kind === "new") { if (active && isTerminal(active)) void cx.win.newWindow(active, value === "right" ? "right" : "below", undefined, still); }
  else if (kind === "close") { if (active && active.model.kind !== "node" && active.model.kind !== "settings" && active.model.kind !== "docs") cx.win.closeKey(active); }
  else if (kind === "canvaslock") cx.nav.setCanvasLock(value === "on");
  else if (kind === "inputlock") cx.inputLock.toggle();
  else if (kind === "win" && value) {
    const rec = [...views.values()].flatMap((c) => [...c.wins.values()]).find((w) => w.model.id === value);
    if (rec) { cx.win.setActive(rec); cx.nav.focusWindow(rec); }
  }
  else if ((kind === "removehost" || kind === "forgethost") && value) {
    const host = [...cx.adapters.sessions.hosts(), ...(kind === "removehost" ? cx.adapters.sessions.devices?.() ?? [] : [])].find((entry) => entry.id === value);
    // Started from the palette, the question is about a host and not about the focused window, so it is centred (TASTE: a confirmation belongs to what it acts on).
    const operation = kind === "forgethost" ? cx.adapters.hostRemoval?.forget : cx.adapters.hostRemoval?.remove;
    if (host && (kind !== "forgethost" || host.state)) operation?.(host.id, host.name, null, () => {
      // Escape or Keep goes back to the terminal the palette was opened from (not on a phone, where focus would raise the keyboard).
      if (!matchMedia("(pointer: coarse)").matches) active?.binding?.focus();
    });
  }
  else if (kind === "rename" && value) {
    // Goes to the Mesh view, where the host's card opens its name field as soon as the card is on screen.
    const host = decodeURIComponent(value);
    placed(() => cx.nav.flyView("mesh"));
    beginRename(cx, host);
  }
  else if (kind === "access" && value) {
    // The machine's details open on the Host tab with the consent under "Access level": a window of the host comes into view,
    // its popover opens, and the row is pressed once it has been drawn.
    const host = decodeURIComponent(value);
    const rec = [...views.values()].flatMap((c) => [...c.wins.values()]).find((w) => w.model.kind === "terminal" && w.model.host === host);
    if (!rec) { core.toast.show({ message: `${host} has no window open. Open a shell on it first.` }); return; }
    cx.win.setActive(rec);
    cx.nav.focusWindow(rec);
    cx.details?.close(true);
    window.setTimeout(() => {
      if (!still()) return;
      cx.details?.toggle(rec, triggeredByKeyboard() ? "keyboard" : "pointer");
      const t0 = performance.now();
      const press = (): void => {
        const row = [...document.querySelectorAll<HTMLElement>(".canvas-popover .ui-kv-row")].find((r) => r.textContent?.includes("Access level"));
        const button = row?.querySelector<HTMLElement>(".ui-kv-press");
        if (button) button.click(); else if (performance.now() - t0 < 2500) requestAnimationFrame(press);
      };
      press();
    }, 350);
  }
  else if (kind === "open" && value) placed(() => { cx.win.open(value); });
  else if (kind === "appwin" && value) {
    const loading = cx.appWindows?.load();
    if (loading) void loading.then((runtime) => { placed(() => runtime?.openFromPalette(value)); });
  }
  else if (kind === "session" && value) { const [host, sid] = value.split("/"); if (host && sid) placed(() => { cx.win.openSession(host, sid); }); }
  else if (kind === "sessions") {
    const anchor = active?.card.header.querySelector<HTMLButtonElement>("[data-action='sessions']");
    if (active) window.setTimeout(() => cx.sessionUi?.toggleManager(active, anchor), 60);
  }
  else if (kind === "ctr" && value && cx.adapters.containers) { const host = cx.adapters.containers.host; placed(() => { cx.win.open(host, value); }); }
}
