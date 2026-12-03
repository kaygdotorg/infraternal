/**
 * Sharing layouts (D182): a layout (one or more views) is sent to people. The recipient gets a copy that
 * is theirs, as a new view named after the sender, never replacing or merging into anything. Windows connect
 * through the recipient's own grants ("no access" where they have none).
 *
 * Transport is the sharing adapter (`adapter.ts`). This module owns the dialog (morphed out of the top pill),
 * the arrival of copies and the unlink control for stored linked views.
 */
import { createPillMorph, type PillMorph } from "../../../../../packages/ui/src/pill-morph";
import type { Ctx, ViewRec } from "../context";
import { el } from "../dom";
import type { ViewModel } from "../model/types";
import { copyForRecipient } from "./copy";
import { buildShareDialog, type ShareChoice } from "./dialog";
import type { IncomingShare, SharingAdapter } from "./adapter";

/** The sharing actions the canvas calls. */
export interface SharingModule {
  /** Opens (or closes) the share dialog with these views preselected. */
  open(preselect?: string[]): Promise<void>;
  /** Makes the current team layout the person's own copy. */
  unlinkCurrent(): void;
  /** Shows or hides the unlink control for the current view (called when the pill repaints). */
  paintUnlink(): void;
  /** Forgets which layouts already arrived (the mockup switched person). */
  reset(): void;
  dispose(): void;
}

/** The loaded sharing implementation also accepts snapshots from its small handle. */
export interface SharingController extends SharingModule {
  receive(shares: IncomingShare[]): void;
}

/** A recipient id without its `user:` prefix. */
const labelOfRecipient = (id: string): string => id.replace(/^user:/, "");

/** Makes the loaded sharing implementation for `cx` over `adapter`. */
export function createSharing(cx: Ctx, adapter: SharingAdapter): SharingController {
  const { stage, signal, state, views, toast } = cx;
  const received = new Set<string>();
  let morph: PillMorph | undefined;
  let dialog: ReturnType<typeof buildShareDialog> | undefined;
  let abort: AbortController | undefined;

  const close = (instant = false): void => {
    abort?.abort(); abort = undefined;
    morph?.close(instant);
  };
  const open = async (preselect?: string[]): Promise<void> => {
    if (morph?.isOpen) { close(); return; }
    cx.viewList.close(true);
    if (cx.float.isOpen()) cx.float.close(true);
    const shareable = [...views.values()].filter((c) => c.view.id !== "settings").map((c) => ({ id: c.view.id, name: c.view.name }));
    if (!shareable.length) return;
    const selected = (preselect ?? [state.currentView]).filter((id) => shareable.some((v) => v.id === id));
    const d = buildShareDialog({
      views: shareable, selected: selected.length ? selected : [shareable[0]!.id], sender: adapter.me(), directory: adapter.directory(),
      onSend: (choice) => { void send(choice); close(); },
    });
    dialog = d;
    const capsule = cx.pill.capsule;
    morph = createPillMorph({ pill: capsule, stage, panel: d.panel, content: d.content, width: 400, onClosed: () => { d.dispose(); if (dialog === d) dialog = undefined; } });
    abort = new AbortController();
    const sig = abort.signal;
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); } }, { capture: true, signal: sig });
    document.addEventListener("pointerdown", (e) => { const t = e.target as Element; if (!d.panel.contains(t) && !capsule.contains(t) && !t.closest(".ui-confirm-tip, .tip")) close(); }, { capture: true, signal: sig });
    morph.open();
    window.setTimeout(() => d.focus(), 420);
  };

  const snapshotOf = (c: ViewRec): ViewModel => {
    cx.view.geometry(c);
    const { team: _team, published: _published, ...rest } = c.view;
    return JSON.parse(JSON.stringify(rest)) as ViewModel;
  };
  const send = async (choice: ShareChoice): Promise<void> => {
    const picked = choice.views.map((id) => views.get(id)).filter((c): c is ViewRec => !!c);
    if (!picked.length || !choice.to.length) return;
    try {
      await adapter.send({ to: choice.to, views: picked.map((c) => ({ key: c.view.id, name: c.view.name, snapshot: snapshotOf(c) })) });
      toast.show({ message: `Shared ${picked.map((c) => c.view.name).join(", ")} with ${choice.to.map(labelOfRecipient).join(", ")}` });
    } catch { toast.show({ message: "Could not share the layout. Try again.", tone: "error" }); }
  };

  const onIncoming = (shares: IncomingShare[]): void => {
    const arrived: Array<{ from: string; name: string; id: string }> = [];
    for (const share of shares) {
      if (share.from === adapter.me()) continue;
      for (const v of share.views) {
        const key = `${share.id}:${v.key}`;
        if (received.has(key)) continue;
        const copy = copyForRecipient(v.snapshot, share.from, adapter.allowedHosts(), share.id);
        received.add(key);
        cx.view.addBeside(copy, "settings");
        arrived.push({ from: share.from, name: v.name, id: copy.id });
      }
    }
    if (arrived.length) {
      const first = arrived[0]!;
      toast.show({ message: `${first.from} shared ${arrived.map((a) => a.name).join(", ")} with you`, action: { label: "Open", onSelect: () => cx.nav.flyView(first.id) } });
      cx.nav.flyView(first.id);
    }
  };
  // ---- unlinking a team layout ----------------------------------------------------------------------
  const unlinkBtn = el("button", "ui-pill cl-unlink");
  unlinkBtn.type = "button";
  unlinkBtn.hidden = true;
  unlinkBtn.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1M4 4l16 16"/></svg><span>Unlink to edit</span>';
  unlinkBtn.setAttribute("aria-label", "Unlink to edit");
  stage.append(unlinkBtn);
  const unlinkCurrent = (): void => {
    const c = views.get(state.currentView);
    if (!c?.view.team) return;
    delete c.view.team;
    cx.view.replace(c.view.id);
    toast.show({ message: `${c.view.name} is now your own copy` });
  };
  unlinkBtn.addEventListener("click", unlinkCurrent, { signal });
  const paintUnlink = (): void => {
    const c = views.get(state.currentView);
    const free = !state.canvasLock && cx.camera.lod === "thumb";
    const linked = Boolean(c?.view.team) && !free;
    if (linked && unlinkBtn.hidden) { unlinkBtn.hidden = false; requestAnimationFrame(() => { unlinkBtn.dataset.open = "true"; }); }
    else if (!linked && !unlinkBtn.hidden) { unlinkBtn.dataset.open = "false"; unlinkBtn.hidden = true; }
  };

  return {
    open, unlinkCurrent, paintUnlink,
    receive: onIncoming,
    reset() { received.clear(); },
    dispose() { close(true); unlinkBtn.remove(); },
  };
}
