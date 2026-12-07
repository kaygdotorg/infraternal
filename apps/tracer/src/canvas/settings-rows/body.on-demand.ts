// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The inside of one Settings window (issue #304): settings rows (default, allowed range, Reset, help, and a refusal when a value is
 * out of range), then its fact lists and the live key list, or an existing Settings panel reused as it
 * is (Shortcuts, About, the signed-in devices, a block or two of Appearance, …). The window's own pill names the group and
 * the breadcrumb names the component, so the body repeats neither (TASTE: never repeat the heading in the rows below it). The
 * "?" that opens the group's docs is the first button of the window's action group (`docs/docs-adapter.ts`), not part of the body.
 *
 * A setting is drawn only when its source has a store for it (`SettingsSource.backing`), so nothing here is a control that
 * saves nowhere. A window with nothing to show is not drawn at all: the model leaves it out (`visibleMap`, #568).
 */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { heading, renderFacts } from "../../../../../packages/ui/src/settings-panels";
import { mountRowAsk, type RowAsk } from "../../../../../packages/ui/src/row-confirm";
import { mountChipInput, type ChipInputController } from "../../../../../packages/ui/src/chip-input";
import { onDemand } from "../../on-demand";
import { el } from "../dom";
import type { SettingsPanelContext } from "../views/settings-body.on-demand";
import type { GroupDef, PanelId } from "./catalog";
import { SETTING_DEFS, type SettingDef } from "./definitions.on-demand";
import { filterChip, filterKeys, keyFacts, scopeChips, type KeyGroup, type KeysSource } from "./keys";
import type { Spot } from "./model";
import { updatesSource } from "../updates/source";
import { routesSource } from "../mesh/networks";
import { confirmForExtension } from "../../browser-extension-confirm";
import { createExtensionList } from "../../browser-extension-row";

/** Live rows by window and setting, so ⌘K can show one. A window registers on render and leaves on cleanup. */
const live = new Map<string, Map<string, SettingRow>>();

export function revealSetting(windowId: string, settingId: string): void {
  const row = live.get(windowId)?.get(settingId);
  if (!row) return;
  const pane = row.root.closest<HTMLElement>(".ui-settings-pane");
  // Only the window's own pane scrolls: scrollIntoView would also move the column and the camera's snapped band.
  if (pane && pane.scrollHeight > pane.clientHeight) pane.scrollTo({ top: Math.max(0, row.root.offsetTop - pane.clientHeight / 3), behavior: "instant" });
  row.found();
}

const KEY_ICON = '<circle cx="8.5" cy="12" r="3.5"/><path d="M12 12h9M18 12v3M15 12v2"/>';

/**
 * One key row: the key icon, its name, its facts one to a line, and Revoke, which asks in the row. Every key group draws
 * its rows with it, so a key looks the same in each group.
 * `revoke` runs after the person confirms; the row is the caller's to remove.
 */
function keyItem(key: { id: string; name: string; sub: string }, revoke: (row: HTMLElement) => void): HTMLElement {
  const li = el("li", "ui-sp-device ui-list-tint");
  li.dataset.id = key.id;
  li.innerHTML = `<span class="ui-sp-kind" aria-hidden="true"><svg viewBox="0 0 24 24">${KEY_ICON}</svg></span><span class="ui-sp-names"><span class="ui-sp-name-row"><span class="ui-sp-name"></span></span><span class="ui-sp-sub"></span></span><span class="ui-sp-actions"></span>`;
  li.querySelector<HTMLElement>(".ui-sp-name")!.textContent = key.name;
  // One short fact to a line: a window a fifth of the screen wide has no room for them side by side.
  li.querySelector<HTMLElement>(".ui-sp-sub")!.textContent = key.sub;
  const button = el("button", "ui-window-action");
  button.type = "button";
  button.setAttribute("aria-label", `Revoke ${key.name}`);
  button.dataset.tip = "Revoke";
  button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.close}</svg>`;
  // The question is asked in the row itself, at the row's own height (TASTE: a destructive row action asks in its own row).
  let ask: RowAsk | undefined;
  button.addEventListener("click", (event) => {
    ask?.close();
    ask = mountRowAsk(li, li.querySelector<HTMLElement>(".ui-sp-names")!, {
      label: `Revoke ${key.name}?`, question: `Revoke ${key.name}?`, shortQuestion: "Revoke?",
      alignTo: li.querySelector(".ui-sp-name"), effect: "Anything using this key stops working. You can make a new one.",
      confirmLabel: "Revoke", cancelLabel: "Keep", keyboard: event.detail === 0,
      onCancel: () => { ask = undefined; },
      onConfirm: () => { ask = undefined; revoke(li); },
    });
  });
  li.querySelector(".ui-sp-actions")!.append(button);
  return li;
}

/**
 * The person's real keys, in D370's fixed groups (`settings-rows/keys.ts`), each under a heading in its own card. It reads once
 * when the window draws and once after each revoke: no timer, no poll, nothing wakes while the window is idle. A failed read
 * leaves one plain line and a Try again button, like a setting that could not load. A revoke that fails keeps the row and says why
 * in a toast. Under the filter field sits one tap-to-toggle chip per scope held (owner Z9); a tap adds or removes that scope in the field. A revoked row fades out in the short press time (skipped under reduced motion) before the list is read again.
 */
function renderLiveKeys(cx: Pick<SettingsPanelContext, "toast">, pane: HTMLElement, source: KeysSource): () => void {
  const root = el("div", "ui-sp cl-keys-live");
  pane.append(root);
  let gone = false;
  const status = (text: string, retry?: () => void): void => {
    root.replaceChildren();
    root.append(el("p", "cl-settings-later", text));
    if (!retry) return;
    const again = el("button", "ui-button");
    again.type = "button";
    again.dataset.button = "primary";
    again.textContent = "Try again";
    again.addEventListener("click", retry, { once: true });
    root.append(again);
  };
  let data: KeyGroup[] = [];
  let filter: ChipInputController | undefined;
  let lists: HTMLElement | undefined;
  /**
   * The tallest the groups have been since the keys were last read. The filter keeps the list at least this tall, so a tap
   * on a scope chip never makes the window shorter: a shorter window at the end of a phone column would clamp the column's
   * scroll and slide the page under the finger. A new read of the keys (after a Revoke) starts over.
   */
  let held = 0;
  /** The tap-to-toggle chip of each scope, so a chip in the filter field and its toggle always agree. */
  let toggles = new Map<string, HTMLButtonElement>();
  /** Draws the groups that match the filter; the filter field itself stays put while the person types. */
  const draw = (): void => {
    held = Math.max(held, lists?.offsetHeight ?? 0);
    lists?.remove();
    lists = el("div", "cl-keys-groups");
    if (held) lists.style.minHeight = `${held}px`;
    const shown = filterKeys(data, filter?.chips().map((c) => c.id) ?? [], filter?.input.value ?? "");
    if (!shown.length) lists.append(el("p", "cl-settings-later", "No key matches."));
    for (const group of shown) {
      const section = el("section");
      section.dataset.group = group.id;
      section.append(heading(group.title));
      const list = el("ul", "ui-sp-devices ui-row-card cl-keys");
      for (const key of group.rows) {
        list.append(keyItem({ id: key.id, name: key.name, sub: keyFacts(key) }, (row) => {
          row.setAttribute("aria-busy", "true");
          void source.revoke(key.id).then(async () => {
            const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
            if (!reduced && !gone) await row.animate({ opacity: [1, 0] }, { duration: 120, easing: "ease-out", fill: "forwards" }).finished.catch(() => undefined);
            if (!gone) load();
          }, (error: unknown) => {
            row.removeAttribute("aria-busy");
            cx.toast.show({ message: error instanceof Error ? error.message : "Couldn't revoke this key." });
          });
        }));
      }
      section.append(list);
      lists.append(section);
    }
    root.append(lists);
  };
  const load = (): void => {
    void source.list().then((groups) => {
      if (gone) return;
      // A Revoke reads the keys again; what the person had chosen to look at stays chosen.
      const kept = { chips: filter?.chips().map((c) => c.id) ?? [], text: filter?.input.value ?? "" };
      filter?.dispose();
      filter = undefined;
      root.replaceChildren();
      lists = undefined;
      held = 0;
      data = groups;
      if (!groups.length) { status("No keys. Make one from the command line."); return; }
      const field = el("div", "cl-keys-filter");
      root.append(field);
      const scopes = scopeChips(groups);
      /** Shows each toggle pressed exactly when its scope is a chip in the field. */
      const sync = (): void => { for (const [id, toggle] of toggles) toggle.setAttribute("aria-pressed", String(filter?.has(id) ?? false)); };
      filter = mountChipInput(field, {
        placeholder: "Filter keys", label: "Filter keys",
        resolve: (word, delimited) => { const id = delimited ? filterChip(word, scopes) : undefined; return id ? { id, label: id } : undefined; },
        onChange: () => { sync(); draw(); }, onToken: draw,
      });
      // One toggle chip per scope held (the shared `ui-chip`, pressed as in the sharing dialog): a tap adds or removes it in the field.
      const row = el("div", "cl-keys-scopes");
      row.setAttribute("role", "group");
      row.setAttribute("aria-label", "Filter by access");
      toggles = new Map();
      for (const id of scopes) {
        const toggle = el("button", "ui-chip");
        toggle.type = "button";
        toggle.dataset.scope = id;
        toggle.setAttribute("aria-pressed", "false");
        toggle.append(el("span", "ui-chip-label", id));
        toggle.addEventListener("click", () => { if (filter?.has(id)) filter.remove(id); else filter?.add({ id, label: id }); });
        toggles.set(id, toggle);
        row.append(toggle);
      }
      if (scopes.length) field.after(row);
      for (const id of kept.chips) if (scopes.includes(id)) filter.add({ id, label: id });
      if (kept.text) filter.input.value = kept.text;
      sync();
      draw();
    }, () => { if (!gone) status("Couldn't load your keys.", load); });
  };
  load();
  return () => { gone = true; filter?.dispose(); root.remove(); };
}

/** The panels a window shows, from the table's `panel` (one or several). */
const panelsOf = (group: GroupDef): readonly PanelId[] => group.panel === undefined ? [] : typeof group.panel === "string" ? [group.panel] : group.panel;

/** Mounts one settings group and returns cleanup for its rows and subscriptions. */
export function renderGroup(
  cx: SettingsPanelContext, pane: HTMLElement, windowId: string, { comp, group }: Spot,
  visible: () => boolean, renderThemes?: (pane: HTMLElement) => () => void,
  onNavigation?: (listener: () => void) => () => void,
): () => void {
  const disposers: Array<() => void> = [];
  const mine = new Map<string, SettingRow>();
  live.set(windowId, mine);
  const source = cx.adapters.settings;
  const note = (text: string): HTMLElement => { const n = el("p", "cl-settings-later"); n.textContent = text; pane.append(n); return n; };

  // Settings with a store get a row; the rest get nothing (no control that saves nowhere).
  const backed = (group.settings ?? []).filter((id) => source.backing?.(id)).map((id) => SETTING_DEFS[id]!);
  if (backed.length) {
    const list = el("div", group.rowCard ? "ui-setting-list ui-row-card" : "ui-setting-list");
    // Inline row help and ranges share one footer outside the card, below all its controls.
    const footer = group.rowCard ? el("div", "ui-row-card-note") : undefined;
    // Draws one setting. A failed read (a dropped connection, a store that is down) leaves a note with a Try again button in
    // the row's place; the button draws the row again, so a retry that works gives the person the control back.
    const mount = (def: SettingDef): void => {
      const backing = source.backing!(def.id)!;
      const row = createSettingRow({ id: def.id, title: def.title, explain: def.explain, spec: def.spec, ...(group.rowCard ? { layout: "inline" as const } : {}), onSave: (v) => backing.write(v) });
      if (group.rowCard) row.root.classList.add("ui-list-tint");
      mine.set(def.id, row);
      list.append(row.root);
      if (row.note && footer) { footer.append(row.note); footer.hidden = false; }
      disposers.push(() => row.dispose());
      // The row is drawn at once with the default; the stored value arrives when the store has answered.
      let gone = false;
      disposers.push(() => { gone = true; });
      void backing.read().then((v) => {
        if (gone) return;
        if (v === undefined) { row.dispose(); mine.delete(def.id); if (footer) footer.hidden = footer.childElementCount === 0; if (!list.children.length) list.remove(); note("Only the owner can change this."); }
        else row.set(v);
      }, () => {
        if (gone) return;
        row.dispose();
        mine.delete(def.id);
        if (footer) footer.hidden = footer.childElementCount === 0;
        const line = note("Couldn't load this setting.");
        const retry = el("button", "ui-button");
        retry.type = "button";
        retry.dataset.button = "primary";
        retry.textContent = "Try again";
        pane.append(retry);
        retry.addEventListener("click", () => {
          line.remove();
          retry.remove();
          // The list leaves the pane when every row was owner-only; a retry that brings a row back puts it back.
          if (!pane.isConnected) return;
          if (!list.isConnected) pane.insertBefore(list, footer?.isConnected ? footer : null);
          mount(def);
        }, { once: true });
      });
    };
    for (const def of backed) mount(def);
    pane.append(list);
    if (footer) { footer.hidden = footer.childElementCount === 0; pane.append(footer); }
  }
  // The Machines Updates window: the owner's controls, when a source exists. The example facts the double also holds for this window give way to it.
  const updates = group.updates ? updatesSource() : undefined;
  if (updates) {
    let gone = false, stop: (() => void) | undefined;
    void onDemand(() => import("../updates/panel.on-demand")).then((mod) => { if (!gone) stop = mod.renderUpdates(pane, updates); });
    disposers.push(() => { gone = true; stop?.(); });
  }
  // The Mesh Networks window: advertised, approved and declined networks, when the server lists them to this person (its owner).
  const routes = group.networks ? routesSource() : undefined;
  if (routes) {
    let gone = false, stop: (() => void) | undefined;
    void onDemand(() => import("../mesh/networks-panel.on-demand")).then((mod) => { if (!gone) stop = mod.renderNetworks(cx, pane, routes); });
    disposers.push(() => { gone = true; stop?.(); });
  }
  // The Browser Extension window (#580, J1879): the extension of this browser and the link to the account. Both chunks load when it draws.
  if (group.browserExtension) {
    let gone = false, stop: (() => void) | undefined;
    void onDemand(() => import("../../browser-extension-connect.on-demand")).then((connect) => {
      if (gone) return;
      const controller = connect.createPageExtensionConnect(confirmForExtension);
      const list = createExtensionList(controller, { heading: false });
      pane.append(list.root);
      void controller.refresh();
      stop = () => { list.dispose(); controller.dispose(); list.root.remove(); };
    });
    disposers.push(() => { gone = true; stop?.(); });
  }
  const data = updates || routes ? undefined : source.data?.(comp.id, group.id);
  if (data?.facts?.length) { disposers.push(renderFacts(pane, group.title, data.facts.map((g) => ({ title: g.title, rows: g.rows })))); }
  const liveKeys = source.keys?.(comp.id, group.id);
  if (liveKeys) disposers.push(renderLiveKeys(cx, pane, liveKeys));

  // The Appearance Themes window: the strip of theme cards, then the controls that edit the selected one. Loaded when the window draws (D188).
  if (group.themes) {
    let gone = false, stop: (() => void) | undefined;
    if (renderThemes) stop = renderThemes(pane);
    else {
      let loading = false;
      let inView = false;
      /** Both entering Settings and crossing the viewport can make the restored card visible. */
      const show = (): void => {
        if (gone || loading || !inView || !visible()) return;
        loading = true;
        shown.disconnect();
        void onDemand(() => import("../themes/editor.on-demand")).then((mod) => { if (!gone) stop = mod.renderThemeEditor(pane); });
      };
      const shown = new IntersectionObserver(([entry]) => {
        inView = entry?.isIntersecting === true;
        show();
      });
      shown.observe(pane.closest(".ui-window") ?? pane);
      disposers.push(() => shown.disconnect());
      if (onNavigation) disposers.push(onNavigation(show));
    }
    disposers.push(() => { gone = true; stop?.(); });
  }

  // Existing panels, unchanged. A panel the source does not offer (devices, in the product today) is not shown.
  const panels = panelsOf(group).filter((id) => id !== "devices" || source.sections.includes("devices"));
  for (const id of panels) {
    const holder = el("div", "cl-settings-nest");
    pane.append(holder);
    let gone = false, stop: (() => void) | undefined;
    void onDemand(() => import("../views/settings-body.on-demand")).then((mod) => {
      if (gone) return;
      stop = mod.renderCatalogPanel(cx, id, holder, visible);
      // One panel fills several windows (Appearance is Theme, Font and Size): the blocks that belong to another window go.
      if (group.only) for (const block of holder.querySelectorAll<HTMLElement>(".ui-sp > section")) {
        if (!group.only.includes(block.querySelector(".ui-ts-title")?.textContent ?? "")) block.remove();
      }
    });
    disposers.push(() => { gone = true; stop?.(); holder.remove(); });
  }
  return () => { if (live.get(windowId) === mine) live.delete(windowId); for (const d of disposers) d(); };
}
