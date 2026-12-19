// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The inside of one Settings window (issue #304): settings rows (default, allowed range, Reset, help, and a refusal when a value is
 * out of range), then its fact lists and key list, or an existing Settings panel reused as it
 * is (Shortcuts, About, the signed-in devices, a block or two of Appearance, …). The window's own pill names the group and
 * the breadcrumb names the component, so the body repeats neither (TASTE: never repeat the heading in the rows below it). The
 * "?" that opens the group's docs is the first button of the window's action group (`docs/docs-adapter.ts`), not part of the body.
 *
 * A setting is drawn only when its source has a store for it (`SettingsSource.backing`), so nothing here is a control that
 * saves nowhere. A window with nothing to show is not drawn at all: the model leaves it out (`visibleMap`, #568).
 */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { createButton } from "../../../../../packages/ui/src/button-label";
import { renderFacts } from "../../../../../packages/ui/src/settings-panels";
import { mountConfirmTip } from "../../../../../packages/ui/src/tooltip";
import { onDemand } from "../../on-demand";
import { el } from "../dom";
import type { SettingsPanelContext } from "../views/settings-body.on-demand";
import type { GroupDef, KeyDef, PanelId } from "./catalog";
import { SETTING_DEFS, type SettingDef } from "./definitions.on-demand";
import type { Spot } from "./model";
import { updatesSource } from "../updates/source";
import { routesSource } from "../mesh/networks";
import { confirmForExtension } from "../../browser-extension-confirm";
import { createExtensionList } from "../../browser-extension-row";

/** Live rows by window and setting, so ⌘K can show one. A window registers on render and leaves on cleanup. */
const live = new Map<string, Map<string, SettingRow>>();
/** Keys the person revoked in this session (the list is a source's data). */
const revoked = new Set<string>();

export function revealSetting(windowId: string, settingId: string): void {
  const row = live.get(windowId)?.get(settingId);
  if (!row) return;
  const pane = row.root.closest<HTMLElement>(".ui-settings-pane");
  // Only the window's own pane scrolls: scrollIntoView would also move the column and the camera's snapped band.
  if (pane && pane.scrollHeight > pane.clientHeight) pane.scrollTo({ top: Math.max(0, row.root.offsetTop - pane.clientHeight / 3), behavior: "instant" });
  row.found();
}

const KIND_NAME = { cli: "Command line", mcp: "AI tool" } as const;
const KEY_ICON = '<circle cx="8.5" cy="12" r="3.5"/><path d="M12 12h9M18 12v3M15 12v2"/>';

/** The command-line and AI-tool keys: name, kind, last used, when it runs out, and Revoke (with the compact confirmation). */
function renderKeys(pane: HTMLElement, keys: readonly KeyDef[]): () => void {
  const list = el("ul", "ui-sp-devices ui-row-card cl-keys");
  const paint = (): void => {
    list.replaceChildren();
    for (const key of keys.filter((k) => !revoked.has(k.id))) {
      const li = el("li", "ui-sp-device ui-list-tint");
      li.dataset.id = key.id;
      li.innerHTML = `<span class="ui-sp-kind" aria-hidden="true"><svg viewBox="0 0 24 24">${KEY_ICON}</svg></span><span class="ui-sp-names"><span class="ui-sp-name-row"><span class="ui-sp-name"></span></span><span class="ui-sp-sub"></span></span><span class="ui-sp-actions"></span>`;
      li.querySelector<HTMLElement>(".ui-sp-name")!.textContent = key.name;
      // One short fact to a line: a window a fifth of the screen wide has no room for them side by side.
      li.querySelector<HTMLElement>(".ui-sp-sub")!.textContent = `${KIND_NAME[key.kind]}\nLast used ${key.lastUsed}\nExpires ${key.expires}`;
      const revoke = el("button", "ui-window-action");
      revoke.type = "button";
      revoke.setAttribute("aria-label", `Revoke ${key.name}`);
      revoke.dataset.tip = "Revoke";
      revoke.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.close}</svg>`;
      revoke.addEventListener("click", () => mountConfirmTip(revoke, {
        title: `Revoke ${key.name}?`, effect: "Anything using this key stops working. You can make a new one.",
        named: true, confirmLabel: "Revoke key", cancelLabel: "Keep key", onConfirm: () => { revoked.add(key.id); paint(); },
      }));
      li.querySelector(".ui-sp-actions")!.append(revoke);
      list.append(li);
    }
    if (!list.children.length) list.append(el("li", "ui-sp-device ui-list-tint cl-settings-later", "No keys. Make one from the command line."));
  };
  paint();
  pane.append(list);
  return () => list.remove();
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

  // A window that only explains why it has no controls (Screen Sharing while it has no private path, #893).
  if (group.note) note(group.note);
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
        // `load`, not `set`: an answer that lands after the person typed or saved must not put the old value back (#1152).
        else row.load(v);
      }, () => {
        if (gone) return;
        row.dispose();
        mine.delete(def.id);
        if (footer) footer.hidden = footer.childElementCount === 0;
        const line = note("Couldn't load this setting.");
        const retry = createButton("Try again", "primary");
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
  // The Secrets Unlock window (#830, D503): this device's preset. The product's rows source draws it, since only it holds the
  // vault source; the canvas reaches it through the source's `render` and the shell through here.
  if (group.secretsPreset && source.secretsPreset) disposers.push(source.secretsPreset(pane));
  const data = updates || routes ? undefined : source.data?.(comp.id, group.id);
  if (data?.facts?.length) { disposers.push(renderFacts(pane, group.title, data.facts.map((g) => ({ title: g.title, rows: g.rows })))); }
  if (data?.keys) { disposers.push(renderKeys(pane, data.keys)); }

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
