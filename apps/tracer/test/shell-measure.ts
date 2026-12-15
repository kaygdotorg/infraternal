// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Measures the app shell in the browser, for the parity check (#691, D427). It uses only class names that the approved
 * mockup and the product share, so the same function reads both and their numbers can be compared one by one.
 */
import type { Page } from "playwright/test";

/** What is measured of one element. Lengths are CSS pixels rounded to a quarter. */
export type Measure = Readonly<Record<string, number | string>>;
/** Every measured part of one page, by name. A part that is not on screen is absent. */
export type Measures = Readonly<Record<string, Measure>>;
/** A problem of sizing, naming or overflow that the audit found on one page. */
export interface Fault { readonly kind: "target" | "name" | "overflow" | "clipped" | "tip"; readonly what: string; readonly detail: string }

/** Reads the parts of the page that both shells draw. */
export function measure(page: Page): Promise<Measures> {
  return page.evaluate(() => {
    const out: Record<string, Record<string, number | string>> = {};
    const round = (n: number): number => Math.round(n * 4) / 4;
    const shown = (el: Element | null): el is HTMLElement => el instanceof HTMLElement && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
    const first = (selector: string, root: ParentNode = document): HTMLElement | undefined => [...root.querySelectorAll(selector)].find(shown) as HTMLElement | undefined;
    const put = (name: string, el: HTMLElement | undefined, keys: string, from?: DOMRect): void => {
      if (!el) return;
      const r = el.getBoundingClientRect(), s = getComputedStyle(el), o = from ?? new DOMRect(0, 0, innerWidth, innerHeight);
      const all: Record<string, number | string> = {
        x: round(r.left - o.left), y: round(r.top - o.top), right: round(o.right - r.right), bottom: round(o.bottom - r.bottom), w: round(r.width), h: round(r.height),
        font: `${round(parseFloat(s.fontSize))}/${s.lineHeight === "normal" ? "normal" : round(parseFloat(s.lineHeight))} ${s.fontWeight}`, colour: s.color, fill: s.backgroundColor, radius: s.borderTopLeftRadius,
        border: `${s.borderTopWidth} ${s.borderTopColor}`, pad: s.padding, gap: s.columnGap,
      };
      out[name] = Object.fromEntries(keys.split(" ").map((key) => [key, all[key]!]));
    };
    const root = first(".sh-root");
    if (!root) return out;
    const text = "font colour";
    put("sidebar", first(".sh-sidebar"), "x y w h");
    put("wordmark", first(".sh-wordmark"), `x y h ${text}`);
    put("sidebar toggle", first(".sh-sidebar-close"), "y w h border radius");
    const head = first(".sh-block-app .bm-head");
    const side = first(".sh-sidebar")?.getBoundingClientRect();
    put("section head", head, `x right h pad gap ${text}`, side);
    put("section mark", first(".sh-block-app .bm-head .bm-line-mark"), "x w h", side);
    put("section name", first(".sh-block-app .bm-head .bm-name"), "x", side);
    const current = first(".sh-block-app .bm-sec.sh-current > .bm-head");
    put("current head", current, text);
    // A top-level row, as the mockup's: since a device's sessions are its children in the tree (11a10b4fb8), the first leaf on
    // screen can be a session, indented one step (branched.ts sets data-depth only on a nested leaf).
    const leaf = first(".sh-block-app .bm-leaf:not([data-depth])");
    put("row", leaf, `x right h pad gap ${text}`, side);
    put("row mark", leaf && first(".bm-line-mark", leaf), "x w h", side);
    const on = first(".sh-block-app .bm-leaf[aria-current]");
    put("current row", on, `fill radius ${text}`);
    put("account", first(".ui-sidebar-user"), "x bottom h", side);
    put("sidebar search", first(".ui-sidebar-foot button:last-child"), "bottom w h", side);
    const win = first(".sh-column > .ui-window[data-active], .sh-column > .ui-window[aria-current]") ?? first(".sh-column > .ui-window");
    const box = win?.getBoundingClientRect();
    if (win && box) {
      put("window", win, "y bottom fill");
      put("header", first(".ui-window-head", win), "x y right", box);
      put("title pill", first(".ui-window-pill", win), `x y h radius pad gap ${text}`, box);
      put("title mark", first(".ui-window-mark", win), "x w h", box);
      put("window actions", first(".ui-window-actions", win), "y right h w radius border fill", box);
      put("window action", first(".ui-window-action", win), "w h radius colour");
      put("heading", first(".sh-body > .sh-h1", win), `x y h pad ${text}`, box);
      const content = first(".sh-content", win);
      put("content", content, "x y right bottom pad", box);
      put("group label", content && first(".ui-kv-group, .group-label", content), `x h ${text}`, box);
      const card = content && (first(".ui-row-card", content) ?? first(".ui-kv-section, .ui-grouped-list", content));
      put("card", card, "x right radius border", box);
      const row = content && first(".ui-grouped-row", content);
      put("list row", row, `x right h pad gap ${text}`, box);
      put("list title", row && first(".ui-grouped-title", row), `x ${text}`, box);
      const kv = content && first(".ui-kv-row", content);
      put("fact row", kv, `x right h pad ${text}`, box);
    }
    put("dock", first(".sh-dock"), "x bottom right h");
    put("window bar", first(".sh-accessory"), "x right h radius");
    put("window bar name", first(".sh-dock-pill"), `h ${text}`);
    // D487: the phone's one bar is [section button] [window bar] [Search]; both round buttons share the round-button class.
    put("section button", first(".sh-section-button"), "x w h radius");
    put("search button", first(".sh-search-button"), "right w h radius");
    return out;
  });
}

/** Checks visible targets, control names and overflow within the requested surface. */
export function audit(page: Page, target: number, surface = ".sh-root"): Promise<Fault[]> {
  return page.evaluate(({ least, selector }) => {
    const faults: Fault[] = [];
    type Fault = { kind: "target" | "name" | "overflow" | "clipped" | "tip"; what: string; detail: string };
    const root = document.querySelector<HTMLElement>(selector);
    if (!root) return [{ kind: "overflow", what: selector, detail: "not on screen" }] as Fault[];
    const seen = (el: Element): boolean => { const r = el.getBoundingClientRect(), s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && r.right > 0 && r.left < innerWidth && r.bottom > 0 && r.top < innerHeight && !el.closest("[inert]"); };
    const label = (el: Element): string => `${el.tagName.toLowerCase()}.${[...el.classList].slice(0, 3).join(".")} "${(el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 40)}"`;
    if (document.documentElement.scrollWidth > innerWidth + 1) faults.push({ kind: "overflow", what: "page", detail: `${document.documentElement.scrollWidth} > ${innerWidth}` });
    for (const el of root.querySelectorAll<HTMLElement>("button, a[href], input, select, textarea, [role=button], [role=option], [role=switch], [role=tab], [role=separator], [role=slider]")) {
      if (!seen(el) || (el as HTMLButtonElement).disabled) continue;
      const name = el.getAttribute("aria-label") ?? el.getAttribute("aria-labelledby") ?? ((el as HTMLInputElement).labels?.length ? "label" : "");
      if (!name && !el.textContent?.trim() && !el.getAttribute("title")) faults.push({ kind: "name", what: label(el), detail: "has no name" });
      if (el.matches(".sh-icon-button, .ui-window-action") && !el.textContent?.trim() && !el.dataset.tip) faults.push({ kind: "tip", what: label(el), detail: "an icon without a tooltip" });
      if (!least || el.matches("[role=separator], input[type=range], [role=slider]")) continue;
      const r = el.getBoundingClientRect();
      const grow = (name: string): number => { const s = getComputedStyle(el, name); return s.content === "none" || s.position !== "absolute" ? 0 : Math.max(0, -(parseFloat(s.top) || 0)); };
      const extra = Math.max(grow("::after"), grow("::before"));
      const w = r.width + 2 * extra, h = r.height + 2 * extra;
      if (Math.min(w, h) < least - 0.5) faults.push({ kind: "target", what: label(el), detail: `${w.toFixed(1)} x ${h.toFixed(1)}` });
    }
    for (const el of root.querySelectorAll<HTMLElement>(".sh-content, .sh-blocks, .sh-dock, .sh-sidebar")) {
      if (seen(el) && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== "hidden") faults.push({ kind: "overflow", what: label(el), detail: `${el.scrollWidth} > ${el.clientWidth}` });
    }
    // A box that stands out of its window's side is cut there.
    for (const el of root.querySelectorAll<HTMLElement>(".sh-content *, .ui-window-head > *, .sh-dock *, .sh-sidebar *, .auth-card *")) {
      if (!seen(el) || el.closest("svg, .ui-theme-strip, .ui-edge, .bm-branches, .terminal-host, [aria-hidden=true], .ui-split, .sh-sidebar-edge")) continue;
      const holder = el.closest(".ui-window, .sh-sidebar, .sh-dock, .auth-card")?.getBoundingClientRect();
      if (!holder) continue;
      const r = el.getBoundingClientRect();
      if (r.right > holder.right + 1 || r.left < holder.left - 1) { faults.push({ kind: "clipped", what: label(el), detail: `${r.left.toFixed(1)}..${r.right.toFixed(1)} outside ${holder.left.toFixed(1)}..${holder.right.toFixed(1)}` }); if (faults.length > 40) break; }
    }
    return faults;
  }, { least: target, selector: surface });
}
