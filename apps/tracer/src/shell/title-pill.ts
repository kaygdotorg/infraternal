// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The words on a window's pill. The pill keeps its own name; while the page is scrolled, the heading that went under the
 * header is drawn in its place (D432). It is drawn inside the same button, so that it drags, opens the menu, takes the keys
 * and has the pill's name for assistive technology.
 *
 * The pill hugs whichever words it shows, by layout alone (shell.css): the words not shown are taken out of the flow, so the
 * pill is as wide as its name at rest and as wide as the heading while one stands in its place. No width is written from
 * script, so none can be left behind (#691, owner 2026-12-08: "why is the docs pill so large when docs itself is so little?").
 */
import type { TextMorph } from "torph";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import type { WindowCard } from "../../../../packages/ui/src/window-card";

/** The text roles in the pill: its own name, and the heading that stands in its place. */
export interface TitlePill {
  /** Names the window. Updates never animate. */
  setTitle(title: string, parent?: string, session?: string): void;
  /** Puts a heading in the pill's place, or brings the pill back. */
  setHeading(heading?: string): void;
  dispose(): void;
}

/** Mounts the title display. The morph's code is loaded when one heading first replaces another. */
export function createTitlePill(card: WindowCard, initial: string): TitlePill {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  let title = initial;
  let parent: string | undefined;
  let session: string | undefined;
  let heading: string | undefined;
  /** The heading's element, made when a page is first scrolled. */
  let place: HTMLElement | undefined;
  let morph: TextMorph | undefined;
  let loading = false;
  let disposed = false;

  /** Makes the heading's element once. */
  const makePlace = (): HTMLElement => {
    if (place) return place;
    place = document.createElement("span");
    place.className = "sh-pill-heading";
    place.setAttribute("aria-hidden", "true");
    card.pill.append(place);
    return place;
  };
  /** Draws the heading's words: at once when it takes the pill's place, with a morph when it follows another heading. */
  const draw = (word: HTMLElement, next: string, first: boolean): void => {
    if (first || reduce.matches) { morph?.destroy(); morph = undefined; word.textContent = next; return; }
    if (morph) { morph.update(next); return; }
    if (loading) { word.textContent = next; return; }
    loading = true;
    const from = word.textContent ?? "";
    void import("torph").then(({ TextMorph }) => {
      if (disposed || reduce.matches || !heading) return;
      morph = new TextMorph({ element: word, duration: 220, ease: EASE_OUT, scale: false, numbers: false });
      morph.update(from);
      morph.update(heading);
    }, () => { if (heading) word.textContent = heading; }).finally(() => { loading = false; });
  };
  return {
    setTitle(next, breadcrumb, part) {
      if (title === next && parent === breadcrumb && session === part) return;
      title = next;
      parent = breadcrumb;
      session = part;
      card.setTitle({ host: title, ...(parent ? { parent } : {}), ...(session ? { session } : {}) });
      const label = [parent, title, session].filter(Boolean).join(", ");
      card.root.setAttribute("aria-label", label);
      card.pill.setAttribute("aria-label", label);
    },
    setHeading(next) {
      if (heading === next) return;
      const first = !heading;
      heading = next;
      if (next) draw(makePlace(), next, first);
      card.pill.toggleAttribute("data-heading", Boolean(next));
    },
    dispose() { disposed = true; morph?.destroy(); },
  };
}
