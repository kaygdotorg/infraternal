// SPDX-License-Identifier: AGPL-3.0-only
/** Updates a window pill's text while the same button keeps its focus and menu. */
import type { TextMorph } from "torph";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import type { WindowCard } from "../../../../packages/ui/src/window-card";

/** The two text roles in the pill. Only a heading change needs a morph. */
export interface TitlePill {
  setTitle(title: string, parent?: string): void;
  setHeading(heading?: string): void;
  dispose(): void;
}

/** Mounts the title display, lazy loading the morph on its first animated change. */
export function createTitlePill(card: WindowCard, initial: string): TitlePill {
  const word = card.pill.querySelector<HTMLElement>(".ui-window-host")!;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  let title = initial;
  let parent: string | undefined;
  let heading: string | undefined;
  let morph: TextMorph | undefined;
  let loading = false;
  let disposed = false;

  /** Updates the name without animating inventory updates or changing the button's accessible name. */
  const paint = (animate: boolean): void => {
    const display = heading || title;
    const label = parent ? `${parent}, ${title}` : title;
    if (animate && morph && !reduce.matches) {
      morph.update(display);
    } else {
      morph?.destroy();
      morph = undefined;
      card.setTitle({ host: display, ...(parent ? { parent } : {}) });
    }
    card.root.setAttribute("aria-label", label);
    card.pill.setAttribute("aria-label", label);
    if (animate && !morph && !loading && !reduce.matches) {
      loading = true;
      void import("torph").then(({ TextMorph }) => {
        if (disposed || reduce.matches) return;
        morph = new TextMorph({ element: word, duration: 200, ease: EASE_OUT, scale: false, numbers: false });
        morph.update(heading || title);
      }, () => undefined).finally(() => { loading = false; });
    }
  };
  return {
    setTitle(next, breadcrumb) {
      if (title === next && parent === breadcrumb) return;
      title = next;
      parent = breadcrumb;
      paint(false);
    },
    setHeading(next) {
      if (heading === next) return;
      heading = next;
      paint(true);
    },
    dispose() { disposed = true; morph?.destroy(); },
  };
}
