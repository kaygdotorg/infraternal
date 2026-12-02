// SPDX-License-Identifier: AGPL-3.0-only
/** Updates a window pill's text while the same button keeps its focus and menu. */
import type { TextMorph } from "torph";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import type { WindowCard } from "../../../../packages/ui/src/window-card";

/** The text roles in the pill. Only a heading change needs a morph. */
export interface TitlePill {
  setTitle(title: string, parent?: string, session?: string): void;
  setHeading(heading?: string): void;
  dispose(): void;
}

/** Mounts the title display, lazy loading the morph on its first animated change. */
export function createTitlePill(card: WindowCard, initial: string): TitlePill {
  const word = card.pill.querySelector<HTMLElement>(".ui-window-session")!;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  let title = initial;
  let parent: string | undefined;
  let session: string | undefined;
  let heading: string | undefined;
  let morph: TextMorph | undefined;
  let loading = false;
  let disposed = false;

  /** Updates the name without animating inventory updates or changing the button's accessible name. */
  const paint = (animate: boolean): void => {
    const last = heading ?? session;
    const label = [parent, title, session].filter(Boolean).join(", ");
    if (animate && morph && last && !reduce.matches) {
      morph.update(last);
    } else {
      morph?.destroy();
      morph = undefined;
      delete word.dataset.morph;
      card.setTitle({ host: title, ...(parent ? { parent } : {}), ...(last ? { session: last } : {}) });
    }
    card.root.setAttribute("aria-label", label);
    card.pill.setAttribute("aria-label", label);
    if (animate && last && !morph && !loading && !reduce.matches) {
      loading = true;
      void import("torph").then(({ TextMorph }) => {
        const shown = heading ?? session;
        if (disposed || !shown || reduce.matches) return;
        word.dataset.morph = "";
        morph = new TextMorph({ element: word, duration: 260, ease: EASE_OUT, scale: false, numbers: false });
        morph.update(shown);
      }, () => undefined).finally(() => { loading = false; });
    }
  };
  return {
    setTitle(next, breadcrumb, part) {
      if (title === next && parent === breadcrumb && session === part) return;
      title = next;
      parent = breadcrumb;
      session = part;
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
