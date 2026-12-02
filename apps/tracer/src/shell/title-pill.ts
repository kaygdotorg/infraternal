// SPDX-License-Identifier: AGPL-3.0-only
/** Updates a window pill's text while the same button keeps its focus and menu. */
import type { TextMorph } from "torph";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import type { WindowCard } from "../../../../packages/ui/src/window-card";

/** The text roles in the pill. A heading that passes under the header takes the place of the name, with a morph. */
export interface TitlePill {
  setTitle(title: string, parent?: string, session?: string): void;
  setHeading(heading?: string): void;
  dispose(): void;
}

/** Mounts the title display, lazy loading the morph on its first animated change. */
export function createTitlePill(card: WindowCard, initial: string): TitlePill {
  const word = card.pill.querySelector<HTMLElement>(".ui-window-host")!;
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
    const shown = heading ?? title;
    const label = [parent, title, session].filter(Boolean).join(", ");
    const morphing = animate && morph && !reduce.matches;
    if (!morphing) {
      morph?.destroy();
      morph = undefined;
      delete word.dataset.morph;
    }
    // While a heading is on the pill it stands alone; at the top of the page the pill names the page with its parts.
    card.setTitle(heading ? { host: heading } : { host: title, ...(parent ? { parent } : {}), ...(session ? { session } : {}) });
    if (morphing) morph?.update(shown);
    card.root.setAttribute("aria-label", label);
    card.pill.setAttribute("aria-label", label);
    if (animate && !morph && !loading && !reduce.matches) {
      loading = true;
      void import("torph").then(({ TextMorph }) => {
        if (disposed || reduce.matches) return;
        word.dataset.morph = "";
        morph = new TextMorph({ element: word, duration: 260, ease: EASE_OUT, scale: false, numbers: false });
        morph.update(heading ?? title);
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
