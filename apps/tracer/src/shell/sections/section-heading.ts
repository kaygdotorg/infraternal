// SPDX-License-Identifier: AGPL-3.0-only
/** The visible content heading for Mesh and Access information windows (D424). */
import { el } from "../../canvas/dom";
import type { ViewContext } from "../registry";

/** Put the heading on the body’s existing inset and keep the pill in sync with it. */
export function sectionHeading(context: ViewContext, initial: string): (title: string) => void {
  const heading = el("h1", "sh-h1");
  heading.style.paddingInline = "0";
  heading.style.whiteSpace = "normal";
  context.body.prepend(heading);
  const set = (title: string): void => {
    if (heading.textContent === title) return;
    heading.textContent = title;
    context.setHeading(title);
  };
  set(initial);
  return set;
}
