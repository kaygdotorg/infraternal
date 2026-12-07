// SPDX-License-Identifier: AGPL-3.0-only
/** The visible content heading for Mesh and Access information windows (D424). */
import type { ViewContext } from "../registry";

/** Sets the frame's one H1 and returns the setter for a name that arrives later. */
export function sectionHeading(context: ViewContext, initial: string): (title: string) => void {
  context.setPageHeading(initial);
  return context.setPageHeading;
}
