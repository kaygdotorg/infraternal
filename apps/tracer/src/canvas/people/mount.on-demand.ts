// SPDX-License-Identifier: AGPL-3.0-only
/** Load the live roster before drawing the People window. */
import type { CoreScreen } from "../../core-screen";
import { loadPeople } from "./model";
import { renderPeople, type PeoplePanel } from "./panel";
import { PEOPLE_STYLES } from "./styles";

/** Mount the approved panel and dispose it and its styles when the canvas closes the window. */
export async function mountPeople(pane: HTMLElement, core: CoreScreen, disposed: () => boolean): Promise<PeoplePanel | undefined> {
  const model = await loadPeople();
  if (disposed()) return undefined;
  const style = document.createElement("style");
  style.textContent = PEOPLE_STYLES;
  pane.append(style);
  const panel = renderPeople(pane, core, model);
  return { invite: () => panel.invite(), dispose: () => { panel.dispose(); style.remove(); } };
}
