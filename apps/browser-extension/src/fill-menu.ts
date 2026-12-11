// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The fill menu: what the extension's toolbar pop-up shows when the person asks to fill a login (#830 B4, #784).
 *
 * A mockup for the owner's sign-off (D452): until it is approved, only the preview build packages this view, through
 * `fill-preview.ts`, and the shipped toolbar button does not open it. The view draws one `FillMenu` from the fill flow
 * (`fill/flow.ts`) and reports presses; it holds no secret and knows nothing about Secrets beyond the menu it is given.
 *
 * It is built from the product's parts: the shared grouped list (`packages/ui/src/grouped-list.ts`: one selection,
 * arrows, Return or a click to fill) for the candidates, the shared button for the one action of the other states, and
 * the product's type and colour tokens, so it cannot drift from the app.
 *
 * A press fills a login only when the line already on screen names exactly that login's kinds, and never a login with nothing to
 * write. Pressing a login whose kinds differ from the line selects it and updates the line; a second press fills.
 *
 * States, each with one title, one plain line and at most one action:
 * - `choose`: the matching logins, exact ones first; a same-site one says which host it was saved for. Under the list one
 *   line says exactly what a press will fill for the highlighted login ("Fills username, password and one-time code on
 *   login.example.com"), in the extension's own words and never the page's, and the fill writes only those kinds (#830, D491);
 * - `locked`: Secrets are locked; **Open infraternal** brings its tab forward to unlock;
 * - `absent`: no infraternal tab is open; **Open infraternal** opens it;
 * - `no-match`, `no-form`, `refused`: why nothing is offered, with no action.
 * A host spelled in punycode is shown in that ASCII spelling with a line that says so (the match policy's rule).
 */
import { createGroupedList, type ListItem } from "../../../packages/ui/src/grouped-list";
import { ICON_KEY } from "../../../packages/ui/src/icons";
import { watchScrollFade } from "../../../packages/ui/src/scroll-fade";
import { disclosure, fillKinds, shownHost, type FillMenu } from "./fill/flow";
import type { FieldKind } from "./fill/forms";

/** What the pop-up does when the person presses something. */
export interface FillMenuActions {
  /** Fill the login with this reference. */
  fill(ref: string): void;
  /** Open infraternal, or bring its tab forward. */
  openApp(): void;
}

/** The words of each state that has no list: title, line and whether it offers Open infraternal. */
function words(menu: Exclude<FillMenu, { state: "choose" }>): { title: string; line: string; open: boolean } {
  switch (menu.state) {
    case "locked": return { title: "Secrets are locked", line: "Unlock them in infraternal, then fill again.", open: true };
    case "absent": return { title: "infraternal isn't open", line: "Open it and unlock Secrets, then fill again.", open: true };
    case "no-match": return { title: "No saved login", line: "Nothing in your vaults is saved for this address.", open: false };
    case "no-form": return { title: "Nothing to fill", line: "This page has no sign-in field.", open: false };
    case "refused":
      if (menu.reason === "answer") return { title: "Couldn't read Secrets", line: "infraternal sent an answer the extension can't use, so nothing was filled.", open: false };
      return menu.reason === "insecure"
        ? { title: "Not on an unencrypted page", line: "This page uses plain HTTP, so infraternal won't fill it.", open: false }
        : { title: "Nothing to fill", line: "infraternal fills only web pages over HTTPS.", open: false };
  }
}

/** One element with a class and optional text. */
function element<K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** Draws `menu` into `root`, replacing what was there. Returns a function that removes its listeners. */
export function renderFillMenu(root: HTMLElement, menu: FillMenu, actions: FillMenuActions): () => void {
  root.replaceChildren();
  root.dataset.state = menu.state;
  const head = element("header", "fill-head");
  const host = "host" in menu ? shownHost(menu) : undefined;
  if (menu.state === "choose") {
    head.append(element("h1", "fill-title", "Fill a login"));
  } else {
    const { title } = words(menu);
    head.append(element("h1", "fill-title", title));
  }
  if (host) head.append(element("p", "fill-host", host));
  if ("encoded" in menu && menu.encoded) head.append(element("p", "fill-note", "This address uses letters from another alphabet. It is shown as the browser spells it."));
  root.append(head);

  if (menu.state !== "choose") {
    const { line, open } = words(menu);
    root.append(element("p", "fill-line", line));
    if (open) {
      const button = element("button", "ui-button fill-action");
      button.type = "button";
      button.dataset.button = "primary";
      button.append(element("span", "", "Open infraternal"));
      button.addEventListener("click", () => actions.openApp());
      root.append(button);
    }
    return () => {};
  }

  const items: ListItem[] = menu.candidates.map((candidate) => ({
    id: candidate.ref,
    title: candidate.title,
    detail: candidate.kind === "site"
      ? `Saved for ${candidate.host}, ${candidate.username || "no user name"}`
      : candidate.username || "No user name",
    icon: ICON_KEY,
    ...(candidate.otp ? { trailing: "Code" } : {}),
  }));
  // The line under the list says what a press will fill for the login it is about: the focused or highlighted one. A press fills only
  // when the line already on screen names exactly that login's kinds, so a login whose kinds the person has not been shown is never
  // filled by the same gesture that reaches it (#830, D491, Neon r4 P1-2).
  const line = element("p", "fill-line");
  const kindsOf = (ref: string): readonly FieldKind[] => {
    const candidate = menu.candidates.find((entry) => entry.ref === ref);
    return candidate ? fillKinds(menu.fields, candidate) : [];
  };
  /**
   * The kinds the line says now (`said`), the kinds it has said after one completed paint (two chained animation frames) while the pop-up
   * is visible (`shown`), and the kinds `shown` held when the current press began (`before`, set by `pointerdown` ahead of the focus the
   * press moves). A press fills only a login whose kinds equal `shown` and `before`, so a press whose own mousedown changed the line only
   * selects, and a pointer activation with no press on record fills nothing (#830, D491, Neon r5 P1-1, P1-2, r7 P1-1).
   */
  let said: string | undefined, shown = "", before: string | undefined;
  /** The two chained animation frames that promote `said` to `shown`, so a line counts as shown after a real paint. */
  let frame1 = 0, frame2 = 0;
  const cancelFrames = (): void => { cancelAnimationFrame(frame1); cancelAnimationFrame(frame2); frame1 = frame2 = 0; };
  /** Starts counting two frames for the line now on screen; nothing is promoted while the document is hidden (see `visibilitychange`). */
  const arm = (): void => {
    cancelFrames();
    if (document.visibilityState !== "visible") return;
    frame1 = requestAnimationFrame(() => {
      frame2 = requestAnimationFrame(() => { frame1 = frame2 = 0; if (document.visibilityState === "visible") shown = said ?? ""; });
    });
  };
  /** Writes the line for the login `ref` and, when its words differ from the ones on screen, starts counting frames before they count as shown. */
  const say = (ref: string): void => {
    const kinds = kindsOf(ref);
    line.textContent = menu.candidates.some((entry) => entry.ref === ref) ? disclosure(kinds, shownHost(menu)) : "";
    const key = kinds.join(",");
    // The row that is already shown says the same words, so its press still fills in one go.
    if (key === said) return;
    said = key;
    shown = "";
    arm();
  };
  /** True while Return is being handled by the list, so the activation it makes is a key's and not a pointer's. */
  let viaKey = false;
  /**
   * A gesture on a login: fills when it has something to write and the line on screen already named exactly that. A pointer
   * activation must also have found the line so when its press began (`before`), and fails closed when no press is on record
   * (`before` is cleared when a press ends or is lost); a key activation never looks at `before`, which belongs to a press
   * (#830, D491, Neon r6 P2-3, r7 P1-1).
   */
  const open = (ref: string): void => {
    const kinds = kindsOf(ref);
    const key = kinds.join(",");
    if (kinds.length > 0 && key === shown && (viaKey || key === before)) actions.fill(ref);
  };
  /** A hidden pop-up paints nothing, so what it said does not count as shown; the line is counted again when it is visible. */
  const onVisibility = (): void => { shown = ""; arm(); };
  document.addEventListener("visibilitychange", onVisibility);
  const list = createGroupedList({
    label: "Logins for this site",
    stage: root,
    activateOnClick: true,
    onSelect: say,
    onOpen: open,
  });
  list.set([{ id: "logins", items }], items[0]?.id ?? "");
  say(items[0]?.id ?? "");
  // Focus alone (a press that has not been released, a Tab) already says what that login would fill.
  list.root.addEventListener("focusin", (event) => {
    const ref = (event.target as Element).closest<HTMLElement>(".ui-grouped-row")?.dataset.id;
    if (ref) say(ref);
  });
  // The press on record: the line on screen when it began (`before`), which pointer made it and which login it is on. Only a primary-button
  // press (mouse, touch or pen) on a login's row counts. Any other pointer or button going down during the hold (a second finger, a right
  // button) is not the press and leaves it alone, and a primary press elsewhere (the list's scroll bar) ends it, since it never ends in a
  // click on a row (#830, D491, Neon r6 P2-3, r7 P1-1).
  let pressId: number | undefined, pressed: Element | undefined;
  /** Forgets the press on record, so a pointer click fills nothing until a new press begins. */
  const endPress = (): void => { before = undefined; pressId = undefined; pressed = undefined; };
  /** Every listener below, so `dispose` removes them all together. No timer is used: the click that follows a press reads and clears it. */
  const listeners = new AbortController();
  const { signal } = listeners;
  list.root.addEventListener("pointerdown", (event) => {
    if (!event.isPrimary || event.button !== 0) return;
    const leaf = (event.target as Element).closest(".ui-grouped-leaf");
    if (!leaf) { endPress(); return; }
    before = shown; pressId = event.pointerId; pressed = leaf;
  }, { capture: true, signal });
  // Return is a key's activation whatever a pointer did before: the list's own key handler (added first) runs between these two. Space
  // only selects in the list, so it never reaches `open`.
  list.root.addEventListener("keydown", () => { viaKey = true; }, { capture: true, signal });
  list.root.addEventListener("keydown", () => { viaKey = false; }, { signal });
  // The press ends at once when its pointer is cancelled, when it is released anywhere but over the login it began on (no click on that
  // login follows), and when the window loses focus (a release outside the pop-up is never seen). A release over the same login is left
  // for the click that follows, which the list's own handler (added first) reads and this clears: no timer sits between them, so a touch
  // click that arrives a task later is still judged by its own press.
  list.root.addEventListener("click", endPress, { signal });
  window.addEventListener("pointercancel", (event) => { if (event.pointerId === pressId) endPress(); }, { signal });
  window.addEventListener("pointerup", (event) => {
    if (event.pointerId !== pressId) return;
    if (document.elementFromPoint(event.clientX, event.clientY)?.closest(".ui-grouped-leaf") !== pressed) endPress();
  }, { signal });
  window.addEventListener("blur", endPress, { signal });
  list.root.classList.add("fill-list");
  // With many logins the list scrolls inside the capped menu; the product's scroll fade masks the edge that has more behind it, so
  // a row is never cut mid-glyph at the top or bottom of the list.
  const unfade = watchScrollFade(list.root);
  root.append(list.root, line);
  // The keys start on the first login, so Return fills it as soon as its line has been drawn.
  queueMicrotask(() => list.focus());
  return () => {
    unfade(); cancelFrames(); listeners.abort(); document.removeEventListener("visibilitychange", onVisibility);
    list.dispose();
  };
}
