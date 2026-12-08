// SPDX-License-Identifier: AGPL-3.0-only
/** Same-account key inventory and name-bound revocation in the signed-in shell. */
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { ICONS, ICON_KEY } from "../../../../../packages/ui/src/icons";
import { triggeredByKeyboard } from "../../../../../packages/ui/src/input-source";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { mountRowAsk, type RowAsk } from "../../../../../packages/ui/src/row-confirm";
import { lineIcon } from "../../canvas/views/icons";
import { el } from "../../canvas/dom";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { sectionHeading } from "./section-heading";

/** Key metadata returned to the person who approved it. The ID is a one-way handle. */
interface ApiKey {
  id: string;
  device: string;
  scopes: string[];
  /** Unix seconds, or null when no expiry applies to the key. */
  expires_at: number | null;
}

/**
 * One page of the server's key inventory (`POST /auth/api-list`, contracts/keywrap.md). It holds active keys and
 * recently ended ones; `next_cursor` is null on the last page.
 */
interface KeyPage {
  keys: Array<ApiKey & { state: "active" | "ended" }>;
  next_cursor: number | null;
}

/** The write route always carries the exact key ID and the label shown for confirmation. */
type KeyRequest = [action: "api-list", page: { after?: number }] | [action: "api-revoke", confirmation: { id: string; confirm_name: string }];

/** Stable resource target. The revoke confirmation has its own URL. */
function keyTarget(kind: "api-keys" | "api-key" | "api-key-revoke", ref = ""): WindowTarget {
  return { section: "settings", kind, ref };
}

/** Register the inventory, details and exact-key revocation states. */
export function registerApiKeys(registry: WindowRegistry): void {
  registry.register({
    section: "settings", kind: "api-keys", title: "API keys", icon: ICON_KEY,
    route: suffixRoute(["access", "api-keys"]), mount: mountKeys,
  });
  registry.register({
    section: "settings", kind: "api-key", title: "API key", icon: ICON_KEY,
    route: suffixRoute(["access", "api-keys"], "required"), mount: mountKey,
  });
  registry.register({
    section: "settings", kind: "api-key-revoke", title: "Revoke key", icon: ICON_KEY, persist: false,
    route: suffixRoute(["access", "api-keys", "revoke"], "required"), mount: mountRevoke,
  });
}

/** Keys use the browser's live same-origin session and the existing keys HTTP routes. */
async function keyRequest<T>(signal: AbortSignal, ...[action, input]: KeyRequest): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/auth/${action}`, {
      method: "POST", credentials: "same-origin", cache: "no-store", signal,
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(input ?? {}),
    });
  } catch {
    throw new Error("Couldn’t reach the server. Check your connection and try again.");
  }
  if (response.ok) return await response.json().catch(() => { throw new Error("Couldn’t read the server’s reply."); }) as T;
  if (response.status === 401 || response.status === 403) throw new Error("Sign in again to manage your API keys.");
  if (action === "api-list") throw new Error("Couldn’t load API keys.");
  if (response.status === 404) throw new Error("This key is unavailable.");
  if (response.status === 400 && action === "api-revoke") throw new Error("The key details changed. Review it again before revoking it.");
  throw new Error("The server couldn’t complete this key request. Try again.");
}

/** The most pages one read follows. Ended keys share the cursor, so an account with many of them needs more than one. */
const MAX_KEY_PAGES = 32;

/** True when `page` has the shape the server documents: a list of well-formed keys and a cursor or null. */
function isKeyPage(page: unknown): page is KeyPage {
  if (!page || typeof page !== "object") return false;
  const { keys, next_cursor: cursor } = page as Partial<KeyPage>;
  return Array.isArray(keys) && (cursor === null || Number.isSafeInteger(cursor))
    && keys.every((key) => !!key && typeof key.id === "string" && typeof key.device === "string"
      && Array.isArray(key.scopes) && key.scopes.every((scope: unknown) => typeof scope === "string")
      && (key.expires_at === null || Number.isSafeInteger(key.expires_at))
      && (key.state === "active" || key.state === "ended"));
}

/**
 * Return the active keys, following the server's cursor through every page. An account with no keys is a valid, empty
 * answer. A reply of any other shape throws, so a malformed one never offers a revoke control.
 */
async function readKeys(signal: AbortSignal): Promise<ApiKey[]> {
  const active: ApiKey[] = [];
  let after: number | undefined;
  for (let pages = 0; pages < MAX_KEY_PAGES; pages += 1) {
    const page = await keyRequest<unknown>(signal, "api-list", after === undefined ? {} : { after });
    if (!isKeyPage(page)) throw new Error("Couldn’t read your API keys.");
    active.push(...page.keys.filter((key) => key.state === "active"));
    if (page.next_cursor === null) return active;
    // The cursor only moves forward; a stuck or backward one would loop, so fail closed at once.
    if (page.next_cursor < 0 || (after !== undefined && page.next_cursor <= after)) throw new Error("Couldn’t read your API keys.");
    after = page.next_cursor;
  }
  throw new Error("Couldn’t read your API keys.");
}

/** Show a plain status in the window that initiated the request. */
function loading(body: HTMLElement, label: string): HTMLParagraphElement {
  const status = el("p", "", label);
  status.setAttribute("role", "status");
  body.append(status);
  return status;
}

/** The month and day follow the device's format. The server owns the expiry; a key without one says so. */
function expiry(key: ApiKey): string {
  return key.expires_at === null ? "Never" : new Date(key.expires_at * 1000).toLocaleDateString();
}

/** What revoking takes away, said wherever the answer is one press away. */
const REVOKE_EFFECT = "Apps using this key lose access.";

/** The facts of one key, for its row and for its own page. */
function keyFacts(key: ApiKey): KeyValueRow[] {
  return [
    { key: "Key ID", value: key.id, copy: key.id },
    { key: "Scopes", value: key.scopes.join(", ") },
    { key: "Expires", value: expiry(key) },
  ];
}

/** Expiry for a row: a key with less than two days left says so, in the warning colour. */
function expiryMark(key: ApiKey): HTMLElement {
  const mark = el("span", "sh-key-exp", expiry(key));
  const tomorrow = new Date();
  tomorrow.setDate(tomorrow.getDate() + 1);
  if (key.expires_at !== null && new Date(key.expires_at * 1000).toDateString() === tomorrow.toDateString()) {
    mark.textContent = "Expires tomorrow";
    mark.dataset.tone = "warn";
  }
  return mark;
}

/**
 * The API keys group of Settings, Access. A row opens its facts below itself and asks before it revokes; on a phone it opens
 * the key's own page. Nothing is requested until the group is made.
 */
export function mountKeyGroup(context: ViewContext, root: HTMLElement): { dispose(): void } {
  const { signal } = context;
  const group = el("section", "sh-group sh-access-keys-group");
  const card = el("div", "ui-row-card sh-keys-card");
  group.append(el("h2", "ui-kv-group", "API keys"), card);
  root.append(group);
  let keys: ApiKey[] = [];
  let expanded = "";
  let ask: RowAsk | undefined;
  let facts: ReturnType<typeof createKeyValueList> | undefined;

  /** One line in place of the rows. */
  const say = (words: string, retry?: () => void): void => {
    const line = el("div", "sh-access-empty");
    const text = el("span", "", words);
    text.setAttribute("role", "status");
    line.append(text);
    if (retry) {
      const button = el("button", "ui-btn ui-btn-secondary", "Try again");
      button.type = "button";
      button.addEventListener("click", retry, { signal });
      line.append(button);
    }
    card.replaceChildren(line);
  };
  /** Reads the list again: at the start, after a revocation and when the person asks. */
  const load = (): void => {
    void readKeys(signal).then((next) => { if (!signal.aborted) { keys = next; paint(); } },
      (error: Error) => { if (!signal.aborted) say(error.message, load); });
  };
  /** Revokes the reviewed key by its ID and shown name. */
  const revoke = (key: ApiKey): void => {
    void keyRequest(signal, "api-revoke", { id: key.id, confirm_name: key.device }).then(load,
      (error: Error) => { if (!signal.aborted) say(error.message, load); });
  };
  /** The facts under an open row, and the same question in full words. */
  const details = (key: ApiKey): HTMLElement => {
    const box = el("div", "sh-key-expand");
    box.toggleAttribute("data-instant", triggeredByKeyboard()); // a key opens it at once (D432)
    facts = createKeyValueList(`${key.device} details`);
    facts.set(keyFacts(key), true);
    const wrap = el("div", "sh-key-revoke-wrap");
    const start = el("button", "ui-btn ui-btn-danger-quiet", `Revoke ${key.device}`);
    const question = el("div", "sh-key-revoke-confirm");
    const pair = el("div", "ui-action-pair");
    const cancel = el("button", "ui-btn ui-btn-secondary", "Cancel");
    const confirm = el("button", "ui-btn ui-btn-danger", "Revoke");
    for (const button of [start, cancel, confirm]) button.type = "button";
    question.hidden = true;
    pair.append(cancel, confirm);
    question.append(el("p", "sh-key-revoke-text", `Revoke ${key.device}? ${REVOKE_EFFECT}`), pair);
    const close = (): void => { question.hidden = true; start.hidden = false; start.focus({ preventScroll: true }); };
    start.addEventListener("click", () => { start.hidden = true; question.hidden = false; cancel.focus({ preventScroll: true }); });
    cancel.addEventListener("click", close);
    confirm.addEventListener("click", () => { confirm.disabled = true; revoke(key); });
    question.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      close();
    });
    wrap.append(start, question);
    box.append(facts.root, wrap);
    return box;
  };
  /** One key's row. Two keys with the same name also show their IDs. */
  const row = (key: ApiKey, shared: boolean): HTMLElement => {
    const open = expanded === key.id;
    const item = el("div", "sh-key-item");
    item.toggleAttribute("data-expanded", open);
    const line = el("div", "sh-key-row ui-list-tint");
    const leaf = el("button", "sh-key-leaf");
    leaf.type = "button";
    leaf.dataset.keyId = key.id;
    if (!isPhone()) leaf.setAttribute("aria-expanded", String(open));
    const name = el("span", "sh-key-name-col");
    name.append(el("span", "sh-key-name", key.device));
    if (shared) name.append(el("span", "sh-key-id-tag", key.id));
    const scopes = el("span", "sh-key-scopes");
    for (const scope of key.scopes) scopes.append(el("span", "sh-scope-pill", scope));
    const meta = el("span", "sh-key-meta");
    const mark = el("span", "sh-rule-chevron");
    mark.setAttribute("aria-hidden", "true");
    mark.innerHTML = lineIcon(ICONS.next);
    // The mark is part of the end group, so that a narrow row never puts it on a line of its own.
    meta.append(expiryMark(key), mark);
    leaf.append(name, scopes, meta);
    leaf.addEventListener("click", () => {
      if (isPhone()) { context.open(keyTarget("api-key", key.id)); return; }
      expanded = open ? "" : key.id;
      paint();
      [...card.querySelectorAll<HTMLElement>(".sh-key-leaf")].find((other) => other.dataset.keyId === key.id)?.focus({ preventScroll: true });
    });
    const quick = el("button", "ui-btn ui-btn-danger-quiet sh-key-quick-revoke", "Revoke");
    quick.type = "button";
    quick.setAttribute("aria-label", `Revoke ${key.device}`);
    quick.addEventListener("click", () => {
      ask?.close(false);
      const done = (): void => { ask = undefined; };
      ask = mountRowAsk(line, leaf, {
        label: `Revoke ${key.device}?`, question: `Revoke ${key.device}?`, shortQuestion: "Revoke?", effect: REVOKE_EFFECT,
        alignTo: name, confirmLabel: "Revoke", cancelLabel: "Cancel", keyboard: triggeredByKeyboard(),
        onConfirm: () => { done(); revoke(key); }, onCancel: done,
      });
    });
    line.append(leaf, quick);
    item.append(line);
    if (open) item.append(details(key));
    return item;
  };
  /** Draws the rows again. */
  function paint(): void {
    ask?.close(false);
    ask = undefined;
    facts?.dispose();
    facts = undefined;
    if (!keys.length) { say("No API keys"); return; }
    card.replaceChildren(...keys.map((key) => row(key, keys.filter(({ device }) => device === key.device).length > 1)));
  }
  say("Loading API keys…");
  load();
  return { dispose() { ask?.close(false); facts?.dispose(); } };
}

/** A phone shows a key on its own page, because a row has no room for its facts. */
function isPhone(): boolean {
  return matchMedia("(max-width: 639px)").matches;
}

/** The stable address of the group alone: where a revocation returns to. */
function mountKeys(context: ViewContext): MountedView {
  context.setTitle("API keys", "Access");
  sectionHeading(context, "API keys");
  const group = mountKeyGroup(context, context.body);
  return { focus: () => context.body.querySelector<HTMLElement>(".sh-key-leaf")?.focus(), dispose: group.dispose };
}

/** Show the scopes and expiry for exactly the linked key. */
function mountKey(context: ViewContext): MountedView {
  const { body, signal, target } = context;
  const heading = sectionHeading(context, "API key");
  const status = loading(body, "Loading this key…");
  const facts = createKeyValueList("API key details");
  body.append(facts.root);
  void readKeys(signal).then((keys) => {
    if (signal.aborted) return;
    const key = keys.find(({ id }) => id === target.ref);
    if (!key) { status.textContent = "This key is unavailable."; return; }
    status.hidden = true;
    context.setTitle(key.device, "API keys");
    heading(key.device);
    facts.set([
      ...keyFacts(key),
      { key: "", value: "Revoke key…", wide: true, press: { tip: "Review key revocation", run: () => context.open(keyTarget("api-key-revoke", key.id)) } },
    ]);
  }, (error: Error) => { if (!signal.aborted) status.textContent = error.message; });
  return { dispose: facts.dispose };
}

/** Preview the effect and use the reviewed label to confirm only this key. */
function mountRevoke(context: ViewContext): MountedView {
  const { body, signal, target } = context;
  const heading = sectionHeading(context, "Revoke key");
  const status = loading(body, "Checking this key…");
  let review: ImpactReview | undefined;
  // Older servers treat every api-revoke request as a write. Review uses only the active inventory.
  void readKeys(signal).then((keys) => {
    if (signal.aborted) return;
    const key = keys.find(({ id }) => id === target.ref);
    if (!key) {
      status.textContent = "This key is no longer active.";
      return;
    }
    status.textContent = "";
    heading(`Revoke ${key.device}?`);
    review = createImpactReview({
      sections: [{ title: "What changes", points: [{ text: REVOKE_EFFECT }] }],
      actions: [
        { label: "Keep key", tone: "secondary", run: () => context.open(keyTarget("api-key", target.ref)) },
        { label: "Revoke key", tone: "danger", run() {
          review?.dispose();
          status.textContent = "Revoking this key…";
          void keyRequest(signal, "api-revoke", { id: key.id, confirm_name: key.device }).then(() => {
            if (!signal.aborted) context.replaceTarget(keyTarget("api-keys"));
          }, (error: Error) => {
            if (signal.aborted) return;
            status.textContent = error.message;
            const back = el("button", "ui-btn ui-btn-quiet", "Back to API keys");
            back.type = "button";
            back.addEventListener("click", () => context.replaceTarget(keyTarget("api-keys")), { signal });
            body.append(back);
          });
        } },
      ],
    });
    body.append(review.root);
  }, (error: Error) => { if (!signal.aborted) status.textContent = error.message; });
  return { dispose: () => review?.dispose() };
}
