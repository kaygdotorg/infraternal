// SPDX-License-Identifier: AGPL-3.0-only
/** Same-account key inventory, and revocation reviewed by the server before it is committed, in the signed-in shell. */
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { ICONS, ICON_KEY } from "../../../../../packages/ui/src/icons";
import { triggeredByKeyboard } from "../../../../../packages/ui/src/input-source";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { mountRowAsk, type RowAsk } from "../../../../../packages/ui/src/row-confirm";
import { lineIcon } from "../../canvas/views/icons";
import { el } from "../../canvas/dom";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { scopeLabel } from "../../scope-labels";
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

/**
 * The two key routes and their bodies, exactly as the server takes them (it refuses unknown fields). A revoke is two
 * calls: a dry run that names the key and returns a one-use review token, then the commit that spends that token on
 * the same key ID (contracts/keywrap.md, `api-revoke`).
 */
type KeyRequest =
  | [action: "api-list", page: { after?: number }]
  | [action: "api-revoke", body: { id: string; dry_run: true } | { id: string; dry_run: false; review_token: string }];

/**
 * The server's answer to a revoke dry run, reduced to what the confirm step shows and the commit needs. The name is the
 * server's, not the list's, so the question names exactly the key the token was issued for.
 *
 * Invariant: `token` lives only in this object, in memory. It is never logged, stored or put in an address, and
 * {@link commitRevoke} clears it before it sends, so a review is spent once whatever the outcome.
 */
interface RevokeReview {
  id: string;
  name: string;
  /** What revoking takes away, in the server's words. */
  effect: string;
  token: string;
}

/** Said when the server refuses a review token: it expired (120 s), was spent, or belongs to another key or session. */
const STALE_REVIEW = "This review has expired or no longer matches the key. Review it again before revoking it.";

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
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
    });
  } catch {
    throw new Error("Couldn’t reach the server. Check your connection and try again.");
  }
  if (response.ok) return await response.json().catch(() => { throw new Error("Couldn’t read the server’s reply."); }) as T;
  if (response.status === 401 || response.status === 403) throw new Error("Sign in again to manage your API keys.");
  if (action === "api-list") throw new Error("Couldn’t load API keys.");
  if (response.status === 404) throw new Error("This key is unavailable.");
  // A commit refused as invalid means its review token did not hold; a dry run refused so means the key ID is malformed.
  if (response.status === 400) throw new Error(input.dry_run ? "This key is unavailable." : STALE_REVIEW);
  if (response.status === 428) throw new Error(TAP_REQUIRED);
  if (response.status === 429) throw new Error("Too many key reviews are open. Wait a minute and try again.");
  throw new Error("The server couldn’t complete this key request. Try again.");
}

/** Said for a key that adds machines: revoking it needs a passkey check, which this page does not ask for (D371). */
const TAP_REQUIRED = "This key adds machines, so revoking it needs a passkey check this page can’t ask for.";

/**
 * Asks the server to review revoking `id` and returns what it will revoke. Nothing changes on the server. Any reply
 * that does not name this same key as live and revocable, with a well-formed token, throws, so the confirm step is
 * never shown for a key the server did not review.
 */
async function reviewRevoke(signal: AbortSignal, id: string): Promise<RevokeReview> {
  const reply = await keyRequest<Record<string, unknown> | null>(signal, "api-revoke", { id, dry_run: true });
  if (!reply || reply.id !== id || typeof reply.name !== "string" || typeof reply.review_token !== "string"
    || !/^[A-Za-z0-9_-]{43}$/.test(reply.review_token)) throw new Error("The server couldn’t review this key. Try again.");
  if (reply.tap_required === true) throw new Error(TAP_REQUIRED);
  if (reply.revocable !== true) throw new Error("This key is no longer active.");
  const effect = typeof reply.effect === "string" && reply.effect ? reply.effect : REVOKE_EFFECT;
  return { id, name: reply.name, effect, token: reply.review_token };
}

/**
 * Revokes the reviewed key by spending its review token. The token is taken out of `review` before the request goes, so
 * neither a retry nor a later read can reuse it; a refused token says {@link STALE_REVIEW}.
 */
async function commitRevoke(signal: AbortSignal, review: RevokeReview): Promise<void> {
  const token = review.token;
  review.token = "";
  if (!token) throw new Error(STALE_REVIEW);
  await keyRequest(signal, "api-revoke", { id: review.id, dry_run: false, review_token: token });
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
    { key: "Scopes", value: key.scopes.map(scopeLabel).join(", ") },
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

  /** One line in place of the rows. Any open question goes with the rows it was asked in. */
  const say = (words: string, retry?: () => void): void => {
    drop();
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
  /**
   * The group's review state. At most one review is open at a time, and it is the only one a confirm can spend:
   * - `pending` is the review whose question is on screen;
   * - `epoch` counts reviews started or abandoned, so a dry run that answers after a newer review, a repaint or a
   *   dispose sees a different epoch, clears its token and is dropped;
   * - `inflight` aborts that dry run's request;
   * - `hideDetails` puts back the facts' question, as `ask` does the row's.
   */
  let pending: RevokeReview | undefined;
  let epoch = 0;
  let inflight: AbortController | undefined;
  let hideDetails: (() => void) | undefined;
  /**
   * Abandons the open review: aborts its dry run, clears its token and closes whichever question shows it. Called
   * before a new review, on cancel, repaint, a status line and dispose, so no question outlives the review it shows.
   */
  const drop = (): void => {
    epoch += 1;
    inflight?.abort();
    inflight = undefined;
    if (pending) pending.token = "";
    pending = undefined;
    const openAsk = ask;
    ask = undefined;
    openAsk?.close(false);
    const openDetails = hideDetails;
    hideDetails = undefined;
    openDetails?.();
  };
  /**
   * Asks the server to review revoking `key`, then hands the review to `show` so the question can name what the server
   * will revoke. Any earlier review is dropped first. `from` stays disabled while the dry run is in flight; a refusal
   * replaces the rows with its reason.
   */
  const review = (key: ApiKey, from: HTMLButtonElement, show: (next: RevokeReview) => void): void => {
    drop();
    const mine = epoch;
    const controller = new AbortController();
    inflight = controller;
    from.disabled = true;
    void reviewRevoke(AbortSignal.any([signal, controller.signal]), key.id).then((next) => {
      from.disabled = false;
      if (signal.aborted || mine !== epoch) { next.token = ""; return; }
      inflight = undefined;
      pending = next;
      show(next);
    }, (error: Error) => {
      from.disabled = false;
      if (!signal.aborted && mine === epoch) say(error.message, load);
    });
  };
  /**
   * Revokes the key `reviewed` names, spending its token, then reads the list again. A confirm passes the review it
   * showed: if that is no longer the open review, nothing is sent, so a question can never revoke a key it did not name.
   */
  const revoke = (reviewed: RevokeReview): void => {
    if (pending !== reviewed) {
      reviewed.token = "";
      say(STALE_REVIEW, load);
      return;
    }
    pending = undefined;
    epoch += 1;
    void commitRevoke(signal, reviewed).then(load,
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
    const text = el("p", "sh-key-revoke-text");
    question.append(text, pair);
    /** The review this question shows; Revoke spends only this one. */
    let shown: RevokeReview | undefined;
    const close = (): void => { drop(); start.focus({ preventScroll: true }); };
    // The question is written from the server's review, so it names the key the token was issued for.
    start.addEventListener("click", () => review(key, start, (reviewed) => {
      shown = reviewed;
      text.textContent = `Revoke ${reviewed.name}? ${reviewed.effect}`;
      start.hidden = true;
      question.hidden = false;
      confirm.disabled = false;
      hideDetails = () => { shown = undefined; question.hidden = true; start.hidden = false; };
      cancel.focus({ preventScroll: true });
    }));
    cancel.addEventListener("click", close);
    confirm.addEventListener("click", () => {
      if (!shown) return;
      confirm.disabled = true;
      revoke(shown);
    });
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
    for (const scope of key.scopes) scopes.append(el("span", "sh-scope-pill", scopeLabel(scope)));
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
      const keyboard = triggeredByKeyboard();
      // The row asks only once the server has reviewed the key, in the server's name for it. Its answers act on that
      // review alone: Revoke spends it, and Cancel drops it only while it is still the open one.
      review(key, quick, (reviewed) => {
        const mine = mountRowAsk(line, leaf, {
          label: `Revoke ${reviewed.name}?`, question: `Revoke ${reviewed.name}?`, shortQuestion: "Revoke?", effect: reviewed.effect,
          alignTo: name, confirmLabel: "Revoke", cancelLabel: "Cancel", keyboard,
          onConfirm: () => { if (ask === mine) ask = undefined; revoke(reviewed); },
          onCancel: () => { if (ask === mine) { ask = undefined; drop(); } },
        });
        ask = mine;
      });
    });
    line.append(leaf, quick);
    item.append(line);
    if (open) item.append(details(key));
    return item;
  };
  /** Draws the rows again. */
  function paint(): void {
    drop();
    facts?.dispose();
    facts = undefined;
    if (!keys.length) { say("No API keys"); return; }
    card.replaceChildren(...keys.map((key) => row(key, keys.filter(({ device }) => device === key.device).length > 1)));
  }
  say("Loading API keys…");
  load();
  return { dispose() { drop(); facts?.dispose(); } };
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

/**
 * The review page of one key. Opening it runs the server's dry run, which changes nothing, and the page shows what the
 * server says it will revoke: its name and ID. Revoke key spends that review's token on the same key; Keep key, leaving
 * the page or a failure drops it.
 */
function mountRevoke(context: ViewContext): MountedView {
  const { body, signal, target } = context;
  const heading = sectionHeading(context, "Revoke key");
  const status = loading(body, "Checking this key…");
  let review: ImpactReview | undefined;
  let reviewed: RevokeReview | undefined;
  void reviewRevoke(signal, target.ref).then((next) => {
    if (signal.aborted) { next.token = ""; return; }
    reviewed = next;
    const key = next;
    status.textContent = "";
    heading(`Revoke ${key.name}?`);
    review = createImpactReview({
      sections: [
        { title: "What changes", points: [{ text: key.effect }] },
        { title: "Key ID", points: [{ text: key.id }] },
      ],
      actions: [
        { label: "Keep key", tone: "secondary", run: () => { key.token = ""; context.open(keyTarget("api-key", target.ref)); } },
        { label: "Revoke key", tone: "danger", run() {
          // The review's buttons leave with it: after a refused commit only the reason and the way back remain.
          review?.dispose();
          review?.root.remove();
          status.textContent = "Revoking this key…";
          void commitRevoke(signal, key).then(() => {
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
  return { dispose: () => { if (reviewed) reviewed.token = ""; review?.dispose(); } };
}
