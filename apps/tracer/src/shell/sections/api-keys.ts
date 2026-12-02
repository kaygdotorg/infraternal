// SPDX-License-Identifier: AGPL-3.0-only
/** Same-account key inventory and name-bound revocation in the signed-in shell. */
import { createGroupedList } from "../../../../../packages/ui/src/grouped-list";
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { ICONS, ICON_KEY } from "../../../../../packages/ui/src/icons";
import { createKeyValueList } from "../../../../../packages/ui/src/kv-list";
import { el } from "../../canvas/dom";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { sectionHeading } from "./section-heading";

/** Key metadata returned to the person who approved it. The ID is a one-way handle. */
interface ApiKey {
  id: string;
  device: string;
  scopes: string[];
  expires_at: number;
  active: boolean;
}

/** The write route always carries the exact key ID and the label shown for confirmation. */
type KeyRequest = [action: "api-list"] | [action: "api-revoke", confirmation: { id: string; confirm_name: string }];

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
  if (response.status === 404) throw new Error("This key is unavailable.");
  if (response.status === 400 && action === "api-revoke") throw new Error("The key details changed. Review it again before revoking it.");
  throw new Error("The server couldn’t complete this key request. Try again.");
}

/** Return validated active metadata only. Legacy or malformed replies never expose a revoke control. */
async function readKeys(signal: AbortSignal): Promise<ApiKey[]> {
  const keys = await keyRequest<ApiKey[]>(signal, "api-list");
  if (!Array.isArray(keys) || keys.some((key) => !key || typeof key.id !== "string" || typeof key.device !== "string"
    || !Array.isArray(key.scopes) || !key.scopes.every((scope: unknown) => typeof scope === "string")
    || !Number.isSafeInteger(key.expires_at) || typeof key.active !== "boolean")) throw new Error("Couldn’t read your API keys.");
  return keys.filter((key) => key.active);
}

/** Show a plain status in the window that initiated the request. */
function loading(body: HTMLElement, label: string): HTMLParagraphElement {
  const status = el("p", "", label);
  status.setAttribute("role", "status");
  body.append(status);
  return status;
}

/** The month and day follow the device's format. The server owns the expiry. */
function expiry(key: ApiKey): string {
  return new Date(key.expires_at * 1000).toLocaleDateString();
}

/** Fetch only when the inventory window opens. */
function mountKeys(context: ViewContext): MountedView {
  const { body, signal } = context;
  context.setTitle("API keys", "Access");
  sectionHeading(context, "API keys");
  const status = loading(body, "Loading API keys…");
  const open = (id: string): void => context.open(keyTarget("api-key", id));
  const list = createGroupedList({
    label: "API keys", stage: context.stage,
    onSelect: (id, source) => { if (source === "pointer" && matchMedia("(pointer: coarse)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => [
      { id: "details", label: "Show details", icon: ICONS.next, run: () => open(id) },
      { id: "revoke", label: "Revoke key…", icon: ICONS.close, danger: true, run: () => context.open(keyTarget("api-key-revoke", id)) },
    ],
  });
  body.append(list.root);
  void readKeys(signal).then((keys) => {
    if (signal.aborted) return;
    status.textContent = keys.length ? "" : "No active API keys.";
    status.hidden = keys.length > 0;
    list.set(keys.length ? [{ id: "api-keys", items: keys.map((key) => ({
      id: key.id, title: key.device, detail: `Expires ${expiry(key)}`, icon: ICON_KEY,
    })) }] : [], keys[0]?.id ?? "");
  }, (error: Error) => { if (!signal.aborted) status.textContent = error.message; });
  return { focus: list.focus, dispose: list.dispose };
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
      { key: "Expires", value: expiry(key) },
      { key: "Scopes", value: key.scopes.join(", ") },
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
      sections: [{ title: "What changes", points: [{ text: "Apps using this key lose access." }] }],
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
