// SPDX-License-Identifier: AGPL-3.0-only
/** The Secrets section's addresses, its source helpers and the preview source's save. No DOM is built here. */
import { expect, test } from "bun:test";
import { createWindowRegistry } from "../registry";
import { formatAddress, parseAddress } from "../route";
import { createPreviewVaultSource } from "./secrets-preview";
import { itemByRef, vaultById } from "./secrets-source";

// The section's modules read `matchMedia` when they load (the shared pointer check); this test has no page, so it answers "no match".
(globalThis as { matchMedia?: unknown }).matchMedia ??= () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
const { browserMade, chooseRow, itemListCopyActions, listRowOf, registerSecrets, reportUses, secretsNavigation } = await import("./secrets.on-demand");

/** A registry with the section registered over the preview vaults. The toast is never reached by these tests. */
function setup() {
  const source = createPreviewVaultSource();
  const views = createWindowRegistry();
  registerSecrets(views, source, { show: () => "" } as never);
  return { source, views };
}

test("the three pages have one address each and read back to the same target", () => {
  const { views } = setup();
  for (const [hash, kind, ref] of [["#/secrets", "vaults", ""], ["#/secrets/vault/personal", "items", "personal"], ["#/secrets/vault/personal/mail", "item", "personal/mail"]] as const) {
    const address = parseAddress(views, hash);
    expect(address).toEqual({ section: "secrets", target: { section: "secrets", kind, ref } });
    expect(formatAddress(views, address!)).toBe(hash);
  }
});

test("a malformed secrets address matches nothing", () => {
  const { views } = setup();
  for (const hash of ["#/secrets/vault", "#/secrets/vault/a/b/c", "#/secrets/other", "#/secrets/vault//mail"]) expect(parseAddress(views, hash)).toBeUndefined();
});

test("an item reference needs both its vault and its item", () => {
  const { source } = setup();
  expect(itemByRef(source, "personal/mail")?.item.name).toBe("Mail");
  expect(itemByRef(source, "personal/nothing")).toBeUndefined();
  expect(itemByRef(source, "nothing/mail")).toBeUndefined();
  expect(itemByRef(source, "personal")).toBeUndefined();
});

test("the sidebar lists one row per vault, and none while the source is not ready", () => {
  const { source } = setup();
  expect(secretsNavigation(source).map((row) => row.label)).toEqual(["Personal", "Team", "Servers"]);
  expect(secretsNavigation({ ...source, status: () => "unavailable" })).toEqual([]);
});

test("a list row's copy actions exist only while the source is ready, though the source still holds the values", () => {
  const { source } = setup();
  const toast = { show: () => "" } as never;
  expect(itemListCopyActions(source, "personal/mail", toast).map((action) => action.label)).toEqual(["Copy username", "Copy password"]);
  // The preview source keeps its vaults in memory whatever its status, like a source that locked: only the status says so.
  for (const status of ["error", "loading", "unavailable"] as const) {
    source.double.setStatus(status);
    expect(itemListCopyActions(source, "personal/mail", toast)).toEqual([]);
  }
});

test("a save keeps the fields as given (order, names, types, deletions), says when, and tells listeners", async () => {
  const { source } = setup();
  let heard = 0;
  source.onChange(() => { heard++; });
  const before = itemByRef(source, "personal/wifi")!.item.fields;
  // Reordered, one renamed and changed, one added: the source stores exactly this list.
  const next = [{ ...before[1]!, value: "new-secret" }, { ...before[0]!, key: "SSID" }, { id: "added", key: "Router", type: "url" as const, value: "router.example.com" }];
  await source.save!("personal", "wifi", next);
  const item = itemByRef(source, "personal/wifi")!.item;
  // The list keeps the secret out (as the real source does); reveal reads what was stored.
  expect(item.fields.map((field) => [field.key, field.type, field.value])).toEqual([
    ["Passphrase", "hidden", ""], ["SSID", "text", "example-home"], ["Router", "url", "router.example.com"],
  ]);
  expect(source.reveal!("personal", "wifi", before[1]!.id)).toBe("new-secret");
  expect(item.changed).toBe("Today");
  expect(heard).toBe(1);
});

test("a save with a name renames the item and one without keeps its name (D495)", async () => {
  const { source } = setup();
  const fields = itemByRef(source, "personal/wifi")!.item.fields;
  await source.save!("personal", "wifi", fields, "Flat Wi-Fi");
  expect(itemByRef(source, "personal/wifi")!.item.name).toBe("Flat Wi-Fi");
  await source.save!("personal", "wifi", fields);
  expect(itemByRef(source, "personal/wifi")!.item.name).toBe("Flat Wi-Fi");
});

test("the preview carries one field of every type, so each row and view can be tried", () => {
  const { source } = setup();
  const mail = itemByRef(source, "personal/mail")!.item;
  expect(new Set(mail.fields.map((field) => field.type))).toEqual(new Set(["text", "hidden", "url", "email", "phone", "otp", "date", "note", "file"]));
});

test("a list lights only its own rows: a vault's items, never another vault's or a malformed reference (#830)", () => {
  expect(listRowOf("vaults", "", { section: "secrets", kind: "items", ref: "team" })).toBe("team");
  expect(listRowOf("vaults", "", { section: "secrets", kind: "item", ref: "team/dns" })).toBe("");
  expect(listRowOf("items", "team", { section: "secrets", kind: "item", ref: "team/dns" })).toBe("dns");
  expect(listRowOf("items", "team", { section: "secrets", kind: "item", ref: "personal/mail" })).toBe("");
  // An item reference with no vault part names no row, even where its text starts with this vault's name.
  expect(listRowOf("items", "tea", { section: "secrets", kind: "item", ref: "team" })).toBe("");
  expect(listRowOf("items", "", { section: "secrets", kind: "item", ref: "dns" })).toBe("");
  expect(listRowOf("items", "", { section: "secrets", kind: "item", ref: "/dns" })).toBe("");
});

test("a page that shows none of a list's rows fills nothing and leaves the keys where the person moved them (#830)", () => {
  // The personal vault's list: Bank opens beside it, then the person arrows the keys to Forge.
  const rowOf = (ref: string) => listRowOf("items", "personal", { section: "secrets", kind: "item", ref });
  let state = chooseRow({ chosen: "", open: false, keys: "" }, rowOf("personal/bank"), true);
  expect(state).toEqual({ chosen: "bank", open: true, keys: "bank" });
  state = { ...state, keys: "forge" };
  // An item of another vault opens beside it: not one of this list's rows.
  state = chooseRow(state, rowOf("team/dns"), true);
  expect(state).toEqual({ chosen: "bank", open: false, keys: "forge" });
});

test("the draft of a new login has its own address under its vault", () => {
  const { views } = setup();
  expect(parseAddress(views, "#/secrets/vault/personal/+new")).toMatchObject({ target: { section: "secrets", kind: "item", ref: "personal/+new" } });
});

test("a locked preview shows nothing until Unlock, then the vaults come back", async () => {
  (globalThis as { location?: unknown }).location = { search: "?secrets=locked" };
  try {
    const source = createPreviewVaultSource();
    let told = 0;
    source.onChange(() => { told += 1; });
    expect(source.status()).toBe("locked");
    // The preview keeps its vaults in memory whatever the status (a page must read the status itself); the section lists none while locked.
    expect(secretsNavigation(source)).toEqual([]);
    await source.unlock!();
    expect(source.status()).toBe("ready");
    expect(source.vaults().length).toBeGreaterThan(0);
    expect(told).toBe(1);
  } finally { delete (globalThis as { location?: unknown }).location; }
});

test("an empty preview makes a vault, then a login in it", async () => {
  (globalThis as { location?: unknown }).location = { search: "?secrets=empty" };
  try {
    const source = createPreviewVaultSource();
    expect(source.vaults()).toEqual([]);
    const vaultId = await source.createVault!("Home");
    const itemId = await source.createItem!(vaultId, { name: "example.com", kind: "login", fields: [{ id: "user", key: "Username", type: "text", value: "me" }] });
    const found = itemByRef(source, `${vaultId}/${itemId}`);
    expect(found?.vault.name).toBe("Home");
    expect(found?.item).toMatchObject({ name: "example.com", changed: "Today" });
  } finally { delete (globalThis as { location?: unknown }).location; }
});

test("a press or key a script dispatches inside a Secrets window is not a use, so it cannot keep Secrets open (#830, D503)", () => {
  const window = new EventTarget();
  const body = Object.assign(new EventTarget(), { closest: () => window }) as unknown as HTMLElement;
  const life = new AbortController();
  const activity = new EventTarget();
  let uses = 0;
  activity.addEventListener("keydown", () => { uses += 1; });
  activity.addEventListener("pointerdown", () => { uses += 1; });
  reportUses({ body, signal: life.signal }, activity);
  // Events made with the constructor are untrusted, as everything a page or content script dispatches is.
  window.dispatchEvent(new Event("keydown"));
  window.dispatchEvent(new Event("pointerdown"));
  expect(uses).toBe(0);
  life.abort();
});

/**
 * The text-entry events iOS dictation and a long-press paste fire with no key or press, and how to make each. bun has no
 * InputEvent or ClipboardEvent constructor, so they are plain events of the same type; `reportUses` reads only the type
 * and the trusted mark, and a constructed event is untrusted whatever its class.
 */
const TEXT_ENTRY: readonly (readonly [string, () => Event])[] = [
  ["beforeinput", () => new Event("beforeinput", { bubbles: true })],
  ["input", () => new Event("input", { bubbles: true })],
  ["paste", () => new Event("paste", { bubbles: true })],
];

/** A Secrets window as `reportUses` sees it, with an activity target that records every use it is told of, by type. */
function secretsWindowUses(isReal?: (event: Event) => boolean) {
  const window = new EventTarget();
  const body = Object.assign(new EventTarget(), { closest: () => window }) as unknown as HTMLElement;
  const life = new AbortController();
  const activity = new EventTarget();
  const uses: string[] = [];
  for (const type of ["pointerdown", "keydown", ...TEXT_ENTRY.map(([type]) => type)]) {
    activity.addEventListener(type, () => { uses.push(type); });
  }
  reportUses({ body, signal: life.signal }, activity, isReal);
  return { window, uses, life };
}

test("dictation or a paste a script dispatches inside a Secrets window is not a use either (#830, D503)", () => {
  const { window, uses, life } = secretsWindowUses();
  for (const [, make] of TEXT_ENTRY) {
    const event = make();
    expect(event.isTrusted).toBe(false);
    window.dispatchEvent(event);
  }
  expect(uses).toEqual([]);
  life.abort();
});

test("real dictation and a real long-press paste inside a Secrets window count as uses, through the test seam (#830, D503)", () => {
  // bun cannot build an event whose isTrusted is true, so this stands in for the browser: every event marked real here
  // is one the browser made. The product never passes a predicate, and the default is the browser's own mark.
  const real = new WeakSet<Event>();
  const { window, uses, life } = secretsWindowUses((event) => real.has(event));
  for (const [, make] of TEXT_ENTRY) {
    const event = make();
    real.add(event);
    window.dispatchEvent(event);
  }
  // A forged one beside them still does not count.
  window.dispatchEvent(new Event("input", { bubbles: true }));
  expect(uses).toEqual(["beforeinput", "input", "paste"]);
  life.abort();
  // Once the window closes, nothing more is reported.
  const late = new Event("paste");
  real.add(late);
  window.dispatchEvent(late);
  expect(uses).toEqual(["beforeinput", "input", "paste"]);
});

test("the product's default test of a real event is the browser's own mark, and a script's events fail it (#830, D503)", () => {
  // The positive side cannot run here: isTrusted is unforgeable, so no test can make an event that passes.
  for (const [, make] of TEXT_ENTRY) expect(browserMade(make())).toBe(false);
  expect(browserMade(new Event("keydown"))).toBe(false);
  expect(browserMade(new Event("pointerdown"))).toBe(false);
});
