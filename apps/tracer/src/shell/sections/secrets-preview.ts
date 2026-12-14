// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The preview build's Secrets source: three invented vaults held in memory, so the section can be seen and tried
 * without a server. Nothing here is a real credential, and a production build never imports this file
 * (`__CLUSTERS_PREVIEW__` is false there, so the import is cut). Saving changes memory only.
 *
 * Like the real source (`secrets-vault-source.ts`), it keeps secret values (hidden fields, one-time-code setup keys) out of
 * its lists and hands them out one at a time through `reveal`, so the preview exercises the same on-demand path. The double
 * counts every reveal, so a spec can check that the page asks only when the person does.
 *
 * Mail carries one field of each type (D455) and "API keys" is the worst case of every row (TASTE: worst-case data): a
 * 64-character token with symbols, an address with no break point, a long URL, a note of several lines. The one-time-code
 * setup keys are invented Base32 text, valid only so a code can be drawn.
 */
import { isSecretType } from "../../../../../packages/ui/src/item-field-types";
import { CREATE_OFF, SecretsMessage, type Vault, type VaultField, type VaultItem, type VaultSource, type VaultSourceStatus } from "./secrets-source";

/**
 * What a browser spec may change in the preview source, to drive the states a real source reaches on its own: exposed by
 * the preview build only, as `window.__tracerSecretsPreviewDouble` (main.ts).
 */
export interface SecretsPreviewDouble {
  /** Moves the source to another status and tells the listeners, as a vault that locks, fails or reloads would. */
  setStatus(status: VaultSourceStatus): void;
  /**
   * While on, every save is refused and changes nothing, as a store that cannot be reached would. With `message`, the refusal
   * is a {@link SecretsMessage} that says it, as the real source's refusals in the person's words do.
   */
  failSaves(on: boolean, message?: string): void;
  /**
   * While on, a save waits instead of finishing, as one over a slow link would; turning it off lets every waiting save
   * finish. A spec uses it to close a window while its save is still in flight.
   */
  holdSaves(on: boolean): void;
  /** The field ids read through `reveal` since the last call, in order; the call empties the record. */
  takeReveals(): string[];
  /** While on, every `reveal` throws, as a vault that cannot read a value would. */
  failReveals(on: boolean): void;
  /**
   * While on, Unlock waits as a passkey prompt that is still open would; turning it off lets it finish. A spec uses it to see
   * Unlock unavailable while a tap is in progress.
   */
  holdUnlock(on: boolean): void;
  /** How many times the page asked to unlock since the source was made. */
  unlockCalls(): number;
  /**
   * While on, every Unlock is refused and Secrets stay locked. With `message`, the refusal is a {@link SecretsMessage} that
   * says it, as the real unlock's refusals in the person's words do (a module that could not start, a passkey that cannot
   * unlock); without it, a plain error whose words are not for the person.
   */
  failUnlocks(on: boolean, message?: string): void;
  /**
   * Changes one field of an item as a write from another device would (a new type, a new value), and tells the listeners. A
   * spec uses it to see what the open item page does with a field whose type changed under it.
   */
  writeElsewhere(vaultId: string, itemId: string, fieldId: string, change: Partial<Omit<VaultField, "id">>): void;
}

/** The preview source and its spec controls. */
export type PreviewVaultSource = VaultSource & { readonly double: SecretsPreviewDouble };

/** A sign-in item with the three usual fields, plus any extra ones. The password is an obvious placeholder. */
const login = (id: string, name: string, user: string, site: string, changed: string, extra: VaultField[] = []): VaultItem => ({
  id, name, kind: "login", changed,
  fields: [
    { id: "user", key: "Username", type: "text", value: user },
    { id: "password", key: "Password", type: "hidden", value: `example-${id}-9f2c` },
    { id: "site", key: "Website", type: site.includes(":") ? "text" : "url", value: site },
    ...extra,
  ],
});

/**
 * The invented vaults the preview starts with. Usernames are a neutral demo name (`alex.demo`), never a real person's
 * handle: preview screenshots are shared, and a real handle in them reads as a real account (#830, 2026-12-12).
 */
const seed = (): Vault[] => [
  { id: "personal", name: "Personal", items: [
    login("mail", "Mail", "alex.demo", "mail.example.com", "Nov 30", [
      { id: "totp", key: "One-time code", type: "otp", value: "EXAMPLESEEDJBSWY3DPEHPK3PXPMAILX" },
      { id: "recovery-email", key: "Recovery email", type: "email", value: "recovery@example.com" },
      { id: "recovery-phone", key: "Recovery phone", type: "phone", value: "+1 555 0100 123" },
      { id: "renew", key: "Renew by", type: "date", value: "2027-03-12" },
      { id: "recovery-key", key: "Recovery key", type: "hidden", value: "ex4m-ple0-R3c0-v3ry-K3y!-Oil1" },
      { id: "notes", key: "Security notes", type: "note", value: "Changed after the provider's notice.\nThe recovery phone is the office line." },
      { id: "backup", key: "Backup codes", type: "file", value: "mail-backup-codes.txt", size: "3.2 KB" },
    ]),
    login("bank", "Bank", "alex.demo@example.com", "bank.example.com", "Nov 12"),
    login("forge", "Forge", "alex.demo", "git.example.com", "Oct 02"),
    { id: "wifi", name: "Home Wi-Fi", kind: "note", changed: "Sep 18", fields: [
      { id: "network", key: "Network", type: "text", value: "example-home" },
      { id: "passphrase", key: "Passphrase", type: "hidden", value: "example-wifi-passphrase" },
    ] },
  ] },
  { id: "team", name: "Team", shared: "Shared with 3 people", items: [
    login("registry", "Container registry", "ci", "registry.mesh.example.com", "Nov 27"),
    login("dns", "DNS account", "ops@example.com", "dns.example.com", "Nov 03"),
    { id: "oncall", name: "On-call notes", kind: "note", changed: "Nov 29", fields: [{ id: "note", key: "Note", type: "note", value: "Restart the worker first. Then read the logs." }] },
  ] },
  { id: "servers", name: "Servers", items: [
    login("database", "Database owner", "postgres", "build-01:5432", "Aug 21"),
    login("grafana", "Grafana admin", "admin", "grafana.example.com", "Jul 15"),
    { id: "api-keys", name: "API keys", kind: "login", changed: "Dec 01", fields: [
      { id: "token", key: "Production access token", type: "hidden", value: "ex_live-4eC39HqLyjWDarjtT1zdp7dc+Ab/CdEfGhIjKlMnOpQrStUvWxYz=0O1lI" },
      { id: "address", key: "Billing contact", type: "email", value: "very.long.unbreakable.address.for.worst.case@subdomain.example-company-name.example.com" },
      { id: "console", key: "Console", type: "url", value: "https://console.example.com/organisations/example-organisation/projects/example-project/settings/keys?view=all" },
      { id: "totp", key: "One-time code", type: "otp", value: "EXAMPLESEEDKRSXG5CTMVRXEZLUAPIKX" },
      { id: "notes", key: "Rotation", type: "note", value: "Rotate every 90 days.\nAsk the owner first.\nThe old token stays valid for one hour." },
      { id: "key-file", key: "Signing key", type: "file", value: "signing-key-example-organisation-production.pem", size: "1.7 KB" },
    ] },
  ] },
];

/**
 * True when the page asks, with `?creates=off`, for a preview that cannot make vaults, as the production source cannot until
 * the tab signs creates (#830): no New vault, and {@link CREATE_OFF} where it would be.
 */
const previewCreatesOff = (): boolean => typeof location !== "undefined" && new URLSearchParams(location.search).get("creates") === "off";

/**
 * How the preview starts, read from `?secrets=` so each state can be shown on its own: `locked` (after a reload; Unlock
 * brings the invented vaults), `empty` (an account with no vault yet), `unavailable` (no device stores vaults, as on a
 * server without the owner relay, #830) or, by default, unlocked with the invented vaults.
 */
const previewStart = (): "locked" | "empty" | "unavailable" | "ready" => {
  const value = typeof location === "undefined" ? null : new URLSearchParams(location.search).get("secrets");
  return value === "locked" || value === "empty" || value === "unavailable" ? value : "ready";
};

/** A short random id for something the preview makes; it only has to be unique inside this page. */
const newId = (prefix: string): string => `${prefix}-${crypto.getRandomValues(new Uint32Array(1))[0]!.toString(36)}`;

/**
 * A source over the invented vaults, ready until a spec says otherwise (`double`) or the page asks to start locked or empty
 * (`?secrets=`). A save replaces the item's name, fields and its `changed` words; Unlock stands in for the passkey tap and
 * succeeds at once; a new vault or item lives in memory until the page reloads. The vaults stay in memory whatever the
 * status: a page must check the status itself, never rely on a source that empties its list.
 */
export function createPreviewVaultSource(): PreviewVaultSource {
  const start = previewStart();
  let vaults: Vault[] = start === "empty" ? [] : seed();
  let status: VaultSourceStatus = start === "locked" || start === "unavailable" ? start : "ready";
  let failing = false;
  /** The words of a refused save, when a spec gave them. */
  let failingWith: string | undefined;
  let revealsFail = false;
  let unlockHeld: (() => void)[] | undefined;
  let unlocks = 0;
  /** Set while Unlock is refused: the refusal's words for the person, or null for a plain error. */
  let unlockRefusal: string | null | undefined;
  /** The field ids read through `reveal`, for `takeReveals`. */
  let reveals: string[] = [];
  /** The vaults as the section sees them: every secret value empty, as the real source lists them. */
  const listed = (): Vault[] => vaults.map((vault) => ({ ...vault, items: vault.items.map((item) => ({ ...item, fields: item.fields.map((field) => (isSecretType(field.type) ? { ...field, value: "" } : field)) })) }));
  let shown = listed();
  /** The saves held by `holdSaves`, each waiting for its release; undefined while saves run straight through. */
  let held: (() => void)[] | undefined;
  const listeners = new Set<() => void>();
  const tell = (): void => { shown = listed(); for (const listener of [...listeners]) listener(); };
  const source: PreviewVaultSource = {
    double: {
      setStatus(next) { status = next; tell(); },
      failSaves(on, message) { failing = on; failingWith = message; },
      holdSaves(on) {
        if (on) { held ??= []; return; }
        const waiting = held ?? [];
        held = undefined;
        for (const release of waiting) release();
      },
      takeReveals() { const taken = reveals; reveals = []; return taken; },
      failReveals(on) { revealsFail = on; },
      holdUnlock(on) {
        if (on) { unlockHeld ??= []; return; }
        const waiting = unlockHeld ?? [];
        unlockHeld = undefined;
        for (const release of waiting) release();
      },
      unlockCalls: () => unlocks,
      failUnlocks(on, message) { unlockRefusal = on ? message ?? null : undefined; },
      writeElsewhere(vaultId, itemId, fieldId, change) {
        vaults = vaults.map((vault) => vault.id !== vaultId ? vault : {
          ...vault,
          items: vault.items.map((item) => item.id !== itemId ? item : { ...item, fields: item.fields.map((field) => field.id !== fieldId ? field : { ...field, ...change }) }),
        });
        tell();
      },
    },
    status: () => status,
    vaults: () => shown,
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    retry() { /* the preview never fails */ },
    async save(vaultId, itemId, fields, name) {
      if (held) { const queue = held; await new Promise<void>((release) => { queue.push(release); }); }
      if (failing) throw failingWith ? new SecretsMessage(failingWith) : new Error("The preview refused this save.");
      vaults = vaults.map((vault) => vault.id !== vaultId ? vault : {
        ...vault,
        items: vault.items.map((item) => item.id !== itemId ? item : { ...item, ...(name ? { name } : {}), changed: "Today", fields: fields.map((field) => ({ ...field })) }),
      });
      tell();
    },
    async unlock() {
      unlocks += 1;
      if (unlockHeld) { const queue = unlockHeld; await new Promise<void>((release) => { queue.push(release); }); }
      if (unlockRefusal !== undefined) throw unlockRefusal === null ? new Error("The preview refused this unlock.") : new SecretsMessage(unlockRefusal);
      status = "ready"; tell();
    },
    reveal(vaultId, itemId, fieldId) {
      reveals.push(fieldId);
      const value = vaults.find((vault) => vault.id === vaultId)?.items.find((item) => item.id === itemId)?.fields.find((field) => field.id === fieldId)?.value;
      if (revealsFail || value === undefined) throw new Error("The preview could not read this value.");
      return value;
    },
    async createVault(name) {
      const id = newId("vault");
      vaults = [...vaults, { id, name, items: [] }];
      tell();
      return id;
    },
    async createItem(vaultId, item) {
      const id = newId("item");
      vaults = vaults.map((vault) => vault.id !== vaultId ? vault : { ...vault, items: [...vault.items, { ...item, id, changed: "Today" }] });
      tell();
      return id;
    },
  };
  if (!previewCreatesOff()) return source;
  const off: PreviewVaultSource = { ...source, createOff: CREATE_OFF };
  delete off.createVault;
  return off;
}
