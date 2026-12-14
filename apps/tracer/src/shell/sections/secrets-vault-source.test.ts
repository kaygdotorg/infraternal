// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The real Secrets source (#830, D495) over the relayed owner actions and the stopgap list, against the hosts double with the
 * contract's exact shapes (`apps/tracer/test/secrets-host-double.ts`): status, unlock, making vaults and items, saving, a
 * stale write, a vault replaced without its key, and lock.
 *
 * The scenarios run against a JS stand-in for the vault module (same calls, same refusals, no cryptography), and again
 * against the real module when `TRACER_SECRETS_WASM_DIR` names an out-dir of
 * `INFRATERNAL_SECRETS_WASM_FEATURES=vault scripts/build-secrets-wasm`; the real run also checks that no stored file holds
 * a value in plain text.
 */
import { describe, expect, test } from "bun:test";
import { createCipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { FOREIGN_WRITE_KEY, type VaultModule, type VaultSession } from "./secrets-module";
import { createHostsDouble as hostsDouble, fakeSignUpload, fakeWriteKey, keyShortForm, type DoubleOptions, type HostsDouble } from "../../../test/secrets-host-double";
import { SecretsMessage } from "./secrets-source";
import { createConnectionTransport } from "./secrets-transport";
import { createMemoryPins, type VaultPins } from "./secrets-pins";
import { createOwnerListSource } from "./secrets-vault-list";
import { CREATE_OFF, NO_STORAGE, createVaultSource, keepWrite, withoutCreates, type LiveVaultSource } from "./secrets-vault-source";

/**
 * The hosts double these tests run on, taking the tab's unsigned create (`DoubleOptions.unsignedCreates`). No host takes that
 * create since #830 S2, and the production source offers none (`withoutCreates`); these tests still make their vaults through
 * the source's create path, so reading, saving, locking and the create path itself stay tested until the tab signs creates
 * (S3, S4). The test at the end shows the default double, like a host, refusing it.
 */
const createHostsDouble = (names: readonly string[], options: DoubleOptions = {}): HostsDouble => hostsDouble(names, { ...options, unsignedCreates: true });

/** The account every source in these tests belongs to. */
const ACCOUNT = "0195c0a0-1111-7000-8000-000000000001";

/** The stored vaults of every host of a double, by vault id. */
const storedFiles = (double: HostsDouble) => new Map([...double.hosts.values()].flatMap((host) => [...host.vaults.entries()]));

/** One stored item in the stand-in. */
interface FakeItem { id: string; name: string; kind: string; changed: number; fields: { id: string; key: string; type: string; value: string }[] }

/**
 * A stand-in for the module's Session: vaults in memory, a file is the items as base64 JSON, the "key" is a random tag held
 * in the wrap. It refuses what the module refuses: calls while locked, an older file, another binding, a commit that is not
 * the next generation.
 */
function fakeModule(): VaultModule & { sessions: { freed: boolean }[]; misuse: string[] } {
  const sessions: { freed: boolean }[] = [];
  /** Every call made on a session after it was freed: in the real module that is memory the session no longer owns. */
  const misuse: string[] = [];
  let made = 0;
  return {
    sessions,
    misuse,
    newSession() {
      const state = { freed: false };
      sessions.push(state);
      let unlocked = false;
      const vaults = new Map<string, { key: string; name: string; generation: number; items: FakeItem[] }>();
      const open = (id: string) => {
        if (!unlocked) throw new Error("locked");
        const vault = vaults.get(id);
        if (!vault) throw new Error("vault not open");
        return vault;
      };
      /** The stand-in's file: the name and items as base64url JSON, with the fields a write proof signs. */
      const file = (id: string, key: string, name: string, generation: number, items: FakeItem[], requestId: string) => {
        const ciphertext = Buffer.from(JSON.stringify({ name, items })).toString("base64url");
        return JSON.stringify({ version: 1, vault_id: id, generation, account_key_binding: binding(key), nonce: "n", ciphertext, ciphertext_sha256: createHash("sha256").update(Buffer.from(ciphertext, "base64url")).digest("hex"), request_id: requestId });
      };
      const binding = (key: string) => createHash("sha256").update(key).digest("hex");
      const session: VaultSession = {
        lockState: () => (unlocked ? "unlocked" : "awaiting-passkey"),
        unlockWithPasskey(prf, wrap) { if (prf.byteLength !== 32 || JSON.parse(wrap).ok !== true) throw new Error("does not open"); unlocked = true; },
        lock() { unlocked = false; vaults.clear(); },
        free() { state.freed = true; },
        createVault(name) {
          if (!unlocked) throw new Error("locked");
          const id = `vault_${(++made).toString(16).padStart(32, "0")}`;
          const key = randomBytes(8).toString("hex");
          vaults.set(id, { key, name, generation: 0, items: [] });
          return JSON.stringify({ vault_id: id, wrap: { key, account_key_binding: binding(key) }, binding: binding(key) });
        },
        openVault(id, wrapJson, envelopeJson, pinned, min, writeKey) {
          if (!unlocked) throw new Error("locked");
          const { key, account_key_binding } = JSON.parse(wrapJson) as { key: string; account_key_binding: string };
          const envelope = JSON.parse(envelopeJson) as { vault_id: string; generation: number; ciphertext: string; account_key_binding: string };
          if (account_key_binding !== binding(key) || (pinned && pinned !== account_key_binding)) throw new Error("another key");
          if (envelope.vault_id !== id || envelope.generation < min || envelope.account_key_binding !== binding(key)) throw new Error("refused");
          // The reported write key, short form or full, must be the one this vault's key makes; the module's exact reason.
          const own = fakeWriteKey(key);
          if (writeKey !== own && writeKey !== keyShortForm(own)) throw new Error(FOREIGN_WRITE_KEY);
          const inside = JSON.parse(Buffer.from(envelope.ciphertext, "base64url").toString()) as { name: string; items: FakeItem[] };
          vaults.set(id, { key, name: inside.name, generation: envelope.generation, items: inside.items });
        },
        vaultItems: (id) => JSON.stringify(open(id).items.map((item) => ({ ...item, fields: item.fields.map((field) => ({ ...field, value: ["hidden", "otp"].includes(field.type) ? null : field.value, secret: ["hidden", "otp"].includes(field.type) })) }))),
        revealField(id, itemId, fieldId) {
          const value = open(id).items.find((item) => item.id === itemId)?.fields.find((field) => field.id === fieldId)?.value;
          if (value === undefined) throw new Error("no such field");
          return value;
        },
        addItem(id, name, kind, fields) {
          const itemId = `item-${open(id).items.length + 1}`;
          open(id).items.push({ id: itemId, name, kind, changed: 1_700_000_000, fields: JSON.parse(fields) });
          return itemId;
        },
        replaceItem(id, itemId, name, fields) {
          const vault = open(id);
          if (!vault.items.some((item) => item.id === itemId)) throw new Error("no such item");
          vault.items = vault.items.map((item) => (item.id === itemId ? { ...item, name, fields: JSON.parse(fields) } : item));
        },
        vaultGeneration: (id) => open(id).generation,
        sealVault: (id, requestId) => { const vault = open(id); return file(id, vault.key, vault.name, vault.generation + 1, vault.items, requestId); },
        vaultSignUpload(id, envelope, wrap, first, rest) {
          const vault = open(id);
          if ((vault.generation === 0) !== (wrap !== "")) throw new Error("a create needs its wrap, and only a create");
          return JSON.stringify(fakeSignUpload(fakeWriteKey(vault.key), id, vault.generation, envelope, wrap || null, first, rest));
        },
        vaultName: (id) => open(id).name,
        vaultCommitted(id, envelopeJson) {
          const vault = open(id);
          const envelope = JSON.parse(envelopeJson) as { generation: number; ciphertext: string };
          if (envelope.generation !== vault.generation + 1) throw new Error("not the next generation");
          vault.generation = envelope.generation;
          vault.items = (JSON.parse(Buffer.from(envelope.ciphertext, "base64url").toString()) as { items: FakeItem[] }).items;
        },
        closeVault(id) { vaults.delete(id); },
      };
      // A freed session refuses every call and records it, so a test can tell the source used a session it had let go.
      for (const name of Object.keys(session) as (keyof VaultSession)[]) {
        const call = session[name] as (...args: unknown[]) => unknown;
        (session as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
          if (state.freed) { misuse.push(name); throw new Error("freed"); }
          return call(...args);
        };
      }
      return session;
    },
  };
}

/** The real module from a build out-dir, with a passkey wrap made as contracts/keywrap.md says. */
async function realModule(dir: string): Promise<{ module: VaultModule; prf: Uint8Array; wrap: string }> {
  const { readFileSync } = await import("node:fs");
  const loader = await import(pathToFileURL(join(dir, "infraternal_secrets_wasm.js")).href) as { default(options: { module_or_path: Uint8Array }): Promise<unknown>; Session: new (account: string, device: string) => VaultSession };
  await loader.default({ module_or_path: readFileSync(join(dir, "infraternal_secrets_wasm_bg.wasm")) });
  const prf = randomBytes(32);
  const info = `infraternal/keywrap/v1|${ACCOUNT}|passkey`;
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", Buffer.from(hkdfSync("sha256", prf, salt, info, 32)), nonce);
  cipher.setAAD(Buffer.from(info));
  const ciphertext = Buffer.concat([cipher.update(randomBytes(32)), cipher.final(), cipher.getAuthTag()]);
  const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
  return { module: { newSession: (account, device) => new loader.Session(account, device) }, prf, wrap: JSON.stringify({ salt: b64(salt), nonce: b64(nonce), ciphertext: b64(ciphertext) }) };
}

/** Waits until the source reaches `status`, re-checking on each change (no clock involved). */
function settled(source: LiveVaultSource, status: string): Promise<void> {
  return new Promise((resolve) => {
    if (source.status() === status) { resolve(); return; }
    const off = source.onChange(() => { if (source.status() === status) { off(); resolve(); } });
  });
}

/** Runs every scenario against one module: the stand-in, or the real one. */
function scenarios(name: string, setup: () => Promise<{ module: VaultModule; prf: Uint8Array; wrap: string }>, plaintextCheck: boolean, proofs: "fake" | "composite") {
  describe(name, () => {
    /** A source of the account over the hosts `double`, its tap always succeeding unless `cancel`. */
    async function source(double: HostsDouble, cancel = false) {
      const { module, prf, wrap } = await setup();
      const transport = createConnectionTransport(double.call);
      const made = createVaultSource({
        accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => [...double.hosts.keys()]), pins: createMemoryPins(),
        loadModule: async () => module, now: () => 1_700_000_000_000 + 2 * 3_600_000,
        unlockKey: async (session) => { if (cancel) throw new Error("cancelled"); session.unlockWithPasskey(Uint8Array.from(prf), wrap); },
      });
      await settled(made, "locked");
      return made;
    }

    test("an account that cannot keep vaults here sees no section", async () => {
      const double = createHostsDouble(["host-1"], { notStoring: ["host-1"] });
      const transport = createConnectionTransport(double.call);
      const made = createVaultSource({ accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), loadModule: () => setup().then(({ module }) => module), unlockKey: async () => {} });
      await settled(made, "unavailable");
      expect(made.vaults()).toEqual([]);
    });

    test("unlock, make a vault and a login; the list keeps the password out and reveal reads it", async () => {
      const double = createHostsDouble(["host-1"], { proofs });
      const vaults = await source(double);
      expect(vaults.vaults()).toEqual([]);
      await vaults.unlock!();
      expect(vaults.status()).toBe("ready");
      const id = await vaults.createVault!("Personal");
      const itemId = await vaults.createItem!(id, { name: "example.com", kind: "login", fields: [
        { id: "user", key: "Username", type: "text", value: "kayg" },
        { id: "password", key: "Password", type: "hidden", value: "example-secret-9f2c" },
      ] });
      const [vault] = vaults.vaults();
      expect(vault!.name).toBe("Personal");
      expect(vault!.items[0]!.fields.map((field) => field.value)).toEqual(["kayg", ""]);
      expect(vaults.reveal!(id, itemId, "password")).toBe("example-secret-9f2c");
      const stored = storedFiles(double).get(id)!;
      expect(JSON.parse(stored.envelope).generation).toBe(2);
      expect(stored.writePublicKey.length).toBeGreaterThan(0);
      // The name and every value stay inside the sealed file: the host keeps none of them in the clear.
      if (plaintextCheck) for (const text of [stored.envelope, stored.wrap]) expect(["example-secret-9f2c", "kayg", "Personal"].some((value) => text.includes(value))).toBe(false);
      expect([...double.hosts.get("host-1")!.vaults.keys()]).toEqual([id]);
    });

    test("a save is one conditional write; a second device reads it", async () => {
      const double = createHostsDouble(["host-1"], { proofs });
      const laptop = await source(double);
      await laptop.unlock!();
      const id = await laptop.createVault!("Personal");
      const itemId = await laptop.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "password", key: "Password", type: "hidden", value: "one" }] });
      await laptop.save!(id, itemId, [{ id: "password", key: "Password", type: "hidden", value: "two" }, { id: "pin", key: "PIN", type: "text", value: "42" }]);
      const phone = await source(double);
      await phone.unlock!();
      expect(phone.reveal!(id, itemId, "password")).toBe("two");
      expect(phone.vaults()[0]!.items[0]!.name).toBe("Mail");
    });

    test("a stale write is refused, nothing of it shows, and the vault shows what the other device stored", async () => {
      const double = createHostsDouble(["host-1"], { proofs });
      const laptop = await source(double);
      await laptop.unlock!();
      const id = await laptop.createVault!("Personal");
      const itemId = await laptop.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "note", key: "Note", type: "text", value: "first" }] });
      const phone = await source(double);
      await phone.unlock!();
      await phone.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "from the phone" }]);
      await expect(laptop.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "from the laptop" }])).rejects.toBeInstanceOf(SecretsMessage);
      expect(laptop.vaults()[0]!.items[0]!.fields[0]!.value).toBe("from the phone");
      await laptop.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "from the laptop" }]);
      expect(phone.status()).toBe("ready");
    });

    test("a vault replaced without its key stays closed and is never written to", async () => {
      const double = createHostsDouble(["host-1"], { proofs });
      const laptop = await source(double);
      await laptop.unlock!();
      const id = await laptop.createVault!("Personal");
      const file = storedFiles(double).get(id)!;
      double.hosts.get("host-1")!.vaults.set(id, { ...file, writePublicKey: fakeWriteKey("someone else") });
      const phone = await source(double);
      await phone.unlock!();
      const [vault] = phone.vaults();
      expect(vault!.problem).toContain("Changed outside your devices");
      expect(vault!.items).toEqual([]);
      await expect(phone.createItem!(id, { name: "x", kind: "login", fields: [] })).rejects.toBeInstanceOf(SecretsMessage);
      expect(storedFiles(double).get(id)!.envelope).toBe(file.envelope);
    });

    test("a refused write reopens under the full key a head reports, and a foreign one keeps the vault closed (JU5 P2)", async () => {
      const double = createHostsDouble(["host-1"], { proofs });
      const laptop = await source(double);
      await laptop.unlock!();
      const id = await laptop.createVault!("Personal");
      const itemId = await laptop.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "note", key: "Note", type: "text", value: "first" }] });
      const phone = await source(double);
      await phone.unlock!();
      await phone.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "from the phone" }]);
      // The head after the refused write names another party's key in full: the module refuses to reopen under it.
      const file = storedFiles(double).get(id)!;
      double.hosts.get("host-1")!.vaults.set(id, { ...file, writePublicKey: fakeWriteKey("someone else") });
      await expect(laptop.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "from the laptop" }])).rejects.toBeInstanceOf(SecretsMessage);
      const [vault] = laptop.vaults();
      expect(vault!.problem).toContain("Changed outside your devices");
      expect(vault!.items).toEqual([]);
      expect(storedFiles(double).get(id)!.envelope).toBe(file.envelope);
    });

    test("no device keeps Secrets: a new vault is refused in the person's words", async () => {
      const double = createHostsDouble(["host-1", "host-2"], { notStoring: ["host-2"], proofs });
      const vaults = await source(double);
      await vaults.unlock!();
      // The only storing host's role goes off after the unlock: there is nowhere to put a new vault.
      double.hosts.get("host-1")!.storing = false;
      await expect(vaults.createVault!("Personal")).rejects.toThrow(NO_STORAGE);
      expect(vaults.vaults()).toEqual([]);
    });

    test("a cancelled tap stays locked; lock forgets every key and frees the session", async () => {
      const cancelled = await source(createHostsDouble(["host-1"], { proofs }), true);
      await expect(cancelled.unlock!()).rejects.toThrow("cancelled");
      expect(cancelled.status()).toBe("locked");
      const double = createHostsDouble(["host-1"], { proofs });
      const vaults = await source(double);
      await vaults.unlock!();
      const id = await vaults.createVault!("Personal");
      vaults.lock();
      expect(vaults.status()).toBe("locked");
      expect(vaults.vaults()).toEqual([]);
      expect(() => vaults.reveal!(id, "item-1", "password")).toThrow();
      await vaults.unlock!();
      expect(vaults.vaults().map((vault) => vault.name)).toEqual(["Personal"]);
      vaults.dispose();
    });
  });
}

/** The stand-in's passkey: any 32 bytes, and a wrap that says it opens. */
scenarios("stand-in module", async () => {
  const module = fakeModule();
  return { module, prf: new Uint8Array(32).fill(1), wrap: JSON.stringify({ ok: true }) };
}, false, "fake");

/** The real module, only where a build of it is at hand. */
const wasmDir = process.env.TRACER_SECRETS_WASM_DIR;
if (wasmDir) {
  /** One real module per run: wasm-bindgen's loader initialises once. */
  let shared: Promise<{ module: VaultModule; prf: Uint8Array; wrap: string }> | undefined;
  scenarios("real module", () => (shared ??= realModule(wasmDir)), true, "composite");
} else {
  test.skip("real module (set TRACER_SECRETS_WASM_DIR to a vault build)", () => {});
}

test("lock frees the module's session", async () => {
  const module = fakeModule();
  const transport = createConnectionTransport(createHostsDouble(["host-1"]).call);
  const made = createVaultSource({ accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), loadModule: async () => module, unlockKey: async (session) => session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })) });
  await settled(made, "locked");
  await made.unlock!();
  made.dispose();
  expect(module.sessions.every((session) => session.freed)).toBe(true);
});

/** A stand-in source over `double` with `pins`, as a fresh page of the same device would make it. */
async function standIn(double: HostsDouble, pins: VaultPins, module = fakeModule()): Promise<LiveVaultSource> {
  const transport = createConnectionTransport(double.call);
  const made = createVaultSource({
    accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => [...double.hosts.keys()]), pins,
    loadModule: async () => module, unlockKey: async (session) => session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })),
  });
  await settled(made, "locked");
  return made;
}

test("after a reload, a device that serves an older copy of a vault is refused (#830, P1-3)", async () => {
  const double = createHostsDouble(["host-1"]);
  const pins = createMemoryPins();
  const first = await standIn(double, pins);
  await first.unlock!();
  const id = await first.createVault!("Personal");
  const itemId = await first.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "password", key: "Password", type: "hidden", value: "old" }] });
  const older = storedFiles(double).get(id)!;
  await first.save!(id, itemId, [{ id: "password", key: "Password", type: "hidden", value: "new" }]);
  first.dispose();
  // The host puts the older file back; a new page of the same device must not open it.
  double.hosts.get("host-1")!.vaults.set(id, older);
  const reloaded = await standIn(double, pins);
  await reloaded.unlock!();
  const [vault] = reloaded.vaults();
  expect(vault!.problem).toBeTruthy();
  expect(vault!.items).toEqual([]);
  expect(() => reloaded.reveal!(id, itemId, "password")).toThrow();
});

test("a vault is never opened without a key binding to check (#830, P1-3)", async () => {
  const double = createHostsDouble(["host-1"]);
  const pins = createMemoryPins();
  const first = await standIn(double, pins);
  await first.unlock!();
  const id = await first.createVault!("Personal");
  first.dispose();
  const module = fakeModule();
  const bindings: string[] = [];
  const newSession = module.newSession.bind(module);
  module.newSession = (account, device) => {
    const session = newSession(account, device);
    const openVault = session.openVault.bind(session);
    session.openVault = (vaultId, wrap, envelope, binding, min, writeKey) => { bindings.push(binding); openVault(vaultId, wrap, envelope, binding, min, writeKey); };
    return session;
  };
  // A fresh device (no pins yet) and the same device after a reload both pass a binding.
  for (const store of [createMemoryPins(), pins]) {
    const page = await standIn(double, store, module);
    await page.unlock!();
    expect(page.vaults().map((vault) => vault.id)).toEqual([id]);
    page.dispose();
  }
  expect(bindings.length).toBe(2);
  expect(bindings.every((binding) => /^[0-9a-f]{64}$/.test(binding))).toBe(true);
  // A wrap that names no binding is refused before the module is asked.
  const file = storedFiles(double).get(id)!;
  double.hosts.get("host-1")!.vaults.set(id, { ...file, wrap: JSON.stringify({ ...JSON.parse(file.wrap), account_key_binding: "" }) });
  const fresh = await standIn(double, createMemoryPins(), module);
  await fresh.unlock!();
  expect(fresh.vaults()[0]!.problem).toBeTruthy();
  expect(bindings.length).toBe(2);
});

test("two Unlock presses share one passkey tap and one session; a lock meanwhile leaves no session behind (#830, P1-4)", async () => {
  const double = createHostsDouble(["host-1"]);
  const module = fakeModule();
  let taps = 0;
  const waiting: (() => void)[] = [];
  /** Lets every tap that is waiting finish. */
  const release = (): void => { for (const go of waiting.splice(0)) go(); };
  const transport = createConnectionTransport(double.call);
  const made = createVaultSource({
    accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), loadModule: async () => module,
    unlockKey: async (session) => { taps += 1; await new Promise<void>((resolve) => { waiting.push(resolve); }); session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })); },
  });
  await settled(made, "locked");
  const first = made.unlock!();
  const second = made.unlock!();
  await new Promise((resolve) => setTimeout(resolve, 0));
  release();
  await Promise.all([first, second]);
  expect(made.status()).toBe("ready");
  expect(taps).toBe(1);
  expect(module.sessions.length).toBe(1);
  // A lock while a tap is open: the tap's session is discarded, never kept beside a later one.
  made.lock();
  const third = made.unlock!();
  await new Promise((resolve) => setTimeout(resolve, 0));
  made.lock();
  release();
  await expect(third).rejects.toBeInstanceOf(SecretsMessage);
  expect(module.sessions.every((session) => session.freed)).toBe(true);
  expect(made.status()).toBe("locked");
});

/** A pause a test opens: `wait` resolves once `go` is called. */
function gate() {
  let go!: () => void;
  const wait = new Promise<void>((resolve) => { go = resolve; });
  return { wait, go };
}

/** A source of the stand-in module whose pins, module load and list a race test can hold. */
async function raceSource(double: HostsDouble, parts: { pins?: VaultPins; module?: ReturnType<typeof fakeModule>; loadModule?: () => Promise<VaultModule>; added?: () => Promise<void> } = {}) {
  const module = parts.module ?? fakeModule();
  const transport = createConnectionTransport(double.call);
  const list = createOwnerListSource(transport, () => [...double.hosts.keys()]);
  let taps = 0;
  const made = createVaultSource({
    accountId: ACCOUNT, transport, pins: parts.pins ?? createMemoryPins(),
    list: { ...list, added: parts.added ?? list.added },
    loadModule: parts.loadModule ?? (async () => module),
    unlockKey: async (session) => { taps += 1; session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })); },
  });
  await settled(made, "locked");
  return { made, module, taps: () => taps };
}

/** A double holding one vault named "Personal", made by a page that is then closed. */
async function oneVault(): Promise<{ double: HostsDouble; id: string; itemId: string }> {
  const double = createHostsDouble(["host-1"]);
  const { made } = await raceSource(double);
  await made.unlock!();
  const id = await made.createVault!("Personal");
  const itemId = await made.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "note", key: "Note", type: "text", value: "first" }] });
  made.dispose();
  return { double, id, itemId };
}

describe("a lock (or the shell closing) at any await leaves nothing behind (#830, P2-1)", () => {
  test("during the module load: no session is made and no passkey is asked for", async () => {
    const loaded = gate();
    const module = fakeModule();
    const { made, taps } = await raceSource(createHostsDouble(["host-1"]), { module, loadModule: async () => { await loaded.wait; return module; } });
    const unlocking = made.unlock!();
    made.lock();
    loaded.go();
    await expect(unlocking).rejects.toBeInstanceOf(SecretsMessage);
    expect(taps()).toBe(0);
    expect(module.sessions.length).toBe(0);
    expect(made.status()).toBe("locked");
  });

  test("while the list is read: no vault file is fetched after the lock", async () => {
    const { double } = await oneVault();
    const listed = gate();
    const { made } = await raceSource(double);
    double.before = async (action) => { if (action === "secrets.vault.owner_list") await listed.wait; };
    const unlocking = made.unlock!();
    await new Promise((resolve) => setTimeout(resolve, 0));
    made.lock();
    const before = double.calls.length;
    listed.go();
    await unlocking.catch(() => undefined);
    expect(double.calls.slice(before).filter((call) => call.action !== "secrets.vault.owner_list")).toEqual([]);
    expect(made.status()).toBe("locked");
    expect(made.vaults()).toEqual([]);
  });

  test("while a vault file is fetched: the freed session is never asked to open it", async () => {
    const { double } = await oneVault();
    const fetched = gate();
    const { made, module } = await raceSource(double);
    double.before = async (action) => { if (action === "secrets.vault.owner_get_chunk") await fetched.wait; };
    const unlocking = made.unlock!();
    await new Promise((resolve) => setTimeout(resolve, 5));
    made.lock();
    fetched.go();
    await unlocking.catch(() => undefined);
    expect(module.misuse).toEqual([]);
    expect(made.status()).toBe("locked");
  });

  test("while a pin is recorded: a pin that fails after the lock does not close the vault in the next session", async () => {
    const { double, id, itemId } = await oneVault();
    const held = gate();
    const memory = createMemoryPins();
    let first = true;
    const pins: VaultPins = { get: memory.get, async raise(account, vault, pin) { if (first) { first = false; await held.wait; throw new Error("storage refused"); } return memory.raise(account, vault, pin); } };
    const { made } = await raceSource(double, { pins });
    const unlocking = made.unlock!();
    await new Promise((resolve) => setTimeout(resolve, 5));
    made.lock();
    await made.unlock!();
    held.go();
    await unlocking.catch(() => undefined);
    expect(made.vaults().map((vault) => [vault.id, vault.problem])).toEqual([[id, undefined]]);
    // The vault is still open in the new session, not closed by the old session's late answer.
    expect(made.reveal!(id, itemId, "note")).toBe("first");
  });

  test("while a refused write is read back: the freed session is never used to reopen the vault", async () => {
    const { double, id, itemId } = await oneVault();
    const { made, module } = await raceSource(double);
    await made.unlock!();
    // Another device moves the vault on, so this save is refused and the source reads the vault back.
    const other = await raceSource(double);
    await other.made.unlock!();
    await other.made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "elsewhere" }]);
    const headed = gate();
    // The first head is the write's own check for a stale generation; the second is the read back after the refusal.
    let heads = 0;
    double.before = async (action) => { if (action === "secrets.vault.owner_head" && ++heads === 2) { made.lock(); await headed.wait; } };
    const saving = made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "here" }]);
    await new Promise((resolve) => setTimeout(resolve, 5));
    headed.go();
    await saving.catch(() => undefined);
    expect(module.misuse).toEqual([]);
    expect(made.status()).toBe("locked");
  });

  test("while a save's write is in flight: the save is refused and the freed session is left alone", async () => {
    const { double, id, itemId } = await oneVault();
    const { made, module } = await raceSource(double);
    await made.unlock!();
    double.before = (action) => { if (action === "secrets.vault.owner_put_chunk") made.lock(); };
    await expect(made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "here" }])).rejects.toBeInstanceOf(SecretsMessage);
    expect(module.misuse).toEqual([]);
  });

  test("while a new vault is stored: the vault is not added to a locked page, and its pin failing later closes nothing", async () => {
    const double = createHostsDouble(["host-1"]);
    const added = gate();
    const { made, module } = await raceSource(double, { added: () => added.wait });
    await made.unlock!();
    const creating = made.createVault!("Personal");
    await new Promise((resolve) => setTimeout(resolve, 5));
    made.lock();
    added.go();
    await expect(creating).rejects.toBeInstanceOf(SecretsMessage);
    expect(module.misuse).toEqual([]);
    await made.unlock!();
    expect(made.vaults().map((vault) => [vault.name, vault.problem])).toEqual([["Personal", undefined]]);
  });

  test("after a save's write is kept: the pin is raised before the lock is noticed, and a reload refuses the older copy (#830, round-3 P2-2)", async () => {
    const { double, id, itemId } = await oneVault();
    const pins = createMemoryPins();
    const { made } = await raceSource(double, { pins });
    await made.unlock!();
    const older = storedFiles(double).get(id)!;
    const before = JSON.parse(older.envelope).generation as number;
    // The host keeps the write; the page locks (pagehide) before the receipt reaches the source.
    double.after = (action, _host, reply) => { if (action === "secrets.vault.owner_put_chunk" && reply.committed) made.lock(); };
    await expect(made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "kept" }])).rejects.toBeInstanceOf(SecretsMessage);
    delete double.after;
    expect(JSON.parse(storedFiles(double).get(id)!.envelope).generation).toBe(before + 1);
    expect((await pins.get(ACCOUNT, id))?.generation).toBe(before + 1);
    made.dispose();
    // The host serves the copy from before the kept write: the next page of this device must refuse it.
    double.hosts.get("host-1")!.vaults.set(id, older);
    const { made: reloaded } = await raceSource(double, { pins });
    await reloaded.unlock!();
    expect(reloaded.vaults().find((vault) => vault.id === id)?.problem).toBeTruthy();
  });

  test("after a new vault is stored: its pin is recorded even when the page locks before the receipt arrives (#830, round-3 P2-2)", async () => {
    const double = createHostsDouble(["host-1"]);
    const pins = createMemoryPins();
    const { made } = await raceSource(double, { pins });
    await made.unlock!();
    double.after = (action, _host, reply) => { if (action === "secrets.vault.owner_put_chunk" && reply.committed) made.lock(); };
    await expect(made.createVault!("Personal")).rejects.toBeInstanceOf(SecretsMessage);
    delete double.after;
    const [id] = [...storedFiles(double).keys()];
    expect(id).toBeTruthy();
    expect(await pins.get(ACCOUNT, id!)).toMatchObject({ generation: 1, binding: expect.stringMatching(/^[0-9a-f]{64}$/) });
  });

  test("dispose while unlocking: nothing is drawn or announced afterwards", async () => {
    const { double } = await oneVault();
    const listed = gate();
    const { made, module } = await raceSource(double);
    double.before = async (action) => { if (action === "secrets.vault.owner_list") await listed.wait; };
    let changes = 0;
    made.onChange(() => { changes += 1; });
    const unlocking = made.unlock!();
    await new Promise((resolve) => setTimeout(resolve, 0));
    made.dispose();
    const after = changes;
    listed.go();
    await unlocking.catch(() => undefined);
    expect(changes).toBe(after);
    expect(module.misuse).toEqual([]);
  });
});

test("a save with a new name stores the name: the rename from Edit is kept (#830, D495, P2-3)", async () => {
  const { double, id, itemId } = await oneVault();
  const { made } = await raceSource(double);
  await made.unlock!();
  await made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "first" }], "Work mail");
  expect(made.vaults()[0]!.items[0]!.name).toBe("Work mail");
  // Without a name the item keeps its own.
  await made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "second" }]);
  expect(made.vaults()[0]!.items[0]!.name).toBe("Work mail");
  const other = await raceSource(double);
  await other.made.unlock!();
  expect(other.made.vaults()[0]!.items[0]!.name).toBe("Work mail");
});

test("a lock while the source first asks whether Secrets is stored here does not leave it loading (#830, P3)", async () => {
  const double = createHostsDouble(["host-1"]);
  const asked = gate();
  double.before = async (action) => { if (action === "secrets.role.status") await asked.wait; };
  const transport = createConnectionTransport(double.call);
  const made = createVaultSource({ accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), loadModule: async () => fakeModule(), unlockKey: async () => {} });
  expect(made.status()).toBe("loading");
  // Sign-out races the shell closing, or a second tab locks: the question is still open.
  made.lock();
  asked.go();
  await settled(made, "locked");
  expect(made.status()).toBe("locked");
});

test("a vault listed by two hosts is shown once, closed, and never written, whichever host lists it first (#830, re-review P2-1)", async () => {
  for (const order of [["host-a", "host-b"], ["host-b", "host-a"]]) {
    const double = createHostsDouble(order);
    // The vault is made on host-a; host-b then lists a copy of it (a replay, or a host that should not have it).
    const first = createConnectionTransport(double.call);
    const maker = createVaultSource({ accountId: ACCOUNT, transport: first, list: { ...createOwnerListSource(first, () => ["host-a"]) }, pins: createMemoryPins(), loadModule: async () => fakeModule(), unlockKey: async (session) => session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })) });
    await settled(maker, "locked");
    await maker.unlock!();
    const id = await maker.createVault!("Personal");
    const itemId = await maker.createItem!(id, { name: "Mail", kind: "login", fields: [{ id: "note", key: "Note", type: "text", value: "first" }] });
    maker.dispose();
    double.hosts.get("host-b")!.vaults.set(id, { ...double.hosts.get("host-a")!.vaults.get(id)! });
    const { made } = await raceSource(double);
    await made.unlock!();
    expect(made.vaults().map((vault) => [vault.id, vault.name, vault.problem, vault.items.length])).toEqual([[id, "Closed vault", "This vault is listed by more than one device.", 0]]);
    const puts = () => double.calls.filter((call) => call.action === "secrets.vault.owner_put_chunk").length;
    const before = puts();
    await expect(made.save!(id, itemId, [{ id: "note", key: "Note", type: "text", value: "x" }])).rejects.toBeInstanceOf(SecretsMessage);
    expect(puts()).toBe(before);
    expect(() => made.reveal!(id, itemId, "note")).toThrow();
  }
});

test("leaving the page (pagehide, as into the back-forward cache) locks Secrets; after dispose it is not listened to (#830, re-review P2-2)", async () => {
  const double = createHostsDouble(["host-1"]);
  const page = new EventTarget();
  const module = fakeModule();
  const transport = createConnectionTransport(double.call);
  const made = createVaultSource({
    accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), page,
    loadModule: async () => module, unlockKey: async (session) => session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })),
  });
  await settled(made, "locked");
  await made.unlock!();
  expect(made.status()).toBe("ready");
  page.dispatchEvent(new Event("pagehide"));
  expect(made.status()).toBe("locked");
  expect(module.sessions.every((session) => session.freed)).toBe(true);
  await made.unlock!();
  made.dispose();
  let changes = 0;
  made.onChange(() => { changes += 1; });
  page.dispatchEvent(new Event("pagehide"));
  expect(changes).toBe(0);
});

describe("what a kept write records (#830, round-4)", () => {
  const BINDING = "b".repeat(64);

  test("a late receipt from an older session never lowers the generation seen (P3-1)", async () => {
    const seen = new Map([["vault", 3]]);
    const pins = createMemoryPins();
    expect(await keepWrite({ seen, pins, accountId: ACCOUNT }, "vault", 2, BINDING)).toBe(true);
    expect(seen.get("vault")).toBe(3);
    expect(await keepWrite({ seen, pins, accountId: ACCOUNT }, "vault", 4, BINDING)).toBe(true);
    expect(seen.get("vault")).toBe(4);
  });

  test("a kept write with no binding to pin is not recorded as kept, so the vault closes (P3-2)", async () => {
    const seen = new Map<string, number>();
    const raised: unknown[] = [];
    const pins = { raise: async (...args: unknown[]) => { raised.push(args); } };
    expect(await keepWrite({ seen, pins, accountId: ACCOUNT }, "vault", 2, "")).toBe(false);
    expect(await keepWrite({ seen, pins, accountId: ACCOUNT }, "vault", 2, undefined)).toBe(false);
    expect(raised).toEqual([]);
    // The generation is still noted: the host kept it, whatever this device could pin.
    expect(seen.get("vault")).toBe(2);
  });
});

describe("making vaults is turned off until the tab signs creates (#830 S2)", () => {
  test("the production source offers no New vault and says why; reading and saving stay", async () => {
    const double = createHostsDouble(["host-1"]);
    const transport = createConnectionTransport(double.call);
    const full = createVaultSource({ accountId: ACCOUNT, transport, list: createOwnerListSource(transport, () => ["host-1"]), pins: createMemoryPins(), loadModule: async () => fakeModule(), unlockKey: async (session) => session.unlockWithPasskey(new Uint8Array(32), JSON.stringify({ ok: true })) });
    const made = withoutCreates(full);
    expect(made.createVault).toBeUndefined();
    expect(made.createOff).toBe(CREATE_OFF);
    expect(CREATE_OFF).toBe("Creating vaults is turned off until this build is finished.");
    for (const kept of ["save", "createItem", "reveal", "unlock", "lock", "dispose", "status", "vaults", "onChange", "retry"] as const) expect(typeof made[kept]).toBe("function");
    // The source it wraps keeps its own create, for the tests above; the wrapper only hides it.
    expect(typeof full.createVault).toBe("function");
    made.dispose();
  });
});

describe("the tab's create path is refused by a host since signed creates (#830 S2)", () => {
  test("the default double refuses the create the source sends, as a host does: nothing is stored", async () => {
    const double = hostsDouble(["host-1"]);
    const made = await raceSource(double);
    await made.made.unlock!();
    await expect(made.made.createVault!("Personal")).rejects.toThrow();
    expect(storedFiles(double).size).toBe(0);
    const puts = double.calls.filter((call) => call.action === "secrets.vault.owner_put_chunk");
    expect(puts.map((call) => [call.input.offset, typeof call.input.write_public_key])).toEqual([[0, "string"]]);
    made.made.dispose();
  });
});
