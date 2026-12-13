// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The real Secrets source (#830, D495): the account's vaults, opened inside the vault module and stored as sealed files on
 * the hosts that store vaults.
 *
 * How it stands, in order: `loading` while it asks the list (`secrets-vault-list.ts`) whether a storing host answers;
 * `unavailable` (the section hides) or `locked`; after the passkey tap (`unlock`), `loading` while it lists the vaults and
 * opens each one's file; then `ready`, or `error` when the list could not be read (Try again reads it again).
 *
 * What the page holds: vault and item names, plain field values, and sealed files in flight. A vault's name is read from
 * inside its file (`vaultName`), so neither the server nor the host ever holds it. Every key stays in the module
 * (`secrets-module.ts`); a hidden field or a one-time-code setup key is left out of {@link VaultSource.vaults} (its value
 * is empty there) and read one field at a time through `reveal`. `lock` (sign-out, the shell closing) makes the module
 * forget the account key and every vault key, and frees its memory.
 *
 * Every change is one conditional write: change the open vault, seal its next file, prove the write with the vault's write
 * key (D495 Q6), send it with the generation it replaces, and only then take the file as the vault's state. A write the host
 * refuses, as stale or for any other reason, puts the vault back as stored (read again and reopened), so the page never
 * shows a change that is not kept; the section leaves the person's edit open to try again. Changes run one at a time.
 *
 * A vault whose stored write key is not the one its key makes was made or replaced by someone without the key (a relay
 * racing the first write, D491): it stays closed, is listed with that problem, and is never written to. A vault whose file
 * does not open (another key binding, an older generation than seen, a damaged file), has no wrap, or cannot be fetched is
 * listed closed the same way.
 *
 * Rollback across reloads (P1-3): this device pins each vault's key binding and the highest generation it has seen
 * (`secrets-pins.ts`, IndexedDB). A vault is opened only with a binding to check (the pinned one, or on this device's first
 * sight the one its wrap names, which the module authenticates), and never at a generation below the pin; a host that lists
 * or serves an older copy keeps the vault closed. Under the stopgap list a host can still leave a vault out unseen
 * (`secrets-vault-list.ts`).
 */
import type { FieldType } from "../../../../../packages/ui/src/item-field-types";
import { ago } from "../../canvas/updates/words";
import { FOREIGN_WRITE_KEY, type UploadPlan, type VaultModule, type VaultSession } from "./secrets-module";
import { CREATE_OFF, SecretsMessage, type Vault, type VaultField, type VaultItem, type VaultSource, type VaultSourceStatus } from "./secrets-source";
import { RolledBack, StaleGeneration, uploadChunkSizes, type SecretsTransport, type StoredVault } from "./secrets-transport";
import type { VaultPins } from "./secrets-pins";
import type { ListedVault, VaultListSource } from "./secrets-vault-list";

/** What the source needs: the account, the module, the list, the hosts' files, and the tap that opens the account key. */
export interface VaultSourceOptions {
  /** The signed-in account's id: the module binds the account key's wrap to it. */
  readonly accountId: string;
  /** Loads the vault module; called on the first unlock only. */
  loadModule(): Promise<VaultModule>;
  /** Which vaults the account has (the stopgap over `owner_list`, pending Q-C). */
  readonly list: VaultListSource;
  /** Reaches the stored files on their hosts. */
  readonly transport: SecretsTransport;
  /** What this device remembers of each vault: its key binding and the highest generation seen (IndexedDB in the page). */
  readonly pins: VaultPins;
  /** Opens the account key inside `session` (the passkey tap, `secrets-unlock.ts`); rejects when the person cancels. */
  unlockKey(session: VaultSession): Promise<void>;
  /** The wall clock in milliseconds, for the words of when an item changed; `Date.now` unless a test passes its own. */
  now?(): number;
  /**
   * Where the page says it is being left (`window` in the page): its `pagehide` locks Secrets, so a page put into the
   * back-forward cache, or unloaded, keeps no unlocked session to come back to. Listened to until dispose.
   */
  readonly page?: Pick<EventTarget, "addEventListener" | "removeEventListener">;
}

/** The source plus what its owner needs: lock now, and let go of everything when the signed-in shell closes. */
export interface LiveVaultSource extends VaultSource {
  /** Forgets the account key and every vault key; the section shows Unlock again. */
  lock(): void;
  /** Locks and drops every listener. The source does nothing afterwards. */
  dispose(): void;
}

/** The device id the module's session is made with. Only QR unlock reads it, and this source does not offer QR unlock. */
const DEVICE_ID = "browser";

/** Why a listed vault stays closed, in the person's words (COPY: outcome, not mechanism). */
const PROBLEMS = {
  changedElsewhere: "Changed outside your devices, so it stays closed.",
  unreadable: "Couldn’t open this vault. It stays closed.",
  unreachable: "Couldn’t reach the device that keeps this vault.",
  rolledBack: "An older copy came back, so this vault stays closed.",
  onSeveralHosts: "This vault is listed by more than one device.",
} as const;

/** The refusal of any work that a lock overtook. */
const LOCKED = "Secrets are locked on this device.";

/** What a closed vault is called in the list: its real name is sealed inside the file that did not open. */
const CLOSED_NAME = "Closed vault";

export { NO_STORAGE } from "./secrets-vault-list";

export { CREATE_OFF } from "./secrets-source";

/**
 * `source` without a way to make vaults, saying {@link CREATE_OFF} instead (#830 S2). The tab's create path sends the write
 * key on chunk 0 with no signed statement before it, which every host refuses; the page knows that before it asks, so the
 * person is told plainly and never types a name only to see a refusal. Reading, saving and locking are untouched. The
 * production source (`secrets-live.on-demand.ts`) is always made this way until the tab signs creates; tests of the old
 * create path call {@link createVaultSource} directly against a double that still takes it.
 */
export function withoutCreates(source: LiveVaultSource): LiveVaultSource {
  const off: LiveVaultSource = { ...source, createOff: CREATE_OFF };
  delete off.createVault;
  return off;
}

/** One field as the module lists it: a secret's value is null. */
interface ShownField { id: string; key: string; type: FieldType; value: string | null; secret: boolean }
/** One item as the module lists it; `changed` is Unix seconds when the file says. */
interface ShownItem { id: string; name: string; kind: "login" | "note"; changed: number | null; fields: ShownField[] }

/** A fresh write id: 24 random hex digits after a prefix, inside the envelope's `[A-Za-z0-9_-]{1,64}`. */
function requestId(): string {
  return `web-${[...crypto.getRandomValues(new Uint8Array(12))].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** The fields as the module takes them: id, name, type and value only. */
const fieldsJson = (fields: readonly VaultField[]): string => JSON.stringify(fields.map(({ id, key, type, value }) => ({ id, key, type, value })));

/** The key binding a wrap names (it is authenticated when the module opens the wrap), or "" when it names none. */
export function bindingOf(wrapJson: string): string {
  try {
    const binding = (JSON.parse(wrapJson) as { account_key_binding?: unknown }).account_key_binding;
    return typeof binding === "string" && /^[0-9a-f]{64}$/.test(binding) ? binding : "";
  } catch { return ""; }
}

/** Makes the module forget a session's keys and frees it. */
function discard(session: VaultSession): void {
  try { session.lock(); } finally { session.free(); }
}

/**
 * What a write the host kept proves, recorded on this device (#830): `generation` as the floor the source has seen for
 * `vaultId`, and the account's pin raised to it with `binding`. The source calls it right after a verified receipt, before
 * it checks for a lock; see `keep` in {@link createVaultSource}. True when both were recorded; false without a binding to
 * pin, or when the pin store refused, so the source closes the vault rather than keep it unchecked.
 */
export async function keepWrite(
  record: { seen: Map<string, number>; pins: Pick<VaultPins, "raise">; accountId: string },
  vaultId: string, generation: number, binding: string | undefined,
): Promise<boolean> {
  // Only ever up: a receipt that arrives late, from a session older than one that has since seen more, must not lower the
  // floor reads are checked against.
  record.seen.set(vaultId, Math.max(record.seen.get(vaultId) ?? 0, generation));
  // No binding to pin (a listing that named no wrap): nothing could check the next copy, so it is not kept. Fail closed.
  if (!binding) return false;
  try { await record.pins.raise(record.accountId, vaultId, { binding, generation }); return true; } catch { return false; }
}

/** A source over the vault module, `list` and `transport`. It starts at once: `loading`, then `locked` or `unavailable`. */
export function createVaultSource(options: VaultSourceOptions): LiveVaultSource {
  const { transport, list, pins, accountId } = options;
  const now = options.now ?? Date.now;
  const listeners = new Set<() => void>();
  let status: VaultSourceStatus = "loading";
  let disposed = false;
  /** Bumped by every lock, so an answer that arrives after it is dropped. */
  let epoch = 0;
  let session: VaultSession | undefined;
  /** The account's vaults as last listed. */
  let refs: ListedVault[] = [];
  /** The vaults open in the module, and the ones kept closed with why. */
  const opened = new Set<string>();
  const closed = new Map<string, string>();
  /** The newest generation this page has seen of each vault, kept across locks; the device's pins keep it across reloads. */
  const seen = new Map<string, number>();
  /** What {@link VaultSource.vaults} returns, rebuilt after every change. */
  let shown: Vault[] = [];
  /** The tail of the change queue: changes run one at a time. */
  let queue: Promise<unknown> = Promise.resolve();
  /** The unlock in flight, which every press of Unlock joins until it settles: one passkey tap, one session. */
  let unlocking: Promise<void> | undefined;

  const notify = (): void => { for (const listener of [...listeners]) listener(); };
  const setStatus = (next: VaultSourceStatus): void => { status = next; notify(); };
  /** Runs `task` after every change before it, whatever their outcome. */
  const serial = <T>(task: () => Promise<T>): Promise<T> => {
    const run = queue.then(task, task);
    queue = run.catch(() => undefined);
    return run;
  };
  /**
   * True while the work started at `at` still belongs to this page: no lock and no dispose since. Every await in this file is
   * followed by this check (or {@link unlocked}, which makes it), because a lock frees the session that work was using, and
   * an answer arriving after it must neither touch that session nor change what the next session sees (#830, P2-1).
   */
  const live = (at: number): boolean => at === epoch && !disposed;
  /** The unlocked session, or a refusal when Secrets were locked meanwhile. */
  const unlocked = (at = epoch): VaultSession => {
    if (!session || !live(at)) throw new SecretsMessage(LOCKED);
    return session;
  };

  /** One item as the section draws it: secret values left empty, the change time in words. */
  const toItem = (item: ShownItem): VaultItem => ({
    id: item.id, name: item.name, kind: item.kind,
    changed: item.changed === null ? "Not recorded" : ago(item.changed * 1000, now()),
    fields: item.fields.map((field) => ({ id: field.id, key: field.key, type: field.type, value: field.secret ? "" : field.value ?? "" })),
  });
  /** Rebuilds the lists from the module; a vault's name is the one sealed inside it. */
  const draw = (): void => {
    shown = refs.map((ref): Vault => {
      const problem = closed.get(ref.vault_id);
      if (problem || !session || !opened.has(ref.vault_id)) return { id: ref.vault_id, name: CLOSED_NAME, problem: problem ?? PROBLEMS.unreadable, items: [] };
      return { id: ref.vault_id, name: session.vaultName(ref.vault_id), items: (JSON.parse(session.vaultItems(ref.vault_id)) as ShownItem[]).map(toItem) };
    });
  };

  /** Keeps a vault closed with `problem`, forgetting its key if it was open. */
  const close = (vaultId: string, problem: string): void => {
    session?.closeVault(vaultId);
    opened.delete(vaultId);
    closed.set(vaultId, problem);
  };
  /** What opening one vault needs from the device and the host: its pin, then its file; or why it stays closed. */
  type Fetched = { pin: { binding: string; generation: number }; stored: StoredVault } | { problem: string };
  /**
   * Reads the device's pin of `ref` and, when the listing is not older than the pin, its stored file. A pin store that cannot
   * answer keeps the vault closed: it is never opened without the rollback check.
   */
  const fetchOne = async (ref: ListedVault): Promise<Fetched> => {
    // Listed by two hosts: no copy is fetched or opened, so neither can close the vault or take its writes (#830).
    if (ref.onSeveralHosts) return { problem: PROBLEMS.onSeveralHosts };
    if (!ref.wrap) return { problem: PROBLEMS.unreadable };
    let pin;
    try { pin = await pins.get(accountId, ref.vault_id); } catch { return { problem: PROBLEMS.unreadable }; }
    const binding = pin?.binding ?? bindingOf(ref.wrap);
    // No binding to check is no open at all: the module would take any key's file.
    if (!binding) return { problem: PROBLEMS.unreadable };
    const floor = Math.max(pin?.generation ?? 0, seen.get(ref.vault_id) ?? 0);
    if (ref.generation < floor) return { problem: PROBLEMS.rolledBack };
    try {
      return { pin: { binding, generation: floor }, stored: await transport.get(ref.host_id, ref.vault_id, floor) };
    } catch (error) { return { problem: error instanceof RolledBack ? PROBLEMS.rolledBack : PROBLEMS.unreachable }; }
  };
  /**
   * Opens (or reopens) one vault from its stored file and wrap, with the binding and the generation floor `fetched` read.
   * The module checks the write key the storing device reports (JU5 P2): any key but the one the vault key makes means the
   * vault was made or replaced without the key, and it stays closed. Resolves with the pin to record, or undefined when the vault stays closed.
   */
  const open = (current: VaultSession, ref: ListedVault, fetched: Fetched): { binding: string; generation: number } | undefined => {
    const id = ref.vault_id;
    if ("problem" in fetched) { close(id, fetched.problem); return undefined; }
    if (fetched.stored.generation < fetched.pin.generation) { close(id, PROBLEMS.rolledBack); return undefined; }
    try {
      // No reported key is sent as "", which the module refuses like any key that is not the vault's own.
      current.openVault(id, ref.wrap!, fetched.stored.envelope, fetched.pin.binding, fetched.pin.generation, ref.write_key ?? "");
    } catch (error) {
      close(id, error instanceof Error && error.message === FOREIGN_WRITE_KEY ? PROBLEMS.changedElsewhere : PROBLEMS.unreadable);
      return undefined;
    }
    opened.add(id);
    closed.delete(id);
    const generation = current.vaultGeneration(id);
    seen.set(id, generation);
    return { binding: fetched.pin.binding, generation };
  };
  /**
   * Records what the device saw of a vault; a pin that cannot be kept closes the vault rather than leave it unchecked next
   * time. An answer after a lock changes nothing: the vault it would close belongs to a session that is gone.
   */
  const pinned = async (vaultId: string, pin: { binding: string; generation: number }, at: number): Promise<void> => {
    try { await pins.raise(accountId, vaultId, pin); } catch { if (live(at)) close(vaultId, PROBLEMS.unreadable); }
  };
  /**
   * Records what a write the host kept proves, before anything checks for a lock (#830): the generation as seen, and the pin
   * raised to it with the binding known here, which needs no session. A lock can land while the receipt is on its way;
   * the write is kept all the same, and a pin left behind it would let a host serve the replaced copy to the next page.
   * Without a binding (a listing that named no wrap) only the generation is noted and the vault closes. True when both
   * were recorded.
   */
  const keep = (vaultId: string, generation: number, binding: string | undefined): Promise<boolean> =>
    keepWrite({ seen, pins, accountId }, vaultId, generation, binding);
  /** Takes `listed` as the account's vaults and opens every one that is not open yet, their files fetched together. */
  const sync = async (listed: readonly ListedVault[], at: number): Promise<void> => {
    unlocked(at);
    refs = [...listed];
    const missing = refs.filter((ref) => !opened.has(ref.vault_id) && !closed.has(ref.vault_id));
    const fetched = await Promise.all(missing.map(fetchOne));
    const current = unlocked(at);
    const records = missing.map((ref, index) => [ref.vault_id, open(current, ref, fetched[index]!)] as const);
    await Promise.all(records.map(([id, pin]) => (pin ? pinned(id, pin, at) : undefined)));
    unlocked(at);
  };
  /** Reads the list and opens its vaults; `ready`, or `error` when the list cannot be read. */
  const load = async (at: number): Promise<void> => {
    setStatus("loading");
    try {
      const listed = await list.list();
      // A list that arrives after a lock is dropped before any vault file is asked for.
      if (!live(at)) return;
      await sync(listed, at);
      if (!live(at)) return;
      draw();
      setStatus("ready");
    } catch {
      if (live(at)) setStatus("error");
    }
  };
  /**
   * Asks whether a host that stores vaults answers. Its answer is not tied to the lock epoch: a lock while it is asked (no
   * session exists yet, so there is nothing to forget) must not leave the source in `loading` for good. Only a dispose, or a
   * session made meanwhile, drops it.
   */
  const start = async (): Promise<void> => {
    setStatus("loading");
    try {
      const available = await list.available();
      if (!disposed && !session) setStatus(available ? "locked" : "unavailable");
    } catch {
      if (!disposed && !session) setStatus("error");
    }
  };
  /** Puts a vault back as stored after a refused write: read again and reopen, or close it when that fails too. */
  const restore = async (current: VaultSession, ref: ListedVault, at: number): Promise<void> => {
    let fresh: ListedVault;
    try {
      const head = await transport.head(ref.host_id, ref.vault_id);
      fresh = { ...ref, generation: head.generation, write_key: head.write_public_key, wrap: head.wrap ?? ref.wrap };
    } catch { if (live(at)) close(ref.vault_id, PROBLEMS.unreachable); return; }
    if (!live(at)) return;
    const fetched = await fetchOne(fresh);
    // `current` was freed by a lock meanwhile: it is never asked to open anything again.
    if (!live(at)) return;
    const pin = open(current, fresh, fetched);
    if (pin) await pinned(ref.vault_id, pin, at);
  };

  /**
   * One change to an open vault as a conditional write: `change` edits the vault in the module; the next file is sealed,
   * proved and sent with the generation it replaces, and taken as the vault's state only once the host kept it.
   */
  const commit = <T>(vaultId: string, change: (current: VaultSession) => T): Promise<T> => serial(async () => {
    const at = epoch;
    const current = unlocked(at);
    const ref = refs.find((entry) => entry.vault_id === vaultId);
    if (!ref || !opened.has(vaultId)) throw new SecretsMessage(closed.get(vaultId) ?? PROBLEMS.unreadable);
    const expected = current.vaultGeneration(vaultId);
    const result = change(current);
    let envelope: string;
    try {
      envelope = current.sealVault(vaultId, requestId());
      const plan = JSON.parse(current.vaultSignUpload(vaultId, envelope, "", ...uploadChunkSizes(false))) as UploadPlan;
      await transport.put(ref.host_id, vaultId, expected, envelope, plan);
    } catch (error) {
      // The change is in the module but not stored: read the stored file back, so the page shows what is kept.
      if (live(at)) {
        await restore(current, ref, at);
        if (live(at)) { draw(); notify(); }
      }
      if (error instanceof StaleGeneration) throw new SecretsMessage("This vault changed on another device. Nothing was saved here.");
      if (error instanceof RolledBack) throw new SecretsMessage("An older copy of this vault came back. Nothing was saved here.");
      throw error;
    }
    // Kept by the host: its pin first, whatever the page does meanwhile; only then is a lock noticed.
    const recorded = await keep(vaultId, expected + 1, bindingOf(ref.wrap ?? ""));
    unlocked(at).vaultCommitted(vaultId, envelope);
    // A pin that could not be recorded leaves nothing to check the next copy against: the vault closes.
    if (!recorded) close(vaultId, PROBLEMS.unreadable);
    draw(); notify();
    return result;
  });

  /** Forgets the account key and every vault key, and drops what the page listed; only an unlocked source turns `locked`. */
  function lock(): void {
    epoch += 1;
    // A tap still open belongs to the session that just ended: the next press starts a new one.
    unlocking = undefined;
    const wasOpen = session !== undefined;
    if (session) discard(session);
    session = undefined;
    refs = [];
    shown = [];
    opened.clear();
    closed.clear();
    if (!disposed && wasOpen) setStatus("locked");
  }

  void start();
  // Leaving the page locks: Back or Forward must not bring an unlocked session back from the cache (#830).
  const onPageHide = (): void => lock();
  options.page?.addEventListener("pagehide", onPageHide);

  return {
    status: () => status,
    vaults: () => (status === "ready" ? shown : []),
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    retry() {
      if (status !== "error" || disposed) return;
      if (session) void load(epoch); else void start();
    },
    unlock() {
      // A second press while a tap is open waits for the same one: two taps would make two sessions, and the later would
      // replace the earlier with its keys still in the module.
      if (unlocking) return unlocking;
      if (status !== "locked" || disposed) return Promise.resolve();
      const run = (async () => {
        const at = epoch;
        const module = await options.loadModule();
        // Locked while the module loaded: no session is made and the passkey is not asked for.
        if (!live(at)) throw new SecretsMessage("Secrets were locked again.");
        const next = module.newSession(accountId, DEVICE_ID);
        try {
          await options.unlockKey(next);
          if (!live(at)) throw new SecretsMessage("Secrets were locked again.");
        } catch (error) {
          discard(next);
          throw error;
        }
        // Never overwrite a live session without making it forget its keys first.
        if (session && session !== next) discard(session);
        session = next;
        await load(at);
      })();
      const tracked: Promise<void> = run.finally(() => { if (unlocking === tracked) unlocking = undefined; });
      unlocking = tracked;
      return tracked;
    },
    save(vaultId, itemId, fields, name) {
      return commit(vaultId, (current) => {
        const item = (JSON.parse(current.vaultItems(vaultId)) as ShownItem[]).find((entry) => entry.id === itemId);
        if (!item) throw new SecretsMessage("This secret is unavailable.");
        // A new name from Edit (D495) goes into the same write as the fields; without one the item keeps its own.
        current.replaceItem(vaultId, itemId, name ?? item.name, fieldsJson(fields));
      });
    },
    createItem(vaultId, item) {
      return commit(vaultId, (current) => current.addItem(vaultId, item.name, item.kind, fieldsJson(item.fields)));
    },
    createVault(name) {
      return serial(async () => {
        const at = epoch;
        unlocked(at);
        const host = await list.storageHost();
        const current = unlocked(at);
        const created = JSON.parse(current.createVault(name)) as { vault_id: string; wrap: unknown; binding: string };
        const id = created.vault_id;
        // The exact text the create's chain binds and the host stores: the host hashes these bytes (contracts/secrets.md §4a).
        const wrap = JSON.stringify(created.wrap);
        try {
          const envelope = current.sealVault(id, requestId());
          const plan = JSON.parse(current.vaultSignUpload(id, envelope, wrap, ...uploadChunkSizes(true))) as UploadPlan;
          await transport.put(host, id, 0, envelope, plan, wrap);
          // Stored: its pin (binding and generation 1) is recorded before a lock is noticed, so no later copy under
          // another key, and no file at generation 0, can stand in for it on this device.
          const recorded = await keep(id, 1, created.binding);
          unlocked(at).vaultCommitted(id, envelope);
          opened.add(id);
          if (!recorded) close(id, PROBLEMS.unreadable);
          const listed: ListedVault = { vault_id: id, host_id: host, generation: 1, wrap, write_key: plan.write_key_sha256 };
          await list.added(listed);
          // Stored, but locked meanwhile: the next unlock lists it from the host; this page adds nothing to a locked list.
          unlocked(at);
          refs = [...refs.filter((ref) => ref.vault_id !== id), listed];
        } catch (error) {
          if (live(at)) { session?.closeVault(id); opened.delete(id); }
          throw error;
        }
        draw();
        notify();
        return id;
      });
    },
    reveal(vaultId, itemId, fieldId) {
      if (!opened.has(vaultId)) throw new SecretsMessage(closed.get(vaultId) ?? PROBLEMS.unreadable);
      return unlocked().revealField(vaultId, itemId, fieldId);
    },
    lock,
    dispose() {
      if (disposed) return;
      disposed = true;
      options.page?.removeEventListener("pagehide", onPageHide);
      lock();
      listeners.clear();
    },
  };
}
