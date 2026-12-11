// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where this browser keeps its roster trust (D449, D491, #580 JPIN).
 *
 * The tab checks a host's mesh key against the passkey-signed roster, starting from an anchor
 * (deployment, genesis digest, highest generation seen). This module keeps that anchor, the
 * verified roster copy and the account's sealing key in IndexedDB, and moves the anchor between
 * browsers without letting the server forge it:
 *
 * - **Sealed copy (owner, 2026-12-09, JPIN A).** At each passkey sign-in, while the account key
 *   is unwrapped, sign-in derives a sealing key from it (HKDF, its own context) and calls
 *   {@link rememberRosterKey}. The key is a non-extractable AES-GCM key. The anchor is sealed
 *   under it, bound to the account, and stored on the server (`roster-anchor-save`). A new
 *   browser of the same account unseals it at sign-in, with no extra step. The server sees only
 *   ciphertext. It can withhold or replay an older sealed copy, but a replay can only lower the
 *   floor on a browser that never saw newer, and it cannot change the genesis.
 * - **Pin code.** A browser whose passkey cannot unlock the account key takes the anchor from a
 *   device that already trusts the roster, as a pin code (`irp1:…`, also shown as a QR code).
 *   {@link adoptAnchorCode} reads it. The screens for showing and scanning it are not built yet:
 *   they need the D452 grill.
 * - **Saved copy.** After every successful check, the browser saves the verified roster and
 *   raises its anchor. A higher floor is sealed again for the account.
 *
 * An anchor for a different roster never replaces the one this browser has. Changing the
 * deployment is a deliberate reset (clearing site data), never a server answer.
 */
import { checkSession, post, rosterSignInSettled } from "./auth";
import { anchorFloor, decodeAnchorCode, encodeAnchorCode, higherAnchor, sameRoster } from "../../../packages/browser-peer/src/anchor";
import type { SavedRoster } from "../../../packages/browser-peer/src/roster";

/** IndexedDB database of this origin's roster trust. */
const DB_NAME = "infraternal-roster";
/** Its one key-value store. */
const STORE = "kv";
/** Key of the trusted anchor (from the sealed copy, a pin code or a verified roster). */
const ANCHOR_KEY = "anchor";
/** Key of the verified roster copy ({@link SavedRoster}). */
const SAVED_KEY = "saved";
/** Key of the account sealing key and its account. */
const SEAL_KEY = "seal";
/** Key of the highest floor already sealed to the server, so an unchanged anchor is not resent. */
const SEALED_FLOOR_KEY = "sealed-floor";

/** HKDF salt of the sealing key: its own context, apart from the account-key envelopes (D151). */
const SEAL_SALT = "infraternal roster anchor key";
/** Additional data of a sealed anchor, followed by the account ID, so one account cannot use another's copy. */
const SEAL_AAD = "infraternal roster anchor v1|";
/** AES-GCM nonce length. */
const NONCE_BYTES = 12;

/** The stored sealing key. */
interface SealEntry {
  /** The account whose account key derived it. */
  userId: string;
  /** Non-extractable AES-GCM key. */
  key: CryptoKey;
}

/** UTF-8 bytes of `text`. */
const utf8 = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(text);

/** The open database, opened once per page and forgotten when the browser closes it. */
let database: Promise<IDBDatabase> | undefined;

/**
 * Open (and create on first use) the roster database.
 *
 * The handle is cached, but never past its life (#893, plan r6 §3): when the browser closes it (site data cleared, the
 * storage evicted) or another context deletes the database (`versionchange`), the cache is dropped, so the next read
 * opens a fresh, empty database and finds no anchor. A tab that lost its anchor therefore reads "no anchor" and
 * refuses, instead of failing on a dead handle or reading a stale one.
 */
function open(): Promise<IDBDatabase> {
  if (database) return database;
  const opening: Promise<IDBDatabase> = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => {
      const db = request.result;
      const forget = (): void => { if (database === opening) database = undefined; };
      db.onclose = forget;
      db.onversionchange = () => { forget(); db.close(); };
      resolve(db);
    };
    request.onerror = () => reject(request.error ?? new Error("roster storage unavailable"));
  });
  database = opening;
  opening.catch(() => { if (database === opening) database = undefined; });
  return opening;
}

/** Listeners told when this browser gains a trusted anchor or raises it ({@link onAnchorChanged}). */
const anchorListeners = new Set<() => void>();

/**
 * Run `listener` whenever this tab stores a new or higher trusted anchor: at sign-in from the account's sealed copy,
 * from a pin code, or after a check. A terminal window that could not open because this browser held no anchor
 * (`unverified`) asks again then. Returns the unsubscribe function.
 */
export function onAnchorChanged(listener: () => void): () => void {
  anchorListeners.add(listener);
  return () => { anchorListeners.delete(listener); };
}

/** Tell every listener the anchor changed; one listener's failure never stops the others. */
function anchorChanged(): void {
  for (const listener of [...anchorListeners]) {
    try { listener(); } catch { /* a window's own problem */ }
  }
}

/** Read one value. */
async function read<T>(key: string): Promise<T | undefined> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, "readonly").objectStore(STORE).get(key);
    request.onsuccess = () => resolve(request.result as T | undefined);
    request.onerror = () => reject(request.error ?? new Error("roster storage read failed"));
  });
}

/** Write one value and wait until it is durable in the transaction. */
async function write(key: string, value: unknown): Promise<void> {
  const db = await open();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("roster storage write failed"));
    tx.onabort = () => reject(tx.error ?? new Error("roster storage write aborted"));
  });
}

/**
 * Read and write in one readwrite transaction, so two tabs (or two checks in one tab) can never
 * interleave a read and a write and lower what the other just raised. `body` places its requests
 * on `store` (further requests go in their `onsuccess`, which keeps the transaction open) and
 * reports its answer through `done`; the promise settles once the transaction commits.
 */
async function readModifyWrite<T>(body: (store: IDBObjectStore, done: (result: T) => void) => void): Promise<T> {
  const db = await open();
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    let result: T | undefined;
    tx.oncomplete = () => resolve(result as T);
    tx.onerror = () => reject(tx.error ?? new Error("roster storage update failed"));
    tx.onabort = () => reject(tx.error ?? new Error("roster storage update aborted"));
    body(tx.objectStore(STORE), (value) => { result = value; });
  });
}

/** Standard base64 of `bytes`. */
function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Bytes of standard base64 `text`. */
function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

/** Seal `anchor` for `userId`: nonce followed by AES-GCM ciphertext and tag, in base64. */
export async function sealAnchor(key: CryptoKey, userId: string, anchor: Uint8Array): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: utf8(SEAL_AAD + userId) }, key, anchor.slice()),
  );
  const out = new Uint8Array(NONCE_BYTES + sealed.length);
  out.set(nonce);
  out.set(sealed, NONCE_BYTES);
  return toBase64(out);
}

/** Open a sealed anchor for `userId`; rejects when it was not sealed by this account's key. */
export async function unsealAnchor(key: CryptoKey, userId: string, sealed: string): Promise<Uint8Array> {
  const bytes = fromBase64(sealed);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, NONCE_BYTES), additionalData: utf8(SEAL_AAD + userId) },
    key,
    bytes.slice(NONCE_BYTES),
  );
  const anchor = new Uint8Array(plain);
  anchorFloor(anchor);
  return anchor;
}

/** Derive the account's anchor sealing key from the HKDF base made from the account key. */
export function deriveSealKey(base: CryptoKey, userId: string): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: utf8(SEAL_SALT), info: utf8(`v1|${userId}`) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Keep `anchor` as this browser's trusted anchor if it is the first one, or raise the floor of the
 * one it has. Returns `false` (and keeps the current anchor) for an anchor of a different roster.
 * The compare and the write share one transaction, so the floor never goes down.
 */
export async function adoptAnchor(anchor: Uint8Array): Promise<boolean> {
  anchorFloor(anchor);
  let changed = false;
  const adopted = await readModifyWrite<boolean>((store, done) => {
    const request = store.get(ANCHOR_KEY);
    request.onsuccess = () => {
      const current = request.result as Uint8Array | undefined;
      const next = current ? higherAnchor(current, anchor) : anchor;
      done(next !== undefined);
      if (next && next !== current) { store.put(next.slice(), ANCHOR_KEY); changed = true; }
    };
  });
  if (changed) anchorChanged();
  return adopted;
}

/** Adopt the anchor in a pin code from a trusted device (the path for browsers without the sealed copy). */
export async function adoptAnchorCode(code: string): Promise<boolean> {
  return adoptAnchor(decodeAnchorCode(code));
}

/** This browser's trusted anchor as a pin code, for another browser of the account to adopt. */
export async function anchorCode(): Promise<string | undefined> {
  const anchor = await read<Uint8Array>(ANCHOR_KEY);
  return anchor ? encodeAnchorCode(anchor) : undefined;
}

/**
 * This browser's trusted anchor, or `undefined` when it has none. With none, no terminal opens in this browser
 * (`unverified`, plan r5 §4): the web app never takes a device key the server names.
 * Waits for a sign-in still handing over the account's anchor, so a check right after sign-in uses it.
 */
export async function trustedAnchor(): Promise<Uint8Array | undefined> {
  await rosterSignInSettled();
  return read<Uint8Array>(ANCHOR_KEY);
}

/** This browser's verified roster copy. */
export function savedRoster(): Promise<SavedRoster | undefined> {
  return read<SavedRoster>(SAVED_KEY);
}

/**
 * Keep a newly verified roster: save the copy, raise the trusted anchor, and seal the higher floor
 * for the account. Sealing is best effort; the local copy already protects this browser.
 *
 * One transaction reads the saved copy and the anchor and writes both, so a slower check that
 * verified an older generation never replaces a newer copy another check saved meanwhile, and a
 * copy of a roster other than the trusted one is never saved.
 */
export async function keepVerifiedRoster(saved: SavedRoster): Promise<void> {
  anchorFloor(saved.anchor);
  let changed = false;
  const trusted = await readModifyWrite<Uint8Array | undefined>((store, done) => {
    const savedRequest = store.get(SAVED_KEY);
    const anchorRequest = store.get(ANCHOR_KEY);
    // Requests in one transaction answer in order, so the saved copy is read by now.
    anchorRequest.onsuccess = () => {
      const current = savedRequest.result as SavedRoster | undefined;
      const anchor = anchorRequest.result as Uint8Array | undefined;
      const next = anchor ? higherAnchor(anchor, saved.anchor) : saved.anchor;
      if (!next) return; // another roster than the trusted one: keep everything as it is
      const newer = !current || !sameRoster(current.anchor, saved.anchor) || saved.generation > current.generation;
      if (newer) store.put(saved, SAVED_KEY);
      if (next !== anchor) { store.put(next.slice(), ANCHOR_KEY); changed = true; }
      done(next);
    };
  });
  if (changed) anchorChanged();
  if (trusted) void sealForAccount(trusted).catch(() => undefined);
}

/** The sealing in progress. Sealing runs one at a time, so two checks never send the same floor twice. */
let sealing: Promise<void> = Promise.resolve();

/** Settles once every sealing started so far has finished (or failed); a barrier for tests and sign-out. */
export function sealingSettled(): Promise<void> {
  return sealing;
}

/** Seal `anchor` to the server when its floor is above what this browser already sealed. */
function sealForAccount(anchor: Uint8Array): Promise<void> {
  const next = sealing.then(() => sealNow(anchor));
  sealing = next.catch(() => undefined);
  return next;
}

/**
 * One sealing step of {@link sealForAccount}. The sealing key belongs to the account that signed
 * in last on this browser; the copy is sent only while that account is the one signed in, so a
 * key left behind never seals into another account's session.
 */
async function sealNow(anchor: Uint8Array): Promise<void> {
  const seal = await read<SealEntry>(SEAL_KEY);
  if (!seal) return;
  const session = await checkSession();
  if (session?.user_id !== seal.userId) return;
  const floor = anchorFloor(anchor);
  const done = await read<{ userId: string; floor: number }>(SEALED_FLOOR_KEY);
  if (done && done.userId === seal.userId && done.floor >= floor) return;
  await post("roster-anchor-save", { sealed: await sealAnchor(seal.key, seal.userId, anchor) });
  await write(SEALED_FLOOR_KEY, { userId: seal.userId, floor });
}

/**
 * Sign-in hands over the HKDF base made from the unwrapped account key, after the session is
 * active. Derive and keep the sealing key, unseal the account's stored anchor (`sealed`, from the
 * `wraps` answer) and adopt it, and start sealing this browser's anchor for the account if the
 * account has none yet or an older one. Resolves once the anchor is in place; the sealing itself
 * finishes later ({@link sealingSettled}). Never throws: a failure leaves the browser on its saved
 * copy.
 */
export async function rememberRosterKey(base: CryptoKey, userId: string, sealed: string | undefined): Promise<void> {
  try {
    const key = await deriveSealKey(base, userId);
    await write(SEAL_KEY, { userId, key } satisfies SealEntry);
    let sealedFloor = -1;
    if (sealed) {
      // A copy this account's key cannot open (for example sealed before a recovery reset) is ignored.
      const anchor = await unsealAnchor(key, userId, sealed).catch(() => undefined);
      if (anchor) {
        // A copy for a different roster is neither adopted nor overwritten from this browser.
        sealedFloor = (await adoptAnchor(anchor)) ? anchorFloor(anchor) : Number.MAX_SAFE_INTEGER;
      }
    }
    await write(SEALED_FLOOR_KEY, { userId, floor: sealedFloor });
    // Not trustedAnchor(): that waits for this very hand-over.
    const anchor = await read<Uint8Array>(ANCHOR_KEY);
    if (anchor) void sealForAccount(anchor).catch(() => undefined);
  } catch {
    // Storage or crypto unavailable: the roster check uses what this browser already saved.
  }
}

/**
 * Forget the account's sealing key and what it sealed, at sign-out (#580 JPIN review P2.5). The
 * trusted anchor and the verified roster stay: they belong to the deployment, not the account,
 * and keep protecting the next person who signs in on this browser.
 */
export async function forgetRosterKey(): Promise<void> {
  await readModifyWrite<void>((store) => {
    store.delete(SEAL_KEY);
    store.delete(SEALED_FLOOR_KEY);
  });
}
