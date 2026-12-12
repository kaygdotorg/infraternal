// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How often Secrets asks on this device: one preset, Relaxed, Balanced or Careful, kept per device (#830, D503,
 * docs/design/secrets-unlock-presets.md "The one setting" and "Where the preset lives").
 *
 * Nothing about the preset syncs and nothing is stored on the server. A web tab keeps it in its own origin's IndexedDB
 * (never `localStorage`), as one record `{ v: 1, preset, switches }` beside a marker that says this browser has started
 * Secrets before. The two keys are read and written in one transaction:
 *
 * - **A new device** (neither key) writes Balanced and the marker at once, with no question (D503, the paper's answer 12).
 * - **A missing or unreadable preset after that** (the marker is there, the record is gone or does not parse) means
 *   Careful, with a notice, and nothing is written over it until the person chooses. Deleting the stored value never
 *   loosens.
 * - **Storage that will not open** also means Careful and writes nothing: an open error is never read as empty.
 * - **Clearing site data** removes both keys, so the tab starts again on Balanced (the paper's web row says so).
 *
 * Moving to a stricter preset is written at once, and only when it really is at least as strict as what is stored now
 * ({@link tightenPreset}), so a stale tab can never loosen by "tightening". Moving to a looser one is written only by
 * {@link loosenPreset}, after the passkey check in `secrets-preset-loosen.ts`, and only when the stored preset still equals
 * the one the person moved away from. Both compare and write in one readwrite transaction.
 *
 * Every write that changed the stored preset is announced ({@link onPresetChange}): to this page at once, and to the
 * origin's other tabs over a `BroadcastChannel`. The message carries no preset, only which page changed it, so a listener reads
 * the store again and never trusts what another tab says. The Secrets idle lock (`secrets-idle-wire.ts`) listens, so a
 * tightened preset locks an unlocked tab at once instead of leaving it to the old, longer timer.
 *
 * In a web tab this is a convenience, not a guard: the server serves the page's code and could change it (D491). The
 * settings page claims no more than that.
 */
import { createKvStore, type KvStore } from "../../kv-store";

/** The three presets, loosest first: an index further along this list is stricter. */
export const UNLOCK_PRESETS = ["relaxed", "balanced", "careful"] as const;

/** One preset: how often Secrets asks on this device. */
export type UnlockPreset = (typeof UNLOCK_PRESETS)[number];

/** The preset of a new device, and of a cleared tab (D503). */
export const DEFAULT_PRESET: UnlockPreset = "balanced";

/** The record's key in the store. */
const RECORD_KEY = "preset";
/** The key of the marker that says this browser has started Secrets before (its "sign-in state" for the preset rules). */
const MARK_KEY = "device";

/**
 * The stored record. The preset and the per-vault "Ask every time" switches are validated together as one unit: any error
 * in either means Careful for everything. This slice writes no switches yet; it keeps any it finds.
 */
interface PresetRecord {
  /** Format version. */
  v: 1;
  /** The chosen preset. */
  preset: UnlockPreset;
  /** Per-vault "Ask every time" switches, by vault id. */
  switches: Record<string, boolean>;
}

/**
 * Why a reading fell back to Careful: the record is gone after the device had one (`missing`), it does not parse
 * (`unreadable`), or the browser's storage would not open or answer (`unavailable`).
 */
export type PresetFallback = "missing" | "unreadable" | "unavailable";

/** What this device's preset is now. `fallback` is set only when the preset is Careful because nothing valid was stored. */
export interface PresetReading {
  /** The preset in force. */
  readonly preset: UnlockPreset;
  /** Set when Careful is a fail-closed answer rather than a stored choice. */
  readonly fallback?: PresetFallback;
}

/** What a write did: `changed` stored the new preset; `stale` found another value stored and changed nothing. */
export type PresetWrite = "changed" | "stale";

/** The page's own preset database. Opened on first use. */
let pageStore: KvStore | undefined;

/** This tab's preset store: the origin's IndexedDB database `infraternal-secrets-preset`. */
export function presetStore(): KvStore {
  pageStore ??= createKvStore("infraternal-secrets-preset", "Secrets preset storage");
  return pageStore;
}

/** The channel's name, shared by every tab of this origin. */
const CHANGE_CHANNEL = "infraternal.secrets-preset";

/**
 * This page's mark on its announcements. A `BroadcastChannel` message reaches every other channel object of the name,
 * this page's own listening one included, and this page has already told its listeners directly, so it skips its own.
 * Random bytes rather than `crypto.randomUUID`, which a page served over plain http to another address cannot call.
 */
const PAGE_MARK = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");

/** This page's own listeners of {@link onPresetChange}. */
const changeListeners = new Set<() => void>();

/** The page's channel to the origin's other tabs, opened with the first listener and closed with the last. */
let changeChannel: BroadcastChannel | undefined;

/** Tells every listener on this page; one that throws does not keep the rest from hearing. */
function tellListeners(): void {
  for (const listener of [...changeListeners]) {
    try { listener(); } catch { /* the next listener still has to hear it */ }
  }
}

/**
 * Says that the stored preset changed: to this page's listeners and to the other tabs. Best effort across tabs: a browser
 * without `BroadcastChannel` leaves the others to the reading the Secrets idle lock takes each time their Secrets lock or
 * start to unlock (`secrets-idle-wire.ts`).
 */
function announceChange(): void {
  tellListeners();
  try {
    const channel = new BroadcastChannel(CHANGE_CHANNEL);
    channel.postMessage(PAGE_MARK);
    channel.close();
  } catch { /* no channel in this browser: the other tabs read the store again when their Secrets lock or unlock */ }
}

/**
 * Calls `listener` whenever this device's stored preset changed, in this tab or another tab of the origin. It is not told
 * the new preset: it reads the store again ({@link readPreset}). Returns the way to stop listening.
 */
export function onPresetChange(listener: () => void): () => void {
  changeListeners.add(listener);
  if (!changeChannel) {
    try {
      changeChannel = new BroadcastChannel(CHANGE_CHANNEL);
      changeChannel.onmessage = (event: MessageEvent<unknown>) => { if (event.data !== PAGE_MARK) tellListeners(); };
    } catch { /* same-tab changes are still told */ }
  }
  return () => {
    changeListeners.delete(listener);
    if (changeListeners.size === 0 && changeChannel) {
      changeChannel.onmessage = null;
      changeChannel.close();
      changeChannel = undefined;
    }
  };
}

/** Announces a write that changed the stored preset, and hands its outcome on unchanged. */
const announced = (write: Promise<PresetWrite>): Promise<PresetWrite> =>
  write.then((outcome) => { if (outcome === "changed") announceChange(); return outcome; });

/** How strict a preset is: 0 for Relaxed, up to 2 for Careful. */
export const strictness = (preset: UnlockPreset): number => UNLOCK_PRESETS.indexOf(preset);

/** True when moving from `from` to `to` asks less often, which needs the device's own confirmation. */
export const isLoosening = (from: UnlockPreset, to: UnlockPreset): boolean => strictness(to) < strictness(from);

/** True for one of the three preset names. */
export const isPreset = (value: unknown): value is UnlockPreset =>
  typeof value === "string" && (UNLOCK_PRESETS as readonly string[]).includes(value);

/** The record when `value` is a whole valid one, else `undefined`. Unknown fields or a bad switch fail the whole record. */
function parseRecord(value: unknown): PresetRecord | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const record = value as Record<string, unknown>;
  if (Object.keys(record).some((key) => key !== "v" && key !== "preset" && key !== "switches")) return undefined;
  if (record.v !== 1 || !isPreset(record.preset)) return undefined;
  const switches = record.switches;
  // A plain object only: a Map, a Date or a typed array would pass a typeof check with values Object.values never sees.
  if (!switches || typeof switches !== "object") return undefined;
  const prototype = Object.getPrototypeOf(switches) as unknown;
  if (prototype !== Object.prototype && prototype !== null) return undefined;
  if (Object.values(switches).some((on) => typeof on !== "boolean")) return undefined;
  return { v: 1, preset: record.preset, switches: { ...(switches as Record<string, boolean>) } };
}

/** The record a write leaves: the new preset, and the switches of a valid old record (none when it was missing or bad). */
const nextRecord = (old: PresetRecord | undefined, preset: UnlockPreset): PresetRecord =>
  ({ v: 1, preset, switches: old?.switches ?? {} });

/**
 * Reads this device's preset, starting a new device on Balanced. Never rejects: storage that fails gives Careful with
 * `fallback: "unavailable"`. A missing or unreadable record on a device that had one gives Careful and writes nothing.
 */
export async function readPreset(store: KvStore = presetStore()): Promise<PresetReading> {
  try {
    return await store.readModifyWrite<PresetReading>((kv, done) => {
      const record = kv.get(RECORD_KEY);
      const mark = kv.get(MARK_KEY);
      // Requests in one transaction answer in order, so the record is read by now.
      mark.onsuccess = () => {
        const parsed = parseRecord(record.result);
        if (parsed) { done({ preset: parsed.preset }); return; }
        if (record.result === undefined && mark.result === undefined) {
          kv.put(nextRecord(undefined, DEFAULT_PRESET), RECORD_KEY);
          kv.put({ v: 1 }, MARK_KEY);
          done({ preset: DEFAULT_PRESET });
          return;
        }
        done({ preset: "careful", fallback: record.result === undefined ? "missing" : "unreadable" });
      };
    });
  } catch {
    return { preset: "careful", fallback: "unavailable" };
  }
}

/**
 * Moves to `to` when it asks at least as often as what is stored now (a tightening, or staying), with no prompt. A missing
 * or unreadable record counts as Careful, so only Careful can be written over it here. Returns `stale` and writes nothing
 * when the stored preset is already stricter than `to` (another tab tightened meanwhile). Rejects when storage fails.
 */
export function tightenPreset(to: UnlockPreset, store: KvStore = presetStore()): Promise<PresetWrite> {
  return announced(store.readModifyWrite<PresetWrite>((kv, done) => {
    const record = kv.get(RECORD_KEY);
    record.onsuccess = () => {
      const old = parseRecord(record.result);
      const current = old?.preset ?? "careful";
      if (strictness(to) < strictness(current)) { done("stale"); return; }
      kv.put(nextRecord(old, to), RECORD_KEY);
      kv.put({ v: 1 }, MARK_KEY);
      done("changed");
    };
  }));
}

/**
 * Writes the looser `to` only when the stored preset still equals `from`: the atomic check every loosening route makes
 * after its confirmation (the paper's "The loosening confirmation"). A missing or unreadable record counts as Careful.
 * Callers reach this only through the passkey check; it does not ask for one itself. Rejects when storage fails.
 */
export function loosenPreset(from: UnlockPreset, to: UnlockPreset, store: KvStore = presetStore()): Promise<PresetWrite> {
  return announced(store.readModifyWrite<PresetWrite>((kv, done) => {
    const record = kv.get(RECORD_KEY);
    record.onsuccess = () => {
      const old = parseRecord(record.result);
      if ((old?.preset ?? "careful") !== from) { done("stale"); return; }
      kv.put(nextRecord(old, to), RECORD_KEY);
      kv.put({ v: 1 }, MARK_KEY);
      done("changed");
    };
  }));
}
