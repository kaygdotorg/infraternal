/** Pure v1 layout schema and bounded decoder, independent of runtime geometry and rendering (D180, D245). */
import { isCanonicalUuid } from "../../identifiers";
import { MAX_THEMES } from "../themes/limits";
import { migratePreviousUiBase, UI_BASE } from "../../../../../packages/ui/src/ui-scale";
import { fontById } from "../../../../../packages/ui/src/fonts";
export const FORMAT = "infraternal.canvas";
export const VERSION = 1;
/** Smallest canonical column share accepted by the server. */
export const MIN_COLUMN_WEIGHT = 0.1;
/** The smallest height ratio a window may carry on the wire (matches the server's sizing bound). */
export const MIN_WINDOW_HEIGHT = 0.05;

/** What a window shows, by stable reference. */
export type DocTarget =
  | { type: "session"; id: string; host: string; hostId?: string; user?: string; address?: string; name?: string; pinned?: boolean }
  | { type: "settings"; section: string }
  | { type: "containers" | "logs"; host: string };

export interface DocWindow {
  /** Stable id of the window (not of its session). */
  id: string;
  target: DocTarget;
  /** The window's height as a share of its column; absent when the column shares equally. */
  height?: number;
  /** Columns covered from its own column (D212); absent means one. Old documents never have it. */
  span?: number;
  /** Row bands covered (D212); absent means one. */
  rows?: number;
  /** The band it starts in, saved only for a window in a group (D212); a plain column stacks by list order. */
  row?: number;
}
export interface DocColumn { id: string; weight: number; windows: DocWindow[] }
export type DocLayout =
  | { type: "tiled"; columns: DocColumn[] }
  | { type: "graph"; pinned: Record<string, { x: number; y: number }> };
export interface DocView { id: string; kind: string; name: string; cell: { x: number; y: number }; layout: DocLayout }

/** One theme of the account's look, as it travels in the document (the model of `themes/model.ts` is exactly this shape). */
export interface DocTheme {
  id: string; name: string; tint: number; blur: number; grain: number; font: string; colors: string; uiSize: number; background: string; customSolid: string;
  custom: { stops: string[]; angle: number };
}
/** The product font families and per-device-size defaults that belong to one account's appearance. */
export interface DocWindowSizes { phone: "full" | "edge" | "comfortable"; desktop: "comfortable" | "wide" | "full" }
/** Shell font families and the accent override. An empty accent follows the theme. */
export interface ShellAppearance { interface: string; headings: string; numbers: string; accent: string }
/**
 * The account's look (D322): its themes, selected theme, starting Colour/font/size, and other appearance defaults. It is part of the canvas document
 * so every device of the account shows the same look; only the camera stays per device (D178). New optional fields keep older v1 documents readable.
 */
export interface DocLook {
  v: 1;
  selected: string;
  /** Desktop base used by the saved UI-size percentages; absent means the old 1.1 base. */
  uiSizeBase: 1;
  /** The page font family; absent in older v1 looks and defaults to mono during migration. */
  uiFont?: "mono" | "sans";
  /** The shell's account-wide appearance overrides. */
  shellAppearance?: ShellAppearance;
  basics: { colors: string; font: string; uiSize: number };
  themes: DocTheme[];
  /** Defaults for windows that still follow their device-size setting; absent in older documents. */
  windowSizes?: DocWindowSizes;
  /** Whether machine details include extended technical facts; absent in older documents. */
  extendedInfo?: boolean;
  /** Whether the terminal shows coding ligatures (J1854, #691). Absent means on; a saved `false` turns them off for every device of the account. */
  ligatures?: boolean;
  /**
   * Whether the person ever picked a theme (D390). Absent or false means the account follows each device's light or dark setting, and the
   * theme colours stored in this look are only the device that saved it; true means the look's theme wins on every device (D352).
   */
  themeChosen?: boolean;
}

export { MAX_THEMES };

/** The persistent canvas document shared by an account's devices. */
export interface CanvasDocument {
  format: typeof FORMAT;
  version: typeof VERSION;
  revision: number;
  views: DocView[];
  /** The account's look; absent until a device has saved one (older documents never have it). */
  look?: DocLook;
}

/** Enumerate drawing memberships without consulting device-local terminal attachments. */
export function documentWindows(document: CanvasDocument): DocWindow[] {
  return document.views.flatMap((view) => view.layout.type === "tiled" ? view.layout.columns.flatMap((col) => col.windows) : []);
}

const MAX_VIEWS = 64, MAX_COLUMNS = 64, MAX_WINDOWS = 256, MAX_TEXT = 200, MAX_BANDS = 64;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Accepts an exact set of object keys so the shared document has one canonical shape. */
const shape = (v: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(v).every((key) => keys.includes(key));
const text = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= MAX_TEXT;
const finite = (v: unknown, lo: number, hi: number): v is number => typeof v === "number" && Number.isFinite(v) && v >= lo && v <= hi;

/** Validates an untrusted window target and retains only its supported fields. */
function parseTarget(v: unknown): DocTarget | undefined {
  if (!isObject(v)) return undefined;
  if (v.type === "session" && text(v.id) && text(v.host) && (v.hostId === undefined || isCanonicalUuid(v.hostId)) && (v.pinned === undefined || typeof v.pinned === "boolean")) return { type: "session", id: v.id, host: v.host, ...(isCanonicalUuid(v.hostId) ? { hostId: v.hostId, ...(text(v.user) ? { user: v.user } : {}), ...(text(v.address) ? { address: v.address } : {}) } : {}), ...(text(v.name) ? { name: v.name } : {}), ...(v.pinned === true ? { pinned: true } : {}) };
  if (v.type === "settings" && text(v.section)) return { type: "settings", section: v.section };
  if ((v.type === "containers" || v.type === "logs") && text(v.host)) return { type: v.type, host: v.host };
  return undefined;
}

/** Accepts an integer within the supplied inclusive bounds. */
const whole = (v: unknown, lo: number, hi: number): v is number => finite(v, lo, hi) && Number.isInteger(v);
/** Accepts one six-digit CSS hex colour. */
const hex = (v: unknown): v is string => typeof v === "string" && /^#[0-9a-fA-F]{6}$/.test(v);

/** Validates the same shipped fonts and accent form accepted by the account store. */
export function parseShellAppearance(value: unknown): ShellAppearance | undefined {
  if (!isObject(value) || !shape(value, ["interface", "headings", "numbers", "accent"])) return undefined;
  const { interface: face, headings, numbers, accent } = value;
  const knownFont = (id: unknown): id is string => typeof id === "string" && fontById(id) !== undefined;
  if (!knownFont(face) || !knownFont(headings) || !knownFont(numbers) || (accent !== "" && !hex(accent))) return undefined;
  return { interface: face, headings, numbers, accent };
}

/** Checks an untrusted look with the server's bounds (text up to 200 characters, percentages 0 to 100, size 50 to 150, hex colours, at most 16 distinct themes). */
export function parseLook(input: unknown): DocLook | undefined {
  if (!isObject(input) || !shape(input, ["v", "selected", "uiSizeBase", "uiFont", "shellAppearance", "basics", "themes", "windowSizes", "extendedInfo", "ligatures", "themeChosen"]) || input.v !== 1 || !text(input.selected) || (input.uiSizeBase !== undefined && input.uiSizeBase !== UI_BASE) || !isObject(input.basics) || !shape(input.basics, ["colors", "font", "uiSize"]) || !Array.isArray(input.themes) || input.themes.length > MAX_THEMES) return undefined;
  const needsUiSizeMigration = input.uiSizeBase === undefined;
  const shellAppearance = parseShellAppearance(input.shellAppearance);
  if (input.shellAppearance !== undefined && !shellAppearance) return undefined;
  if (input.uiFont !== undefined && input.uiFont !== "mono" && input.uiFont !== "sans") return undefined;
  if (input.extendedInfo !== undefined && typeof input.extendedInfo !== "boolean") return undefined;
  if (input.ligatures !== undefined && typeof input.ligatures !== "boolean") return undefined;
  if (input.themeChosen !== undefined && typeof input.themeChosen !== "boolean") return undefined;
  let windowSizes: DocWindowSizes | undefined;
  if (input.windowSizes !== undefined) {
    if (!isObject(input.windowSizes) || !shape(input.windowSizes, ["phone", "desktop"]) || !["full", "edge", "comfortable"].includes(String(input.windowSizes.phone)) || !["comfortable", "wide", "full"].includes(String(input.windowSizes.desktop))) return undefined;
    windowSizes = { phone: input.windowSizes.phone as DocWindowSizes["phone"], desktop: input.windowSizes.desktop as DocWindowSizes["desktop"] };
  }
  const b = input.basics;
  if (!text(b.colors) || !text(b.font) || !whole(b.uiSize, 50, 150)) return undefined;
  const themes: DocTheme[] = [];
  for (const t of input.themes) {
    if (!isObject(t) || !shape(t, ["id", "name", "tint", "blur", "grain", "font", "colors", "uiSize", "background", "customSolid", "custom"]) || !text(t.id) || !text(t.name) || !text(t.font) || !text(t.colors) || !text(t.background) || !whole(t.tint, 0, 100) || !whole(t.blur, 0, 100) || !whole(t.grain, 0, 100) || !whole(t.uiSize, 50, 150) || !hex(t.customSolid) || !isObject(t.custom) || !shape(t.custom, ["stops", "angle"])) return undefined;
    const c = t.custom;
    if (!Array.isArray(c.stops) || c.stops.length < 2 || c.stops.length > 4 || !c.stops.every(hex) || !whole(c.angle, 0, 360) || themes.some((seen) => seen.id === t.id)) return undefined;
    themes.push({ id: t.id, name: t.name, tint: t.tint, blur: t.blur, grain: t.grain, font: t.font, colors: t.colors, uiSize: needsUiSizeMigration ? migratePreviousUiBase(t.uiSize) : t.uiSize, background: t.background, customSolid: t.customSolid, custom: { stops: [...c.stops as string[]], angle: c.angle } });
  }
  return {
    v: 1, selected: input.selected, uiSizeBase: UI_BASE, ...(input.uiFont === undefined ? {} : { uiFont: input.uiFont }), basics: { colors: b.colors, font: b.font, uiSize: needsUiSizeMigration ? migratePreviousUiBase(b.uiSize) : b.uiSize }, themes,
    ...(windowSizes ? { windowSizes } : {}),
    ...(shellAppearance ? { shellAppearance } : {}),
    ...(input.extendedInfo === undefined ? {} : { extendedInfo: input.extendedInfo }),
    ...(input.ligatures === undefined ? {} : { ligatures: input.ligatures }),
    ...(input.themeChosen === undefined ? {} : { themeChosen: input.themeChosen }),
  };
}

/** Checks untrusted JSON and returns a document, or nothing. */
export function parseDocument(input: unknown): CanvasDocument | undefined {
  if (!isObject(input) || input.format !== FORMAT || input.version !== VERSION || !finite(input.revision, 0, Number.MAX_SAFE_INTEGER)) return undefined;
  if (!Array.isArray(input.views) || input.views.length > MAX_VIEWS) return undefined;
  const views: DocView[] = [];
  for (const raw of input.views) {
    if (!isObject(raw) || !text(raw.id) || !text(raw.kind) || !text(raw.name) || !isObject(raw.cell) || !finite(raw.cell.x, -1000, 1000) || !finite(raw.cell.y, -1000, 1000) || !isObject(raw.layout)) return undefined;
    const cell = { x: Math.round(raw.cell.x), y: Math.round(raw.cell.y) };
    if (raw.layout.type === "graph") {
      if (!isObject(raw.layout.pinned)) return undefined;
      const pinned: Record<string, { x: number; y: number }> = {};
      for (const [k, p] of Object.entries(raw.layout.pinned)) {
        if (!isObject(p) || !finite(p.x, -100000, 100000) || !finite(p.y, -100000, 100000)) return undefined;
        pinned[k] = { x: p.x, y: p.y };
      }
      views.push({ id: raw.id, kind: raw.kind, name: raw.name, cell, layout: { type: "graph", pinned } });
      continue;
    }
    if (raw.layout.type !== "tiled" || !Array.isArray(raw.layout.columns) || raw.layout.columns.length > MAX_COLUMNS) return undefined;
    const columns: DocColumn[] = [];
    let count = 0;
    for (const c of raw.layout.columns) {
      if (!isObject(c) || !text(c.id) || !finite(c.weight, MIN_COLUMN_WEIGHT, 10) || !Array.isArray(c.windows)) return undefined;
      const windows: DocWindow[] = [];
      for (const w of c.windows) {
        const target = isObject(w) ? parseTarget(w.target) : undefined;
        if (!isObject(w) || !text(w.id) || !target || (w.height !== undefined && !finite(w.height, MIN_WINDOW_HEIGHT, 10000))) return undefined;
        if (++count > MAX_WINDOWS) return undefined;
        if ((w.span !== undefined && !finite(w.span, 1, MAX_COLUMNS)) || (w.rows !== undefined && !finite(w.rows, 1, MAX_BANDS)) || (w.row !== undefined && !finite(w.row, 0, MAX_BANDS))) return undefined;
        windows.push({
          id: w.id, target, ...(typeof w.height === "number" ? { height: w.height } : {}),
          ...(typeof w.span === "number" ? { span: Math.floor(w.span) } : {}), ...(typeof w.rows === "number" ? { rows: Math.floor(w.rows) } : {}), ...(typeof w.row === "number" ? { row: Math.floor(w.row) } : {}),
        });
      }
      columns.push({ id: c.id, weight: c.weight, windows });
    }
    views.push({ id: raw.id, kind: raw.kind, name: raw.name, cell, layout: { type: "tiled", columns } });
  }
  // A look that is present must be valid: the server never stores one that is not, so a bad one is a damaged document.
  const look = input.look === undefined ? undefined : parseLook(input.look);
  if (input.look !== undefined && !look) return undefined;
  return { format: FORMAT, version: VERSION, revision: input.revision as number, views, ...(look ? { look } : {}) };
}
