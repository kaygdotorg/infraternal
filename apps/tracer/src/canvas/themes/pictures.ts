// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Picture background (J1636, D432): pictures a person adds to this device, kept in this browser only.
 *
 * A picture never leaves the device and is not part of the account look: only the choice "Picture" travels with the look, the
 * pictures themselves sit in IndexedDB and the selected one and its Fit/Fill mode in local storage. A device without the picture
 * shows the page as Solid until a picture is added.
 *
 * Adding is built to stay cheap however big the file is. The browser decodes it already scaled down (`createImageBitmap` with a
 * resize), so a 12 MP photo never exists as a 48 MB bitmap; the long edge is capped at {@link LONG_EDGE}; the result is drawn to a
 * canvas and encoded again as WebP (JPEG where WebP cannot be encoded). Drawing to a canvas and encoding again carries only pixels,
 * so every tag of the original, location included, is gone. A small thumbnail and the colour range the glass solver needs are made
 * at the same time, so showing the gallery or the page never decodes the picture again for anything but painting it.
 */
import { readLocal, writeLocal } from "../../../../../packages/ui/src/local-pref";
import type { BackdropRange, Rgb } from "../../../../../packages/ui/src/glass-contrast";

/** The longest side a stored picture keeps, in pixels. A page is painted at most this large. */
export const LONG_EDGE = 1920;
/** Thumbnails in the gallery are this wide. */
const THUMB_EDGE = 240;
/** The most pictures kept on a device, so the store cannot grow without end. */
export const MAX_PICTURES = 12;
/** The largest file read at all, before decoding. Anything bigger is refused with a sentence. */
export const MAX_FILE_BYTES = 50 * 1024 * 1024;
/** The largest picture, in pixels, that will be decoded (a 100 MP panorama is refused rather than risking the tab). */
export const MAX_SOURCE_PIXELS = 100_000_000;
/** How a picture fills the page: `fill` covers it and crops, `fit` shows all of it on the scheme's colour. */
export type PictureFit = "fill" | "fit";

/** One picture as the gallery and the page see it. */
export interface PictureInfo { id: string; width: number; height: number; thumb: Blob; range: BackdropRange; bytes: number }
/** One stored picture. */
interface Row extends PictureInfo { blob: Blob; added: number }

/** The local database that keeps the pictures on this device. */
const DB = "tracer-pictures", STORE = "pictures", SELECTED_KEY = "tracer.bg-picture", FIT_KEY = "tracer.bg-picture-fit";

/** The open database, once it is ready. */
let opened: Promise<IDBDatabase> | undefined;
/** Opens (or creates) the picture database. */
const db = (): Promise<IDBDatabase> => (opened ??= new Promise((resolve, reject) => {
  const request = indexedDB.open(DB, 1);
  request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: "id" });
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => { opened = undefined; reject(request.error); };
}));
/** True when a transaction has finished. */
const done = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => { request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); });
/** The object store of the pictures. */
const store = async (mode: IDBTransactionMode): Promise<IDBObjectStore> => (await db()).transaction(STORE, mode).objectStore(STORE);

/** The parts of the page that want to know when the pictures change. */
const listeners = new Set<() => void>();
/** Calls `fn` after the set of pictures, the selected one or the fit changes. Returns the way to stop. */
export function onPicturesChange(fn: () => void): () => void { listeners.add(fn); return () => { listeners.delete(fn); }; }
/** Tells every listener that the pictures changed. */
const changed = (): void => { for (const fn of [...listeners]) fn(); };

/** The Picture tab remains a Developer option on this device. */
const ENABLED_KEY = "tracer.bg-pictures-enabled";
/** Returns whether this device can show and select pictures. */
export const picturesEnabled = (): boolean => readLocal(ENABLED_KEY) === "1";
/** Updates the local option and refreshes open editors and backdrops. */
export function setPicturesEnabled(enabled: boolean): void {
  writeLocal(ENABLED_KEY, enabled ? "1" : "0");
  changed();
}

/** The pictures on this device, newest first (without their full-size data). */
export async function listPictures(): Promise<PictureInfo[]> {
  try {
    const rows = (await done((await store("readonly")).getAll())) as Row[];
    return rows.sort((a, b) => b.added - a.added).map(({ blob: _blob, added: _added, ...info }) => info);
  } catch { return []; }
}

/** The selected picture's id (empty when none) and how it fills the page. */
export const selectedPicture = (): string => readLocal(SELECTED_KEY) ?? "";
/** How the selected picture fits the page: fit or fill. */
export const pictureFit = (): PictureFit => (readLocal(FIT_KEY) === "fit" ? "fit" : "fill");
/** Chooses which picture is the background. */
export function selectPicture(id: string): void { writeLocal(SELECTED_KEY, id); changed(); }
/** Sets how the selected picture fits the page. */
export function setPictureFit(fit: PictureFit): void { writeLocal(FIT_KEY, fit); changed(); }

/** Why a file was not added, in a plain sentence the editor shows as it is. */
export class PictureRefusal extends Error {}

/** Encodes `canvas`, WebP first; a browser that cannot encode WebP answers PNG, so JPEG is asked for then. */
async function encode(canvas: HTMLCanvasElement | OffscreenCanvas, quality: number): Promise<Blob> {
  const blob = async (type: string): Promise<Blob | null> => ("convertToBlob" in canvas ? canvas.convertToBlob({ type, quality }) : new Promise((r) => (canvas as HTMLCanvasElement).toBlob(r, type, quality)));
  const webp = await blob("image/webp");
  if (webp && webp.type === "image/webp") return webp;
  const jpeg = await blob("image/jpeg");
  if (!jpeg) throw new PictureRefusal("This browser could not store that picture.");
  return jpeg;
}

/** The size a picture of `w`×`h` is stored at: never larger than it is, never more than {@link LONG_EDGE} on its long side. */
export function storedSize(w: number, h: number): { width: number; height: number } {
  const scale = Math.min(1, LONG_EDGE / Math.max(w, h));
  return { width: Math.max(1, Math.round(w * scale)), height: Math.max(1, Math.round(h * scale)) };
}

/** Reads a picture's size from its header, so the full-size bitmap is never made just to learn it. */
async function sizeOf(file: Blob): Promise<{ width: number; height: number }> {
  const url = URL.createObjectURL(file);
  try {
    const image = new Image();
    image.src = url;
    await image.decode();
    return { width: image.naturalWidth, height: image.naturalHeight };
  } catch { throw new PictureRefusal("That file is not a picture this browser can read."); }
  finally { URL.revokeObjectURL(url); }
}

/**
 * The lowest and highest value of each colour channel over every pixel of RGBA `data`: the widest thing that can ever be behind a window, which
 * is what the glass solver must hold 4.5:1 against (a window with no blur shows the picture's pixels as they are). A coarse grid would average
 * a fine checkerboard or a speckled photo to grey and promise a contrast the page does not give, so every pixel is read. It runs once, when a
 * picture is added, on the stored size (about 2.8 million pixels, a few milliseconds).
 */
export function rangeOfPixels(data: Uint8ClampedArray): BackdropRange {
  let r0 = 255, g0 = 255, b0 = 255, r1 = 0, g1 = 0, b1 = 0;
  for (let i = 0; i < data.length; i += 4) {
    const r = data[i]!, g = data[i + 1]!, b = data[i + 2]!;
    if (r < r0) r0 = r; if (r > r1) r1 = r;
    if (g < g0) g0 = g; if (g > g1) g1 = g;
    if (b < b0) b0 = b; if (b > b1) b1 = b;
  }
  return { dark: [r0, g0, b0], light: [r1, g1, b1] };
}

/**
 * Adds a picture from a file, a drop or a paste, and selects it. The original is read once and not kept. Throws {@link PictureRefusal}
 * with a sentence when it cannot be used.
 */
export async function addPicture(file: Blob): Promise<PictureInfo> {
  if (!file.type.startsWith("image/")) throw new PictureRefusal("That is not a picture.");
  if (file.size > MAX_FILE_BYTES) throw new PictureRefusal(`That picture is over ${MAX_FILE_BYTES / 1024 / 1024} MB.`);
  if ((await listPictures()).length >= MAX_PICTURES) throw new PictureRefusal(`This device keeps at most ${MAX_PICTURES} pictures. Remove one first.`);
  const source = await sizeOf(file);
  if (source.width * source.height > MAX_SOURCE_PIXELS) throw new PictureRefusal("That picture is too large to open here.");
  const { width, height } = storedSize(source.width, source.height);
  // `from-image` applies the camera's rotation before the tags are dropped; the resize makes the browser decode at the small size.
  const bitmap = await createImageBitmap(file, { resizeWidth: width, resizeHeight: height, resizeQuality: "high", imageOrientation: "from-image" }).catch(() => { throw new PictureRefusal("That file is not a picture this browser can read."); });
  try {
    const page = document.createElement("canvas");
    // A rotated picture swaps its sides: the bitmap already has the final shape.
    page.width = bitmap.width; page.height = bitmap.height;
    const pageContext = page.getContext("2d", { willReadFrequently: true })!;
    pageContext.drawImage(bitmap, 0, 0);
    const range = rangeOfPixels(pageContext.getImageData(0, 0, page.width, page.height).data);
    const blob = await encode(page, 0.82);
    const thumbScale = Math.min(1, THUMB_EDGE / Math.max(bitmap.width, bitmap.height));
    const small = document.createElement("canvas");
    small.width = Math.max(1, Math.round(bitmap.width * thumbScale)); small.height = Math.max(1, Math.round(bitmap.height * thumbScale));
    small.getContext("2d")!.drawImage(bitmap, 0, 0, small.width, small.height);
    const thumb = await encode(small, 0.7);
    const row: Row = { id: `p${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, width: bitmap.width, height: bitmap.height, blob, thumb, range, bytes: blob.size, added: Date.now() };
    await done((await store("readwrite")).put(row));
    writeLocal(SELECTED_KEY, row.id);
    changed();
    const { blob: _blob, added: _added, ...info } = row;
    return info;
  } finally { bitmap.close(); }
}

/** Removes a picture. When it was the selected one the newest remaining picture is selected, or none. */
export async function removePicture(id: string): Promise<void> {
  await done((await store("readwrite")).delete(id));
  if (selectedPicture() === id) writeLocal(SELECTED_KEY, (await listPictures())[0]?.id ?? "");
  if (current?.id === id) { URL.revokeObjectURL(current.url); current = undefined; }
  changed();
}

/** The selected picture's page URL and colour range, loaded once and kept until the selection changes. */
let current: { id: string; url: string; range: BackdropRange } | undefined;
/** Loads the selected picture and its range, or nothing when none is selected. */
export async function loadSelectedPicture(): Promise<{ url: string; range: BackdropRange } | undefined> {
  const id = selectedPicture();
  if (!id) return undefined;
  if (current?.id === id) return current;
  try {
    const row = (await done((await store("readonly")).get(id))) as Row | undefined;
    if (!row || selectedPicture() !== id) return undefined;
    if (current?.id === id) return current;
    if (current) URL.revokeObjectURL(current.url);
    current = { id, url: URL.createObjectURL(row.blob), range: row.range };
    // The glass for a picture waits for its colours, so the look is painted again now that they are known.
    changed();
    return current;
  } catch { return undefined; }
}

/** The colour range of the loaded picture, for the glass solver; anything-goes until it is loaded. */
export const loadedPictureRange = (): BackdropRange | undefined => current?.id === selectedPicture() ? current?.range : undefined;

/** The page's CSS for a loaded picture: `fill` covers the page, `fit` shows it whole on `ground`. */
export const pictureCss = (url: string, fit: PictureFit, ground: string): string =>
  `url("${url}") center / ${fit === "fit" ? "contain" : "cover"} no-repeat, ${ground}`;
