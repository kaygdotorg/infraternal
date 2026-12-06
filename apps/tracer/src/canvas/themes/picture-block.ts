// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Picture tab of Settings -> Appearance -> Themes (J1636, D432): the pictures on this device as a gallery, a way to add more
 * (a button that opens the file picker, a drop onto the tab, or a paste), Remove, and Fit or Fill.
 *
 * It only handles pictures and their choice; the page is painted by the shell from `pictures.ts`. A picture stays on this device
 * and is not part of the account look, which the note under the gallery says in one line.
 */
import { createCapsuleTabs } from "../../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { el } from "../dom";
import { addPicture, listPictures, MAX_PICTURES, onPicturesChange, PictureRefusal, pictureFit, removePicture, selectedPicture, selectPicture, setPictureFit, type PictureInfo } from "./pictures";

/** The tab's block and what the editor does with it. */
export interface PictureBlock {
  readonly root: HTMLElement;
  /** Stops listening and frees the thumbnails' URLs. */
  dispose(): void;
}

/** Builds the block. `choose` is called when a picture was added or picked, so the editor can make Picture the selected background. */
export function createPictureBlock(choose: () => void): PictureBlock {
  const root = el("div", "cl-pic");
  const gallery = el("div", "cl-bg-gallery");
  gallery.setAttribute("role", "radiogroup");
  gallery.setAttribute("aria-label", "Pictures");
  const add = el("button", "cl-bg-swatch cl-pic-add");
  add.type = "button";
  add.setAttribute("aria-label", "Add pictures");
  add.innerHTML = `<span class="cl-bg-preview" aria-hidden="true"><svg viewBox="0 0 24 24" class="cl-pic-plus">${ICONS.plus}</svg></span>`;
  const input = el("input");
  input.type = "file";
  input.accept = "image/*";
  input.multiple = true;
  input.hidden = true;
  const remove = el("button", "ui-window-action cl-pic-remove");
  remove.type = "button";
  remove.setAttribute("aria-label", "Remove the selected picture");
  remove.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12"/></svg>`;
  const fit = createCapsuleTabs([{ id: "fill", label: "Fill" }, { id: "fit", label: "Fit" }], pictureFit(), (id) => { setPictureFit(id as "fill" | "fit"); choose(); }, "Picture fit");
  const note = el("p", "cl-bg-note cl-pic-note");
  note.setAttribute("role", "note");
  const status = el("p", "cl-bg-note cl-pic-status");
  status.setAttribute("role", "status");
  const tools = el("div", "cl-pic-tools");
  tools.append(fit.root, remove);
  root.append(gallery, input, tools, note, status);

  const urls: string[] = [];
  let pictures: PictureInfo[] = [];
  let generation = 0;
  let disposed = false;
  /** Ignore late gallery reads after another edit or the window closes. */
  const paint = async (): Promise<void> => {
    const request = ++generation;
    const rows = await listPictures();
    if (disposed || request !== generation) return;
    pictures = rows;
    for (const u of urls.splice(0)) URL.revokeObjectURL(u);
    const picked = selectedPicture();
    gallery.replaceChildren();
    pictures.forEach((p, i) => {
      const b = el("button", "cl-bg-swatch");
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-label", `Picture ${i + 1}`);
      b.setAttribute("aria-checked", String(p.id === picked));
      b.dataset.id = p.id;
      const url = URL.createObjectURL(p.thumb);
      urls.push(url);
      b.innerHTML = `<span class="cl-bg-preview"><img class="cl-pic-thumb" alt="" decoding="async" width="${p.width}" height="${p.height}"></span>`;
      b.querySelector("img")!.src = url;
      b.addEventListener("click", () => { selectPicture(p.id); choose(); });
      gallery.append(b);
    });
    if (pictures.length < MAX_PICTURES) gallery.append(add);
    remove.disabled = !picked || !pictures.some((p) => p.id === picked);
    fit.select(pictureFit(), true);
    note.textContent = pictures.length
      ? "Pictures stay on this device. Windows over a picture get a stronger tint where the picture is too bright or too dark for their text."
      : "Add, drop or paste a picture. It stays on this device and is made smaller and stripped of its location data first.";
  };

  /** Adds each file in turn (one decode at a time keeps memory flat), and says in one line what was refused. */
  const addAll = async (files: Iterable<Blob>): Promise<void> => {
    const refused: string[] = [];
    for (const file of files) {
      if (disposed) return;
      if (!file.type.startsWith("image/")) continue;
      try { await addPicture(file); if (!disposed) choose(); } catch (e) { refused.push(e instanceof PictureRefusal ? e.message : "That picture could not be added."); }
    }
    status.textContent = refused[0] ?? "";
  };
  add.addEventListener("click", () => input.click());
  input.addEventListener("change", () => { void addAll([...(input.files ?? [])]).finally(() => { input.value = ""; }); });
  remove.addEventListener("click", () => { const id = selectedPicture(); if (id) void removePicture(id); });

  // A drop on the block and a paste anywhere in the window while the tab is open. The paste is taken only when the clipboard holds a picture.
  const over = (e: DragEvent): void => { if (e.dataTransfer?.types.includes("Files")) { e.preventDefault(); root.dataset.drop = ""; } };
  const leave = (): void => { delete root.dataset.drop; };
  const drop = (e: DragEvent): void => { e.preventDefault(); leave(); void addAll([...(e.dataTransfer?.files ?? [])]); };
  const paste = (e: ClipboardEvent): void => {
    if (root.closest("[hidden]")) return;
    const files = [...(e.clipboardData?.files ?? [])].filter((f) => f.type.startsWith("image/"));
    if (!files.length || (e.target instanceof HTMLElement && e.target.matches("input[type=text], textarea, [contenteditable]"))) return;
    e.preventDefault();
    void addAll(files);
  };
  root.addEventListener("dragover", over);
  root.addEventListener("dragleave", leave);
  root.addEventListener("drop", drop);
  document.addEventListener("paste", paste);
  const off = onPicturesChange(() => { void paint(); });
  void paint();
  return { root, dispose: () => { disposed = true; off(); document.removeEventListener("paste", paste); for (const u of urls) URL.revokeObjectURL(u); fit.dispose(); } };
}
