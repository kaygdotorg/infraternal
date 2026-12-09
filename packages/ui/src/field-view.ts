// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The two full-screen views of a Secrets field (D455): "Show large" and "Show as QR".
 *
 * Show large: the value in a monospace font, one character to a cell, with its position number under it. Digits, letters
 * and symbols have different colours, so `0` and `O` or `l` and `1` are told apart at a glance and a long value can be
 * read out loud by position. A one-time code shows the code that is current and renews itself at each new period.
 * A file has no characters, so it has neither view (D471).
 *
 * Show as QR: the code is made on this device when the view opens (`qr-code.on-demand`) and never sent anywhere. It always
 * sits on a light tile with dark modules, in every theme, because a camera needs that.
 *
 * Both views honour one rule: a secret field is covered until the person reveals it. The cover has one button, "Reveal",
 * and revealing a hidden field here reveals it on the item page too (one state, not two). A one-time code's setup key is
 * revealed for the one view only, so every QR view of it asks again (the caller's `reveal` decides). The QR view covers
 * itself again when the app loses focus (`blur`) or the page is hidden (`visibilitychange`). There is no timer for that:
 * the browser tells us.
 * The page that opened a view closes it at once (`close(true)`) when it goes away: a new item, a closed window or the end of
 * the session never leaves a secret on the screen.
 *
 * Keyboard: a view opened by keyboard appears at once (TASTE, keyboard actions never animate); one opened by pointer or
 * touch fades in over 160 ms. Escape and the close button leave, and focus goes back to what opened the view.
 */
import { ICONS } from "./icons";
import { EASE_OUT } from "./motion";
import { characters, isSecretType, type ItemField } from "./item-field-types";
import { totpCode } from "./totp";
import { createOtpRing, watchOtp } from "./otp-ring";

/** What opens a view. */
export interface FieldViewOptions {
  /** The container the view fills (the screen). */
  stage: HTMLElement;
  field: ItemField;
  /** The item's name, shown with the field's name. */
  item: string;
  mode: "large" | "qr";
  /** True when the field is already revealed on the item page. */
  revealed: boolean;
  /** The person asked for a reveal from the cover; the caller reveals the field and returns true when it did. */
  reveal(): boolean;
  /** What opened the view; focus returns here. */
  opener: HTMLElement;
  source: "pointer" | "keyboard";
  /** The text a QR code holds. */
  qrText(): string;
  onClosed(): void;
}

/** A view that is open. `close(true)` removes it in the same frame, with no fade; plain `close()` is the person leaving. */
export interface FieldView { close(instant?: boolean): void; readonly root: HTMLElement }

/** Makes an element with a class and, when given, plain text. */
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text?: string): HTMLElementTagNameMap[K] => {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

/** The SVG namespace, for the QR picture. */
const SVG = "http://www.w3.org/2000/svg";

/** Opens the view over the stage and returns its handle. */
export function openFieldView(options: FieldViewOptions): FieldView {
  const { stage, field, mode } = options;
  // A one-time code shows its live code without a reveal; the setup key behind its QR code is the secret.
  const secret = mode === "qr" ? isSecretType(field.type) : field.type === "hidden";
  let revealed = options.revealed || !secret;
  /** Why the QR is covered after it was shown: the person lost the app's focus. */
  let lostFocus = false;
  const root = el("section", "ui-field-view");
  root.setAttribute("role", "dialog");
  root.setAttribute("aria-modal", "true");
  root.setAttribute("aria-label", `${mode === "qr" ? "QR code" : "Large text"}: ${field.key}`);
  root.tabIndex = -1;
  const head = el("header", "ui-field-view-head");
  const title = el("div", "ui-field-view-title");
  title.append(el("span", "ui-field-view-name", field.key), el("span", "ui-field-view-item", options.item));
  const close = el("button", "ui-field-view-close");
  close.type = "button";
  close.setAttribute("aria-label", "Close");
  close.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.close}</svg>`;
  head.append(title, close);
  const body = el("div", "ui-field-view-body");
  root.append(head, body);

  let stopWatch: (() => void) | undefined;
  /** Counts the draws: a QR whose encoder answers after a newer draw (a cover, another QR) is dropped, so the newest wins. */
  let drawn = 0;
  /** Draws what the view shows now: the cover, the large cells or the QR code. */
  const draw = (): void => {
    drawn++;
    stopWatch?.();
    stopWatch = undefined;
    body.replaceChildren();
    body.removeAttribute("data-covered");
    if (!revealed || lostFocus) { body.append(cover()); body.dataset.covered = ""; return; }
    if (mode === "qr") { void drawQr(drawn); return; }
    if (field.type === "otp") {
      const ring = createOtpRing();
      const grid = el("div", "ui-field-large");
      // The code is made by Web Crypto, which answers later; a paint that is overtaken by a newer one is dropped.
      let painted = 0;
      const paint = (): void => {
        const turn = ++painted;
        void totpCode(field.value, Date.now()).then((code) => {
          if (turn !== painted || !grid.isConnected) return;
          grid.replaceChildren(...(code ? cells(code) : [el("p", "ui-field-cover-text", "This setup key makes no code.")]));
          ring.sync();
        });
      };
      paint();
      stopWatch = watchOtp(paint);
      const wrap = el("div", "ui-field-large-otp");
      wrap.append(grid, ring.root);
      body.append(wrap);
      return;
    }
    const grid = el("div", "ui-field-large");
    grid.append(...cells(field.value));
    body.append(grid);
  };

  /**
   * One cell per character: the character, and under it its position (counted from 1). A space has no glyph of its own, so
   * its cell holds a no-break space and the stylesheet draws a small open bracket under it (never a dot or other stand-in
   * character: a stand-in is text that a person could take for part of the value, and it is copied with the cell).
   */
  const cells = (value: string): HTMLElement[] => characters(value).map(({ char, kind }, index) => {
    const cell = el("span", "ui-field-cell");
    cell.dataset.kind = kind;
    cell.append(el("span", "ui-field-char", kind === "space" ? "\u00a0" : char), el("span", "ui-field-pos", String(index + 1)));
    return cell;
  });

  /** The cover of a secret that is not revealed, or of a QR that hid itself. */
  const cover = (): HTMLElement => {
    const box = el("div", "ui-field-cover");
    const icon = el("span", "ui-field-cover-icon");
    icon.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.lock}</svg>`;
    const words = lostFocus ? "Hidden while the app was in the background" : mode === "qr" ? "A QR code shows this to any camera" : "This field is hidden";
    const button = el("button", "ui-field-cover-button", lostFocus ? "Show again" : "Reveal");
    button.type = "button";
    button.addEventListener("click", () => {
      if (lostFocus) lostFocus = false;
      else if (!options.reveal()) return;
      else revealed = true;
      draw();
      root.focus({ preventScroll: true });
    });
    box.append(icon, el("p", "ui-field-cover-text", words), button);
    return box;
  };

  /** Makes the code on the device, then draws it as one path on a light tile; `turn` is the draw that asked for it. */
  const drawQr = async (turn: number): Promise<void> => {
    const { encodeQr } = await import("./qr-code.on-demand");
    // The view may have been covered, drawn again or closed while the encoder loaded: only the newest draw adds a tile.
    if (turn !== drawn || !root.isConnected || !revealed || lostFocus) return;
    const matrix = encodeQr(options.qrText());
    if (!matrix) { body.append(el("p", "ui-field-cover-text", "Too long for a QR code. Use Show large instead.")); return; }
    const quiet = 4, side = matrix.size + quiet * 2;
    let path = "";
    // One horizontal run of dark modules is one rectangle: far fewer path commands than one square per module.
    for (let y = 0; y < matrix.size; y++) for (let x = 0; x < matrix.size; x++) {
      if (!matrix.dark[y * matrix.size + x]) continue;
      let end = x;
      while (end + 1 < matrix.size && matrix.dark[y * matrix.size + end + 1]) end++;
      path += `M${x + quiet} ${y + quiet}h${end - x + 1}v1h${-(end - x + 1)}z`;
      x = end;
    }
    const tile = el("div", "ui-field-qr");
    // Built node by node: the field's name is the person's own text and goes in as an attribute value, never as markup.
    const picture = document.createElementNS(SVG, "svg");
    picture.setAttribute("viewBox", `0 0 ${side} ${side}`);
    picture.setAttribute("role", "img");
    picture.setAttribute("aria-label", `QR code of ${field.key}`);
    picture.setAttribute("shape-rendering", "crispEdges");
    const modules = document.createElementNS(SVG, "path");
    modules.setAttribute("d", path);
    picture.append(modules);
    tile.append(picture);
    body.append(tile);
  };

  /** Set once the view has left the page, so a fade that ends after an instant close does not leave twice. */
  let left = false;
  const leave = (): void => {
    if (left) return;
    left = true;
    fade?.cancel();
    document.removeEventListener("keydown", onKey, true);
    window.removeEventListener("blur", onBlur);
    document.removeEventListener("visibilitychange", onHidden);
    stopWatch?.();
    root.remove();
    // The opener may have gone with its item (a lock, another item): the focus then stays where the page put it.
    if (options.opener.isConnected) options.opener.focus({ preventScroll: true });
    options.onClosed();
  };
  /** The exit fade while it runs; an instant close (a lock, another item) cuts it short rather than waiting for it. */
  let fade: Animation | undefined;
  const finish = (instant = false): void => {
    if (left) return;
    if (instant || options.source === "keyboard" || matchMedia("(prefers-reduced-motion: reduce)").matches) { leave(); return; }
    if (fade) return;
    // The exit is quicker than the entrance (it follows the person's decision to leave).
    fade = root.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 120, easing: "ease-out", fill: "forwards" });
    fade.addEventListener("finish", leave, { once: true });
  };
  const onKey = (event: KeyboardEvent): void => {
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); finish(); }
    if (event.key === "Tab") {
      // The view is modal: Tab cycles inside it.
      const targets = [...root.querySelectorAll<HTMLElement>("button")];
      const at = targets.indexOf(document.activeElement as HTMLElement);
      event.preventDefault();
      targets[(at + (event.shiftKey ? -1 : 1) + targets.length) % targets.length]?.focus();
    }
  };
  /** The app lost focus: a QR code covers itself. The browser says so; no timer decides it. */
  const hideQr = (): void => { if (mode === "qr" && revealed && !lostFocus) { lostFocus = true; draw(); } };
  const onBlur = (): void => hideQr();
  const onHidden = (): void => { if (document.hidden) hideQr(); };
  close.addEventListener("click", () => finish());
  document.addEventListener("keydown", onKey, true);
  window.addEventListener("blur", onBlur);
  document.addEventListener("visibilitychange", onHidden);

  draw();
  stage.append(root);
  if (options.source === "pointer" && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
    root.animate([{ opacity: 0, transform: "translateY(0.5rem)" }, { opacity: 1, transform: "none" }], { duration: 160, easing: EASE_OUT });
  }
  (options.source === "keyboard" ? (body.querySelector<HTMLElement>("button") ?? close) : root).focus({ preventScroll: true });
  return { close: finish, root };
}
