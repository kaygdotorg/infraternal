// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The screens a person meets while a server moves to a new address (D478, #784). They are MOCKUPS: the preview build opens
 * them at `?mock=1&proto=move&scene=<name>`, and nothing here talks to a server or a passkey.
 *
 * - `handoff` / `handoff-done`: on the OLD address. The browser hands its keys and session to the new address. No tap.
 * - `fallback`: the browser has nothing to hand over (a new device, cleared storage). It offers the QR code, the recovery key
 *   and the old passkey.
 * - `qr`: on the NEW address. A QR code that a signed-in device scans (D152, D153: valid for 60 seconds).
 * - `recovery`: on the NEW address. The recovery key. The wait of D113 still applies, and the screen says so.
 * - `passkey` / `passkey-done`: on the NEW address. The person makes one new passkey (one tap).
 *
 * The cards use the sign-in card, its buttons, the key/value list (for the address pair and the choice rows), the copy
 * command and the status line. Only the words and the order are new. What wakes up: the handoff scene runs two timers
 * (one short wait, then the result) and stops. Nothing polls.
 */
import { createKeyValueList } from "../../../packages/ui/src/kv-list";
import { statusLine } from "../../../packages/ui/src/status-line";
import { swapCard } from "./auth-motion";
import { BRAND_MARK } from "./auth-marks";
import { inviteQr } from "./canvas/people/qr";
import { OLD_ADDRESS, SUGGESTED_ADDRESS } from "./shell/sections/move-preview";

/** Every scene of the mockup, in the order a person can meet them. */
export const MOVE_SCENES = ["handoff", "handoff-done", "fallback", "qr", "recovery", "passkey", "passkey-done"] as const;
/** One scene. */
export type MoveScene = typeof MOVE_SCENES[number];

/** The scene named by `?scene=`, or the first one. */
export function sceneFromQuery(query: URLSearchParams): MoveScene {
  return MOVE_SCENES.find((scene) => scene === query.get("scene")) ?? "handoff";
}

/** The words and the body of one scene. A body fills the card between the lede and the footer. */
interface Page {
  readonly eyebrow: string;
  readonly title: string;
  readonly lede: string;
  /** Draws the body and returns what to release. */
  body?(host: HTMLElement, go: (scene: MoveScene) => void): () => void;
  /** The one button that goes forward, and where it goes. Absent when the card has none. */
  readonly primary?: { label: string; to: MoveScene };
  /** A quiet button on the left, and where it goes. */
  readonly back?: { label: string; to: MoveScene };
}

/** The address pair, as two facts in the shared list. */
function addressPair(host: HTMLElement, from: string, to: string): () => void {
  const list = createKeyValueList("Addresses");
  list.set([{ key: "From", value: from }, { key: "To", value: to, mark: "ok" }], true);
  host.append(list.root);
  return () => list.dispose();
}

/** Makes the example code shown by the QR scene: three finder squares and a fixed scatter. Not a real code. */
function exampleRows(): string[] {
  const side = 29;
  const grid = Array.from({ length: side }, () => Array<string>(side).fill("0"));
  let seed = 0x2f6e2b1;
  for (let y = 0; y < side; y++) for (let x = 0; x < side; x++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    grid[y]![x] = seed >>> 28 > 7 ? "1" : "0";
  }
  const finder = (ox: number, oy: number): void => {
    for (let y = -1; y <= 7; y++) for (let x = -1; x <= 7; x++) {
      const gx = ox + x, gy = oy + y;
      if (gx < 0 || gy < 0 || gx >= side || gy >= side) continue;
      const edge = x === 0 || x === 6 || y === 0 || y === 6;
      const core = x >= 2 && x <= 4 && y >= 2 && y <= 4;
      grid[gy]![gx] = x >= 0 && x <= 6 && y >= 0 && y <= 6 && (edge || core) ? "1" : "0";
    }
  };
  finder(0, 0); finder(side - 7, 0); finder(0, side - 7);
  return grid.map((row) => row.join(""));
}

/** The choices of the fallback card, as wide pressable rows of the shared list. */
function choices(host: HTMLElement, go: (scene: MoveScene) => void): () => void {
  const list = createKeyValueList("Ways to sign in");
  list.set([
    { wide: true, key: "", value: "Scan a QR code with a device that is signed in", press: { tip: "Show the QR code", run: () => go("qr") } },
    { wide: true, key: "", value: "Use your recovery key", press: { tip: "Enter the recovery key", run: () => go("recovery") } },
    { wide: true, key: "", value: "Sign in with your old passkey", press: { tip: "Use the passkey you made for the old address", run: () => go("passkey") } },
  ], true);
  host.append(list.root);
  return () => list.dispose();
}

/** The handoff card: the keys move while the person watches the two addresses. Two timers, then still. */
function handoff(host: HTMLElement): () => void {
  const release = addressPair(host, OLD_ADDRESS, SUGGESTED_ADDRESS);
  const status = document.createElement("div");
  status.setAttribute("role", "status");
  status.className = "auth-move-status";
  host.append(status);
  const line = statusLine(status);
  line.set("idle", "Moving your keys…");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const timer = window.setTimeout(() => { line.set("ok", `Moved. Opening ${SUGGESTED_ADDRESS}`); }, reduce ? 100 : 1400);
  return () => { window.clearTimeout(timer); release(); };
}

/** Every scene. Words follow the owner's Simplified Technical English rule. */
const PAGES: Readonly<Record<MoveScene, Page>> = {
  handoff: {
    eyebrow: "this server moved", title: "Moving to a new address",
    lede: "Your keys move to the new address by themselves. You do not need to tap anything.",
    body: handoff,
  },
  "handoff-done": {
    eyebrow: "this server moved", title: "Moved to a new address",
    lede: "Your keys and your sign-in are on the new address now.",
    body: (host) => addressPair(host, OLD_ADDRESS, SUGGESTED_ADDRESS),
    primary: { label: `Open ${SUGGESTED_ADDRESS}`, to: "passkey" },
  },
  fallback: {
    eyebrow: "this server moved", title: "This browser needs to sign in again",
    lede: `This browser has no keys for ${OLD_ADDRESS}. Sign in on ${SUGGESTED_ADDRESS} in one of these ways.`,
    body: choices,
  },
  qr: {
    eyebrow: SUGGESTED_ADDRESS, title: "Scan with a signed-in device",
    lede: "Open infraternal on a device that is signed in. Scan this code. You confirm on that device.",
    body(host) {
      const frame = document.createElement("div");
      frame.className = "auth-move-qr";
      const code = inviteQr(exampleRows());
      code.setAttribute("aria-label", "QR code (example)");
      const caption = document.createElement("p");
      caption.className = "auth-hint";
      caption.textContent = "Valid for 60 seconds. Firefox on Linux.";
      frame.append(code, caption);
      host.append(frame);
      return () => frame.remove();
    },
    back: { label: "← other ways", to: "fallback" },
  },
  recovery: {
    eyebrow: SUGGESTED_ADDRESS, title: "Use your recovery key",
    lede: "Enter the 24 words you saved. Recovery waits 24 hours. A signed-in device can cancel it.",
    body(host) {
      const label = document.createElement("label");
      label.className = "auth-label";
      label.textContent = "Recovery key";
      const field = document.createElement("textarea");
      field.className = "auth-input auth-mono auth-move-words";
      field.rows = 4;
      field.placeholder = "word1 word2 word3 …";
      field.autocomplete = "off";
      field.spellcheck = false;
      label.append(field);
      host.append(label);
      return () => label.remove();
    },
    primary: { label: "Start recovery", to: "fallback" },
    back: { label: "← other ways", to: "fallback" },
  },
  passkey: {
    eyebrow: SUGGESTED_ADDRESS, title: "Make a passkey for this address",
    lede: "One tap. Your other devices get it by themselves if your passkey provider syncs. A security key needs its own tap.",
    body: (host) => {
      const list = createKeyValueList("Until then");
      list.set([{ wide: true, key: "", value: "Your old passkey still signs you in until the move ends.", mark: "ok" }], true);
      host.append(list.root);
      return () => list.dispose();
    },
    primary: { label: "Make passkey", to: "passkey-done" },
    back: { label: "Later", to: "passkey-done" },
  },
  "passkey-done": {
    eyebrow: SUGGESTED_ADDRESS, title: "Passkey made",
    lede: "Next time, sign in on this address with the new passkey.",
    primary: { label: "Open infraternal", to: "passkey-done" },
  },
};

/** Draws the scene in `host` and returns what to release. A click on a button moves to its scene and keeps `?scene=` in step. */
export function mountMoveScreens(host: HTMLElement, first: MoveScene): () => void {
  let release = (): void => {};
  const show = (scene: MoveScene, direction: 1 | -1 | 0): void => {
    const page = PAGES[scene];
    release();
    const url = new URL(location.href);
    url.searchParams.set("scene", scene);
    history.replaceState(null, "", url);
    swapCard(host, direction, () => {
      host.innerHTML = `<section class="auth-screen" aria-label="${page.title}"><section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="move-title">
        <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
        <p class="auth-eyebrow"></p><h1 id="move-title"></h1><p class="auth-lede"></p>
        <div class="auth-move-body"></div>
        <div class="auth-footer"><button class="auth-back" type="button"></button>${page.primary ? '<button class="auth-primary" type="button"><span></span></button>' : ""}</div>
      </section></section>`;
    });
    host.querySelector(".auth-eyebrow")!.textContent = page.eyebrow;
    host.querySelector("h1")!.textContent = page.title;
    host.querySelector(".auth-lede")!.textContent = page.lede;
    const back = host.querySelector<HTMLButtonElement>(".auth-back")!;
    back.hidden = !page.back;
    if (page.back) { back.textContent = page.back.label; back.addEventListener("click", () => show(page.back!.to, -1)); }
    const primary = host.querySelector<HTMLButtonElement>(".auth-primary");
    if (primary && page.primary) {
      primary.querySelector("span")!.textContent = page.primary.label;
      primary.addEventListener("click", () => show(page.primary!.to, 1));
    }
    const go = (next: MoveScene): void => show(next, 1);
    release = page.body?.(host.querySelector<HTMLElement>(".auth-move-body")!, go) ?? ((): void => {});
  };
  show(first, 0);
  return () => release();
}
