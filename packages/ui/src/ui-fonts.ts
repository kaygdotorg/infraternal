// SPDX-License-Identifier: AGPL-3.0-only
/** Size-adjusted faces for independently chosen interface roles. */
import { faceUrl, fontStack, LATIN_RANGE, loadFont, unavailableOffline, type MonoFont } from "./fonts";

/**
 * The x-height of each font's regular face as a share of the font size, measured on the shipped woff2 files with a 100 px
 * canvas (owner, 2026-12-02: Martian Mono is x-height 0.60 against Maple's 0.56, so it looked taller and wider). The
 * interface, heading and number roles draw a font through a size-adjusted copy of it (see {@link uiFamily}) so every
 * font's lowercase has Maple's height; the terminal keeps the size the person set.
 */
export const X_HEIGHT: Readonly<Record<string, number>> = {
  "maple-mono-nf": 0.56, "geist-mono": 0.53, "jetbrains-mono": 0.55, "ibm-plex-mono": 0.52, "source-code-pro": 0.49, "fira-code": 0.54,
  "cascadia-code": 0.52, "commit-mono": 0.54, "intel-one-mono": 0.47, "iosevka": 0.52, "hack": 0.55, "inconsolata": 0.46,
  "fantasque-sans-mono": 0.53, "0xproto": 0.55, "lilex": 0.52, "martian-mono": 0.6, "victor-mono": 0.57, "departure-mono": 0.55, "openmono": 0.52,
  "monaspace-neon": 0.52, "monaspace-argon": 0.52, "monaspace-xenon": 0.52, "monaspace-radon": 0.54, "monaspace-krypton": 0.51,
};
/** The x-height every font is brought to: Maple Mono's (the default). */
export const REFERENCE_X_HEIGHT = X_HEIGHT["maple-mono-nf"]!;

/** The `size-adjust` of a font, in percent, that gives its lowercase Maple's height (100 when it already has it or is unmeasured). */
export function uiSizeAdjust(font: MonoFont): number {
  const x = X_HEIGHT[font.id];
  return x ? Math.round((REFERENCE_X_HEIGHT / x) * 1000) / 10 : 100;
}

/** The family a UI role draws: the font itself when it needs no adjusting, else its size-adjusted copy ("Martian Mono UI"). */
export function uiFamily(font: MonoFont): string {
  return uiSizeAdjust(font) === 100 ? font.family : `${font.family} UI`;
}

/** The style element that holds the size-adjusted copies of the fonts that were loaded. */
let uiFaces: HTMLStyleElement | undefined;
/** Font IDs whose adjusted face is registered in this document. */
const adjusted = new Set<string>();

/** Adds the adjusted upright faces once, when a UI role or its font picker needs them. */
export async function loadUiFont(font: MonoFont): Promise<void> {
  const adjust = uiSizeAdjust(font);
  if (adjust === 100) return loadFont(font);
  if (!adjusted.has(font.id)) {
    const upright = font.faces.filter(({ style }) => style === "normal");
    // Offline with no copy on the device (#1005): no rule, so nothing is fetched and the stack's fallback draws the role.
    // The font is not marked, so a later call while online adds the faces; interface text simply reflows then.
    if (await unavailableOffline(font, upright)) return;
    if (adjusted.has(font.id)) return loadUiFont(font);
    adjusted.add(font.id);
    uiFaces ??= document.head.appendChild(Object.assign(document.createElement("style"), { id: "ui-size-adjusted-faces" }));
    const rules = upright.map((source) =>
      `@font-face{font-family:"${uiFamily(font)}";src:url("${faceUrl(source)}") format("woff2");font-style:${source.style};font-weight:${source.weight};size-adjust:${adjust}%;unicode-range:${LATIN_RANGE};}`);
    uiFaces.append(rules.join(""));
  }
  await Promise.all(font.range.map((weight) => document.fonts.load(`${weight} 14px "${uiFamily(font)}"`)));
}

/** The font-family list for an interface, heading or number role: the size-adjusted copy first (see {@link uiFamily}). */
export function uiFontStack(font: MonoFont): string {
  return fontStack({ ...font, family: uiFamily(font) });
}
