/** Curated UI and terminal palettes; one theme keeps both color systems coherent. */
import { entityPaletteCss } from "./entity-palette";

import { contrastRatio, hexToOklab, oklabToHex } from "./color";

export type Ansi = [string, string, string, string, string, string, string, string];

export interface Theme {
  name: string;
  dark: boolean;
  bg: string;
  fg: string;
  fg2: string;
  fg3: string;
  accent: string;
  ok: string;
  ansi: Ansi;
  bright: Ansi;
}

const theme = (
  name: string,
  dark: boolean,
  bg: string,
  fg: string,
  fg2: string,
  fg3: string,
  accent: string,
  ok: string,
  ansi: Ansi,
  bright: Ansi,
): Theme => ({ name, dark, bg, fg, fg2, fg3, accent, ok, ansi, bright });

/**
 * A scheme written compactly (the D329 additions): `main` is "bg fg fg2 fg3 accent ok", `ansi` and `bright` are eight colours each, all as six hex digits without
 * the `#`. The same {@link Theme} as `theme(...)` makes; only the table is smaller, which matters because this module is on the critical path (D188).
 */
const scheme = (name: string, dark: boolean, main: string, ansi: string, bright: string): Theme => {
  const hex = (list: string): string[] => list.split(" ").map((h) => `#${h}`);
  const [bg, fg, fg2, fg3, accent, ok] = hex(main) as [string, string, string, string, string, string];
  return theme(name, dark, bg, fg, fg2, fg3, accent, ok, hex(ansi) as Ansi, hex(bright) as Ansi);
};

/**
 * Theme values are the approved mockup palettes; community ANSI colours stay recognizable. The schemes after Dracula are D329's additions: each starts
 * from its upstream palette, then D80 and D365 repair text contrast by moving OKLab lightness only (`theme-audit.ts`; the generator is
 * `scripts/theme-palettes.ts` and the log is docs/design/THEME-AUDIT.md). Their sources and licences are in THIRD_PARTY_NOTICES.md.
 */
export const THEMES: Record<string, Theme> = {
  paper: theme("Paper", false, "#f6f6f4", "#1d1d1f", "#65656a", "#707075", "#3d63dd", "#00823c",
    ["#2a2a2d", "#bf3228", "#00773b", "#8c5d00", "#2f5fd0", "#8a3fc0", "#007182", "#707076"],
    ["#65656a", "#bb3731", "#007632", "#8e5d00", "#3660cc", "#8e44bf", "#007185", "#1d1d1f"]),
  ink: theme("Ink", true, "#0d0e10", "#ececee", "#8d8d93", "#818187", "#7a9cff", "#3ccf7e",
    ["#797b7e", "#ff7b72", "#7ee2a8", "#f2cc60", "#8ab4ff", "#d2a8ff", "#76e3ea", "#c9c9ce"],
    ["#7a7a80", "#ffa198", "#a6f0c4", "#f8e3a1", "#b3ccff", "#e2c5ff", "#b3f0f4", "#ffffff"]),
  latte: theme("Catppuccin Latte", false, "#eff1f5", "#484b65", "#616379", "#696d7b", "#8839ef", "#177f00",
    ["#5c5f77", "#c90032", "#017400", "#9c5000", "#0e57e5", "#a6378c", "#006e75", "#696d7a"],
    ["#616379", "#ca022e", "#007500", "#995200", "#3255e4", "#a83689", "#006e77", "#6a6d78"]),
  mocha: theme("Catppuccin Mocha", true, "#1e1e2e", "#cdd6f4", "#a6adc8", "#8b8fa6", "#cba6f7", "#a6e3a1",
    ["#83869b", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#bac2de"],
    ["#82869c", "#f37799", "#89d88b", "#ebd391", "#74a8fc", "#f2aede", "#6bd7ca", "#a6adc8"]),
  dawn: theme("Rosé Pine Dawn", false, "#faf4ed", "#4f4a71", "#676381", "#726e7f", "#a95855", "#3a7883",
    ["#766e67", "#9c4d64", "#286983", "#9b5400", "#306f7a", "#735d8a", "#9e4f4d", "#575279"],
    ["#726d7e", "#9c4d64", "#286983", "#9b5400", "#306f7a", "#735d8a", "#9e4f4d", "#575279"]),
  rosepine: theme("Rosé Pine", true, "#191724", "#e0def4", "#908caa", "#8a86a4", "#ebbcba", "#9ccfd8",
    ["#817e9a", "#eb6f92", "#5294b0", "#f6c177", "#9ccfd8", "#c4a7e7", "#ebbcba", "#e0def4"],
    ["#827e9b", "#eb6f92", "#5294b0", "#f6c177", "#9ccfd8", "#c4a7e7", "#ebbcba", "#e0def4"]),
  nord: theme("Nord", true, "#2e3440", "#eceff4", "#d8dee9", "#99a7c0", "#88c0d0", "#a3be8c",
    ["#949cae", "#ef8b93", "#a3be8c", "#ebcb8b", "#8caccc", "#c39cbc", "#88c0d0", "#e5e9f0"],
    ["#919cb3", "#ef8b93", "#a3be8c", "#ebcb8b", "#8caccc", "#c39cbc", "#8fbcbb", "#eceff4"]),
  tokyo: theme("Tokyo Night", true, "#1a1b26", "#c0caf5", "#a9b1d6", "#818bb7", "#7aa2f7", "#9ece6a",
    ["#82838e", "#f7768e", "#9ece6a", "#e0af68", "#7aa2f7", "#bb9af7", "#7dcfff", "#a9b1d6"],
    ["#7a83a6", "#f7768e", "#9ece6a", "#e0af68", "#7aa2f7", "#bb9af7", "#7dcfff", "#c0caf5"]),
  gruvbox: theme("Gruvbox", true, "#282828", "#ebdbb2", "#bdae93", "#a4978b", "#fabd2f", "#b8bb26",
    ["#8f8f8f", "#ff6a59", "#a09f27", "#d79921", "#64a4a7", "#d381a6", "#72a874", "#a89984"],
    ["#9b8c7d", "#ff6a52", "#b8bb26", "#fabd2f", "#83a598", "#d3869b", "#8ec07c", "#ebdbb2"]),
  dracula: theme("Dracula", true, "#282a36", "#f8f8f2", "#bfbfd0", "#899acf", "#bd93f9", "#50fa7b",
    ["#90919e", "#ff6f6c", "#50fa7b", "#f1fa8c", "#bd93f9", "#ff79c6", "#8be9fd", "#f8f8f2"],
    ["#7f90c4", "#ff6e6e", "#69ff94", "#ffffa5", "#d6acff", "#ff92df", "#a4ffff", "#ffffff"]),
  // Solarized (Ethan Schoonover), base3 background
  "solarized-light": scheme("Solarized Light", false, "fdf6e3 3e535a 5f747c 667373 0075bb 667800",
    "073642 d72d2b 667800 946900 0075bb cd2f7d 007f77 767160",
    "5f747c c6131a 677800 936900 0075bb be1c70 007f77 3e535a"),
  // Solarized (Ethan Schoonover), base03 background
  "solarized-dark": scheme("Solarized Dark", true, "002b36 b1c0bf 899a9c 849ba2 3b9de4 8ca015",
    "6894a2 ff6258 8ca015 bc9015 3194db ef5299 2aa198 eee8d5",
    "849ba2 fa5149 97ac29 c89c29 3d9ee6 ef539a 43b4ab b1c0bf"),
  // Everforest (sainnhe), light medium
  "everforest-light": scheme("Everforest Light", false, "fdf6e3 45535a 667565 6a7365 677800 677800",
    "5c6a72 d43034 677800 9f6300 1378a7 b74495 008159 75715e",
    "667565 d43235 667800 9f6400 1378a8 b74596 008158 45535a"),
  // Everforest (sainnhe), dark medium
  "everforest-dark": scheme("Everforest Dark", true, "2d353b dbceb2 9da9a0 9faa9d a7c080 a7c080",
    "929ea5 f1888a a7c080 dbbc7f 7fbbb3 d699b6 83c092 d3c6aa",
    "9faa9d fb9192 bad393 efcf92 92cec6 eaacc9 96d3a5 dbceb2"),
  // Kanagawa (rebelot), Lotus
  "kanagawa-lotus": scheme("Kanagawa Lotus", false, "f2ecbc 4b4b5b 43436c 6b6a62 4d699b 587137",
    "1f1f28 bf374c 587137 716b39 4d699b a34d6b 4e706a 5d6b73",
    "43436c b32b42 587137 66602e 3d5888 9f4968 486a64 4b4b5b"),
  // Kanagawa (rebelot), Wave
  "kanagawa-wave": scheme("Kanagawa Wave", true, "1f1f28 dcd7ba c8c093 919088 7e9cd8 98bb6c",
    "86868f e46876 98bb6c e6c384 7e9cd8 957fb8 7aa89f c8c093",
    "919088 fb3d36 98bb6c e6c384 7fb4ca 938aa9 7aa89f dcd7ba"),
  // Ayu (ayu-theme), light
  "ayu-light": scheme("Ayu Light", false, "fafafa 50555a 707378 6d747c a46400 567f00",
    "000000 d13c3f 567f00 a46400 0078bd 8a61b1 008361 737373",
    "707378 d13b3f 567f00 a46500 0078be 8a61b1 008360 50555a"),
  // Ayu (ayu-theme), dark
  "ayu-dark": scheme("Ayu Dark", true, "0b0e14 bfbdb6 8a9199 7b818c e6b450 aad94c",
    "757b84 d95757 aad94c e6b450 59c2ff d2a6ff 95e6cb c7c7c7",
    "7b818c ee6a69 bded62 fac764 6ed6ff e6b9ff a9fadf bfbdb6"),
  // GitHub Primer, light
  "github-light": scheme("GitHub Light", false, "ffffff 1f2328 59636e 6d7784 0969da 1a7f37",
    "24292f cf222e 1a7f37 9a6700 0969da 8250df 1b7c83 6e7781",
    "59636e b9001b 006d25 875600 0056c6 713cca 006a71 1f2328"),
  // GitHub Primer, dark
  "github-dark": scheme("GitHub Dark", true, "0d1117 e6edf3 9198a1 7c848f 4493f8 3fb950",
    "767d87 ff7b72 3fb950 d29922 58a6ff bc8cff 39c5cf b1bac4",
    "7c848f ffa198 56d364 e3b341 79c0ff d2a8ff 56d4dd e6edf3"),
  // Flexoki (Steph Ango), light (the 600 steps on paper)
  "flexoki-light": scheme("Flexoki Light", false, "fffcf0 100f0f 6f6e69 76746c 205ea6 637d03",
    "100f0f af3029 637d03 966d00 205ea6 a02f6f 22817a 6f6e69",
    "6f6e69 9a1916 556e00 966d00 094c93 8c195e 00716a 100f0f"),
  // Flexoki (Steph Ango), dark (the 400 steps on black)
  "flexoki-dark": scheme("Flexoki Dark", true, "100f0f cecdc3 878580 83827f 4587c0 879a39",
    "7c7b7a db5649 879a39 d0a215 4385be ce5d97 3aa99f cecdc3",
    "83827f e66053 99ad4d e4b536 5597d2 e370aa 50bcb2 cecdc3"),
  // Gruvbox (morhetz), light medium
  "gruvbox-light": scheme("Gruvbox Light", false, "fbf1c7 3c3836 665c54 786b60 9c5f00 757005",
    "766d47 9d0006 757005 9c5f00 076678 8f3f71 407956 786b60",
    "665c54 cc241d 737100 9b6000 36777a a25478 467948 3c3836"),
  // Tokyo Night (folke/tokyonight.nvim), day
  "tokyo-day": scheme("Tokyo Night Day", false, "e1e2e7 1b3f9b 51619e 5b6289 0961cb 506d31",
    "636468 c90043 506d31 7e5f31 0961cb 833bd8 006c92 51619e",
    "51619e c90043 476428 7a5b2d 0861cb 823ad8 005f85 1b3f9b"),
  // Catppuccin, Frappé
  frappe: scheme("Catppuccin Frappé", true, "303446 c6d0f5 a5adce 9fa6c2 ca9ee6 a6d189",
    "969db5 f08a8c a6d189 e5c890 8caaee f4b8e4 81c8be b5bfe2",
    "9fa6c2 fc9596 b9e59c f9dca3 9ebdff ffcbf8 94dcd1 c6d0f5"),
  // Catppuccin, Macchiato
  macchiato: scheme("Catppuccin Macchiato", true, "24273a cad3f5 a5adcb 9298b3 c6a0f6 a6da95",
    "898ea7 ed8796 a6da95 eed49f 8aadf4 f5bde6 8bd5ca b8c0e0",
    "9298b3 ff9aa9 b9eea8 ffe8b2 9cc0ff ffd0fa 9ee9dd cad3f5"),
  // Night Owl (Sarah Drasner), Light Owl
  "owl-light": scheme("Light Owl", false, "fbfbfb 403f53 5d5f77 6d7484 4270cf 00845e",
    "403f53 d73535 00845e 996b00 4270cf 994cc3 008186 737373",
    "5d5f77 c82429 007f59 996b00 3764c2 8739af 008186 403f53"),
  // Night Owl (Sarah Drasner), Night Owl
  "owl-night": scheme("Night Owl", true, "011627 d6deeb a1b0c3 6a89a3 82aaff addb67",
    "678297 ef5350 addb67 ecc48d 82aaff c792ea 7fdbca ffffff",
    "6a89a3 ff6762 c0ef7b ffd8a0 94bdff dba5fe 93efdd d6deeb"),
};

/** Mixes one curated hex color toward another (`left` to `right`, in sRGB, as six-digit hex) to derive theme-matched surfaces. */
export function mix(left: string, right: string, amount: number): string {
  const channels = (hex: string) => [1, 3, 5].map((index) => parseInt(hex.slice(index, index + 2), 16));
  const [from, to] = [channels(left), channels(right)];
  return `#${from.map((value, index) => Math.round(value + ((to[index] ?? value) - value) * amount).toString(16).padStart(2, "0")).join("")}`;
}

/** The floating-card material of one theme and level: the fill, the line, the shadows and the composite the contrast audit measures. Made by {@link overlayMaterial}; carries no text shadow (TASTE: no glow behind text). */
export interface OverlayMaterial {
  overlay: string;
  /** Large floating panels (the sidebar): thinner than pills so content visibly blurs through. */
  overlayPanel: string;
  overlaySolid: string;
  overlayLine: string;
  shadow: string;
  largeShadow: string;
  /** The shadow of a window inside a scrolling column: it must end inside the column's 14 px padding and the viewport's edge (2 px on a full-width phone window), because the scroller clips whatever lies beyond it and a clipped shadow shows as a square backing behind the rounded card. */
  columnShadow: string;
  surface: string;
}

/**
 * How much of what is behind shows through, in four named levels, for the two kinds of surface (the owner's
 * approved values). Cards are the floating material (popovers, palette, sidebar, pills, toasts); windows are the
 * terminal and other window cards. `dark` and `light` are the fill's opacity on a dark and on a light theme;
 * `blur` is the backdrop blur in CSS pixels. Only Frosted blurs windows (many large blurred windows cost frames
 * and memory), and only the windows on screen (see canvas/memory.ts). Solid paints no transparency and no blur at
 * all. Levels apply through one token write (`applyTheme`); nothing runs per frame.
 */
export const LEVEL_NAMES = ["Solid", "Tinted", "Clear", "Frosted"] as const;
export interface Level { dark: number; light: number; blur: number }
export const CARD_LEVELS: Record<number, Level> = {
  1: { dark: 1, light: 1, blur: 0 },
  2: { dark: 0.7, light: 0.78, blur: 8 },
  3: { dark: 0.4, light: 0.5, blur: 24 },
  4: { dark: 0.2, light: 0.3, blur: 32 },
};
export const WINDOW_LEVELS: Record<number, Level> = {
  1: { dark: 1, light: 1, blur: 0 },
  2: { dark: 0.85, light: 0.9, blur: 0 },
  3: { dark: 0.65, light: 0.75, blur: 0 },
  4: { dark: 0.45, light: 0.55, blur: 24 },
};
/** Cards default to Tinted, windows to Solid. */
export const DEFAULT_CARD = 2;
export const DEFAULT_WINDOW = 1;
export const levelName = (level: number): string => LEVEL_NAMES[level - 1] ?? LEVEL_NAMES[0];

/** The colour of the glass tint for a theme: the page colour lifted toward white (a little on dark themes, a lot on light). */
export const glassTint = (active: Theme): string => mix(active.bg, "#ffffff", active.dark ? 0.06 : 0.6);

/** How far the sidebar's tone sits from the page colour, as a change of OKLab lightness. The owner's "soft" option (D488, J1960): calm, but still a second tone. */
export const SIDEBAR_TONE_STEP = 0.025;
/** The lowest contrast the quiet text roles (`fg-2`, `fg-3`) may fall to on the sidebar's tone: the AA floor for body text. */
export const SIDEBAR_TEXT_FLOOR = 4.5;
/** The page lightness above which a light theme has no room to go lighter, so its sidebar goes darker instead. */
const SIDEBAR_LIGHT_CEILING = 0.975;

/**
 * The second tone of the app shell: the colour of the sidebar (and the phone drawer) on a solid background, so the sidebar reads
 * as its own surface beside the windows (J1960, D488). It is the page colour with its OKLab lightness moved by
 * {@link SIDEBAR_TONE_STEP}, keeping hue and chroma. A dark theme goes lighter. A light theme also goes lighter, which can only
 * raise the contrast of its text (the quiet text of every light theme is tuned to sit at the AA floor on the page, so a darker
 * sidebar would break it); a light theme with no room above it (page lightness over {@link SIDEBAR_LIGHT_CEILING}) goes darker
 * instead. The move is shortened when needed so that `fg-2` and `fg-3` keep {@link SIDEBAR_TEXT_FLOOR} on the tone, or the
 * contrast they already have on the page when that is lower: a theme is never made less readable than it was. A theme with no
 * room either way gets the page colour back, which is no second tone. Gradient, shader and picture backgrounds do not use it:
 * they keep the glass tint (D365). The result is written as `--bg-side`. Ink gets #121316 and Paper #fefefc.
 */
export function sidebarTone(active: Theme): string {
  const floor = (tone: string): number => Math.min(contrastRatio(active.fg2, tone), contrastRatio(active.fg3, tone));
  const needed = Math.min(SIDEBAR_TEXT_FLOOR, floor(active.bg));
  const [lightness, a, b] = hexToOklab(active.bg);
  const sign = active.dark || lightness < SIDEBAR_LIGHT_CEILING ? 1 : -1;
  const at = (amount: number): string => oklabToHex([lightness + sign * amount, a, b]);
  if (floor(at(SIDEBAR_TONE_STEP)) >= needed) return at(SIDEBAR_TONE_STEP);
  // The contrast falls steadily as the tone moves away from the page colour, so bisection finds the last amount that holds.
  let [ok, bad] = [0, SIDEBAR_TONE_STEP];
  for (let i = 0; i < 12; i++) {
    const middle = (ok + bad) / 2;
    if (floor(at(middle)) >= needed) ok = middle; else bad = middle;
  }
  return at(ok);
}

/** A level's own opacity for a theme (before any contrast floor, see `glassFor` in `glass-rules.on-demand.ts`). */
export const levelOpacity = (active: Theme, level: number): number => {
  const glass = CARD_LEVELS[level] ?? CARD_LEVELS[DEFAULT_CARD]!;
  return active.dark ? glass.dark : glass.light;
};

/**
 * The floating-card material of one level for a theme: the tint (kept close to the palette on dark themes),
 * the shadows, and `surface`, the alpha composite over the page colour that the contrast audit measures cards against.
 * The text colours that go with the tint's opacity come from {@link glassFor}.
 */
export function overlayMaterial(active: Theme, level = DEFAULT_CARD): OverlayMaterial {
  const tinted = glassTint(active);
  // The one floating-card material (popover, flow card, confirmation, sidebar, toast): the page
  // behind must visibly show through, softly blurred. Secondary text over the busiest terminal
  // state stays above 4.5:1 through the glass solver (D365), which falls back to the theme's solid surface, never to a glow behind the text.
  const glass = CARD_LEVELS[level] ?? CARD_LEVELS[DEFAULT_CARD]!;
  const opacity = active.dark ? glass.dark : glass.light;
  const channels = (hex: string) => [1, 3, 5].map((index) => Number.parseInt(hex.slice(index, index + 2), 16));
  const rgb = (hex: string) => channels(hex).join(" ");
  const tint = channels(tinted);
  const background = channels(active.bg);
  const surface = `#${tint.map((channel, index) => Math.round(channel * opacity + background[index]! * (1 - opacity)).toString(16).padStart(2, "0")).join("")}`;

  return {
    overlay: `rgb(${rgb(tinted)} / ${opacity})`,
    overlayPanel: `rgb(${rgb(tinted)} / ${opacity})`,
    overlaySolid: mix(active.bg, "#ffffff", active.dark ? 0.07 : 0.7),
    overlayLine: `rgb(${rgb(active.fg)} / 0.09)`,
    shadow: active.dark
      ? "0 1px 1px rgb(0 0 0 / 0.3), 0 12px 32px -8px rgb(0 0 0 / 0.6)"
      : "0 1px 1px rgb(0 0 0 / 0.04), 0 8px 24px -6px rgb(0 0 0 / 0.12)",
    columnShadow: active.dark
      ? "0 1px 1px rgb(0 0 0 / 0.3), 0 6px 12px -10px rgb(0 0 0 / 0.6)"
      : "0 1px 1px rgb(0 0 0 / 0.04), 0 6px 12px -10px rgb(0 0 0 / 0.12)",
    largeShadow: active.dark
      ? "0 2px 3px rgb(0 0 0 / 0.34), 0 24px 56px -10px rgb(0 0 0 / 0.72)"
      : "0 2px 4px rgb(0 0 0 / 0.08), 0 20px 48px -8px rgb(0 0 0 / 0.24)",
    surface,
  };
}

/**
 * The glass levels as literal rules keyed by `data-card` / `data-window-level` / `data-scheme` on the root, written once.
 * A level change is then one attribute write that restyles only the elements these rules match. The same numbers as
 * custom properties on the root restyled every element of the page (measured: 10-26 ms against about 1 ms with
 * 1,800 elements), because every descendant inherits a changed custom property. Specificity is zero (`:where`), so
 * an instance that sets its own blur (the sign-in card) or the reduced-transparency rule still wins.
 */
let levelRules = false;
/** Every element that reads the card tint (see styles.css, tooltip.ts and the key tray's lock mark).
 *  The elements the glass rules style, and the ones `glass-under.on-demand.ts` watches. */
export const TINT_USERS = ".ui-overlay-surface, .ui-panel, .ui-pill, .ui-window-actions, .tip, .tip-arrow, .keybar button";
/**
 * The selector of a zero-specificity glass rule: one selector per entry of `users`, under a root that matches `root`. A list inside
 * one `:where()` has no class the browser can file the rule under, so each such rule is tested on every element of the page: with
 * a rule per theme and level that was 140 tests an element and two thirds of the time of any restyle (#691, D427).
 */
export const glassSelector = (root: string, users: string = TINT_USERS): string => users.split(", ").map((user) => `:where(${root}) :where(${user})`).join(", ");
/** The card tint of the theme on the page, for every level; written by {@link writeTintRules}. */
let tintSheet: CSSStyleSheet | undefined;
/** The theme `tintSheet` was written for. */
let tinted: Theme | undefined;
/**
 * Writes the card tint (`--overlay`) of `active`, which depends on theme and level. It is set on the elements that read it, not on
 * the root, so a level change restyles those few elements and not every element of the page. Only the theme on the page has rules:
 * a theme switch restyles everything anyway, and the rules of 30 themes were tested on every key, pill and card at each restyle.
 */
function writeTintRules(active: Theme): void {
  if (!tintSheet || tinted === active) return;
  tinted = active;
  tintSheet.replaceSync(Object.keys(CARD_LEVELS).map((level) => {
    const root = `:root[data-card="${levelName(Number(level)).toLowerCase()}"]`, { overlay } = overlayMaterial(active, Number(level));
    return `${glassSelector(root)} { --overlay: ${overlay}; } ${root} .keybar button::after { --overlay: ${overlay}; }`;
  }).join("\n"));
}
/** Writes the glass level rules (blur per level) once, as one adopted sheet; later calls do nothing. */
function installLevelRules(): void {
  if (levelRules || typeof CSSStyleSheet === "undefined") return;
  levelRules = true;
  const css: string[] = [];
  for (const [level, glass] of Object.entries(CARD_LEVELS)) {
    css.push(`${glassSelector(`:root[data-card="${levelName(Number(level)).toLowerCase()}"]`, ".ui-overlay-surface, .ui-panel, .ui-pill")} { --ui-overlay-blur: ${glass.blur}px; }`);
  }
  for (const [level, glass] of Object.entries(WINDOW_LEVELS)) {
    const name = levelName(Number(level)).toLowerCase();
    if (name === "solid") continue;
    for (const scheme of ["dark", "light"] as const) {
      css.push(`:root[data-window-level="${name}"][data-scheme="${scheme}"] .ui-window { background: color-mix(in srgb, var(--bg) ${Math.round(glass[scheme] * 100)}%, transparent); }`);
    }
    if (glass.blur) css.push(`:root[data-window-level="${name}"] .ui-window[data-onscreen] { -webkit-backdrop-filter: blur(${glass.blur}px); backdrop-filter: blur(${glass.blur}px); }`);
  }
  css.push(...entityPaletteCss());
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(css.join("\n"));
  tintSheet = new CSSStyleSheet();
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet, tintSheet];
}

/** Names of the glass variables a backdrop sampler may write on a `data-glass-under` element (see `glass-adapt.on-demand.ts`): the fill and each text role (the blur follows the surface's `data-glass-answer`). */
export const GLASS_ADAPT_VARS = { overlay: "--ui-glass-adapt-overlay", role: (role: string): string => `--ui-glass-adapt-${role}` } as const;

/** The adaptive chunk once it has loaded (it carries the rules writer); `undefined` until then. */
let rulesModule: typeof import("./glass-adapt.on-demand") | undefined;
/**
 * Set once the rules chunk has been requested, whether it is still loading, loaded or failed. Each `applyTheme` calls
 * {@link glassRules}, so without this flag a pending or dead chunk would be requested again on every theme change, and a
 * failure would be logged once per call. Only the contrast layer depends on the chunk: the theme's own colours are written by
 * `applyTheme` itself and stay on screen, so a failure is logged once and never retried.
 */
let rulesRequested = false;
/**
 * Puts the glass contrast rules (D365) in place for the theme and card level last applied. The solver that works them out is in
 * an on-demand chunk (`glass-rules.on-demand.ts`, loaded together with the adaptive code of `glass-adapt.on-demand.ts`, which uses
 * the same solver and re-exports it), so the critical path carries no contrast arithmetic: the chunk is
 * requested by the first `applyTheme`, at the start of boot, in parallel with the first paint, and writes the rules as soon as it
 * arrives (and `data-glass-rules` on the root says so). After that every call is a synchronous write, only when the theme changed.
 */
function glassRules(): void {
  if (rulesModule) rulesModule.installGlassRules();
  else if (!rulesRequested) {
    // `catch` covers both a failed chunk load and an error thrown by the first `installGlassRules`; either way the theme's own
    // colours are already on the root, so the page stays usable and the rejection is reported here rather than left unhandled.
    rulesRequested = true;
    void import("./glass-adapt.on-demand")
      .then((m) => { rulesModule = m; m.installGlassRules(); })
      .catch((error: unknown) => console.warn("infraternal: glass contrast rules did not load; theme colours stay in place", error));
  }
}

/** Whether the watcher that finds what is under glass surfaces (`glass-under.on-demand.ts`) has been requested. */
let watcherRequested = false;
/**
 * Requests the glass watcher once; it is an on-demand chunk like the rules, and scans the surfaces already on the page when it starts.
 * A failed load is logged once and not retried: without the watcher a glass surface keeps the static floor (`data-glass-under` is
 * never set), which is correct over anything, just less adaptive.
 */
function glassWatcher(): void {
  if (watcherRequested || typeof document === "undefined") return;
  watcherRequested = true;
  void import("./glass-under.on-demand")
    .then((m) => m.watchGlassSurfaces())
    .catch((error: unknown) => console.warn("infraternal: glass surface watcher did not load; glass uses its static floor", error));
}

/** The theme and card level `applyTheme` last applied; the sampler reads them to solve for what it sees. */
let applied: { theme: Theme; level: number } | undefined;
/** The active theme and card level (Ink and Tinted until `applyTheme` has run). */
export const activeGlass = (): { theme: Theme; level: number } => applied ?? { theme: THEMES.ink!, level: DEFAULT_CARD };

/** Applies UI tokens and mesh source hues; derived surfaces stay coherent with the theme. */
export function applyTheme(active: Theme, root: HTMLElement, cardLevel = DEFAULT_CARD, windowLevel = DEFAULT_WINDOW): void {
  const style = root.style;
  const rgb = (hex: string) => [1, 3, 5].map((index) => parseInt(hex.slice(index, index + 2), 16)).join(" ");
  const overlay = overlayMaterial(active, cardLevel);
  // Windows: a translucent fill (no blur except at Frosted). The data attributes let CSS skip the filter and the
  // alpha entirely at Solid, so the default paints exactly what an opaque card paints.
  installLevelRules();
  writeTintRules(active);
  applied = { theme: active, level: cardLevel };
  glassRules();
  glassWatcher();
  root.dataset.scheme = active.dark ? "dark" : "light";
  root.dataset.card = levelName(cardLevel).toLowerCase();
  root.dataset.windowLevel = levelName(windowLevel).toLowerCase();
  style.setProperty("--bg", active.bg);
  style.setProperty("--bg-side", sidebarTone(active));
  style.setProperty("--fg", active.fg);
  style.setProperty("--fg-2", active.fg2);
  style.setProperty("--fg-3", active.fg3);
  style.setProperty("--accent", active.accent);
  style.setProperty("--accent-soft", `rgb(${rgb(active.accent)} / 0.16)`);
  style.setProperty("--accent-fg", active.dark ? active.bg : "#ffffff");
  style.setProperty("--ok", active.ok);
  // Selected text in the interface uses the terminal's pair, so a selection reads the same everywhere (D380).
  const selection = selectionColors(active);
  style.setProperty("--selection-bg", selection.background);
  style.setProperty("--selection-fg", selection.foreground);
  // The canvas backdrop: the gradient shows everywhere at this strength, and the dots are light marks (a brighter
  // tint of the gradient on dark themes, a deeper one on light themes) at a low opacity.
  style.setProperty("--gradient-opacity", active.dark ? "0.46" : "0.32");
  style.setProperty("--dot-opacity", active.dark ? "0.4" : "0.34");
  style.setProperty("--dot-color", active.dark ? "color-mix(in oklab, var(--mesh-3) 40%, white)" : "color-mix(in oklab, var(--mesh-3) 55%, black)");
  style.setProperty("--warn", active.ansi[3]); // the theme's amber: slow links, approximate screens
  style.setProperty("--danger", active.ansi[1]);
  style.setProperty("--danger-fill", dangerFill(active));
  const themeId = Object.keys(THEMES).find((key) => THEMES[key] === active);
  if (themeId) root.dataset.theme = themeId;
  style.setProperty("--overlay-solid", overlay.overlaySolid);
  style.setProperty("--overlay-line", overlay.overlayLine);
  style.setProperty("--shadow", overlay.shadow);
  style.setProperty("--overlay-shadow-large", overlay.largeShadow);
  style.setProperty("--shadow-column", overlay.columnShadow);
  // Elevation for lifted in-page cards (a flow card over its window): a tight contact
  // shadow plus a wide ambient one. Not glass: no highlight, no blur.
  style.setProperty("--elevation", active.dark
    ? "0 0 0 1px rgb(0 0 0 / 0.35), 0 1px 2px rgb(0 0 0 / 0.5), 0 8px 20px -6px rgb(0 0 0 / 0.5), 0 36px 90px -18px rgb(0 0 0 / 0.8)"
    : "0 0 0 1px rgb(0 0 0 / 0.05), 0 1px 2px rgb(0 0 0 / 0.1), 0 8px 20px -6px rgb(0 0 0 / 0.14), 0 36px 90px -18px rgb(0 0 0 / 0.32)");
  style.setProperty("--overlay-highlight", `rgb(255 255 255 / ${active.dark ? "0.32" : "0.78"})`);
  style.setProperty("--line", `rgb(${rgb(active.fg)} / 0.07)`);
  style.setProperty("--hover", `rgb(${rgb(active.fg)} / 0.06)`);
  root.style.colorScheme = active.dark ? "dark" : "light";
  style.setProperty("--mesh-1", active.accent);
  style.setProperty("--mesh-2", active.ansi[4]);
  style.setProperty("--mesh-3", active.ansi[5]);
  style.setProperty("--mesh-4", active.ansi[6]);
}

/**
 * The fill of a destructive button, which carries a white label (TASTE §4, #644): the theme's own red, deepened in OKLab
 * lightness only (hue and chroma kept, as D365 repairs text) and only as far as white needs to reach 4.5:1 on it, so a
 * theme whose red is already deep keeps it unchanged. It is written as `--danger-fill`, apart from `--danger`, because
 * glass surfaces move `--danger` toward the text's side to keep it readable *as text* on the card (a pale red on a dark
 * theme), which is exactly what a white label cannot sit on.
 */
export function dangerFill(active: Theme): string {
  const [lightness, a, b] = hexToOklab(active.ansi[1]);
  let fill = active.ansi[1];
  // Ends at black at the latest, where white is 21:1. The 0.1 over the line absorbs eight-bit rounding on screen.
  for (let step = 1; contrastRatio("#ffffff", fill) < 4.6; step += 1) fill = oklabToHex([lightness - step / 100, a, b]);
  return fill;
}

/** A colour a fraction of the way from `from` to `to`, in sRGB, as six-digit hex. */
function mixHex(from: string, to: string, amount: number): string {
  const channel = (hex: string, index: number): number => parseInt(hex.slice(index, index + 2), 16);
  return `#${[1, 3, 5].map((index) => Math.round(channel(from, index) + (channel(to, index) - channel(from, index)) * amount).toString(16).padStart(2, "0")).join("")}`;
}

/**
 * The selection colours for a theme (#426, D365, D380): the terminal's, and the same pair for selected text in the interface
 * (`--selection-bg`, `--selection-fg`). The highlight is the accent mixed into the background. On a light
 * theme it is the soft third it always was, with the theme's text on it, or black text when the theme's own cannot reach 4.5:1.
 * On a dark theme a third of the accent is nearly
 * invisible and the renderer's default selected text (dark) was unreadable on it, so the mix grows until the highlight stands
 * out from the cell (3:1) while the selected text, the theme's own, still reads on it (4.5:1); if no mix does both, the one
 * that comes closest is used. Where the theme's own text cannot do it, the text is white, or the theme's background on a lighter highlight.
 */
export function selectionColors(active: Theme): { background: string; foreground: string } {
  const soft = mixHex(active.bg, active.accent, 0x55 / 255);
  if (!active.dark) {
    // D380: light themes follow the same rule as dark ones. The theme's own text stays when it reads on the soft highlight;
    // when it cannot, the text turns black, and if even black cannot, the highlight is lightened a step at a time. The
    // highlight need not stand out from the cell by 3:1 here: on paper a soft tint is the quiet look the owner approved.
    let best = { background: soft, foreground: active.fg }, bestScore = -1;
    for (let step = 85; step >= 20; step -= 5) {
      const background = mixHex(active.bg, active.accent, step / 255);
      for (const foreground of [active.fg, "#000000"]) {
        const score = contrastRatio(foreground, background) / 4.5;
        if (score >= 1) return { background, foreground };
        if (score > bestScore) { bestScore = score; best = { background, foreground }; }
      }
    }
    return best;
  }
  let best = { background: soft, foreground: active.fg }, bestScore = -1;
  // The theme's own text first; then plain white, then the theme's background colour as dark text on a lighter highlight,
  // where no mix gives the theme's own text enough room (a dark theme whose accent is light or dim).
  for (const foreground of [active.fg, "#ffffff", active.bg]) {
    for (let step = 66; step <= 190; step++) {
      const background = mixHex(active.bg, active.accent, step / 200);
      const score = Math.min(contrastRatio(background, active.bg) / 3, contrastRatio(foreground, background) / 4.5);
      if (score >= 1) return { background, foreground };
      if (score > bestScore) { bestScore = score; best = { background, foreground }; }
    }
  }
  return best;
}

/** Builds the Ghostty ANSI palette; translucent mode reveals the still backdrop. */
export function terminalTheme(active: Theme, translucent: boolean) {
  const [black, red, green, yellow, blue, magenta, cyan, white] = active.ansi;
  const [brightBlack, brightRed, brightGreen, brightYellow, brightBlue, brightMagenta, brightCyan, brightWhite] = active.bright;
  const selection = selectionColors(active);
  return {
    background: translucent ? "rgba(0,0,0,0)" : active.bg,
    foreground: active.fg,
    cursor: active.accent,
    selectionBackground: selection.background,
    selectionForeground: selection.foreground,
    black,
    red,
    green,
    yellow,
    blue,
    magenta,
    cyan,
    white,
    brightBlack,
    brightRed,
    brightGreen,
    brightYellow,
    brightBlue,
    brightMagenta,
    brightCyan,
    brightWhite,
  };
}
