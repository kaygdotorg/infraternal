// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The inside of Settings -> Appearance -> Themes (D322, #323): the strip of theme cards on top, and under it the
 * controls that edit the selected theme, in the owner's order (D338, round 4): UI size, Colour, Backgrounds, Windows (Tint, Blur, Grain), Fonts, plus a
 * name for a theme the person made. "Themes" is called Colour here (singular, UK spelling, D338). The background is Solid or Gradient (round 2: Plain became Solid,
 * Soft went, Mesh became Gradient): the choices on offer are the selected Colour's own (`gradients.ts`), and the person can make their own.
 *
 * Everything is the product's own: the strip is `packages/ui/src/theme-strip.ts`, the sliders are the UI size slider, and the
 * Fonts list is the option list the Settings windows share (`choiceBlock`), so its rows, ticks and subtitles are the ones the owner
 * already knows; the Colour list uses the same row (hover, tick column, edges) with the circles of D338. Only the wiring to the theme
 * store is new. The strip scrolls away with the pane (a solid band
 * stuck to the top of a translucent window would look wrong in exactly the themes this shows), and a change far down it needs no
 * strip to be seen: the Fonts and Colour lists restyle the window they are in as they change.
 *
 * Loaded on demand, from the Themes window only.
 */
import { FONTS, fontById, fontHint } from "../../../../../packages/ui/src/fonts";
import { createThemeStrip, type ThemeCard, type ThemeHalf } from "../../../../../packages/ui/src/theme-strip";
import { createCapsuleTabs } from "../../../../../packages/ui/src/capsule-tabs";
import { createSlider, type Slider } from "../../../../../packages/ui/src/slider";
import { choiceBlock, heading, paintChoice } from "../../../../../packages/ui/src/settings-panels";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { TICK_PATH } from "../../../../../packages/ui/src/tick";
import { THEMES, type Theme } from "../../../../../packages/ui/src/themes";
import { UI_SIZE } from "../../../../../packages/ui/src/ui-scale";
import { el } from "../dom";
import { lookBridge, themeStore } from "./controller";
import { MAX_THEMES } from "./model";
import { gradientGlass } from "./gradient-glass";
import { grainImage } from "./grain";
import { FAMILIES, familyOf, versionIn } from "./colors";
import { isShaderBackground, PICTURE_ID } from "./backgrounds";
import { createPictureBlock } from "./picture-block";
import { onPicturesChange, picturesEnabled } from "./pictures";
import { createSettingRow } from "../../../../../packages/ui/src/setting-row";
import { acquirePageMotion } from "./backdrop-services";
import { backgroundCss, CUSTOM_ID, customGradient, DEFAULT_GRADIENT, gradientsFor, isSolid, MAX_STOPS, MIN_STOPS, SOLID_CUSTOM_ID, solidsFor } from "./gradients";

/** Terminal text behind every card's material: dense and plain, so a blur that is too weak shows at once. */
const BEHIND = [
  "git log --oneline -12 | head",
  "3fa4460 tracer, ui: dots sit on the",
  "cdddcb4 tracer: Mesh grants are ed",
  "cargo test -p infraternal --release",
  "running 48 tests; vt::wide_cells ok",
  "Oct  8 16:02:11 build-01 sshd[2113]",
  "kernel: nf_conntrack: table full",
  "  PID USER      PR  NI    VIRT   RES",
  " 2113 kayg      20   0  912340 88112",
  " 2114 kayg      20   0  411208 20456",
];

/** A scheme's four colours and its three palette dots (the accent, a red and a blue of the theme's own ANSI colours). */
function halfOf(theme: Theme): ThemeHalf {
  return { bg: theme.bg, fg: theme.fg, fg2: theme.fg2, accent: theme.accent, dots: [theme.accent, theme.ansi[1], theme.ansi[4]] };
}

/** Fills `pane` with the Themes window and returns the way to take it down again. It edits the page's one store (`themeStore`). */
export function renderThemeEditor(pane: HTMLElement, showFonts = true, allowPictures = false): () => void {
  // The page follows the selected theme from the moment the screen mounts (`startThemes`), not only while this window exists: a window
  // that is scrolled out of the grid is taken down, and the look must stay.
  const store = themeStore();
  if (!store) { pane.append(el("p", "cl-settings-later", "Presets are not available on this screen.")); return () => undefined; }
  const disposers: Array<() => void> = [];
  const look = lookBridge();

  // ---- the strip ---------------------------------------------------------------------------------------
  const top = el("div", "cl-theme-top");
  const strip = createThemeStrip({
    label: "Presets",
    behind: BEHIND,
    addTip: (selected) => (store.themes().length >= MAX_THEMES ? `An account keeps at most ${MAX_THEMES} presets` : selected ? `New preset from ${selected.name}` : "New preset"),
    onSelect: (id) => store.select(id),
    onReset: (id) => store.reset(id),
    onAdd: () => {
      const made = store.add();
      // The new card is brought into view by the strip alone; the name field takes the cursor on a desktop. On a phone the field
      // would bring up the keyboard over the card just made (TASTE: the keyboard opens only for a real text field the person chose).
      requestAnimationFrame(() => {
        strip.reveal(made.id, true);
        if (matchMedia("(pointer: fine)").matches) { nameInput.focus({ preventScroll: true }); nameInput.select(); }
      });
    },
  });
  top.append(strip.root);
  pane.append(top);

  // ---- the controls under it ---------------------------------------------------------------------------
  const root = el("div", "ui-sp");
  root.dataset.ticks = "";
  /** Gives each live editor group a stable Settings address. */
  const section = (key: string, title: string, ...nodes: Node[]): HTMLElement => {
    const group = el("section");
    group.dataset.settingsAnchor = key;
    group.append(heading(title), ...nodes);
    return group;
  };

  // A theme the person made has a name they can change; a built-in theme's name is fixed, so its row is closed (a height glide).
  const nameInput = el("input", "ui-setting-input cl-theme-name-input");
  nameInput.type = "text";
  nameInput.maxLength = 24;
  nameInput.setAttribute("aria-label", "Preset name");
  nameInput.autocomplete = "off";
  nameInput.spellcheck = false;
  nameInput.addEventListener("input", () => { if (nameInput.value.trim()) store.edit({ name: nameInput.value.trim() }); });
  nameInput.addEventListener("blur", () => { nameInput.value = store.selected().name; });
  const nameRow = el("div", "cl-theme-name");
  const nameInner = el("div");
  nameInner.append(section("name", "Name", nameInput));
  nameRow.append(nameInner);

  const tint = createSlider({ label: "Tint", min: 0, max: 100, step: 1, value: store.selected().tint, format: (v) => `${v}%`, onInput: (v) => store.edit({ tint: v }) });
  const blur = createSlider({ label: "Blur", min: 0, max: 100, step: 1, value: store.selected().blur, format: (v) => `${v}%`, onInput: (v) => store.edit({ blur: v }) });
  const grain = createSlider({ label: "Grain", min: 0, max: 100, step: 1, value: store.selected().grain, format: (n) => `${n}%`, onInput: (n) => store.edit({ grain: n }) });
  const size = createSlider({ label: "UI size", min: UI_SIZE.min, max: UI_SIZE.max, step: UI_SIZE.step, value: store.selected().uiSize, format: (v) => `${v}%`, onInput: (v) => store.edit({ uiSize: v }) });
  const sliders: Slider[] = [tint, blur, grain, size];
  disposers.push(() => { for (const s of sliders) s.dispose(); });

  // Fonts: the product's option list.
  const font = showFonts ? choiceBlock("Fonts", FONTS.map((f) => ({ id: f.id, label: f.label, hint: fontHint(f) })), "font", () => store.selected().font, (id) => store.edit({ font: id })) : undefined;

  // Interface font follows the account look through the same bridge as theme edits.
  const interfaceFont = showFonts ? choiceBlock("Interface font", [
    { id: "mono", label: "Maple Mono NF", hint: "Monospace" },
    { id: "sans", label: "Geist Sans", hint: "Sans serif" },
  ], "ui-font", () => look?.snapshot()?.uiFont ?? "mono", (id) => {
    window.dispatchEvent(new CustomEvent("tracer:ui-font", { detail: { font: id } }));
    if (interfaceFont) paintChoice(interfaceFont, id);
  }) : undefined;
  /** Keeps the tick in step with local and canonical account-font changes. */
  const paintInterfaceFont = (): void => {
    if (interfaceFont) paintChoice(interfaceFont, look?.snapshot()?.uiFont ?? "mono");
  };
  const offLook = interfaceFont ? look?.onChange(paintInterfaceFont) : undefined;
  if (offLook) disposers.push(offLook);

  // Colour: a row for each scheme, the name in one column and the circles in another. A circle is a version of the scheme (its background
  // with its accent), the light one first and the dark one second; a click on either chooses that version, which is how a person gets
  // to light or dark (D338). A scheme with one version has one circle, in the column of the version it has, so the circles of one kind
  // stay in one column down the list. A click on a name picks the version in the mode the person is in. The product's own row
  // (`ui-sp-row`: hover, tick column, edges) with its own two columns; the circles are buttons with a name, so the shared warm tooltip
  // tells which is which.
  const colour = el("section");
  colour.dataset.kind = "colour";
  colour.dataset.settingsAnchor = "colour";
  colour.append(heading("Colour"));
  const colourList = el("div", "ui-sp-list ui-row-card");
  colourList.setAttribute("role", "radiogroup");
  colourList.setAttribute("aria-label", "Colour");
  const dots = new Map<string, HTMLButtonElement>(), rowOf = new Map<string, HTMLElement>();
  for (const f of FAMILIES) {
    const row = el("div", "ui-sp-row cl-colour-row ui-list-tint");
    row.dataset.id = f.id;
    // The text sits in a label exactly one line tall, and the circles in a cell of the same height (`1lh`), so the two are centred together
    // by construction (TASTE: an icon and its text share one centre line), and the button around the label keeps the whole row as its target.
    const name = el("button", "cl-colour-name");
    name.type = "button";
    name.append(el("span", "cl-colour-label", f.name));
    name.addEventListener("click", () => store.edit({ colors: versionIn(f, THEMES[store.selected().colors]?.dark ?? true) }));
    const modes = el("span", "cl-colour-modes");
    for (const mode of ["light", "dark"] as const) {
      const id = f[mode];
      if (!id) { modes.append(el("span", "cl-colour-slot")); continue; }
      const t = THEMES[id]!;
      const dot = el("button", "cl-colour-dot");
      dot.type = "button";
      dot.setAttribute("role", "radio");
      dot.setAttribute("aria-label", f.light && f.dark ? `${f.name}, ${mode}` : f.name);
      dot.dataset.id = id;
      dot.dataset.mode = mode;
      dot.style.cssText = `--c-bg:${t.bg};--c-accent:${t.accent}`;
      dot.addEventListener("click", () => store.edit({ colors: id }));
      dots.set(id, dot);
      modes.append(dot);
    }
    const tick = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    tick.setAttribute("class", "ui-sp-tick");
    tick.setAttribute("viewBox", "0 0 24 24");
    tick.setAttribute("aria-hidden", "true");
    tick.innerHTML = `<path d="${TICK_PATH}"/>`;
    row.append(name, modes, tick);
    rowOf.set(f.id, row);
    colourList.append(row);
  }
  colour.append(colourList);

  // ---- the background: Solid or Gradient, each with the Colour's own choices and the person's own ----------------------------
  // A choice stays chosen when the person flips to the other kind and back: each tab remembers its own.
  type Kind = "solid" | "gradient" | "shader" | "picture";
  const kindOf = (b: string): Kind => (isSolid(b) ? "solid" : b === PICTURE_ID ? "picture" : isShaderBackground(b) ? "shader" : "gradient");
  const first = store.selected().background;
  const last: Record<Kind, string> = {
    solid: isSolid(first) ? first : "solid",
    gradient: kindOf(first) === "gradient" ? first : DEFAULT_GRADIENT,
    shader: isShaderBackground(first) ? first : "mesh",
    picture: PICTURE_ID,
  };
  let pictureTab = allowPictures && picturesEnabled();
  /** Reuses the capsule control with only the destinations the device offers. */
  const buildTabs = (kind: Kind) => {
    const choices = [{ id: "solid", label: "Solid" }, { id: "gradient", label: "Gradient" }, { id: "shader", label: "Shader" }];
    if (pictureTab) choices.push({ id: "picture", label: "Picture" });
    const control = createCapsuleTabs(choices, kind, (id) => store.edit({ background: last[id as Kind] }), "Background");
    control.root.classList.add("cl-bg-tabs");
    return control;
  };
  let tabs = buildTabs(kindOf(first));
  disposers.push(() => tabs.dispose());
  // A swatch is a picture and a name for assistive technology and the shared warm tooltip: no text on it. Custom is marked by a dashed
  // ring and a small pen, so the person can tell which one is theirs.
  const PEN = '<svg class="cl-bg-pen" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20l1-4L16.5 4.5a2 2 0 0 1 3 3L8 19zM14 7l3 3"/></svg>';
  const swatches = new Map<string, HTMLButtonElement>();
  const gallery = (label: string, items: Array<{ id: string; name: string; custom?: boolean }>, remember: (id: string) => void): HTMLElement => {
    const g = el("div", "cl-bg-gallery");
    g.setAttribute("role", "radiogroup");
    g.setAttribute("aria-label", label);
    for (const item of items) {
      const b = el("button", "cl-bg-swatch");
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-label", item.name);
      b.dataset.id = item.id;
      if (item.custom) b.dataset.custom = "";
      b.innerHTML = `<span class="cl-bg-preview" aria-hidden="true">${item.custom ? PEN : ""}</span>`;
      b.addEventListener("click", () => { remember(item.id); store.edit({ background: item.id }); });
      swatches.set(item.id, b);
      g.append(b);
    }
    return g;
  };
  const glide = (inner: HTMLElement): HTMLElement => { const outer = el("div", "cl-glide"); const box = el("div"); box.append(inner); outer.append(box); return outer; };
  const solidGallery = gallery("Solid", [...solidsFor(THEMES.mocha!).map((x) => ({ id: x.id, name: x.name })), { id: SOLID_CUSTOM_ID, name: "Custom", custom: true }], (id) => { last.solid = id; });
  const gradientGallery = gallery("Gradient", [...gradientsFor(THEMES.mocha!).filter((x) => !isShaderBackground(x.id)).map((x) => ({ id: x.id, name: x.name })), { id: CUSTOM_ID, name: "Custom", custom: true }], (id) => { last.gradient = id; });
  const shaderGallery = gallery("Shader", gradientsFor(THEMES.mocha!).filter((x) => isShaderBackground(x.id)).map((x) => ({ id: x.id, name: x.name })), (id) => { last.shader = id; });
  // Shaders move by default. The panel says what that costs and holds the one switch that limits it to a device on power; where the browser
  // cannot tell (no Battery API), the switch's own line says so and the shader stays still while it is on.
  const page = acquirePageMotion();
  const powerRow = createSettingRow({
    id: "bg-power-only", title: "Animate only on power", explain: "Off: shaders always move. On: they move only while this device is charging.",
    spec: { kind: "switch", default: false }, value: page.motion.onlyOnPower(), onSave: (v) => { page.motion.setOnlyOnPower(v === true); },
  });
  disposers.push(() => powerRow.dispose());
  const info = el("div", "cl-info");
  const infoText = el("p", "", "Shaders move all the time, which uses more power. They stay still when the page is hidden or Reduced motion is on.");
  info.append(infoText, powerRow.root);
  let pictures: ReturnType<typeof createPictureBlock> | undefined;
  disposers.push(() => pictures?.dispose());
  // Your own solid: one colour. Your own gradient: up to four colours and an angle. Native colour fields (a real picker on every platform).
  const solidInput = el("input", "cl-bg-stop");
  solidInput.type = "color";
  solidInput.setAttribute("aria-label", "Solid colour");
  solidInput.addEventListener("input", () => store.edit({ customSolid: solidInput.value }));
  const solidBox = el("div", "cl-bg-custom");
  solidBox.append(solidInput);
  const stopsRow = el("div", "cl-bg-stops");
  const angle = createSlider({ label: "Gradient angle", min: 0, max: 360, step: 5, value: store.selected().custom.angle, format: (v) => `${v}°`, onInput: (v) => store.edit({ custom: { ...store.selected().custom, angle: v } }) });
  disposers.push(() => angle.dispose());
  const customBox = el("div", "cl-bg-custom");
  customBox.append(stopsRow, angle.root);
  const solidCustomGlide = glide(solidBox), customGlide = glide(customBox);
  const solidBlock = el("div", "cl-bg-block"), gradientBlock = el("div", "cl-bg-block"), shaderBlock = el("div", "cl-bg-block"), pictureBlock = el("div", "cl-bg-block");
  // A line under the pictures that says why a pick may not show, or how a shader moves. It glides open only when it has something to say.
  const noteText = el("p", "cl-bg-note");
  noteText.setAttribute("role", "note");
  const noteGlide = glide(noteText);
  solidBlock.append(solidGallery, solidCustomGlide);
  gradientBlock.append(gradientGallery, customGlide);
  shaderBlock.append(shaderGallery, info);
  let stopsDrawn = -1;
  const drawStops = (list: string[]): void => {
    stopsRow.replaceChildren();
    list.forEach((hex, i) => {
      const input = el("input", "cl-bg-stop");
      input.type = "color";
      input.value = hex;
      input.setAttribute("aria-label", `Gradient colour ${i + 1}`);
      input.addEventListener("input", () => { const c = store.selected().custom; store.edit({ custom: { ...c, stops: c.stops.map((x, j) => (j === i ? input.value : x)) } }); });
      stopsRow.append(input);
    });
    const act = (label: string, icon: string, on: () => void, disabled: boolean): void => {
      const b = el("button", "ui-window-action cl-bg-act");
      b.type = "button";
      b.setAttribute("aria-label", label);
      b.disabled = disabled;
      b.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${icon}</svg>`;
      b.addEventListener("click", on);
      stopsRow.append(b);
    };
    const c = (): typeof list => store.selected().custom.stops;
    act("Add a colour", ICONS.plus, () => { const s = c(); store.edit({ custom: { ...store.selected().custom, stops: [...s, s[s.length - 1]!] } }); }, list.length >= MAX_STOPS);
    act("Remove the last colour", '<path d="M5 12h14"/>', () => { store.edit({ custom: { ...store.selected().custom, stops: c().slice(0, -1) } }); }, list.length <= MIN_STOPS);
    stopsDrawn = list.length;
  };
  // Tint, Blur and Grain sit under one heading, "Windows" (owner, round 4): they are what the windows are made of. Stacked in a narrow window, three columns in a
  // wide one (D338); each slider is under its own label. The window decides, from its own width (a container query on this wrapper in `clusters.css`), never the
  // viewport: a wide screen with a narrow window stays stacked.
  const field = (label: string, slider: Slider): HTMLElement => { const f = el("div", "cl-field"); f.append(el("span", "cl-field-label", label), slider.root); return f; };
  const triple = el("div", "cl-triple");
  const tripleGrid = el("div", "cl-triple-grid");
  tripleGrid.append(field("Tint", tint), field("Blur", blur), field("Grain", grain));
  triple.append(tripleGrid);
  root.append(section("ui-size", "UI size", size.root), colour, section("backgrounds", "Backgrounds", tabs.root, solidBlock, gradientBlock, shaderBlock, pictureBlock, noteGlide), section("windows", "Windows", triple));
  if (font && interfaceFont) root.append(font, interfaceFont);
  // The name row sits between the strip and the controls and is outside the controls' grid, so closed it leaves no gap behind.
  pane.append(nameRow, root);

  // ---- one paint for every change ---------------------------------------------------------------------
  const cards = (): ThemeCard[] => store.themes().map((p) => {
    const theme = THEMES[p.colors] ?? THEMES.mocha!;
    const face = fontById(p.font) ?? FONTS[0]!;
    const glass = gradientGlass(theme, p.background, p.tint);
    return {
      id: p.id, name: p.name, tint: p.tint, effectiveTint: glass ? Math.round(glass.window.alpha * 100) : p.tint, blur: p.blur, grainImage: grainImage(p.grain), fontFamily: face.family, fontWeight: face.bodyWeight, uiSize: p.uiSize,
      description: `${face.label}, ${theme.name}, ${p.background === PICTURE_ID ? "your picture" : p.background === "solid" ? "solid background" : p.background === SOLID_CUSTOM_ID ? "your own solid colour" : isSolid(p.background) ? `${p.background.slice(6)} solid` : p.background === CUSTOM_ID ? "your own gradient" : `${p.background} gradient`}, UI size ${p.uiSize}%`,
      colors: halfOf(glass?.palette ?? theme), background: backgroundCss(p.background, p.custom, theme, p.customSolid), resettable: store.changed(p.id),
    };
  });
  // True thumbnails: a shader tile is the shader itself drawn small at the page's layout, never a CSS stand-in. They are drawn one after the other (one WebGL
  // context at a time, freed at once) and again only when the colour scheme changes.
  const tileKey = new Map<string, string>();
  disposers.push(() => { tileKey.clear(); page.release(); });
  let tileQueue: Promise<void> = Promise.resolve();
  let galleryVisible = false;
  const drawTiles = (theme: Theme): void => {
    const palette = `${theme.name}|${theme.bg}|${theme.accent}|${theme.ansi[4]}|${theme.ansi[5]}|${theme.ansi[6]}`;
    for (const g of gradientsFor(theme)) {
      if (!isShaderBackground(g.id) || tileKey.get(g.id) === palette) continue;
      tileKey.set(g.id, palette);
      const preview = swatches.get(g.id)!.querySelector<HTMLElement>(".cl-bg-preview")!;
      let canvas = preview.querySelector<HTMLCanvasElement>("canvas");
      if (!canvas) { canvas = document.createElement("canvas"); canvas.className = "cl-bg-tile"; canvas.hidden = true; preview.prepend(canvas); }
      const target = canvas;
      tileQueue = tileQueue.then(async () => {
        if (tileKey.get(g.id) !== palette) return;
        if (!galleryVisible) { tileKey.delete(g.id); return; }
        const shown = await import("./backdrop-tile.on-demand")
          .then(({ drawBackdropTile }) => galleryVisible && tileKey.get(g.id) === palette && drawBackdropTile(theme, g.id, target))
          .catch(() => false);
        if (tileKey.get(g.id) !== palette) { target.width = 0; target.height = 0; return; }
        target.hidden = !shown;
        if (!shown) tileKey.delete(g.id);
      });
    }
  };
  // A restored or covered editor can exist before its gradient picker is on screen.
  const visible = new IntersectionObserver(([entry]) => {
    galleryVisible = entry?.isIntersecting === true;
    if (galleryVisible) drawTiles(THEMES[store.selected().colors] ?? THEMES.mocha!);
  });
  visible.observe(shaderGallery);
  disposers.push(() => visible.disconnect());

  /** What the line under the pictures says for the selected background; empty closes it. */
  const noteFor = (background: string, tintNow: number): string => {
    if (isSolid(background) && background !== "solid" && tintNow >= 100) return "Windows are solid at 100% Tint, so this colour shows only in the gaps. Lower Tint to see it behind them.";
    if (!isSolid(background) && tintNow >= 100) return "Windows are solid at 100% Tint, so the background shows only in the gaps. Lower Tint to see it behind them.";
    // The reasons a moving background is still. Movement itself is the default and needs no line.
    if (isShaderBackground(background)) {
      switch (page.motion.reason()) {
        case "no-battery-api": return "This browser cannot tell whether the device is charging, so with Animate only on power on, this background stays still.";
        case "on-battery": return "On battery, and Animate only on power is on, so this background stays still.";
        case "reduced-motion": return "Reduced motion is on, so this background stays still.";
      }
    }
    return "";
  };
  let shown = "";
  const paint = (): void => {
    const now = store.selected();
    strip.update(cards(), now.id);
    tint.set(now.tint);
    blur.set(now.blur);
    grain.set(now.grain);
    size.set(now.uiSize);
    if (font) paintChoice(font, now.font);
    paintInterfaceFont();
    const here = familyOf(now.colors).id;
    for (const [id, row] of rowOf) { row.toggleAttribute("data-current", id === here); }
    for (const [id, dot] of dots) dot.setAttribute("aria-checked", String(id === now.colors));
    // Background: the tabs, the Colour's own solids and gradients drawn in the selected Colour, the custom ones, and the person's colours.
    const theme = THEMES[now.colors] ?? THEMES.mocha!;
    const enabled = allowPictures && picturesEnabled();
    const kind = !enabled && now.background === PICTURE_ID ? "solid" : kindOf(now.background);
    if (enabled !== pictureTab) {
      pictureTab = enabled;
      const next = buildTabs(kind);
      tabs.root.replaceWith(next.root);
      tabs.dispose();
      tabs = next;
    }
    if (kind === "picture" && !pictures) {
      pictures = createPictureBlock(() => { if (store.selected().background !== PICTURE_ID) store.edit({ background: PICTURE_ID }); else paint(); });
      pictureBlock.append(pictures.root);
    } else if (!enabled && pictures) {
      pictures.dispose();
      pictures = undefined;
      pictureBlock.replaceChildren();
    }
    if (now.background !== PICTURE_ID || enabled) last[kind] = now.background;
    tabs.select(kind, true);
    solidBlock.hidden = kind !== "solid";
    gradientBlock.hidden = kind !== "gradient";
    shaderBlock.hidden = kind !== "shader";
    pictureBlock.hidden = kind !== "picture";
    powerRow.set(page.motion.onlyOnPower());
    solidCustomGlide.toggleAttribute("data-open", now.background === SOLID_CUSTOM_ID);
    solidCustomGlide.firstElementChild!.toggleAttribute("inert", now.background !== SOLID_CUSTOM_ID);
    customGlide.toggleAttribute("data-open", now.background === CUSTOM_ID);
    customGlide.firstElementChild!.toggleAttribute("inert", now.background !== CUSTOM_ID);
    const paintSwatch = (id: string, css: string): void => { swatches.get(id)!.querySelector<HTMLElement>(".cl-bg-preview")!.style.background = css; };
    for (const x of solidsFor(theme)) paintSwatch(x.id, x.colour || theme.bg);
    paintSwatch(SOLID_CUSTOM_ID, now.customSolid);
    for (const g of gradientsFor(theme)) paintSwatch(g.id, g.css);
    if (kind === "shader" && galleryVisible) drawTiles(theme);
    const note = noteFor(now.background, now.tint);
    if (note) noteText.textContent = note;
    noteGlide.toggleAttribute("data-open", note !== "");
    noteGlide.firstElementChild!.toggleAttribute("inert", note === "");
    paintSwatch(CUSTOM_ID, customGradient(now.custom));
    for (const [id, b] of swatches) b.setAttribute("aria-checked", String(id === now.background));
    if (document.activeElement !== solidInput) solidInput.value = now.customSolid;
    if (stopsDrawn !== now.custom.stops.length) drawStops(now.custom.stops);
    else stopsRow.querySelectorAll<HTMLInputElement>(".cl-bg-stop").forEach((input, i) => { if (document.activeElement !== input) input.value = now.custom.stops[i]!; });
    angle.set(now.custom.angle);
    const custom = !store.isBuiltIn(now.id);
    nameRow.toggleAttribute("data-open", custom);
    nameInner.toggleAttribute("inert", !custom);
    // The field follows the theme unless the person is typing in it.
    if (document.activeElement !== nameInput) nameInput.value = now.name;
    // A card chosen by key or tap, or made just now, is brought fully into view (the strip scrolls, nothing else).
    if (shown !== now.id) { strip.reveal(now.id, shown !== ""); shown = now.id; }
  };
  paint();
  disposers.push(store.onChange(paint));
  if (allowPictures) disposers.push(onPicturesChange(paint));
  // The note names the reason a background is still; it follows the battery and the reduced-motion setting while the page is open.
  disposers.push(page.motion.onChange(paint));
  // The first paint happens before the strip has a width; reveal the selected card once it has one.
  requestAnimationFrame(() => strip.reveal(store.selectedId()));

  return () => { for (const d of disposers) d(); strip.dispose(); top.remove(); nameRow.remove(); root.remove(); };
}
