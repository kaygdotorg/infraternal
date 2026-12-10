// SPDX-License-Identifier: AGPL-3.0-only
/** The signed-in shell's Settings pages and their palette destinations. */
import { createGroupedList, type ListGroup } from "../../../../../packages/ui/src/grouped-list";
import { ICONS, ICON_CLOCK, ICON_KEY } from "../../../../../packages/ui/src/icons";
import { createInsetGroup } from "../../../../../packages/ui/src/inset-group";
import { SETTING_FOUND_EVENT, createSettingRow } from "../../../../../packages/ui/src/setting-row";
import { onRoutesSource } from "../../canvas/mesh/networks";
import { SETTINGS_MAP } from "../../canvas/settings-rows/catalog";
import { ICON_OF, spots, type Spot } from "../../canvas/settings-rows/model";
import { ICON, SECTION_ICON, SESSION_ICON } from "../../canvas/views/icons";
import { DOWNLOAD } from "../../../../../packages/ui/src/copy-feedback";
import type { RowsSource } from "../../canvas/settings-rows/source";
import { onUpdatesSource } from "../../canvas/updates/source";
import type { SettingsPanelContext } from "../../canvas/views/settings-body.on-demand";
import type { PaletteEntry } from "../../core-screen";
import { onDemand } from "../../on-demand";
import { mountIndexedPalette } from "../../palette-index";
import type { SearchIndex } from "../../search-contract";
import { createListSearch } from "../list-search";
import type { MountedView, ViewContext, WindowPlacement, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { quickTerminalEnabled, setQuickTerminalEnabled } from "./quick-terminal.on-demand";
import { onPicturesChange, picturesEnabled, setPicturesEnabled } from "../../canvas/themes/pictures";
import { mountFrameMeter } from "../settings-meter";
import { isHomeScreenApp } from "../../../../../packages/ui/src/home-screen-nudge";
import { isBrowserMeshPeerEnabled, onBrowserMeshPeerFlagChange, setBrowserMeshPeerEnabled } from "../../browser-peer-flag";

/** The existing signed-in Settings services and the shell's opener. */
export interface SettingsDependencies extends SettingsPanelContext {
  readonly rows: RowsSource;
  /** Pages that are not in the product catalog (a mockup under review), listed after the catalog pages and in the palette. */
  readonly extraPages?: readonly { id: string; title: string; icon: string; target: WindowTarget }[];
  /** Supplied by the signed-in shell once the Rust worker is available. */
  createSearchIndex?(): SearchIndex;
  open(target: WindowTarget, where?: WindowPlacement): void;
  refreshNavigation?(): void;
  /** Present only when the shell can configure its phone tab list. */
  readonly phoneBar?: {
    readonly choices: readonly { id: string; title: string }[];
    readonly defaults: readonly string[];
    get(): readonly string[];
    set(tabs: readonly string[]): void;
    onChange?(refresh: () => void): () => void;
  };
}

/**
 * Access, People and Developer each have a dedicated shell registration. Layout is not a shell page: the shell's windows
 * always use the Lines edges (owner, 2026-12-08, #803), and the catalogue's Layout group only holds the canvas's Window Sizes.
 */
const owned = ({ comp, group }: Spot): boolean => comp.id !== "developer" && group.id !== "access" && group.id !== "layout" && !group.people;

/** One definition per settings page, so the sidebar and the layout address the same live item. */
const kindFor = ({ comp, group }: Spot): string => `${comp.id}-${group.id}`;

/** The product's shortcuts are live. The canvas-specific Toolbar settings are outside this shell. */
const titleFor = ({ group }: Spot): string => group.id === "typing" ? "Shortcuts" : group.title;

/** Page slugs follow the mockup, with shared product groups under their existing component. */
function pathFor({ comp, group }: Spot): readonly string[] {
  if (comp.id === "appearance") return [group.id];
  if (group.id === "typing") return ["shortcuts"];
  if (comp.id === "about" && group.id === "version") return ["about"];
  return [comp.id, group.id];
}

/**
 * Each Settings page's own mark in the sidebar, the phone drawer, the overview and the palette, by page kind ({@link kindFor}).
 * A component's mark alone made all its pages look the same (seven person marks in a row under You, #840), so every catalog
 * page is listed with a picture of what it holds, including the pages whose picture is their component's own (Profile, Published
 * Services, Version). Glyphs the product already ships come first; the palette, the puzzle piece and the certificate were drawn for this.
 * A page the catalog adds later falls back to its component's mark until it gets a line here; settings-icons.test.ts catches
 * the repeat, and test/settings-sidebar-icons.spec.ts checks the whole live sidebar, other sections' pages included.
 */
const PAGE_ICON: Readonly<Record<string, string>> = {
  "appearance-themes": SECTION_ICON.palette!,
  "terminal-typing": SECTION_ICON.shortcuts!,
  "terminal-hosts": ICON.host,
  "terminal-scrollback": ICON.logs,
  "terminal-multiplexer": ICONS.splitRight,
  "you-profile": ICON_OF.you,
  "you-passkeys": ICONS.key,
  "you-admin-window": ICON_CLOCK,
  "you-recovery": ICONS.restart,
  "you-apps": ICONS.views,
  "you-browser-extension": SECTION_ICON.extension!,
  "you-devices": SESSION_ICON.laptop,
  "hosts-new-hosts": ICONS.plus,
  "hosts-updates": DOWNLOAD,
  "hosts-app-windows": SECTION_ICON.windows!,
  "mesh-keys": ICON_KEY,
  "mesh-names": ICON.tag,
  "mesh-networks": ICON.network,
  "mesh-connections": ICONS.link,
  "sharing-published-services": ICON_OF.sharing,
  "sharing-certificates": SECTION_ICON.certificate!,
  "about-version": ICON_OF.about,
  "about-licences": ICONS.note,
};

/** A page's own mark from {@link PAGE_ICON}, or its component's mark when the page has none of its own. */
const iconFor = (spot: Spot): string => PAGE_ICON[kindFor(spot)] ?? ICON_OF[spot.comp.icon];

/** Appearance first, then the pages in their catalog order, and what the app is at the end. */
const orderFor = ({ comp }: Spot): number => comp.id === "appearance" ? 10 : comp.id === "about" ? 90 : 60;

/** Opens a setting row at the end of its page address. */
function targetFor(spot: Spot, row = ""): WindowTarget {
  return { section: "settings", kind: kindFor(spot), ref: row };
}

/** Stable group links within the live Themes page. */
const THEME_GROUPS = new Map([
  ["ui-size", "UI size"], ["colour", "Colour"], ["backgrounds", "Backgrounds"],
  ["windows", "Window materials"], ["accent", "Accent colour"], ["fonts", "Fonts"],
]);

/** The most tabs the phone's bar shows beside Settings. */
const MAX_TABS = 4;

/**
 * The phone's tab bar as two lists, Visible and Hidden (owner, 2026-12-04). A switch moves a place between them; dragging a row does too, and
 * inside Visible it also sets the order the bar shows. Visible holds at most {@link MAX_TABS}: a fifth never drops another silently, the change
 * is refused with one plain line that names a tab to turn off first. Offers only sections this phone bar can open. Built on the shared grouped
 * list (switch rows and touch or mouse drag live there); this function only decides what a move means.
 */
function mountPhoneTabs(body: HTMLElement, bar: NonNullable<SettingsDependencies["phoneBar"]>): () => void {
  /** The title of each place the bar can show, read live because a place may appear or go while the page is open. */
  const titles = (): Map<string, string> => new Map(bar.choices.map(({ id, title }) => [id, title] as const));
  /** The places in the bar now, in order: only places that exist, none twice, at most {@link MAX_TABS}. */
  const visible = (): string[] => bar.get().filter((id, index, all) => titles().has(id) && all.indexOf(id) === index).slice(0, MAX_TABS);
  /** The one plain line that says why a change was refused; empty when the last change went through. */
  const note = document.createElement("div");
  note.className = "ui-grouped-empty";
  note.setAttribute("role", "status");
  note.hidden = true;
  /** Shows `line` as the page's one plain message; an empty line hides it. */
  const say = (line: string): void => { note.textContent = line; note.hidden = line === ""; };
  /** Says that Visible is full and names the last place in it as the one to turn off first. */
  const full = (): void => {
    const last = visible().at(-1);
    say(`Visible is full. Turn off ${last ? titles().get(last) : "a tab"} first.`);
  };
  const list = createGroupedList({
    label: "Tab bar", stage: body, onSelect() {},
    onToggle(id, on) {
      const now = visible();
      if (on && now.length >= MAX_TABS) { full(); return false; }
      say("");
      bar.set(on ? [...now, id] : now.filter((tab) => tab !== id));
    },
    onReorder(id, { group, index }) {
      const now = visible();
      const rest = now.filter((tab) => tab !== id);
      if (group === "hidden") { say(""); bar.set(rest); return; }
      if (!now.includes(id) && rest.length >= MAX_TABS) { full(); return; }
      say("");
      bar.set([...rest.slice(0, index), id, ...rest.slice(index)]);
    },
  });
  /** Draws both lists from the bar's current choice. */
  const draw = (): void => {
    const shown = visible();
    const names = titles();
    /** Builds a tab row with its current visibility and an accessible toggle label. */
    const item = (id: string) => ({ id, title: names.get(id) ?? id, toggle: { on: shown.includes(id), label: `Show ${names.get(id) ?? id} in the tab bar` } });
    const hidden = bar.choices.map(({ id }) => id).filter((id) => !shown.includes(id));
    list.set([
      { id: "visible", heading: "Visible", items: shown.map(item), empty: "No place is visible. Settings stays." },
      { id: "hidden", heading: "Hidden", items: hidden.map(item), empty: "Every place is visible." },
    ], list.selected || shown[0] || hidden[0] || "");
  };
  const off = bar.onChange?.(draw);
  draw();
  body.append(note, list.root);
  return () => { off?.(); list.dispose(); note.remove(); };
}

/** Mounts supported Settings targets and publishes the same targets to the command palette. */
export function registerSettings(registry: WindowRegistry, deps: SettingsDependencies): () => void {
  /** Reads live visibility from the product source, including account and server capability changes. */
  const available = (): Spot[] => spots(deps.rows.map()).filter(owned);
  let stopMeter: (() => void) | undefined;
  const meterListeners = new Set<() => void>();
  const tabBarTarget = { section: "settings", kind: "tab-bar", ref: "" };

  /** Gives loading and empty states a short, plain reason. */
  const status = (body: HTMLElement, message: string): HTMLElement => {
    const node = document.createElement("p");
    node.className = "cl-settings-later";
    node.setAttribute("role", "status");
    node.textContent = message;
    body.append(node);
    return node;
  };

  /** Builds the pages index with the shared grouped list and its D425 filter. */
  const overview = (context: ViewContext): MountedView => {
    const definitions = new Map<string, WindowTarget>();
    const developer = { section: "settings", kind: "developer", ref: "" };
    const device = { section: "settings", kind: "device", ref: "" };
    /** Opens the selected item in the shell. */
    const open = (id: string): void => {
      const target = definitions.get(id);
      if (target) context.open(target);
    };
    const list = createGroupedList({
      label: "Settings pages", stage: context.stage,
      onSelect(id, source) { if (source === "pointer" && matchMedia("(pointer: coarse)").matches) open(id); },
      onOpen: open,
      onExit: (direction) => { if (direction === "right") open(list.selected); },
      onType: (key) => filter?.type(key) ?? false,
    });
    const notice = status(context.body, "");
    notice.hidden = true;
    const filter = deps.createSearchIndex && createListSearch(deps.createSearchIndex, list, (query, message) => {
      notice.textContent = message || query;
      notice.hidden = !notice.textContent;
    });
    /** Rebuilds the live navigation only when the product catalog changes. */
    const paint = (): void => {
      definitions.clear();
      const groups: ListGroup[] = deps.rows.map().flatMap((comp) => {
        const items = comp.groups.flatMap((group) => {
          const spot = { comp, group };
          if (!owned(spot)) return [];
          const id = kindFor(spot);
          definitions.set(id, targetFor(spot));
          return [{ id, title: titleFor(spot), icon: iconFor(spot) }];
        });
        return items.length ? [{ id: comp.id, heading: comp.title, items }] : [];
      });
      definitions.set("device", device);
      groups.push({ id: "device", items: [{ id: "device", title: "This device", icon: ICON.device }] });
      for (const page of deps.extraPages ?? []) {
        definitions.set(page.id, page.target);
        groups.push({ id: page.id, items: [{ id: page.id, title: page.title, icon: page.icon }] });
      }
      definitions.set("developer", developer);
      groups.push({ id: "developer", items: [{ id: "developer", title: "Developer", icon: ICONS.code }] });
      if (deps.phoneBar) {
        definitions.set("tab-bar", tabBarTarget);
        groups.push({ id: "tab-bar", items: [{ id: "tab-bar", title: "Tab bar", icon: ICONS.gear }] });
      }
      if (filter) filter.set(groups);
      else list.set(groups, list.selected);
    };
    context.body.append(list.root);
    context.body.addEventListener("scroll", () => {
      const body = context.body;
      if (body.scrollHeight - body.scrollTop - body.clientHeight <= 64) filter?.more();
    }, { passive: true, signal: context.signal });
    const offRoutes = onRoutesSource(paint);
    const offUpdates = onUpdatesSource(paint);
    paint();
    return { focus: () => list.focus(), dispose() { offRoutes(); offUpdates(); filter?.dispose(); list.dispose(); } };
  };

  registry.register({
    section: "settings", kind: "overview", title: "Settings", icon: ICONS.gear,
    route: suffixRoute([]), navigation: () => "", order: 0, mount: overview,
  });
  if (deps.phoneBar) {
    const bar = deps.phoneBar;
    registry.register({
      section: tabBarTarget.section, kind: tabBarTarget.kind, title: "Tab bar", icon: ICONS.gear, order: 95, phoneOnly: true,
      route: suffixRoute(["tab-bar"]), navigation: () => "",
      mount(context) {
        context.setTitle("Tab bar", "Settings");
        return { dispose: mountPhoneTabs(context.body, bar) };
      },
    });
  }
  // What belongs to this device alone. The Home Screen guide is here for good: the nudge in an iPhone Safari tab can be dismissed, this cannot go away.
  registry.register({
    section: "settings", kind: "device", title: "This device", icon: ICON.device, order: 70,
    route: suffixRoute(["this-device"]), navigation: () => "",
    mount(context) {
      context.setTitle("This device", "Settings");
      const group = createInsetGroup("Home Screen");
      const show = document.createElement("button");
      show.type = "button";
      show.className = "ui-list-tint ui-a2hs-row";
      show.textContent = isHomeScreenApp() ? "You are using the Home Screen app. Show the steps anyway" : "Show me how to add it to the Home Screen";
      show.addEventListener("click", () => { void onDemand(() => import("../home-nudge.on-demand")).then(({ showHomeScreenGuide }) => showHomeScreenGuide(context.stage, false)); });
      group.card.append(show);
      context.body.append(group.root);
      return { dispose() { group.root.remove(); } };
    },
  });
  registry.register({
    section: "settings", kind: "developer", title: "Developer", icon: ICONS.code, order: 80,
    route: suffixRoute(["developer"]), navigation: () => "",
    mount(context) {
      context.setTitle("Developer", "Settings");
      const group = createInsetGroup("Meters");
      const shell = createInsetGroup();
      const row = createSettingRow({
        id: "frame-rate-meter", title: "Frame rate meter", explain: "", layout: "inline", value: Boolean(stopMeter),
        spec: { kind: "switch", default: false },
        onSave(on) {
          stopMeter?.();
          stopMeter = on === true ? mountFrameMeter(context.stage) : undefined;
          for (const update of meterListeners) update();
        },
      });
      const drawer = createSettingRow({
        id: "quick-terminal", title: "Quick Terminal", explain: "", layout: "inline", value: quickTerminalEnabled(),
        spec: { kind: "switch", default: false },
        onSave: (on) => setQuickTerminalEnabled(on === true),
      });
      const pictures = createSettingRow({
        id: "picture-backgrounds", title: "Picture backgrounds", explain: "", layout: "inline", value: picturesEnabled(),
        spec: { kind: "switch", default: false },
        onSave: (on) => setPicturesEnabled(on === true),
      });
      const offPictures = onPicturesChange(() => pictures.set(picturesEnabled()));
      drawer.root.classList.add("ui-list-tint");
      row.root.classList.add("ui-list-tint");
      group.card.append(row.root);
      pictures.root.classList.add("ui-list-tint");
      shell.card.append(drawer.root, pictures.root);
      // Opt-in browser mesh peer (D163, #580): the next new terminal on this server tries the WebAssembly WireGuard peer over
      // the relay and falls back to the server connection on any failure. Stored per browser, off by default.
      const network = createInsetGroup("Network");
      const meshPeer = createSettingRow({
        id: "browser-mesh-peer", title: "Browser mesh peer", explain: "", layout: "inline", value: isBrowserMeshPeerEnabled(),
        spec: { kind: "switch", default: false },
        onSave: (on) => setBrowserMeshPeerEnabled(on === true),
      });
      meshPeer.root.classList.add("ui-list-tint");
      network.card.append(meshPeer.root);
      const offMeshPeer = onBrowserMeshPeerFlagChange((on) => meshPeer.set(on));
      context.body.append(shell.root, group.root, network.root);
      /** Matches the meter state when another Developer window changes it. */
      const sync = (): void => { row.set(Boolean(stopMeter)); };
      meterListeners.add(sync);
      return { dispose() { meterListeners.delete(sync); offPictures(); offMeshPeer(); meshPeer.dispose(); pictures.dispose(); drawer.dispose(); row.dispose(); } };
    },
  });

  for (const spot of spots(SETTINGS_MAP).filter(owned)) {
    const { comp, group } = spot;
    // The Presets page is the Appearance window's first page: the window, its tab and its heading say Appearance, and Presets is the heading of a section
    // inside it (owner, 2026-12-06: "why did appearance become presets instead of presets becoming a nested section?"). The sidebar leaf still says Presets.
    const title = group.themes ? comp.title : titleFor(spot);
    const kind = kindFor(spot);
    const route = suffixRoute(pathFor(spot), "optional");
    /** Checks the current capability before allowing a route or its setting row. */
    const isAvailable = (): boolean => available().some((item) => kindFor(item) === kind);
    registry.register({
      section: "settings", kind, title, icon: iconFor(spot), order: orderFor(spot), landing: group.themes === true,
      navigation: () => isAvailable() ? "" : undefined,
      route: {
        format: route.format,
        parse(parts) {
          if (!isAvailable()) return undefined;
          const row = route.parse(parts);
          if (!row) return row;
          if (group.themes && THEME_GROUPS.has(row)) return row;
          // A setting drawn inside a panel (Ligatures under the terminal font picker) needs no backing: its panel saves it.
          if (group.embedded?.includes(row)) return row;
          return group.settings?.includes(row) && deps.adapters.settings.backing?.(row) ? row : undefined;
        },
      },
      async mount(context) {
        context.setTitle(title, group.themes ? undefined : comp.title);
        if (!isAvailable()) {
          status(context.body, "This setting is unavailable.");
          return { dispose() {} };
        }
        const loading = status(context.body, "Loading settings…");
        try {
          const [body, themes] = await Promise.all([
            onDemand(() => import("../../canvas/settings-rows/body.on-demand")),
            group.themes ? onDemand(() => import("../settings-appearance.on-demand")) : undefined,
          ]);
          if (context.signal.aborted) return { dispose() {} };
          loading.remove();
          const livePage: Spot = group.id === "typing" ? { comp, group: { ...group, panel: "shortcuts" } } : spot;
          const stop = body.renderGroup(deps, context.body, context.id, livePage, () => context.body.isConnected, themes && ((pane) => themes.mountShellThemeEditor(pane, context.stage)));
          const frame = context.target.ref ? requestAnimationFrame(() => {
            if (context.signal.aborted) return;
            const ref = context.target.ref;
            if (group.themes) {
              // A section of the panel is a settings anchor; an embedded setting is a row, which also shows the found highlight.
              const anchor = context.body.querySelector(`[data-settings-anchor="${CSS.escape(ref)}"], [data-setting="${CSS.escape(ref)}"]`);
              anchor?.scrollIntoView({ block: anchor.hasAttribute("data-setting") ? "center" : "start", behavior: "instant" });
              anchor?.dispatchEvent(new Event(SETTING_FOUND_EVENT));
            } else body.revealSetting(context.id, ref);
          }) : 0;
          return { dispose() { cancelAnimationFrame(frame); stop(); } };
        } catch {
          loading.textContent = "Couldn't load these settings. Reopen the page to try again.";
          return { dispose() {} };
        }
      },
    });
  }

  /** Adds one navigable palette result, using stable content identity for all three placements. */
  const entry = (label: string, icon: string, target: WindowTarget, hint: string): PaletteEntry => ({
    group: "Settings", glyph: "", icon, label, hint, action: `shell:settings:${target.kind}:${target.ref}`,
    open: (where) => deps.open(target, where),
  });
  const stopProvider = deps.core.addPaletteProvider(() => {
    const live = available();
    const rows = deps.rows.outline?.entries() ?? [];
    return [
      ...live.flatMap((spot) => {
        const icon = iconFor(spot);
        const page = entry(titleFor(spot), icon, targetFor(spot), spot.comp.title);
        if (!spot.group.themes) return [page];
        return [page, ...Array.from(THEME_GROUPS, ([id, label]) => entry(label, icon, targetFor(spot, id), "Appearance"))];
      }),
      ...rows.flatMap((row) => {
        const [page, group, id] = row.action.slice("canvas:settings:".length).split(".");
        if (!id) return [];
        const spot = live.find((item) => item.comp.id === page && item.group.id === group);
        return spot ? [entry(row.label, row.icon, targetFor(spot, id), row.hint)] : [];
      }),
      entry("This device", ICONS.terminal, { section: "settings", kind: "device", ref: "" }, "Home Screen"),
      ...(deps.extraPages ?? []).map((page) => entry(page.title, page.icon, page.target, "Settings")),
      entry("Developer", ICONS.code, { section: "settings", kind: "developer", ref: "" }, "Frame rate meter"),
      entry("Browser mesh peer", ICONS.code, { section: "settings", kind: "developer", ref: "" }, "Developer"),
      ...(deps.phoneBar ? [entry("Tab bar", ICONS.gear, tabBarTarget, "Phone navigation")] : []),
    ];
  });
  /** Refreshes an open palette from the same source as the Settings overview. */
  const refresh = (): void => { deps.core.refreshPalette(); deps.refreshNavigation?.(); };
  const offEntries = deps.rows.outline?.onEntries?.(refresh);
  const offRoutes = onRoutesSource(refresh);
  const offUpdates = onUpdatesSource(refresh);
  const search = deps.createSearchIndex;
  const stopIndex = search && deps.core.usePaletteIndex((host, labelOf) => mountIndexedPalette(host, search, labelOf));
  return () => {
    stopProvider();
    stopIndex?.();
    offEntries?.();
    offRoutes();
    offUpdates();
    stopMeter?.();
    meterListeners.clear();
  };
}
