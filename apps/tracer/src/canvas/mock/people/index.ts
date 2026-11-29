// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The basic-invites mockup (#643, D162; `?mock=1&proto=clusters&people=1`): a Settings, People window on a fixture,
 * the invite card over it, ⌘K rows, and the screens of the invited person (`&join=invite|gone|full|signed-in`).
 *
 * Nothing here is part of the product. It lives under `canvas/mock`, which production builds leave out, and it changes
 * the shared Settings table only inside this preview tab. The People row is added to that table at run time so the
 * sidebar, the breadcrumb and ⌘K list it exactly as they would list a real one.
 *
 * `&scenario=team|solo|full|long` picks the starting state; the palette switches between them ("Mockup: people …").
 */
import type { CoreScreen, PaletteEntry } from "../../../core-screen";
import { SETTINGS_MAP, type ComponentDef } from "../../settings-rows/catalog";
import { ICON_OF } from "../../settings-rows/model";
import type { SettingsSource } from "../../views/settings-body.on-demand";
import { createPeopleDouble, PLACES, SCENARIOS, type ScenarioId } from "./double";
import { renderPeople, type PeoplePanel } from "./panel";
import { PEOPLE_STYLES } from "./styles";
import { FULL_LINE } from "./words";

/** The People row's icon: two people, on the product's 24 px grid. */
const PEOPLE_ICON = '<circle cx="9" cy="8.5" r="3"/><path d="M3.5 19c0-3 2.5-5 5.5-5s5.5 2 5.5 5"/><path d="M16 5.8a3 3 0 0 1 0 5.4M18 14.4c1.8.6 3 2.3 3 4.6"/>';

/**
 * The icon key of the added row. The product's table takes a closed set of keys, so the mockup casts its own in and
 * registers the drawing under it while it is installed.
 */
const ICON_KEY = "people" as ComponentDef["icon"];

/**
 * The row the mockup adds to Settings, for admins only (D187). `panel` only marks the window as having something to
 * show (an empty window is hidden, #568); {@link installPeopleMock} draws its body.
 */
const PEOPLE_ROW: ComponentDef = { id: "people", title: "People", icon: ICON_KEY, admin: true, groups: [{ id: "everyone", title: "Everyone", panel: "account" }] };

/** The Settings window the mockup draws: the section id is `<row>-<window>`. */
const SECTION = "people-everyone";
/** Where the canvas is told to fly for it. */
const FLY = "canvas:settings:people.everyone";

/** The mockup's handle: palette rows, its actions, and the remover. */
export interface PeopleMock {
  entries(): PaletteEntry[];
  /** Runs a `proto:people:<id>` action. */
  run(id: string): void;
  dispose(): void;
}

/**
 * Adds the People row to Settings and takes over the drawing of its window. Call it before the canvas builds its
 * Settings view, with the mock's own settings source.
 */
export function installPeopleMock(core: CoreScreen, settings: SettingsSource, start: string | null): PeopleMock {
  const double = createPeopleDouble(SCENARIOS.some((s) => s.id === start) ? (start as ScenarioId) : "team");
  // The table is read-only to the product; the preview tab adds one row after "You" and takes it out again.
  const table = SETTINGS_MAP as ComponentDef[];
  table.splice(table.findIndex((c) => c.id === "you") + 1, 0, PEOPLE_ROW);
  const icons = ICON_OF as Record<string, string>;
  icons[ICON_KEY] = PEOPLE_ICON;

  const style = document.createElement("style");
  style.textContent = PEOPLE_STYLES;
  core.stage.append(style);

  let panel: PeoplePanel | undefined;
  /** "Invite someone" from ⌘K may come before the window has drawn: it opens as soon as it does. */
  let wanted = false;
  const draw = settings.render.bind(settings);
  settings.render = (section, pane, cx) => {
    if (section !== SECTION) return draw(section, pane, cx);
    const mine = renderPeople(pane, core, double);
    panel = mine;
    if (wanted) { wanted = false; mine.invite(); }
    return () => { if (panel === mine) panel = undefined; mine.dispose(); };
  };

  const fly = (): void => { window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action: FLY, source: "keyboard" } })); };
  /** Reopens this preview with the invited person's screen. */
  const join = (state: string): void => {
    const url = new URL(location.href);
    url.searchParams.set("join", state);
    location.assign(url);
  };

  return {
    entries: () => [
      { group: "Actions", glyph: "+", label: "Invite someone", hint: "people", action: "proto:people:invite" },
      ...double.people().map((p): PaletteEntry => ({ group: "People", glyph: "☺", label: p.name, hint: p.username, action: "proto:people:show" })),
      ...SCENARIOS.map((s): PaletteEntry => ({ group: "Mockup", glyph: "◇", label: `Mockup: people – ${s.label}`, hint: s.hint, action: `proto:people:${s.id}` })),
      { group: "Mockup", glyph: "◇", label: "Mockup: invited person – accept", hint: "the screens behind the link", action: "proto:people:join-invite" },
      { group: "Mockup", glyph: "◇", label: "Mockup: invited person – link no longer works", hint: "used, cancelled or expired", action: "proto:people:join-gone" },
      { group: "Mockup", glyph: "◇", label: "Mockup: invited person – server full", hint: "all places taken", action: "proto:people:join-full" },
      { group: "Mockup", glyph: "◇", label: "Mockup: invited person – already signed in", hint: "wrong browser", action: "proto:people:join-signed-in" },
    ],
    run(id) {
      if (id.startsWith("join-")) { join(id.slice(5)); return; }
      if (SCENARIOS.some((s) => s.id === id)) double.load(id as ScenarioId);
      fly();
      if (id !== "invite") return;
      if (double.taken() >= PLACES) { core.toast.show({ message: FULL_LINE, tone: "ok" }); return; }
      if (panel) panel.invite(); else wanted = true;
    },
    dispose() {
      panel?.dispose();
      settings.render = draw;
      const at = table.indexOf(PEOPLE_ROW);
      if (at >= 0) table.splice(at, 1);
      delete icons[ICON_KEY];
      style.remove();
    },
  };
}
