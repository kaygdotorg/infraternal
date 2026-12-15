// SPDX-License-Identifier: AGPL-3.0-only
/** The table that maps settings to rows and windows holds together, whoever edits it next. The shell's Settings pages read it too (#691); only the canvas grid's checks are gone. */
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseValue, defaultValue, formatValue } from "../../../../../packages/ui/src/setting-value";
import { SETTINGS_MAP } from "./catalog";
import { SETTING_DEFS } from "./definitions.on-demand";
import { entriesOf } from "./entries.on-demand";
import { LEGACY, locate } from "./locate.on-demand";
import { spots, visibleMap, winId } from "./model";

test("ids are unique: a window, a component and a setting each have one place", () => {
  const windows = spots(SETTINGS_MAP).map((s) => winId(s.comp.id, s.group.id));
  expect(new Set(windows).size).toBe(windows.length);
  expect(new Set(SETTINGS_MAP.map((c) => c.id)).size).toBe(SETTINGS_MAP.length);
  const settings = spots(SETTINGS_MAP).flatMap((s) => [...(s.group.settings ?? []), ...(s.group.embedded ?? [])]);
  expect(new Set(settings).size).toBe(settings.length);
});

test("every default is inside its own allowed range and survives being typed back", () => {
  for (const s of Object.values(SETTING_DEFS)) {
    const shown = formatValue(s.spec, defaultValue(s.spec));
    expect(parseValue(s.spec, shown, defaultValue(s.spec))).toEqual({ ok: true, value: defaultValue(s.spec) });
  }
});

test("the numbers the owner gave are in the table", () => {
  const get = (id: string) => SETTING_DEFS[id]!.spec;
  const text = (id: string) => formatValue(get(id), defaultValue(get(id)));
  expect(text("connection-keys")).toBe("7 d");
  expect(text("host-identity")).toBe("7 d");
  expect(text("name-suffix")).toBe(".internal");
  expect(text("renewal-window")).toBe("90 d");
  expect(text("add-link")).toBe("15 min");
  expect(text("join-code")).toBe("10 min");
  expect(text("browser-session")).toBe("30 d");
  expect(text("app-key")).toBe("30 d");
  expect(parseValue(get("browser-session"), "91", 43200).ok).toBe(false);
  expect(parseValue(get("app-key"), "365", 43200).ok).toBe(true);
  expect(parseValue(get("app-key"), "366", 43200).ok).toBe(false);
});

test("an administrator sees every row; others only the personal ones, and no row is left empty", () => {
  expect(visibleMap(true).map((c) => c.id)).toEqual(SETTINGS_MAP.map((c) => c.id));
  const others = visibleMap(false).map((c) => c.id);
  expect(others).toContain("you");
  expect(others).toContain("appearance");
  expect(others).not.toContain("mesh");
  for (const c of visibleMap(false)) expect(c.groups.length).toBeGreaterThan(0);
});

test("a window's docs link points at a page, and only the windows the owner named have one", () => {
  const linked = spots(SETTINGS_MAP).filter((s) => s.group.docs).map((s) => `${s.comp.id}.${s.group.id}`);
  expect(linked).toEqual(["terminal.multiplexer", "you.passkeys", "you.admin-window", "you.recovery", "you.apps", "you.devices", "hosts.new-hosts", "mesh.keys"]);
  for (const { group } of spots(SETTINGS_MAP)) if (group.docs) expect(["reference/keys", "terminal/multiplexer"]).toContain(group.docs.page);
});

/** Every page of `docs/user/` as its address (`reference/keys`) and the ids of its headings, cut the way the docs build cuts them. */
function docsPages(): Map<string, Set<string>> {
  const root = join(import.meta.dir, "../../../../../docs/user");
  const pages = new Map<string, Set<string>>();
  const strip = (name: string): string => name.replace(/^\d+-/, "").replace(/\.md$/, "");
  for (const dir of readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory())) {
    for (const file of readdirSync(join(root, dir.name)).filter((f) => f.endsWith(".md") && f !== "index.md")) {
      const ids = new Set<string>();
      for (const line of readFileSync(join(root, dir.name, file), "utf8").split("\n")) {
        const m = /^#{2,6}\s+(.*)$/.exec(line);
        if (m) ids.add(m[1]!.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-+|-+$/g, ""));
      }
      pages.set(`${strip(dir.name)}/${strip(file)}`, ids);
    }
  }
  return pages;
}

test("every \"?\" link opens a page and a heading that exist in docs/user", () => {
  const pages = docsPages();
  const links = [...spots(SETTINGS_MAP).flatMap((s) => (s.group.docs ? [s.group.docs] : []))];
  expect(links.length).toBeGreaterThan(2);
  for (const link of links) {
    expect(pages.has(link.page), `page ${link.page}`).toBe(true);
    if (link.heading) expect(pages.get(link.page)!.has(link.heading), `${link.page}#${link.heading}`).toBe(true);
  }
});

test("the table holds no invented data: no lists of facts or keys, and every panel it names is one the product renders", () => {
  const PANELS = ["windows", "hosts", "toolbar", "shortcuts", "account", "about", "devices"];
  for (const { group } of spots(SETTINGS_MAP)) {
    expect(Object.keys(group).filter((k) => ["facts", "keys", "later"].includes(k))).toEqual([]);
    for (const id of typeof group.panel === "string" ? [group.panel] : group.panel ?? []) expect(PANELS).toContain(id);
  }
});

test("the owner's map: rows, windows and their order", () => {
  expect(SETTINGS_MAP.map((c) => `${c.title}: ${c.groups.map((g) => g.title).join(", ")}`)).toEqual([
    "Appearance: Presets, Layout",
    "Terminal: Typing, Devices, Scrollback, Multiplexer",
    "You: Profile, Passkeys, Admin Window, Recovery, Apps, Browser Extension, Devices",
    // How often Secrets asks on this device, where the unlock presets paper puts it (#830, D503).
    "Secrets: Unlock",
    "People: Everyone",
    // Screen sharing: a note only while it has no private path (#893).
    "Devices: New Devices, Updates, Screen Sharing",
    "Mesh: Keys, Names, Access, Networks, Connections",
    "Sharing: Published Services, Certificates",
    "About: Version, Licences",
  ]);
  for (const name of [...SETTINGS_MAP.map((c) => c.title), ...spots(SETTINGS_MAP).map((s) => s.group.title)]) expect(name).toMatch(/^[A-Z][A-Za-z]*( [A-Z][A-Za-z]*)*$/);
});

test("every section of the old Settings still opens somewhere, and a setting is found from its group", () => {
  const admin = visibleMap(true);
  for (const old of Object.keys(LEGACY)) expect(locate(admin, old)).toBeDefined();
  expect(locate(admin, "mesh")).toEqual({ windowId: "s-mesh-keys" });
  expect(locate(admin, "mesh.keys.connection-keys")).toEqual({ windowId: "s-mesh-keys", settingId: "connection-keys" });
  expect(locate(admin, "mesh.keys.nope")).toEqual({ windowId: "s-mesh-keys" });
  expect(locate(admin, "nope")).toBeUndefined();
});

test("⌘K has one row per group and one per setting, and a setting is findable by its technical name", () => {
  const entries = entriesOf(visibleMap(true), (s) => defaultValue(s.spec), () => true);
  const groups = spots(SETTINGS_MAP).length, settings = spots(SETTINGS_MAP).reduce((n, s) => n + (s.group.settings?.length ?? 0) + (s.group.embedded?.length ?? 0), 0);
  expect(entries.length).toBe(groups + settings + 1);
  expect(entries.find((e) => e.label === "Invite someone")?.action).toBe("canvas:settings:people.everyone.invite");
  expect(entries.find((e) => e.search?.includes("wireguard"))?.label).toBe("Connection keys");
  // What finds a setting is never shown: the hint is where it lives and its value (#1092).
  expect(entries.find((e) => e.label === "Connection keys")?.hint).not.toContain("wireguard");
  expect(entries.find((e) => e.action === "canvas:settings:mesh.keys")?.label).toBe("Mesh › Keys");
});

// An embedded setting (Ligatures, drawn by the Themes editor; How often to unlock, drawn by the Secrets window) is always there
// once its window is, so it is always offered.
test("⌘K offers a setting only when something stores it", () => {
  const entries = entriesOf(visibleMap(true), (s) => defaultValue(s.spec), (id) => id === "app-key");
  expect(entries.filter((e) => e.action.split(".").length === 3).map((e) => e.label)).toEqual(["Ligatures", "Keys last", "How often to unlock", "Invite someone"]);
  expect(entries.length).toBe(spots(SETTINGS_MAP).length + 4);
});

test("the table and the definitions agree: every id in a window is defined, and every definition is in a window", () => {
  const placed = spots(SETTINGS_MAP).flatMap((s) => [...(s.group.settings ?? []), ...(s.group.embedded ?? [])]);
  for (const id of placed) expect(SETTING_DEFS[id], id).toBeDefined();
  expect(Object.keys(SETTING_DEFS).sort()).toEqual([...placed].sort());
});

test("the Themes window is the one the theme editor fills, and no other window is", () => {
  expect(spots(SETTINGS_MAP).filter((s) => s.group.themes).map((s) => `${s.comp.id}.${s.group.id}`)).toEqual(["appearance.themes"]);
});

test("a window with nothing to show is hidden, and shows again once its source has something (#568)", () => {
  const showing = (over: Partial<import("./model").Showing> = {}): import("./model").Showing => ({ backed: () => false, hasData: () => false, devices: false, ...over });
  const ids = (s: import("./model").Showing, admin = true) => spots(visibleMap(admin, s)).map((x) => `${x.comp.id}.${x.group.id}`);
  // A source that stores and lists nothing still shows the client-side windows (themes, panels), never an empty one.
  const bare = ids(showing());
  expect(bare).toContain("appearance.themes");
  expect(bare).toContain("terminal.hosts");
  expect(bare).not.toContain("mesh.keys");
  expect(bare).not.toContain("hosts.updates");
  expect(ids(showing({ updates: true }))).toContain("hosts.updates");
  expect(ids(showing({ updates: true }), false)).not.toContain("hosts.updates");
  expect(bare).not.toContain("you.devices");
  expect(bare).not.toContain("people.everyone");
  expect(ids(showing({ people: true }))).toContain("people.everyone");
  expect(ids(showing({ people: true }), false)).not.toContain("people.everyone");
  expect(visibleMap(true, showing()).map((c) => c.id)).not.toContain("mesh");
  expect(visibleMap(true, showing()).map((c) => c.id)).not.toContain("sharing");
  // The server reports a store for one setting: its window appears, in its place in the table, and the row with it.
  const later = ids(showing({ backed: (id) => id === "connection-keys" }));
  expect(later).toContain("mesh.keys");
  expect(later).not.toContain("mesh.names");
  // Data alone is enough, and so is an offered panel.
  expect(ids(showing({ hasData: (c, g) => c === "mesh" && g === "access" }))).toContain("mesh.access");
  expect(ids(showing({ devices: true }))).toContain("you.devices");
  // Hidden windows cannot be reached by name either (⌘K, deep links).
  expect(locate(visibleMap(true, showing()), "mesh.keys")).toBeUndefined();
});

test("Screen Sharing shows a note, never a switch, and Settings search never offers one (#893, D422, D491)", async () => {
  const group = spots(SETTINGS_MAP).find((s) => s.comp.id === "hosts" && s.group.id === "app-windows")!.group;
  expect(group.note).toBe("Screen sharing is off until it can run privately.");
  expect(group.settings ?? []).toEqual([]);
  expect(SETTING_DEFS["app-windows"]).toBeUndefined();
  // The window is shown even when the server backs nothing: the note is its content.
  const bare = { backed: () => false, hasData: () => false, devices: false };
  expect(spots(visibleMap(true, bare)).map((s) => `${s.comp.id}.${s.group.id}`)).toContain("hosts.app-windows");
  // Search finds the window by its name, and offers no switch inside it, whatever the store says.
  const entries = entriesOf(visibleMap(true), (s) => defaultValue(s.spec), () => true);
  expect(entries.filter((e) => e.action.startsWith("canvas:settings:hosts.app-windows")).map((e) => e.label)).toEqual(["Devices › Screen Sharing"]);
  expect(entries.some((e) => /screen sharing on or off/i.test(`${e.hint} ${e.search ?? ""}`))).toBe(false);
  // The product's rows store nothing for it either.
  const { createProductRows } = await import("./product-source");
  expect(createProductRows(() => true).backing?.("app-windows")).toBeUndefined();
});
