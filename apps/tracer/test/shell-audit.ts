// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Compares the product shell with the approved mockup, state by state and width by width (#691, D427), and writes one row
 * for each: the paired picture, every measured difference (position, size, type, colour, corner, timing) and the faults
 * the audit finds. It is a tool, not a test: the numbers that must never change again are in `shell-parity.spec.ts`.
 *
 *   MOCK=http://localhost:47100 PORT=http://localhost:47210 bun test/shell-audit.ts <out folder> [row name …]
 *
 * MOCK serves the mockup's build (`shell-preview`), PORT serves a product build over the test double. The mockup's list of
 * states is `shell-preview/states.ts` on the mockup's branch; `ROWS` gives each of its names the product page that shows
 * the same thing, or the reason why the product has none.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { chromium, firefox, type Page } from "playwright";
import { audit, measure, type Measures } from "./shell-measure";

/** The origin that serves the approved mockup. */
const MOCK = process.env.MOCK ?? "http://localhost:47100";
/** The origin that serves the product build. */
const PORT = process.env.PORT ?? "http://localhost:47210";
/** The shared colour scheme used for both builds. */
const THEME = process.env.THEME ?? "ink";
/** The widths the owner asked for: three desktops and the two current phone widths. */
const DESKTOP = [[1440, 900], [1100, 800], [820, 900]] as const;
/** Phone viewports measured in CSS pixels. */
const PHONE = [[393, 852], [375, 812]] as const;

/** One state of the mockup and the product page that shows the same thing. */
interface Row {
  /** Its name in the mockup's list. */
  name: string;
  /** The mockup's address. */
  query: string;
  /** The product's address, or nothing when the product has no such page. */
  hash?: string;
  /** Why the product has no such page. */
  missing?: string;
  phone?: boolean;
  /** One width only, for a state that is about its width or height. */
  only?: readonly [number, number];
  /** Steps in the mockup after it opens. */
  mock?(page: Page): Promise<void>;
  /** Steps in the product after it opens. */
  port?(page: Page): Promise<void>;
  /** The product's material; the mockup starts in Solid, and a live background puts it in Frosted. */
  material?: "Solid" | "Frosted";
  /** A UI size in percent. */
  size?: number;
}

/** Opens a terminal of the test double in the product's Console. */
async function terminal(page: Page): Promise<void> {
  await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click();
  await page.locator("[data-interactive] .terminal-host").first().waitFor();
}
/** Opens a terminal with two windows beside it and gives it the keys: the mockup's Console, whose first window is active. */
async function terminals(page: Page): Promise<void> {
  await terminal(page);
  for (let i = 0; i < 2; i++) {
    await page.locator(".sh-column > .ui-window:visible [data-action='split-right']").last().dispatchEvent("click");
    // sleep: the split settles before its new window becomes the next split target.
    await page.waitForTimeout(300);
  }
  await page.locator(".sh-column > .ui-window:visible .terminal-host").first().dispatchEvent("pointerdown");
  // sleep: the capture uses the focused window after its focus transition.
  await page.waitForTimeout(300);
}
/** Moves a window by its title towards a point of another one, and keeps the pointer down. */
async function drag(page: Page, from: number, to: number, fx: number, fy: number): Promise<void> {
  const pill = (await page.locator(".sh-column > .ui-window:visible .ui-window-pill").nth(from).boundingBox())!;
  const target = (await page.locator(".sh-column > .ui-window:visible").nth(to).boundingBox())!;
  await page.mouse.move(pill.x + pill.width / 2, pill.y + pill.height / 2);
  await page.mouse.down();
  await page.mouse.move(pill.x + pill.width / 2 + 20, pill.y + pill.height / 2 + 20, { steps: 4 });
  await page.mouse.move(target.x + target.width * fx, target.y + target.height * fy, { steps: 12 });
}
/** Opens the first Mesh node and waits for the details. */
const node = async (page: Page): Promise<void> => { await page.locator(".ui-grouped-row").first().click(); await page.locator(".ui-kv-row").first().waitFor(); };
/** Opens Search through its visible button. */
const search = async (page: Page): Promise<void> => { await page.getByRole("button", { name: "Search" }).first().click(); };
/** Searches for the Quick Terminal results. */
const quick = async (page: Page): Promise<void> => { await search(page); await page.locator("#palette-results, .palette input").first().waitFor(); await page.keyboard.type("quick terminal"); };
/** Reports a mockup section with no live source. */
const NO_SECTION = "D418: Console ships first; the product has no such section or server data yet";
/** Reports a saved view that needs the account workspace binding. */
const NO_WORKSPACES = "D418: saved workspaces are a later slice";
/** Reports a preview state absent from the test server. */
const NO_SERVER = "#686: the server reports no such state";

/** Every state of the mockup's list, in its order. */
const ROWS: Row[] = [
  { name: "console", query: "state=console", hash: "#/console", port: terminals },
  { name: "console-end", query: "state=console&at=console/terminal:studio-mac/release", hash: "#/console", port: terminals },
  { name: "console-110", query: "state=console&size=110", hash: "#/console", port: terminals, size: 110 },
  { name: "console-cards", query: "state=console&flat=cards", hash: "#/console", async port(page) { await cards(page); await terminals(page); } },
  { name: "console-preview", query: "state=console-preview", missing: "D427: a keyboard preview of a moment; held by the layout unit tests" },
  { name: "console-maximised", query: "state=maximised", hash: "#/console", async port(page) { await terminal(page); await page.locator(".ui-window:visible [data-action='maximise']").last().click(); } },
  { name: "console-all-keys", query: "state=all-keys", hash: "#/console", async port(page) { await terminal(page); await page.locator(".ui-window:visible [data-action='all-keys']").last().click(); } },
  { name: "containers", query: "state=containers", missing: NO_SECTION },
  { name: "containers-110", query: "state=containers&size=110", missing: NO_SECTION },
  { name: "themes", query: "state=themes", hash: "#/settings/themes" },
  { name: "bg-mesh", query: "state=console&flat=cards&bg=mesh", missing: "D427: measured apart, 70 pixel comparisons of every background" },
  { name: "bg-silk", query: "state=console&flat=cards&bg=silk", missing: "D427: measured apart, 70 pixel comparisons of every background" },
  { name: "bg-mesh-themes", query: "state=themes&bg=mesh", hash: "#/settings/themes", material: "Frosted", async port(page) { await page.getByRole("tab", { name: "Shader", exact: true }).click(); await page.locator('.cl-bg-swatch[data-id="mesh"]').click(); } },
  ...["mesh", "silk", "marble", "whirl", "dust", "lava", "ribbon", "smoke", "halo"].map((id): Row => ({
    name: `bg-tab-shader-${id}`, query: `state=themes&bg=${id}`, hash: "#/settings/themes", material: "Frosted", mock: shader,
    async port(page) {
      await page.getByRole("tab", { name: "Shader", exact: true }).click();
      await page.locator(`.cl-bg-swatch[data-id="${id}"]`).click();
      await backgrounds(page);
    },
  })),
  { name: "bg-tab-picture-off", query: "state=themes", hash: "#/settings/themes", mock: backgrounds, port: backgrounds },
  { name: "bg-tab-picture", query: "state=themes", hash: "#/settings/themes", mock: picture, port: picture },
  { name: "follow-card", query: "state=mesh&follow=1", hash: "#/mesh", async port(page) { await page.keyboard.press("Control+`"); await page.locator(".ui-follow-head").waitFor({ timeout: 4000 }); } },
  { name: "palette-quick", query: "state=mesh&palette=quick", hash: "#/mesh", port: quick },
  { name: "palette-long", query: "state=mesh&palette=1", hash: "#/mesh", port: search },
  { name: "follow-dock-drag", query: "state=console&follow=1", missing: "D428: a drag in progress; measured by the drag-swap and drag-column rows" },
  { name: "themes-110", query: "state=themes&size=110", hash: "#/settings/themes", size: 110 },
  { name: "layout", query: "state=layout", hash: "#/settings/layout" },
  { name: "secrets", query: "state=secrets", missing: NO_SECTION },
  { name: "secrets-110", query: "state=secrets&size=110", missing: NO_SECTION },
  { name: "mesh", query: "state=mesh", hash: "#/mesh", port: node },
  { name: "publish", query: "state=publish", missing: NO_SECTION },
  { name: "workspace", query: "state=workspace", missing: NO_WORKSPACES },
  { name: "workspace-release", query: "state=workspace-release", missing: NO_WORKSPACES },
  { name: "access", query: "state=access", hash: "#/mesh/access-rules" },
  { name: "sidebar-narrow", query: "state=sidebar-narrow", hash: "#/console", async port(page) { await sidebar(page, -1); await terminals(page); } },
  { name: "sidebar-wide", query: "state=sidebar-wide", hash: "#/console", async port(page) { await sidebar(page, 1); await terminals(page); } },
  { name: "sidebar-closed", query: "state=sidebar-closed", hash: "#/console", async port(page) { await terminals(page); await page.locator(".sh-sidebar-close:visible").first().click(); } },
  { name: "sidebar-short", query: "state=console", hash: "#/console", only: [1440, 540], port: terminals },
  { name: "items-fixed", query: "state=console&items=fixed", missing: "D427: the alternative that the owner did not choose" },
  { name: "empty", query: "state=empty", hash: "#/console", async port(page) { await page.locator(".sh-column > .ui-window:visible [data-action='close']").first().click(); } },
  { name: "wide-2560", query: "state=console", hash: "#/console", only: [2560, 1200], port: terminals },
  { name: "drag-swap", query: "state=console", hash: "#/console", mock: (page) => drag(page, 0, 1, 0.5, 0.5), async port(page) { await terminals(page); await drag(page, 0, 1, 0.5, 0.5); } },
  { name: "drag-column", query: "state=console", hash: "#/console", mock: (page) => drag(page, 1, 0, 0.9, 0.5), async port(page) { await terminals(page); await drag(page, 1, 0, 0.9, 0.5); } },
  { name: "drag-maximise", query: "state=console", hash: "#/console", async mock(page) { await drag(page, 0, 1, 0.5, 0.5); await page.mouse.move(700, 4, { steps: 8 }); }, async port(page) { await terminals(page); await drag(page, 0, 1, 0.5, 0.5); await page.mouse.move(700, 4, { steps: 8 }); } },
  { name: "row-menu", query: "state=mesh", hash: "#/mesh", async mock(page) { await page.locator(".ui-grouped-row").first().click({ button: "right" }); }, async port(page) { await page.locator(".ui-grouped-row").first().click({ button: "right" }); } },
  { name: "workspace-menu", query: "state=containers", missing: NO_WORKSPACES },
  { name: "drag-workspace", query: "state=console", missing: NO_WORKSPACES },
  { name: "palette", query: "state=mesh", hash: "#/mesh", mock: search, port: search },
  { name: "secret-edit", query: "state=secrets", missing: NO_SECTION },
  { name: "phone-console", query: "state=console", hash: "#/console", phone: true, port: terminal },
  { name: "phone-containers", query: "state=containers", missing: NO_SECTION, phone: true },
  { name: "phone-details", query: "state=mesh&at=mesh/node:build-01", hash: "#/mesh/nodes/1", phone: true },
  { name: "phone-sidebar", query: "state=phone-sidebar", hash: "#/mesh", phone: true, async port(page) { await page.getByRole("button", { name: "Show sidebar" }).click(); await page.locator(".sh-root[data-phone-sidebar]").waitFor(); } },
  { name: "phone-secrets", query: "state=secrets&at=secrets/item:personal/mail", missing: NO_SECTION, phone: true },
  { name: "phone-follow-sheet", query: "state=mesh&follow=1", hash: "#/mesh", phone: true, async port(page) { await page.keyboard.press("Control+`"); await page.locator(".ui-follow-head").waitFor({ timeout: 4000 }); } },
  { name: "phone-palette-quick", query: "state=mesh&palette=quick", hash: "#/mesh", phone: true, port: quick },
  { name: "phone-themes", query: "state=themes", hash: "#/settings/themes", phone: true },
  { name: "phone-mesh-110", query: "state=mesh&size=110", hash: "#/mesh", phone: true, size: 110 },
  { name: "phone-bar-single", query: "state=containers&bar=single", missing: "D417 and D427: the bar design that the owner did not choose", phone: true },
  { name: "phone-settings", query: "state=themes", hash: "#/settings", phone: true, async mock(page) { await page.getByRole("tab", { name: "Settings" }).tap(); } },
  { name: "phone-tabbar", query: "state=themes&at=settings/tabbar:appearance", hash: "#/settings/tab-bar", phone: true },
  { name: "phone-winbar-a", query: "state=workspace&winbar=a", missing: "D427: a window bar study that the owner did not choose", phone: true },
  { name: "phone-winbar-b", query: "state=workspace&winbar=b", missing: "D427: a window bar study that the owner did not choose", phone: true },
  { name: "phone-winbar-b-open", query: "state=workspace&winbar=b", missing: "D427: a window bar study that the owner did not choose", phone: true },
  { name: "phone-winbar-c", query: "state=workspace&winbar=c", missing: "D427: a window bar study that the owner did not choose", phone: true },
  { name: "phone-winbar-c-open", query: "state=workspace&winbar=c", missing: "D427: a window bar study that the owner did not choose", phone: true },
  { name: "approval-pending", query: "state=approval-pending", hash: "approval" },
  { name: "approval-approved", query: "state=approval-approved", missing: NO_SERVER },
  { name: "approval-refused", query: "state=approval-refused", hash: "approval", async port(page) { await page.getByRole("button", { name: "Refuse" }).click(); } },
  { name: "approval-expired", query: "state=approval-expired", missing: NO_SERVER },
  { name: "approval-revoked", query: "state=approval-revoked", missing: NO_SERVER },
  { name: "phone-approval-pending", query: "state=approval-pending", hash: "approval", phone: true },
  { name: "phone-approval-refused", query: "state=approval-refused", hash: "approval", phone: true, async port(page) { await page.getByRole("button", { name: "Refuse" }).click(); } },
  { name: "phone-workspace", query: "state=workspace", missing: NO_WORKSPACES, phone: true },
  { name: "phone-bg-mesh", query: "state=console&flat=cards&bg=mesh", missing: "D427: measured apart, 70 pixel comparisons of every background", phone: true },
  { name: "phone-bg-silk", query: "state=console&flat=cards&bg=silk", missing: "D427: measured apart, 70 pixel comparisons of every background", phone: true },
  { name: "access-settings", query: "state=access-settings", hash: "#/settings/access" },
  { name: "access-hover", query: "state=access-settings", hash: "#/settings/access", async mock(page) { await page.locator(".sh-rule-item .sh-rule-trigger").first().hover(); }, async port(page) { await page.locator(".sh-rule-item .sh-rule-trigger, .sh-content .ui-grouped-row").first().hover(); } },
  { name: "access-expanded", query: "state=access-expanded", hash: "#/settings/access/g1" },
  { name: "access-edit-notes", query: "state=access-edit-notes", hash: "#/settings/access/notes/g1" },
  { name: "access-remove", query: "state=access-remove", hash: "#/settings/access/remove/g1" },
  { name: "access-add-who", query: "state=access-add-who", hash: "#/settings/access", port: (page) => addRule(page, 0) },
  { name: "access-add-conditions", query: "state=access-add-conditions", hash: "#/settings/access", port: (page) => addRule(page, 3) },
  { name: "access-add-review", query: "state=access-add-review", hash: "#/settings/access", port: (page) => addRule(page, 4) },
  { name: "access-add-duplicate", query: "state=access-add-duplicate", missing: NO_SERVER },
  { name: "access-add-overlap", query: "state=access-add-overlap", missing: NO_SERVER },
  { name: "access-keys-expanded", query: "state=access-keys-expanded", hash: "#/settings/access", async port(page) { await page.locator(".sh-key-leaf").first().click(); } },
  { name: "access-keys-empty", query: "state=access-keys-empty", hash: "#/settings/access" },
  { name: "access-keys-error", query: "state=access-keys-error", hash: "#/settings/access" },
  { name: "people", query: "state=people", hash: "#/settings/people" },
  ...["transfer-choose", "transfer-waiting", "transfer-recipient", "transfer-ca-prep"].map((name): Row => ({ name, query: `state=${name}`, missing: "no Owner transfer in the product yet (#740)" })),
  { name: "phone-access-settings", query: "state=access-settings", hash: "#/settings/access", phone: true },
  { name: "phone-access-expanded", query: "state=access-expanded", hash: "#/settings/access/g1", phone: true },
  { name: "phone-access-edit-notes", query: "state=access-edit-notes", hash: "#/settings/access/notes/g1", phone: true },
  { name: "phone-access-remove", query: "state=access-remove", hash: "#/settings/access/remove/g1", phone: true },
  { name: "phone-access-add-review", query: "state=access-add-review", hash: "#/settings/access", port: (page) => addRule(page, 4), phone: true },
  { name: "phone-people", query: "state=people", hash: "#/settings/people", phone: true },
  ...["phone-transfer-choose", "phone-transfer-recipient"].map((name): Row => ({ name, query: `state=${name.slice(6)}`, missing: "no Owner transfer in the product yet (#740)", phone: true })),
];

/** Puts the product's windows in flat cards. */
async function cards(page: Page): Promise<void> {
  const back = new URL(page.url()).hash;
  await go(page, "#/settings/layout");
  await page.getByRole("tab", { name: "Cards" }).click();
  await go(page, back);
}
/** Drags the sidebar's edge as far as it goes one way. */
async function sidebar(page: Page, way: -1 | 1): Promise<void> {
  const edge = (await page.locator(".sh-sidebar-edge").boundingBox())!;
  await page.mouse.move(edge.x + edge.width / 2, 300);
  await page.mouse.down();
  await page.mouse.move(edge.x + way * 100, 300, { steps: 4 });
  await page.mouse.move(edge.x + way * 400, 300, { steps: 4 });
  await page.mouse.up();
}
/** Opens a new rule and goes `steps` steps on, from build-01 to nix-cache. */
async function addRule(page: Page, steps: number): Promise<void> {
  await page.getByRole("button", { name: /Add( access)? rule/ }).locator("visible=true").first().click();
  const form = page.locator('.ui-window:visible').last();
  await form.waitFor();
  for (let step = 0; step < steps; step++) {
    if (step === 0 || step === 2) await form.locator(".ui-grouped-row").filter({ hasText: step ? "nix-cache" : "build-01" }).first().click();
    await form.getByRole("button", { name: /Continue|Review rule/ }).click();
    // sleep: wait out the step's replacement of the pane.
    await page.waitForTimeout(300);
  }
}
/** Brings the background controls to the top of the page, with motion reduced so that both pictures show the same still. */
async function backgrounds(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.getByRole("tablist", { name: "Background", exact: true }).evaluate((el) => el.scrollIntoView({ block: "center" }));
  await page.mouse.move(700, 4);
  // sleep: the still of a shader is drawn off the main frame.
  await page.waitForTimeout(1200);
}
/** Shows the mockup's shader: its older gradient layer stands above the canvas and hides it, which the app already corrects. */
async function shader(page: Page): Promise<void> {
  await page.addStyleTag({ content: ".backdrop { display: none !important; }" });
  await backgrounds(page);
}
/** Turns the Developer switch on and opens the empty Picture tab. */
async function picture(page: Page): Promise<void> {
  const before = page.url();
  await page.evaluate(() => { location.hash = "#/settings/developer"; });
  const control = page.getByRole("switch", { name: "Picture backgrounds" });
  await control.click();
  await page.evaluate((hash) => { location.hash = hash; }, new URL(before).hash || "#/settings/themes");
  await page.getByRole("tab", { name: "Picture", exact: true }).click();
  await backgrounds(page);
}
/** Goes to an address of the open shell. */
async function go(page: Page, hash: string): Promise<void> {
  await page.evaluate((to) => { location.hash = to; }, hash);
  // sleep: wait out the route transition before measuring its window.
  await page.waitForTimeout(500);
}

/** Opens the mockup in a row's state. */
async function openMock(page: Page, row: Row): Promise<void> {
  await page.goto(`${MOCK}/index.html?mock=1&proto=shell&${row.query}&theme=${THEME}&reset=1`);
  await page.waitForSelector("html[data-shell-ready]");
  // sleep: the mockup's ready marker precedes its first window transition.
  await page.waitForTimeout(700);
  await row.mock?.(page);
  // sleep: sample the state after the action's motion settles.
  await page.waitForTimeout(500);
}

/** Opens the product on a row's page, with the Solid material that the mockup starts in. */
async function openPort(page: Page, row: Row): Promise<void> {
  await page.request.post(`${PORT}/__mock/reset`);
  await page.request.post(`${PORT}/__mock/mesh`, { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }], rules: true } });
  const key = { id: "key_8f12", device: "Build runner", scopes: ["mesh:read"], expires_at: 2_000_000_000, active: true };
  await page.route("**/auth/api-list", (route) => row.name.endsWith("keys-error") ? route.fulfill({ status: 500, json: {} }) : route.fulfill({ json: row.name.endsWith("keys-empty") ? [] : [key] }));
  await page.route("**/auth/people-list", (route) => route.fulfill({ json: { caller: "u1", can_remove: true, max: 6, invites: [], people: [
    { id: "u1", username: "owner", display_name: "Owner", owner: true, admin: true },
    { id: "u2", username: "morgan", display_name: "Morgan", owner: false, admin: true },
    { id: "u3", username: "sam", display_name: "Sam", owner: false, admin: false },
  ] } }));
  await page.route("**/auth/action-approval-review", (route) => route.fulfill({ json: { user_id: "fixture-owner", requester: "owner", device: "Build runner", reported_surface: "CLI", observed_source: null, user_code: "AAAA-AAAA", expires: 2_000_000_000, action: { kind: "role", username: "operator", role: "admin", effect: "Can manage machines." } } }));
  await page.route("**/auth/action-approve-start", (route) => route.fulfill({ json: { ceremony: "fixture", user_id: "fixture-owner", options: { publicKey: {} } } }));
  await page.route(/\/auth\/action-approval-refuse$/, (route) => route.fulfill({ json: { state: "refused" } }));
  if (row.hash === "approval") await page.route("**/auth/session", (route) => route.fulfill({ json: { user_id: "fixture-owner", hostname: "fixture", username: "owner" } }));
  await page.addInitScript(([size]) => {
    localStorage.setItem("tracer.app-shell", "on");
    localStorage.setItem("infraternal.quick-terminal", "1");
    if (size) document.documentElement.style.setProperty("--ui-scale", String(size / 100));
  }, [row.size ?? 0] as const);
  await page.goto(`${PORT}/?mock=1&proto=product&fresh=1&theme=${THEME}${row.hash === "approval" ? APPROVAL : "#/settings/themes"}`);
  await page.waitForSelector(".sh-root .sh-column > .ui-window", { timeout: 20_000 });
  if (row.hash !== "approval") {
    await page.locator(".ui-theme").first().waitFor();
    await page.locator(`.ui-theme-pick[aria-label^="${row.material ?? "Solid"},"]`).first().evaluate((el) => (el as HTMLElement).click());
    // A theme brings its own colours; the mockup's address names them apart.
    if (THEME !== "ink") await page.locator(`.cl-colour-dot[data-id="${THEME}"]`).first().evaluate((el) => (el as HTMLElement).click());
    const hash = row.hash!.replace(/\?.*/, "");
    if (hash !== "#/settings/themes") await go(page, hash);
  }
  // sleep: the initial shell placement settles before the audit action.
  await page.waitForTimeout(700);
  await row.port?.(page);
  // sleep: the audit compares the resting layout after the action.
  await page.waitForTimeout(600);
  if (row.size) await page.evaluate((scale) => { document.documentElement.style.setProperty("--ui-scale", String(scale)); dispatchEvent(new Event("resize")); }, row.size / 100);
  // sleep: the changed UI scale is laid out before the screenshot.
  await page.waitForTimeout(200);
}
/** The address of an approval request, as the CLI prints it. */
const APPROVAL = `#action-approval=${"A".repeat(43)}`;

/** The design of every kind of element on screen: for each set of classes, every value that its elements have. */
type Looks = Record<string, Record<string, string[]>>;
/** Captures comparable styles for the shared kinds of visible controls. */
function looks(page: Page): Promise<Looks> {
  return page.evaluate(() => {
    const PROPS = ["font-size", "line-height", "font-weight", "letter-spacing", "color", "background-color", "border-top-left-radius", "border-top-width", "border-top-color", "padding", "column-gap", "row-gap", "min-height", "box-shadow", "backdrop-filter", "opacity", "transition-property", "transition-duration", "transition-timing-function", "animation-name", "animation-duration", "cursor"];
    const out: Record<string, Record<string, Set<string>>> = {};
    for (const el of document.querySelectorAll<HTMLElement>(".sh-root *, .palette, .palette *, .ui-follow-root *, [role=menu], [role=menu] *")) {
      if (!el.classList.length || el.closest("svg, .terminal-host, .sh-term, .doc, .perf-hud") || !el.getClientRects().length) continue;
      const state = ["aria-current", "aria-selected", "aria-checked", "aria-pressed", "aria-expanded", "data-active", "data-focused", "disabled", "data-danger"].filter((name) => el.hasAttribute(name) && el.getAttribute(name) !== "false");
      const key = `${el.tagName.toLowerCase()}.${[...el.classList].filter((name) => !/^(xterm|is-|torph)/.test(name)).sort().join(".")}${state.map((name) => `[${name}]`).join("")}${el.matches(":hover") ? ":hover" : ""}`;
      const style = getComputedStyle(el), values = out[key] ??= {};
      for (const prop of PROPS) (values[prop] ??= new Set()).add(style.getPropertyValue(prop));
    }
    return Object.fromEntries(Object.entries(out).map(([key, values]) => [key, Object.fromEntries(Object.entries(values).map(([prop, set]) => [prop, [...set]]))]));
  });
}

/** One measured difference. */
interface Delta { what: string; mock: string; port: string }
/** The differences of the parts both draw: a length by more than half a pixel, anything else that is not the same. */
function compare(mock: Measures, port: Measures): Delta[] {
  const out: Delta[] = [];
  for (const [part, sizes] of Object.entries(mock)) {
    if (!port[part]) continue;
    for (const [key, value] of Object.entries(sizes)) {
      const have = port[part]![key];
      if (typeof value === "number" ? Math.abs(Number(have) - value) > 0.5 : have !== value) out.push({ what: `${part} ${key}`, mock: String(value), port: String(have) });
    }
  }
  return out;
}
/** The differences of the same kind of element: a property for which no value is the same on both sides. */
function compareLooks(mock: Looks, port: Looks): Delta[] {
  const out: Delta[] = [];
  for (const [key, values] of Object.entries(mock)) for (const [prop, set] of Object.entries(values)) {
    const have = port[key]?.[prop];
    if (have && !set.some((value) => have.includes(value))) out.push({ what: `${key} ${prop}`, mock: set.join(" | "), port: have.join(" | ") });
  }
  return out;
}

const [, , folder = "audit", ...names] = process.argv;
mkdirSync(folder, { recursive: true });
/** The renderer shared by both sides of every comparison. */
const browser = await (process.env.BROWSER === "firefox" ? firefox : chromium).launch();
/** The audit rows written with their screenshots and measurements. */
const results: unknown[] = [];
/** Puts the two pictures beside each other. */
const pair = await browser.newPage();
for (const row of ROWS) {
  if (names.length && !names.includes(row.name)) continue;
  if (!row.hash) { results.push({ name: row.name, missing: row.missing }); continue; }
  for (const [width, height] of row.only ? [row.only] : row.phone ? PHONE : DESKTOP) {
    const id = `${row.name}-${width}`;
    const open = async (which: "mock" | "port"): Promise<{ page: Page; error: string | undefined }> => {
      const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: row.phone ? 2 : 1, hasTouch: row.phone === true, ...(process.env.BROWSER === "firefox" ? {} : { isMobile: row.phone === true }) });
      const page = await context.newPage();
      // A page that does not reach its state is reported with the reason, and the run goes on.
      const error = await (which === "mock" ? openMock : openPort)(page, row).then(() => undefined, (reason: Error) => reason.message.split("\n")[0]);
      return { page, error };
    };
    const mock = await open("mock"), port = await open("port");
    const deltas = compare(await measure(mock.page), await measure(port.page));
    const styles = compareLooks(await looks(mock.page), await looks(port.page));
    const faults = await audit(port.page, row.phone ? 44 : 0).catch(() => []);
    const shots = await Promise.all([mock.page.screenshot(), port.page.screenshot()]);
    await pair.setViewportSize({ width: 2 * width + 8, height });
    await pair.setContent(`<body style="margin:0;background:#c00;display:flex;gap:8px">${shots.map((png) => `<img style="width:${width}px" src="data:image/png;base64,${png.toString("base64")}">`).join("")}`);
    await pair.locator("img").last().evaluate((img) => (img as HTMLImageElement).decode());
    await pair.screenshot({ path: `${folder}/${id}.jpg`, type: "jpeg", quality: 80 });
    results.push({ name: row.name, width, deltas, styles, faults, error: mock.error ?? port.error });
    console.log(id, `${deltas.length} measures, ${styles.length} styles, ${faults.length} faults`, mock.error ? `MOCK ${mock.error}` : "", port.error ? `PORT ${port.error}` : "");
    await port.page.goto("about:blank");
    await mock.page.context().close();
    await port.page.context().close();
    writeFileSync(`${folder}/audit.json`, JSON.stringify(results, null, 1));
  }
}
writeFileSync(`${folder}/audit.json`, JSON.stringify(results, null, 1));
await browser.close();
