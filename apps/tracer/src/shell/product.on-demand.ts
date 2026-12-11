// SPDX-License-Identifier: AGPL-3.0-only
/** Composes the signed-in shell from the same live services used by the product canvas. */
import { ICONS } from "../../../../packages/ui/src/icons";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { triggeredByKeyboard } from "../../../../packages/ui/src/input-source";
import { bindingLabel } from "../../../../packages/ui/src/shortcuts";
import type { MorphAnchor } from "../../../../packages/ui/src/follow-terminal";
import { readLocal, writeLocal } from "../../../../packages/ui/src/local-pref";
import type { CoreScreen, PaletteEntry } from "../core-screen";
import type { MuxConnection } from "../connection";
import { createSearchIndex } from "../search";
import { onDemand, whenIdle } from "../on-demand";
import type { SettingsPanelContext } from "../canvas/views/settings-body.on-demand";
import { ICON } from "../canvas/views/icons";
import type { RowsSource } from "../canvas/settings-rows/source";
import type { MeshSource } from "../canvas/mesh/source";
import type { VaultSource } from "./sections/secrets-source";
import type { PublishSource } from "./sections/publish.on-demand";
import type { ContainerSource } from "./sections/containers.on-demand";
import { mountShell, sectionLabel, type NavigationTarget, type Shell } from "./index";
import { createShellLayout } from "./layout";
import { createWindowRegistry } from "./registry";
import type { AddHostServices } from "./sections/add-host.on-demand";
import { registerDocs } from "./sections/docs";
import { registerConnection, type ConnectionSource } from "./sections/connection";
import type { ConsoleServices } from "./sections/console.on-demand";
import type { QuickTerminalController } from "./sections/quick-terminal.on-demand";
import { bindWorkspaceTransport, createWorkspaceCommands, createWorkspaceMenus, type EncryptedWorkspaceBinding } from "./workspaces";
import { hostPaletteEntries } from "./host-palette";
import { newTerminalTarget, terminalTarget } from "./sections/console-targets";
import { hostAccessTarget } from "./sections/host-access";
import { PUSH_WINDOW_EVENT } from "../push-link";

/** True only in the preview build; the build replaces it, so a production build drops the mockup branches. */
declare const __CLUSTERS_PREVIEW__: boolean;

/** Account-owned product dependencies. Both surfaces use one socket and session inventory. */
export interface ProductShellServices {
  readonly core: CoreScreen;
  readonly person?: { name: string; username: string };
  readonly connection: MuxConnection;
  readonly connectionSource: ConnectionSource;
  readonly console: ConsoleServices;
  readonly addHosts: AddHostServices;
  readonly mesh: MeshSource;
  readonly peopleAdmin: boolean;
  readonly settings: SettingsPanelContext["adapters"];
  readonly rows: RowsSource;
  readonly workspace?: EncryptedWorkspaceBinding;
  /** The account's vaults. Absent where no source exists, and then the shell has no Secrets section. */
  readonly secrets?: VaultSource;
  /** Published services. Absent where no source exists, and then the shell has no Publish section. */
  readonly publish?: PublishSource;
  /** The containers on the account's machines. Absent where no source exists, and then the shell has no Containers section. */
  readonly containers?: ContainerSource;
  refreshInbox(): void;
}

/** The shell's style sheets, in cascade order. */
const SHELL_SHEETS = ["shell-tokens.css", "ui-shell.css", "shell.css", "shell-workspaces.css"] as const;

/** Load every section module the frame needs. They start together and each stays within the per-chunk transfer budget. */
const importSections = () => Promise.all([
  import("./appearance.on-demand"), import("./backdrop.on-demand"),
  import("./sections/add-host.on-demand"), import("./sections/console.on-demand"),
  import("./sections/mesh.on-demand"), import("./sections/secrets.on-demand"), import("./sections/publish.on-demand"), import("./sections/containers.on-demand"), import("./sections/quick-terminal.on-demand"), import("./sections/settings.on-demand"),
  import("./phone.on-demand"), import("./window-strip.on-demand"),
]);

/** The section modules once asked for. Cleared on failure, so that the next mount asks the network again instead of reusing the error. */
let sections: ReturnType<typeof importSections> | undefined;

/** The section modules, started on the first call and shared by every later one. */
function loadSections(): ReturnType<typeof importSections> {
  if (!sections) {
    sections = importSections();
    sections.catch(() => { sections = undefined; });
  }
  return sections;
}

/** Whether the sheets have been asked for already on this page. */
let sheetsFetched = false;

/**
 * Starts fetching the shell's code and style sheets without running or applying any of it (#580).
 *
 * Every step of the shell's start used to wait for the one before it: this module, then the sheets, then the sections.
 * Each wait is a network round trip, so on a phone link a Settings page took seconds to show its first row. The caller
 * runs this as soon as it knows the shell will open; {@link loadShellStyles} and {@link mountProductShell} then find their
 * files already on the way. The sheets are only preloaded here: applying them before the frame exists could restyle the
 * screen that is still showing. A failed fetch is left for those two to report.
 */
export function prefetchShell(): void {
  void loadSections().catch(() => undefined);
  if (sheetsFetched) return;
  sheetsFetched = true;
  for (const name of SHELL_SHEETS) document.head.append(Object.assign(document.createElement("link"), { rel: "preload", as: "style", href: `./${name}` }));
}

/** Load shell styles in cascade order and release them when the owner leaves this frame. */
export async function loadShellStyles(): Promise<() => void> {
  const entries = SHELL_SHEETS.map((name) => {
    const link = Object.assign(document.createElement("link"), { rel: "stylesheet", href: `./${name}` });
    const ready = new Promise<void>((resolve, reject) => {
      link.addEventListener("load", () => resolve(), { once: true });
      link.addEventListener("error", () => reject(new Error(`Couldn't load ${name}.`)), { once: true });
    });
    document.head.append(link);
    return { link, ready };
  });
  /** Only this mount's sheets are removed, leaving the common product styling in place. */
  const dispose = (): void => { for (const { link } of entries) link.remove(); };
  try { await Promise.all(entries.map(({ ready }) => ready)); }
  catch (error) { dispose(); throw error; }
  return dispose;
}

/** Resolves rem tokens on the same UI scale that the live frame uses. */
function cssPixels(element: HTMLElement, name: string, fallback: number): number {
  const raw = getComputedStyle(element).getPropertyValue(name).trim();
  const value = Number.parseFloat(raw);
  if (!Number.isFinite(value)) return fallback;
  return raw.endsWith("rem") ? value * Number.parseFloat(getComputedStyle(document.documentElement).fontSize) : value;
}

/** Creates the frame, registers live views and retains only event-driven subscriptions. */
export async function mountProductShell(services: ProductShellServices, isCurrent?: () => boolean): Promise<Shell> {
  // Usually already loaded or on the way: prefetchShell started them while the canvas and the sheets were loading.
  const [
    { mountShellAppearance }, { mountShellBackdrop },
    { addHostTarget, registerAddHosts }, { consoleNavigation, registerConsole },
    { meshNavigation, registerMesh }, { leaveHiddenSecrets, registerSecrets, secretsNavigation }, { registerPublish }, { registerContainers }, { mountQuickTerminal, paletteAnchor }, { registerSettings }, { mountShellPhone }, { mountShellStrip },
  ] = await loadSections();
  if (isCurrent?.() === false) throw new Error("The signed-in screen changed while the shell was loading.");
  const { core, connection, mesh } = services;
  // The address `#install` is read now: the shell rewrites the address to the page it shows a moment after it starts.
  const openedAtInstall = location.hash === "#install";
  const registry = createWindowRegistry();
  if (isCurrent?.() === false) throw new Error("The signed-in screen changed while the shell was loading.");
  const layout = createShellLayout();
  let shell: Shell | undefined;
  let quick: QuickTerminalController | undefined;
  const defaultTabs = ["console", "mesh", "app-windows", "docs"];
  const savedTabs = readLocal("tracer.shell.phone-tabs");
  let tabs = savedTabs === null ? defaultTabs : savedTabs.split(",").filter((id) => /^[a-z-]+$/.test(id)).slice(0, 4);
  const tabListeners = new Set<() => void>();
  let settleWorkspace: (() => void) | undefined;
  let canSave = false;
  const restored = services.workspace ? new Promise<void>((resolve) => { settleWorkspace = resolve; }) : undefined;
  const stopWorkspace = services.workspace ? bindWorkspaceTransport(layout, connection, services.workspace, (status, message) => {
    if (status !== "loading") settleWorkspace?.();
    canSave = status === "ready";
    if (message) core.toast.show({ message, tone: "error" });
  }) : undefined;
  // A refused terminal whose way forward is a host (a rootless server, a host whose identity no longer matches) opens
  // the add-host window from its notice.
  registerConsole(registry, { ...services.console, addHost: () => shell?.open(addHostTarget) });
  registerMesh(registry, { core, mesh, actions: connection, peopleAdmin: services.peopleAdmin });
  // The S3 storage mockup (#830, D452) reads host state from the live mesh, also from the Secrets page. Preview build only, and
  // only with `?storage=`; the import sits inside the flag's block so a production build drops it.
  if (__CLUSTERS_PREVIEW__) {
    if (new URLSearchParams(location.search).has("storage")) {
      void import("./sections/vault-storage-preview").then(({ vaultStoragePreview }) => vaultStoragePreview()?.attachMesh(mesh));
    }
  }
  registerAddHosts(registry, services.addHosts);
  registerDocs(registry, core.toast);
  // "Move to a new address" (D478): administrators see it; the server allows every move action to the owner only.
  const move = services.peopleAdmin ? await import("./sections/move-address.on-demand") : undefined;
  move?.registerMoveAddress(registry);
  if (services.secrets) registerSecrets(registry, services.secrets, core.toast);
  const publishNavigation = services.publish ? registerPublish(registry, services.publish, core.toast) : undefined;
  const containersNavigation = services.containers ? registerContainers(registry, services.containers, core.toast) : undefined;
  // Navigation leads the empty catalogue, before the Settings provider.
  const offGo = core.addPaletteProvider(() => (shell?.sections() ?? []).map(({ id, label, icon }) => ({
    group: "Go to", title: label, label, hint: "section", glyph: "",
    ...(icon ? { icon } : {}), action: `shell:go:${id}`, open: () => shell?.go(id),
  })));
  const offHosts = core.addPaletteProvider(() => hostPaletteEntries({
    sessions: services.addHosts.sessions, removal: services.addHosts.removal,
    openShell: (hostId, where) => shell?.open(newTerminalTarget(hostId), where),
    ...(services.console.canManageHosts ? { openAccess: { canManage: services.console.canManageHosts, open: (hostId: string) => shell?.open(hostAccessTarget(hostId), "beside") } } : {}),
  }));
  const stopSettings = registerSettings(registry, {
    core, toast: core.toast, adapters: services.settings, rows: services.rows, createSearchIndex,
    ...(move ? { extraPages: [{ id: "move-address", title: "Move to a new address", icon: ICONS.publish, target: move.moveTarget("address") }] } : {}),
    open: (target, where) => shell?.open(target, where),
    refreshNavigation: () => shell?.refreshNavigation(),
    phoneBar: {
      // Only places that have a live entry in the shell can be in the bar, so only those are offered.
      get choices() { return (shell?.sections() ?? []).filter(({ id }) => id !== "settings").map(({ id, label }) => ({ id, title: label })); },
      defaults: defaultTabs,
      get: () => tabs,
      set(next) { tabs = [...next]; writeLocal("tracer.shell.phone-tabs", tabs.join(",")); for (const redraw of tabListeners) redraw(); },
      onChange(refresh) { tabListeners.add(refresh); return () => tabListeners.delete(refresh); },
    },
  });
  registerConnection(registry, services.connectionSource);

  const commands = createWorkspaceCommands({
    layout, canSave: () => canSave,
    canPersist: (target) => { const definition = registry.get(target); return Boolean(definition?.route) && definition?.persist !== false; },
    refuse: (message) => { core.toast.show({ message, tone: "error" }); },
  });
  /**
   * Gives each host caption of the Console rows its machine page, for the caption's "Open machine" menu row (a tap on the caption
   * folds its sessions, owner 2026-12-08: "Tap folds"). The mesh knows a machine by its name, as the phone's machine pill does;
   * a host the mesh does not know (or a mesh that is not ready) gets no such row.
   */
  const withMachines = (rows: NavigationTarget[]): NavigationTarget[] => {
    if (mesh.status() !== "ready" || !mesh.canView()) return rows;
    const nodes = [...mesh.data().nodes.values()];
    const hosts = services.console.sessions.hosts();
    return rows.map((row) => {
      if (!row.group) return row;
      const name = hosts.find((host) => host.id === row.group!.id)?.name;
      const node = name === undefined ? undefined : nodes.find((candidate) => candidate.name === name);
      return node ? { ...row, group: { ...row.group, machine: { section: "mesh", kind: "node", ref: String(node.id) } } } : row;
    });
  };
  const mounted = mountShell({
    core, registry, layout, ...(services.person ? { person: services.person } : {}),
    ...(restored ? { restored } : {}),
    float(target, box, radius) {
      if (!quick?.sessions().some(({ ref }) => target.kind === "terminal" && ref === target.ref)) return undefined;
      return () => quick?.show(target.ref, "pointer", { box, radius });
    },
    refreshInbox: services.refreshInbox,
    workspaces: createWorkspaceMenus({
      commands, layout, stage: core.stage, canSave: () => canSave,
      say: (message) => { core.toast.show({ message, tone: "ok" }); },
    }),
    navigation: () => [...withMachines(consoleNavigation(services.console)), ...meshNavigation(mesh), ...(services.secrets ? secretsNavigation(services.secrets) : []), ...(publishNavigation?.() ?? []), ...(containersNavigation?.() ?? [])],
    createStrip: (host) => mountShellStrip({
      ...host, layout, stage: core.stage,
      listWidth: () => cssPixels(core.stage, "--sh-min-list", 260),
      minWidth: (item) => {
        const definition = registry.get(item.target);
        if (definition?.interactive) return cssPixels(core.stage, "--sh-min-terminal", 400);
        // A list that another window's choice comes from is the narrowest; a page of settings needs room for its controls.
        if (registry.inSection(item.target.section).some(({ list }) => list === item.target.kind)) return cssPixels(core.stage, "--sh-min-list", 260);
        return item.target.section === "settings" ? cssPixels(core.stage, "--sh-min-form", 360) : cssPixels(core.stage, "--sh-min-details", 320);
      },
      minHeight: () => cssPixels(core.stage, "--sh-min-window-height", 140),
      refuse: (message) => { core.toast.show({ message, tone: "error" }); },
    }),
  });
  shell = mounted;
  const stopAppearance = mountShellAppearance(core.stage);
  const stopBackdrop = mountShellBackdrop(core);
  /**
   * The first row of a phone's window menu (owner, 2026-12-03: one pill, one meaning): the machine the focused window is about, with its state and
   * address on a quieter second line; pressing it opens the machine's details. Only a terminal and a machine's own page are about one, and only when
   * the mesh knows the machine by that name.
   */
  const machineRow = (): WindowMenuItem | undefined => {
    const target = mounted.focusedTarget();
    if (!target || mesh.status() !== "ready" || !mesh.canView()) return undefined;
    const nodes = [...mesh.data().nodes.values()];
    const node = target.kind === "node" ? nodes.find((row) => String(row.id) === target.ref)
      : target.kind === "terminal" || target.kind === "new-terminal" ? nodes.find((row) => row.name === services.console.sessions.hosts().find((host) => host.id === target.ref.split("/")[0])?.name)
        : undefined;
    if (!node) return undefined;
    return {
      id: "machine", label: node.name, detail: [node.state === "offline" ? "Offline" : "Online", node.address].filter(Boolean).join(", "), icon: ICON.host,
      run: () => mounted.open({ section: "mesh", kind: "node", ref: String(node.id) }, "follow"),
    };
  };
  const phone = mountShellPhone({
    ...mounted,
    isTerminal: (target) => Boolean(target.closest(".terminal-host")),
    search: () => core.showPalette(),
    // The bar shows the Visible places in the order the user set, and Settings beside them.
    sections: () => {
      const all = mounted.sections();
      return [...tabs.flatMap((id) => all.filter((section) => section.id === id)), ...all.filter((section) => section.id === "settings")];
    },
    get quickTerminal() { return quick?.available() ? () => quick?.toggle("pointer") : undefined; },
    menuItems() {
      const machine = machineRow();
      return machine ? [machine, ...mounted.menu()] : mounted.menu();
    },
    quickPeek: (progress) => quick?.peek(progress),
    quickSettle: (open, velocity) => quick?.settle(open, velocity),
    resized(px) {
      // Set on the stage, not the shell root: the shared toast stack is the stage's own child (core-screen) and has to read
      // the dock's height to stand above it. Everything inside the shell root inherits the same value.
      core.stage.style.setProperty("--sh-dock-height", `${px}px`);
      // What stands over the content changed, so the windows' edges place themselves again.
      core.stage.dispatchEvent(new Event("sh:edges"));
    },
  });
  mounted.root.append(phone.root);
  const drawPhone = (): void => {
    phone.update();
    phone.root.inert = mounted.phone() && mounted.sidebarOpen();
  };
  tabListeners.add(drawPhone);
  const stopPhone = mounted.onChange(drawPhone);
  /** The phone and palette read the latest navigation model only after a data event. */
  const refreshNavigation = (): void => { mounted.refreshNavigation(); phone.update(); core.refreshPalette(); };
  quick = mountQuickTerminal({
    stage: mounted.root, phone: mounted.phone, open: mounted.open, link: mounted.link,
    report: (message, error) => { core.toast.show({ message, ...(error ? { tone: "error" } : {}) }); },
    setOverlayActive: mounted.setOverlayActive, refreshNavigation,
    insert: mounted.insert, focused: mounted.focused, tile: mounted.tile, dragCard: mounted.dragCard,
  }, services.console);
  /**
   * A person left in the Secrets section when its source is unavailable (a link, a restored layout, or the source changing)
   * is taken to the default section (leaveHiddenSecrets). Checked on both sides: the source changing, and the shell moving
   * to `#/secrets` later; and once now, for a source that was already unavailable when the shell mounted.
   */
  const leaveSecretsWhenHidden = (): (() => void)[] => {
    if (!services.secrets) return [];
    const check = leaveHiddenSecrets(mounted, services.secrets);
    check();
    return [services.secrets.onChange(check), mounted.onChange(check)];
  };
  const offNavigation = [
    services.console.sessions.onChange(refreshNavigation),
    // An open palette shows the hosts as they change (a host that was removed, or came online).
    services.console.sessions.onChange(() => core.refreshPalette()),
    services.console.inventory.onChange(refreshNavigation),
    mesh.onChange(refreshNavigation),
    services.console.appWindows?.onChange(refreshNavigation),
    // The Secrets entry shows or hides with its source (secretsVisibility), and its vault rows follow the source's list.
    services.secrets?.onChange(refreshNavigation),
    ...leaveSecretsWhenHidden(),
  ];
  /**
   * The palette's box is read while it is open, for the card that grows out of it once it has closed. A pick made with a
   * key opens the card at once (D432), so it takes no box.
   */
  let anchor: MorphAnchor | undefined;
  let picked: "keyboard" | "pointer" = "pointer";
  const takeAnchor = (): void => {
    picked = triggeredByKeyboard() ? "keyboard" : "pointer";
    anchor = mounted.phone() || picked === "keyboard" ? undefined : paletteAnchor(core.stage);
  };
  const giveAnchor = (): MorphAnchor | undefined => { const taken = anchor; anchor = undefined; return taken; };
  const offPalette = core.addPaletteProvider((): PaletteEntry[] => [
    ...consoleNavigation(services.console).map(({ label, target, icon }) => ({
      group: "Console", title: label, label, hint: "", glyph: "›",
      ...(icon ? { icon } : {}),
      open: (where: import("./registry").WindowPlacement) => mounted.open(target, where),
    })),
    { group: "Hosts", title: "Add hosts", label: "Add hosts", hint: "", glyph: "+", open: (where) => mounted.open(addHostTarget, where) },
    ...(mounted.phone() ? [] : mounted.commands().map(({ label, icon, run }) => ({ group: "Window", title: label, label, hint: "this window", glyph: "", icon, open: run }))),
    ...(quick?.available() ? [
      { group: "Window", title: "Toggle quick terminal", label: "Toggle quick terminal", hint: bindingLabel("toggle-follow-terminal"), glyph: "", icon: ICON.terminal, before: takeAnchor, open: () => quick?.toggle(picked, giveAnchor()) },
      ...(quick.isOpen() && !mounted.phone() ? [{ group: "Window", title: "Dock quick terminal as a window", label: "Dock quick terminal as a window", hint: bindingLabel("dock-follow-terminal"), glyph: "", icon: ICONS.splitRight,
        before: () => { picked = triggeredByKeyboard() ? "keyboard" : "pointer"; },
        open: () => quick?.dock(picked),
      }] : []),
      ...quick.sessions().map(({ ref, host, name }) => ({
        group: "Quick terminal", title: `${name} on ${host}`, label: `${name} on ${host}`, hint: "card", glyph: "", icon: ICON.terminal,
        before: takeAnchor, open: () => quick?.show(ref, picked, giveAnchor()),
      })),
    ] : []),
  ]);
  phone.update();
  let gone = false;
  // `infraternal windows` from a host puts sessions on this screen when this is the device in use (D493).
  // Loaded when idle, like the nudge below: it adds nothing to the first screen.
  let stopWindowRequests: (() => void) | undefined;
  whenIdle(() => {
    void onDemand(() => import("./window-requests.on-demand")).then(({ startWindowRequests }) => {
      if (gone) return;
      stopWindowRequests = startWindowRequests({
        connection, layout, stage: core.stage, focus: mounted.focus, tile: mounted.tile, reveal: mounted.reveal,
        say: (message) => { core.toast.show({ message, tone: "ok" }); },
        title: (target) => consoleNavigation(services.console).find((row) => row.target.ref === target.ref && row.target.kind === target.kind)?.name
          ?? registry.get(target)?.title ?? target.kind,
      });
    }, () => undefined);
  });
  // The Add to Home Screen nudge (an iPhone Safari tab, from the second visit, at a calm moment) and the `#install` link. Loaded when idle: off the first screen.
  let stopNudge: (() => void) | undefined;
  whenIdle(() => {
    void onDemand(() => import("./home-nudge.on-demand")).then(({ startHomeNudge }) => {
      if (!gone) stopNudge = startHomeNudge(mounted.root, new URLSearchParams(location.search).get("nudge") === "1", openedAtInstall);
    }, () => undefined);
  });

  // A tapped "command finished" notification names a session (#770): open its terminal window. The host is found from
  // the live inventory, so the notification never has to carry it. A session that is gone just leaves the app open.
  const onPushWindow = (event: Event): void => {
    const detail: unknown = (event as CustomEvent<unknown>).detail;
    const session = detail && typeof detail === "object" && "session" in detail && typeof detail.session === "string" ? detail.session : undefined;
    if (!session) return;
    const host = services.console.sessions.hosts().find((entry) => services.console.inventory.list(entry.id).some((item) => item.id === session));
    if (host) mounted.open(terminalTarget(host.id, session), "follow");
  };
  window.addEventListener(PUSH_WINDOW_EVENT, onPushWindow);

  return {
    ...mounted,
    dispose() {
      gone = true;
      stopNudge?.();
      stopWindowRequests?.();
      window.removeEventListener(PUSH_WINDOW_EVENT, onPushWindow);
      offPalette();
      offGo();
      offHosts();
      for (const off of offNavigation) off?.();
      stopPhone();
      tabListeners.clear();
      phone.dispose();
      quick?.dispose();
      stopSettings();
      stopWorkspace?.();
      stopBackdrop();
      stopAppearance();
      mounted.dispose();
      shell = undefined;
    },
  };
}
