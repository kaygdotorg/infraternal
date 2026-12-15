// SPDX-License-Identifier: AGPL-3.0-only
/** Registers live Console and desktop streams. Container and log views need a live Tracer source before registration. */
import type { SessionRecord } from "../../canvas/sessions/inventory";
import { createGroupedList, type ListGroup, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import { ICON_KEY, ICONS } from "../../../../../packages/ui/src/icons";
import { canRaise } from "../../canvas/sessions/privilege-hosts";
import { hostAccessTarget, registerHostAccess } from "./host-access";
import type { RowAction } from "../../../../../packages/ui/src/row-menu";
import type { AuthorityControl } from "../../canvas/addhost/authority-unlock";
import type { AppWindowsAdapter } from "../../canvas/appwin/adapter";
import { hostNote } from "../../canvas/host-note";
import { ICON, lineIcon, SESSION_ICON } from "../../canvas/views/icons";
import type { SetupPill } from "../../canvas/addhost/setup-pill.on-demand";
import { onDemand } from "../../on-demand";
import type { NavigationTarget } from "../index";
import type { MountedView, ViewContext, WindowRegistry } from "../registry";
import { suffixRoute } from "../route";
import { consoleTarget, isConsoleHostId, newTerminalItem, newTerminalTarget, terminalIdentity, terminalRoute, terminalTarget } from "./console-targets";
import { consoleHosts, mountTerminal, type TerminalServices } from "./console-terminal";
import { registerDesktopWindows } from "./desktop-windows";
import { mountOwnDeviceChooser, ownDeviceTarget, type OwnDeviceServices } from "./own-device-chooser";
import type { HostSetupHandoffs } from "./add-host.on-demand";

/** Signed-in services shared with the existing product, scoped to the account. */
export interface ConsoleServices extends TerminalServices {
  readonly authority?: AuthorityControl;
  readonly appWindows?: AppWindowsAdapter;
  readonly setupHandoffs?: HostSetupHandoffs;
  /** The account manages hosts, so a rootless host is offered "Allow full access" (#824). Absent: never offered. */
  readonly canManageHosts?: () => boolean;
  /** Which device is the server's computer (§7.4). Absent: the Console offers no choice. */
  readonly ownDevice?: OwnDeviceServices;
}

/** Registers the inventory, existing sessions, and the pending window used while a host opens a new shell. */
export function registerConsole(registry: WindowRegistry, services: ConsoleServices): void {
  registry.register({
    ...consoleTarget,
    title: "Console",
    icon: ICON.terminal,
    navigation: () => "",
    route: suffixRoute([]),
    mount: (context) => mountInventory(context, services),
  });
  registry.register({
    section: "console", kind: "terminal",
    title: "Terminal", icon: ICON.terminal, route: terminalRoute,
    interactive: true,
    splitTarget: (ref) => { const at = terminalIdentity(ref); return at ? newTerminalTarget(at.hostId) : consoleTarget; },
    mount: (context) => mountTerminalWindow(context, services),
  });
  registry.register({
    section: "console", kind: "new-terminal",
    title: "Terminal", icon: ICON.terminal,
    interactive: true,
    persist: false,
    mount: (context) => mountTerminalWindow(context, services),
  });
  const own = services.ownDevice;
  if (own) {
    registry.register({
      ...ownDeviceTarget,
      title: "Where your server runs", icon: ICONS.link,
      persist: false,
      mount: (context) => mountOwnDeviceChooser(context, services, own),
    });
  }
  if (services.appWindows) registerDesktopWindows(registry, services.sessions, services.appWindows);
  const canManageHosts = services.canManageHosts;
  if (canManageHosts) registerHostAccess(registry, { sessions: services.sessions, canManageHosts });
}

/** Supplies existing shell sessions to the sidebar and Search from the live census. */
export function consoleNavigation(services: TerminalServices): NavigationTarget[] {
  return consoleHosts(services).flatMap(({ host, label, records }) => records.map((record) => ({
    target: terminalTarget(host.id, record.id),
    label: `${label} → ${record.name}`,
    icon: ICON.terminal,
    name: record.name,
    group: { id: host.id, label },
    state: record.state,
    ...(record.activity ? { mark: record.activity } : {}),
    actions: () => sessionActions(services.inventory, host.name, record),
  })));
}

/** What every row of a session offers, in the Console list and in the sidebar. */
function sessionActions(inventory: TerminalServices["inventory"], host: string, session: SessionRecord): RowAction[] {
  return inventory.can?.end && session.state !== "exited" ? [{
    id: "end", label: "End session…", swipeLabel: "End", swipe: "left", icon: SESSION_ICON.end, danger: true,
    confirm: { title: `End ${session.name}?`, question: "End session?", shortQuestion: "End?", effect: "This closes the shell and stops the program running in it.", confirmLabel: "End" },
    run: () => { void inventory.end(host, session.id); },
  }] : [];
}

/** Maps a live inventory action to the row that owns it. */
interface ConsoleRow {
  readonly item: ListItem;
  readonly run: () => void;
  readonly actions?: () => RowAction[];
}

/** Shows every admitted terminal host, with its real sessions and only the actions it supports. */
function mountInventory(context: ViewContext, { sessions, inventory, authority, canManageHosts, ownDevice }: ConsoleServices): MountedView {
  const notice = document.createElement("p");
  notice.setAttribute("role", "status");
  let rows = new Map<string, ConsoleRow>();

  /** Opens an activated row. The list owns its independent keyboard selection. */
  const openRow = (id: string): void => rows.get(id)?.run();
  const list = createGroupedList({
    label: "Devices and sessions",
    stage: context.stage,
    onSelect() {},
    onOpen: openRow,
    activateOnClick: true,
    onExit: (direction) => { if (direction === "right") openRow(list.selected); },
    actions: (id) => rows.get(id)?.actions?.() ?? [],
    wheelSwipe: false,
  });
  context.body.append(notice, list.root);

  /** Rebuilds view data on an inventory event, keeping the selection by stable ID. */
  const paint = (): void => {
    const hosts = consoleHosts({ sessions, inventory });
    const next = new Map<string, ConsoleRow>();
    const groups: ListGroup[] = hosts.map(({ host, label, records }) => {
      const note = hostNote({ adapters: authority ? { authority } : {} }, host);
      const items: ListItem[] = [];
      const add = (row: ConsoleRow): void => { next.set(row.item.id, row); items.push(row.item); };
      if (note === "locked" && authority) {
        add({ item: { id: `unlock:${host.id}`, title: "Unlock to connect", icon: ICONS.unlock }, run: () => { void authority.unlock(); } });
      } else if (note !== "offline") {
        const target = newTerminalTarget(host.id);
        const item = newTerminalItem(host);
        add({ item, run: () => { if (!item.disabled) context.open(target, "beside"); } });
      }
      // A rootless host can be raised to full access with a password (#824, D376); the window does the rest.
      if (canManageHosts && canRaise(host, canManageHosts())) {
        add({ item: { id: `access:${host.id}`, title: "Allow full access", icon: ICON_KEY }, run: () => context.open(hostAccessTarget(host.id), "beside") });
      }
      // The server's computer: the built-in row offers to pick its device, and the picked device offers another (§7.4).
      if (ownDevice && host.id === "embedded") {
        add({ item: { id: "own-device:choose", title: "Choose its device", detail: "If it's set up as a device, terminals open there", icon: ICONS.link }, run: () => context.open(ownDeviceTarget, "beside") });
      } else if (ownDevice && host.id === ownDevice.get()) {
        add({ item: { id: "own-device:change", title: "Choose another device", detail: `Opening ${ownDevice.name} opens this device`, icon: ICONS.link }, run: () => context.open(ownDeviceTarget, "beside") });
      }
      for (const session of records) {
        const target = terminalTarget(host.id, session.id);
        add({
          item: { id: target.ref, title: session.name, mark: hostIconMarkup(host.os ?? "unknown", "ui-host-mark"), trailing: session.state === "open" ? "Open" : "Detached" },
          run: () => context.open(target, "beside"),
          actions: () => [
            ...sessionActions(inventory, host.name, session),
          ],
        });
      }
      return { id: host.id, heading: note === "offline" ? `${label} (offline)` : label, items };
    });
    rows = next;
    notice.hidden = hosts.length > 0;
    notice.textContent = hosts.length ? "" : "Waiting for hosts.";
    list.set(groups, list.selected);
  };
  paint();
  const off = [sessions.onChange(paint), inventory.onChange(paint), authority?.onChange(paint)];
  return { focus: list.focus, dispose() { for (const stop of off) stop?.(); list.dispose(); } };
}

/** Mounts a saved session or adopts the session UUID returned for a new shell. */
function mountTerminalWindow(context: ViewContext, services: ConsoleServices): MountedView {
  const pending = context.target.kind === "new-terminal";
  const target = pending ? undefined : terminalIdentity(context.target.ref);
  const routed = pending ? context.target.ref : target?.hostId;
  if (!routed || !isConsoleHostId(routed)) {
    context.body.textContent = "This terminal link is invalid. Open a session from Console.";
    return { dispose() {} };
  }
  let active = false;
  let visible = true;
  let attachment: ReturnType<typeof mountTerminal>;
  const setup = mountSetupStatus(context, services.setupHandoffs);
  /**
   * The device this window opens on. The built-in row's route (`embedded`, a window or link from before the server's
   * computer was chosen as a device, §7.4) goes to the chosen device's ID while there is a choice: its row has then
   * taken the built-in one's place. Read again at every try, so a choice cleared meanwhile falls back to the built-in
   * row, and the window never binds to the built-in row while a choice waits for its device to be listed (#901 G3).
   *
   * An existing window's address keeps the built-in route: the shell remounts a window whose target changes, so
   * rewriting it would bind the terminal twice. A reload and a split resolve it again the same way, and a new terminal's
   * adopted session is addressed by the device it opened on (`adopt` below).
   */
  const resolveHost = (): string => routed === "embedded" ? services.ownDevice?.get() ?? routed : routed;
  /** A direct link may arrive before the live host list. Mount when its host becomes known. */
  const connect = (): void => {
    if (context.signal.aborted || attachment) return;
    const hostId = resolveHost();
    const host = services.sessions.hosts().find((entry) => entry.id === hostId && !entry.state && !entry.device);
    if (!host) {
      context.body.textContent = "This device is unavailable. Check the device in Console, then try again.";
      return;
    }
    context.body.replaceChildren();
    context.setIcon(hostIconMarkup(host.os ?? "unknown", "ui-host-mark"));
    attachment = mountTerminal(services, {
      body: context.body,
      hostId,
      ...(target ? { sessionId: target.sessionId } : {}),
      setTitle: (name, host) => context.setTitle(host, undefined, name),
      setStatus: (status) => context.setStatus(status),
      setupPending: setup.pending,
      adopt: (sessionId) => context.replaceTarget(terminalTarget(hostId, sessionId)),
      openSessions: () => context.open(consoleTarget),
      close: () => context.close(),
    });
    attachment?.binding.setActive(active);
    attachment?.binding.setVisible(visible);
  };
  const off = services.sessions.onChange(connect);
  connect();
  return {
    focus: () => attachment?.binding.focus(),
    setActive(on) {
      active = on;
      attachment?.binding.setActive(on);
    },
    setVisible(on) { visible = on; attachment?.binding.setVisible(on); },
    setCapture(on) { if (on) attachment?.binding.focus(); },
    dispose() { off(); setup.dispose(); attachment?.dispose(); },
  };
}

/** Retains install progress in the resulting terminal's existing setup pill. */
function mountSetupStatus(context: ViewContext, handoffs: HostSetupHandoffs | undefined) {
  const info = context.target.kind === "terminal" ? handoffs?.get(context.target.ref) : undefined;
  if (!info) return { pending: () => false, dispose() {} };
  handoffs?.delete(context.target.ref);
  let setup: SetupPill | undefined;
  let loading = true;
  void onDemand(() => import("../../canvas/addhost/setup-pill.on-demand")).then(({ bindSetupPill, createSetupFeed }) => {
    if (context.signal.aborted) return;
    const root = context.pill.closest<HTMLElement>(".ui-window");
    if (!root) return;
    setup = bindSetupPill({ ...info, card: { root, pill: context.pill }, source: createSetupFeed({ windowId: context.id }) });
    context.pill.addEventListener("click", (event) => {
      if (!setup?.handlePill(event.detail ? "pointer" : "keyboard")) return;
      event.preventDefault();
      event.stopImmediatePropagation();
    }, { capture: true, signal: context.signal });
  }).catch(() => { /* The terminal still works if the optional setup status fails to load. */ })
    .finally(() => { loading = false; });
  return { pending: () => loading || setup?.isPending() === true, dispose() { setup?.dispose(); } };
}
