// SPDX-License-Identifier: AGPL-3.0-only
/** Lists live desktop sources and mounts the product's shared app or screen stream. */
import { createGroupedList, type ListGroup } from "../../../../../packages/ui/src/grouped-list";
import type { AppWindowsAdapter } from "../../canvas/appwin/adapter";
import { entryTitle, type Entry } from "../../canvas/appwin/inventory";
import { ICON, lineIcon, SECTION_ICON } from "../../canvas/views/icons";
import type { HostEntry, SessionService } from "../../canvas/sessions/adapter";
import { isCanonicalUuid } from "../../identifiers";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import type { Machines } from "../../canvas/appwin/machines";

/** The live desktop source. Its ID can outlive a window, so it is never stored with a workspace. */
interface DesktopSource {
  readonly hostId: string;
  readonly key: string;
}

/** Parses a machine ID and the window or display key supplied by the desktop inventory parser. */
function sourceOf(kind: string, ref: string): DesktopSource | undefined {
  const [hostId, key, ...extra] = ref.split("/");
  const pattern = kind === "screen" ? /^s-[0-9]{1,10}$/ : /^w-[0-9]{1,10}-[0-9]{1,10}$/;
  return isCanonicalUuid(hostId) && key && pattern.test(key) && !extra.length ? { hostId, key } : undefined;
}

/** Makes a deep link reference from the authoritative inventory, independent of the displayed machine name. */
function targetOf(machine: HostEntry, entry: Entry): WindowTarget {
  return { section: "app-windows", kind: entry.kind === "screen" ? "screen" : "app", ref: `${machine.id}/${entry.key}` };
}

/** Registers the capability-gated desktop inventory and the app and screen routes. */
export function registerDesktopWindows(registry: WindowRegistry, sessions: SessionService, adapter: AppWindowsAdapter): void {
  registry.register({
    section: "app-windows", kind: "inventory", title: "Screen sharing", icon: SECTION_ICON.windows!,
    navigation: () => adapter.available() ? "" : undefined,
    route: suffixRoute([]),
    mount: (context) => mountDesktop(context, sessions, adapter),
  });
  for (const kind of ["app", "screen"]) {
    registry.register({
      section: "app-windows", kind, title: kind === "app" ? "App" : "Screen", icon: SECTION_ICON.windows!,
      interactive: true,
      persist: false,
      route: {
        format: (ref) => [kind, ref],
        parse: (parts) => parts.length === 2 && parts[0] === kind && sourceOf(kind, parts[1] ?? "") ? parts[1] : undefined,
      },
      mount: (context) => mountDesktop(context, sessions, adapter),
    });
  }
}

/** Defers the desktop decoder and its dedicated connection until a desktop view is actually opened. */
async function mountDesktop(context: ViewContext, sessions: SessionService, adapter: AppWindowsAdapter): Promise<MountedView> {
  // The machines module stays out of the first load: it arrives with the first desktop view.
  const { Machines, STALE_MS } = await import("../../canvas/appwin/machines");
  if (context.signal.aborted) return { dispose() {} };
  if (!adapter.available()) {
    // No private path for screens yet, and the server never carries one (#893, D422, D491): no switch, no retry.
    context.body.textContent = "Screen sharing is off until it can run privately.";
    return { dispose() {} };
  }
  const machines = new Machines(adapter.connection, () => sessions.hosts().filter((host) => !host.state));
  const view = context.target.kind === "inventory"
    ? mountInventory(context, machines, sessions, STALE_MS)
    : await mountSource(context, machines, sessions, adapter);
  const off = adapter.onChange(() => { if (!adapter.available() && !context.signal.aborted) context.close(); });
  return { ...view, dispose() { off(); view.dispose(); machines.dispose(); } };
}

/**
 * The Screen sharing page: every Mac's apps and screens, kept live while the page is on screen. It polls the machines (`Machines.poll`,
 * every 2 s, nothing while the browser tab is hidden), asks a Mac that comes back online at once and backs off from one that keeps
 * failing, so there is no Refresh button (TASTE, owner 2026-12-09: "refresh is anti-UX"). The heading is the page shell's own
 * (frame.ts): this view draws none. `staleMs` is how old a copy may be when the host list changes; it is `STALE_MS`, passed in so
 * that the machines module stays out of the first load.
 */
function mountInventory(context: ViewContext, machines: Machines, sessions: SessionService, staleMs: number): MountedView {
  const notice = document.createElement("p");
  notice.setAttribute("role", "status");
  let targets = new Map<string, WindowTarget>();
  /** Opens the source the list currently names. */
  const open = (id: string): void => { const target = targets.get(id); if (target) context.open(target, "beside"); };
  const list = createGroupedList({
    label: "Apps and screens",
    stage: context.stage,
    onSelect() {},
    onOpen: open,
    activateOnClick: true,
    onExit: (direction) => { if (direction === "right") open(list.selected); },
    wheelSwipe: false,
  });
  context.body.append(notice, list.root);
  /** Paints host replies only when they arrive or availability changes. */
  const paint = (): void => {
    const hosts = machines.streamable();
    const next = new Map<string, WindowTarget>();
    const groups: ListGroup[] = hosts.map((machine) => {
      const state = machines.state(machine.id);
      const entries = state?.inventory ? [...state.inventory.windows, ...state.inventory.screens] : [];
      const detail = machine.direct === false ? "Add this device again to use screen sharing."
        : state?.status === "error" ? "Could not get screens and apps. Make sure the Mac is awake and online; this list tries again by itself."
        : state?.inventory?.permissions.screenRecording === false ? "Allow Screen Recording on this Mac."
        : state?.status === "ready" ? "No screens or apps."
        : "Looking for screens and apps.";
      const items = entries.map((entry) => {
        const target = targetOf(machine, entry);
        next.set(target.ref, target);
        return { id: target.ref, title: entryTitle(entry), icon: entry.kind === "screen" ? ICON.host : SECTION_ICON.windows!,
          ...(entry.kind === "window" && entry.title ? { detail: entry.appName } : {}) };
      });
      return { id: machine.id, heading: items.length ? machine.name : `${machine.name} → ${detail}`, items };
    });
    targets = next;
    notice.hidden = hosts.length > 0;
    notice.textContent = hosts.length ? "" : "No Macs are available for screen sharing.";
    list.set(groups, list.selected);
  };
  const offMachines = machines.onChange(paint);
  // A host that appears or comes back online is asked at once (`refreshAll` knows which); the rest keep their poll or backoff.
  const offHosts = sessions.onChange(() => { machines.refreshAll(staleMs); paint(); });
  /** Stops the poll while the window is out of sight; `undefined` when it is not polling. */
  let stopPoll: (() => void) | undefined = machines.poll();
  paint();
  return {
    focus: list.focus,
    setVisible(visible) {
      if (visible && !stopPoll) stopPoll = machines.poll();
      else if (!visible && stopPoll) { stopPoll(); stopPoll = undefined; }
    },
    dispose() { stopPoll?.(); offMachines(); offHosts(); list.dispose(); },
  };
}

/** Rechecks the source against its host before attaching, including after following a direct link. */
async function mountSource(context: ViewContext, machines: Machines, sessions: SessionService, adapter: AppWindowsAdapter): Promise<MountedView> {
  const { AppBinding, loadAppWindowStyles } = await import("../../canvas/appwin/window-body");
  if (context.signal.aborted) return { dispose() {} };
  const source = sourceOf(context.target.kind, context.target.ref);
  const notice = document.createElement("p");
  notice.setAttribute("role", "status");
  const retry = document.createElement("button");
  retry.type = "button";
  retry.className = "ui-button";
  retry.textContent = "Try again";
  retry.hidden = true;
  context.body.append(notice, retry);
  let binding: InstanceType<typeof AppBinding> | undefined;
  let active = false;
  let visible = true;
  let connecting = false;
  let capturing = false;

  /** Rechecks hosts that arrive after the route, then asks the selected Mac exactly once. */
  const connect = async (): Promise<void> => {
    if (!source || binding || connecting || context.signal.aborted) return;
    const machine = machines.streamable().find((host) => host.id === source.hostId);
    if (!machine || machine.direct === false) {
      notice.textContent = machine?.direct === false ? "Add this device again to use screen sharing." : "This Mac is unavailable. Check its connection and try again.";
      retry.hidden = machine?.direct === false;
      return;
    }
    connecting = true;
    retry.hidden = true;
    notice.textContent = "Looking for this window.";
    await machines.refresh(machine);
    connecting = false;
    if (context.signal.aborted || !adapter.available()) return;
    const state = machines.state(machine.id);
    const entry = state?.status === "ready" && state.inventory
      ? [...state.inventory.windows, ...state.inventory.screens].find((item) => item.key === source.key) : undefined;
    if (!entry) {
      notice.textContent = state?.status === "error" ? "Could not reach this Mac. Check its connection and try again."
        : state?.inventory?.permissions.screenRecording === false ? "Allow Screen Recording on this Mac." : "This window is gone. Choose an open window.";
      retry.hidden = state?.status === "ready" && state.inventory?.permissions.screenRecording !== false;
      return;
    }
    context.setTitle(entryTitle(entry), machine.name);
    notice.remove();
    retry.remove();
    loadAppWindowStyles();
    binding = new AppBinding({
      pill: context.pill,
      status: (dot) => context.setStatus(dot),
      close: () => context.close(),
      capturesInput: () => capturing,
    }, {
      connection: adapter.connection,
      hostId: machine.id,
      target: entry.target,
      machine: machine.name,
      app: entry.kind === "window" ? entry.appName : entry.name,
      ...(entry.kind === "window" && entry.iconHash ? { icon: machines.icons.load(machine.id, entry.iconHash) } : {}),
      macos: () => machines.macosMajor(machine.id),
      watch: (changed) => machines.onChange(changed),
    });
    binding.setVisible(visible);
    binding.setActive(active);
    binding.mount(context.body);
  };
  retry.addEventListener("click", () => { void connect(); }, { signal: context.signal });
  const off = sessions.onChange(() => { void connect(); });
  void connect();
  return {
    focus: () => binding?.focus(),
    setActive(on) { active = on; binding?.setActive(on); },
    setVisible(on) { visible = on; binding?.setVisible(on); },
    setCapture(on) { capturing = on; if (on) binding?.focus(); },
    dispose() { off(); binding?.dispose(); },
  };
}
