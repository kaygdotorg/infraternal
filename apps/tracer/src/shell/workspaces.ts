/** Commands for real named workspaces and their encrypted control-link transport. */
import { ActionRefused, type MuxConnection, type SubscriptionHandle } from "../connection";
import type { RowAction } from "../../../../packages/ui/src/row-menu";
import { ICONS } from "../../../../packages/ui/src/icons";
import { arrangement, type LayoutEdit, type ShellArrangement, type ShellLayout, type ShellTarget, type ShellView } from "./layout";

/** Commands are exposed only when the encrypted store has a usable head. */
export interface WorkspaceHost {
  readonly layout: ShellLayout;
  canSave(): boolean;
  canPersist(target: ShellTarget): boolean;
  refuse(message: string): void;
}

/** The real workspace commands used by the sidebar, window menu and drag target. */
export interface WorkspaceCommands {
  create(name?: string): string | undefined;
  rename(id: string, name: string): boolean;
  remove(id: string): boolean;
  add(target: ShellTarget, id?: string): boolean;
  saveCurrent(name?: string): string | undefined;
}

/** Find the first free default name while keeping workspace identity separate from its display name. */
function nextName(view: ShellView): string {
  const names = new Set(Object.values(view.workspaces).map(({ name }) => name));
  let n = 1;
  while (names.has(`Workspace ${n}`)) n++;
  return `Workspace ${n}`;
}

/** Copy an arrangement using new slot IDs and preserve its split sizes, focus and scroll anchor. */
function copyArrangement(layout: ShellArrangement, id: string, canPersist: WorkspaceHost["canPersist"]): LayoutEdit[] {
  const place = { workspace: id };
  const edits: LayoutEdit[] = [];
  const windows = new Map<string, string>();
  const columns = new Map<string, string>();
  for (const column of layout.columns) {
    const copy = crypto.randomUUID();
    let previous: { slot: string; share: number } | undefined;
    for (const window of column.windows) {
      if (window.provisional || !canPersist(window.target)) continue;
      const slot = crypto.randomUUID();
      const to = previous ? { type: "below" as const, anchor: previous.slot } : { type: "end" as const };
      edits.push({ type: "arrange", place, operation: { type: "insert", id: slot, column: copy, target: window.target, to } });
      if (previous) {
        edits.push({ type: "arrange", place, operation: {
          type: "resize", divider: { type: "stack", first: previous.slot, second: slot }, first: previous.share, second: window.share,
        } });
      } else {
        columns.set(column.id, copy);
        edits.push({ type: "arrange", place, operation: { type: "resize", divider: { type: "column", first: copy }, first: column.width } });
      }
      windows.set(window.id, slot);
      previous = { slot, share: window.share };
    }
  }
  const focus = layout.focus && windows.get(layout.focus);
  if (focus) edits.push({ type: "arrange", place, operation: { type: "focus", id: focus } });
  const scroll = layout.scroll && columns.get(layout.scroll);
  if (scroll) edits.push({ type: "arrange", place, operation: { type: "scroll", id: scroll } });
  const maximised = layout.maximised && windows.get(layout.maximised);
  if (maximised) edits.push({ type: "arrange", place, operation: { type: "maximise", id: maximised } });
  return edits;
}

/** Make named workspace commands share the same layout edits and refusal text. */
export function createWorkspaceCommands(host: WorkspaceHost): WorkspaceCommands {
  /** Offer a short reason when a direct API call arrives while the store is locked. */
  function available(): boolean {
    if (host.canSave()) return true;
    host.refuse("Workspaces are locked. Your open windows are still available.");
    return false;
  }

  /** Keep an explicit empty name distinct from creating the default name. */
  function nameOf(name?: string): string | undefined {
    if (name === undefined) return nextName(host.layout.saved());
    const text = name.trim();
    if (text) return text;
    host.refuse("Enter a workspace name.");
    return undefined;
  }

  /** Create with one local projection, including any windows that belong in the new workspace. */
  function create(name: string | undefined, populate: (id: string) => readonly LayoutEdit[], open: boolean): string | undefined {
    const title = nameOf(name);
    if (!title) return undefined;
    const id = crypto.randomUUID();
    host.layout.commitAll([
      { type: "create", id, name: title }, ...populate(id), ...(open ? [{ type: "open" as const, place: { workspace: id } }] : []),
    ]);
    return id;
  }

  return {
    create(name) { return available() ? create(name, () => [], true) : undefined; },
    rename(id, name) {
      if (!available()) return false;
      const title = nameOf(name);
      if (!title) return false;
      if (!Object.hasOwn(host.layout.saved().workspaces, id)) { host.refuse("This workspace is no longer available."); return false; }
      return host.layout.commit({ type: "rename", id, name: title }).changed;
    },
    remove(id) {
      if (!available()) return false;
      if (host.layout.commit({ type: "remove", id }).changed) return true;
      host.refuse("This workspace is no longer available.");
      return false;
    },
    add(target, id) {
      if (!available()) return false;
      if (!host.canPersist(target)) { host.refuse("This window is available for this session only."); return false; }
      /** An added reference has its own slot and leaves the source arrangement intact. */
      const add = (workspace: string): LayoutEdit => ({
        type: "arrange", place: { workspace },
        operation: { type: "add", id: crypto.randomUUID(), column: crypto.randomUUID(), target },
      });
      if (!id) return create(undefined, (workspace) => [add(workspace)], false) !== undefined;
      if (host.layout.commit(add(id)).changed) return true;
      host.refuse(Object.hasOwn(host.layout.saved().workspaces, id)
        ? "This window is already in that workspace." : "This workspace is no longer available.");
      return false;
    },
    saveCurrent(name) {
      if (!available()) return undefined;
      const layout = arrangement(host.layout.saved());
      if (!layout.columns.some(({ windows }) => windows.some(({ target }) => host.canPersist(target)))) {
        host.refuse("Open a window that can be saved first.");
        return undefined;
      }
      return create(name, (id) => copyArrangement(layout, id, host.canPersist), false);
    },
  };
}

/** What the menus need besides the commands: where to float, and how to say what happened. */
export interface WorkspaceMenuHost {
  readonly commands: WorkspaceCommands;
  readonly layout: ShellLayout;
  readonly stage: HTMLElement;
  canSave(): boolean;
  say(message: string): void;
}

/** The workspace rows of the sidebar's and the windows' menus. They are absent while this account cannot save one. */
export function createWorkspaceMenus(host: WorkspaceMenuHost): { add(target: ShellTarget): RowAction[]; put(target: ShellTarget, id?: string): void; save(): RowAction[]; menu(id: string): RowAction[] } {
  const { commands, layout, stage } = host;

  /** Adds the window to a workspace, or to a new one, then says where it went. */
  function put(target: ShellTarget, id?: string): void {
    const before = new Set(Object.keys(layout.saved().workspaces));
    if (!commands.add(target, id)) return;
    const made = Object.entries(layout.saved().workspaces).find(([key]) => id ? key === id : !before.has(key));
    if (made) host.say(`Added to ${made[1].name}.`);
  }

  /** The picker: the person's workspaces other than the one on screen, and a new one. */
  function pick(anchor: HTMLElement, target: ShellTarget): void {
    const view = layout.saved();
    const here = "workspace" in view.current ? view.current.workspace : "";
    const rows = [
      ...Object.entries(view.workspaces).filter(([id]) => id !== here).map(([id, { name }]) => ({ id, label: name, icon: ICONS.views, run: () => put(target, id) })),
      { id: "new", label: "New workspace", icon: ICONS.plus, run: () => put(target) },
    ];
    // The menu that asked closes first; the picker then opens from the same place.
    void import("../../../../packages/ui/src/window-menu.on-demand").then(({ openWindowMenu }) => {
      openWindowMenu(stage, anchor, rows, "pointer", () => undefined, { label: "Add to workspace", align: "start", hug: true });
    });
  }

  return {
    put,
    add: (target) => host.canSave() ? [{ id: "add-workspace", label: "Add to workspace…", icon: ICONS.views, run: (anchor) => pick(anchor, target) }] : [],
    save: () => host.canSave() ? [{ id: "save-workspace", label: "Save as workspace", icon: ICONS.plus, run() {
      const id = commands.saveCurrent();
      const name = id && layout.saved().workspaces[id]?.name;
      if (name) host.say(`Saved as ${name}. It is under Workspaces.`);
    } }] : [],
    menu: (id) => {
      const workspace = layout.saved().workspaces[id];
      return workspace && host.canSave() ? [{
        id: "delete", label: "Delete workspace…", swipeLabel: "Delete", swipe: "left", icon: ICONS.close, danger: true,
        confirm: { title: `Delete ${workspace.name}?`, question: "Delete workspace?", shortQuestion: "Delete?", effect: "Its windows keep running. Only this arrangement goes.", confirmLabel: "Delete" },
        run: () => { commands.remove(id); },
      }] : [];
    },
  };
}

/** The browser port for J1608's account-bound workspace journal. It owns key memory and encrypted local persistence. */
export interface EncryptedWorkspaceBinding {
  /** Authenticate the head, persist any receipt changes and return the rebased browser view. */
  accept(envelope: unknown | null): ShellView;
  /** Persist this committed group in the encrypted journal before it can be sent. */
  queue(edits: readonly LayoutEdit[]): void;
  /** Prepare the next sealed CAS or return undefined when the journal has no pending edits. */
  prepare(): Record<string, unknown> | undefined;
  /** Release the key and all journal state on sign-out or account change. */
  dispose(): void;
}

/** State visible to the shell. A refused head cannot enable writes. */
export type WorkspaceStatus = "loading" | "ready" | "offline" | "refused";

/** Subscribe and save only on real socket, edit and authenticated head changes. */
export function bindWorkspaceTransport(
  layout: ShellLayout,
  connection: Pick<MuxConnection, "subscribe" | "call" | "sessionIncarnation" | "isWelcomed">,
  binding: EncryptedWorkspaceBinding,
  notify: (status: WorkspaceStatus, message?: string) => void,
): () => void {
  const encoder = new TextEncoder();
  let stopped = false;
  let known = false;
  let status: WorkspaceStatus = "loading";
  let incarnation: string | undefined;
  let headSerial = 0;
  let sending = false;
  let waitSerial: number | undefined;
  let refreshed = false;
  let subscription: SubscriptionHandle | undefined;

  /** Report a state once, with specific errors when an operation is refused. */
  function report(next: WorkspaceStatus, message?: string): void {
    if (status === next && !message) return;
    status = next;
    notify(next, message);
  }

  /** A subscription event, rather than an unauthenticated action reply, confirms any write. */
  function receive(event: Record<string, unknown>): void {
    if (stopped) return;
    if (!Object.hasOwn(event, "envelope")) {
      known = false;
      report("refused", "The server could not open your workspaces.");
      return;
    }
    try {
      const view = binding.accept(event.envelope);
      headSerial++;
      known = true;
      waitSerial = undefined;
      layout.restore(view);
      report("ready");
      void pump();
    } catch {
      known = false;
      report("refused", "Your saved workspaces could not be verified.");
    }
  }

  /** Send one confirmed session's CAS. A failed attempt can resync once per batch. */
  async function pump(): Promise<void> {
    if (stopped || !known || sending || waitSerial === headSerial || !incarnation) return;
    if (!connection.isWelcomed) { report("offline"); return; }
    let input: Record<string, unknown>;
    try {
      const envelope = binding.prepare();
      if (!envelope) return;
      input = { session_incarnation: incarnation, envelope };
      // MuxConnection's common send buffer is 32 KiB including its framing and action name.
      if (encoder.encode(JSON.stringify(input)).byteLength > 32 * 1024 - 64) {
        report("refused", "This workspace is too large to save. Close a few windows and try again.");
        return;
      }
    } catch {
      report("refused", "Your workspace changes could not be saved.");
      return;
    }
    const serial = headSerial;
    sending = true;
    try {
      await connection.call("workspace.save", input);
      if (headSerial === serial) waitSerial = serial;
      refreshed = false;
    } catch (error) {
      if (stopped) return;
      if (!connection.isWelcomed) report("offline");
      else if (error instanceof ActionRefused && !error.reason && !refreshed) {
        // The mux exposes a conflict with no reason. Rebase only from a fresh authenticated snapshot.
        refreshed = true;
        if (headSerial === serial) {
          known = false;
          subscription?.resync();
        }
      } else {
        waitSerial = headSerial;
        report("refused", "The server did not save your workspace changes.");
      }
    } finally {
      sending = false;
      if (!stopped && headSerial !== serial) void pump();
    }
  }

  /** Reconnect under the same credential; the old writer never spills into another sign-in. */
  function open(): void {
    const next = connection.sessionIncarnation;
    if (!next || (incarnation && incarnation !== next)) {
      stop();
      notify("refused", "Sign in again to open your workspaces.");
      return;
    }
    incarnation = next;
    known = false;
    waitSerial = undefined;
  }

  const release = layout.onCommit((edits) => {
    if (stopped || (!known && headSerial === 0)) return;
    try {
      binding.queue(edits);
      refreshed = false;
      void pump();
    } catch { report("refused", "This browser could not keep your workspace changes."); }
  });

  /** Drop every callback and key owner together when this signed-in shell closes. */
  function stop(): void {
    if (stopped) return;
    stopped = true;
    release();
    subscription?.();
    binding.dispose();
  }

  subscription = connection.subscribe({ topic: "workspace.state" }, receive, open);
  if (stopped) subscription();
  return stop;
}
