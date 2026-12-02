// SPDX-License-Identifier: AGPL-3.0-only
/** Positions product navigation, workspaces and the account controls in the shell. */
import { branchedMenu, type BranchSection, type BranchedMenu } from "../../../../packages/ui/src/branched";
import { attachEdge } from "../../../../packages/ui/src/edge";
import { ICONS } from "../../../../packages/ui/src/icons";
import { createSidebarFoot } from "../../../../packages/ui/src/sidebar-foot";
import { createSplitHandle } from "../../../../packages/ui/src/split-handle";
import type { CoreScreen } from "../core-screen";
import { lineIcon } from "../canvas/views/icons";
import { askSignOut } from "../sign-out";

/** A sidebar row supplied by a section or workspace. */
export interface ShellNavigation {
  sections: BranchSection[];
  active: string;
}

/** The shell owns navigation and the account lives in the existing signed-in screen. */
export interface SidebarOptions {
  shell: HTMLElement;
  core: CoreScreen;
  person?: { name: string; username: string };
  select(id: string): void;
  openSettings(): void;
  toggle(): void;
}

/** The sidebar can refresh its data without replacing a window. */
export interface ShellSidebar {
  readonly root: HTMLElement;
  readonly toggle: HTMLButtonElement;
  render(navigation: ShellNavigation): void;
  dispose(): void;
}

/** Builds the shell's common icon button. */
export function shellButton(label: string, icon: string): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "sh-icon-button";
  button.setAttribute("aria-label", label);
  button.dataset.tip = label;
  button.innerHTML = lineIcon(icon);
  return button;
}

/** Mounts the shared tree, split handle and sidebar foot onto the shell. */
export function createShellSidebar(options: SidebarOptions): ShellSidebar {
  const root = document.createElement("aside");
  root.className = "sh-sidebar";
  root.setAttribute("aria-label", "Sidebar");
  root.id = "tracer-shell-sidebar";
  const brand = document.createElement("div");
  brand.className = "sh-brand";
  const wordmark = document.createElement("span");
  wordmark.className = "sh-wordmark";
  wordmark.textContent = "infraternal";
  const close = shellButton("Hide sidebar", ICONS.sidebar);
  close.classList.add("sh-sidebar-close");
  close.addEventListener("click", options.toggle);
  brand.append(wordmark, close);
  const toggle = shellButton("Show sidebar", ICONS.sidebar);
  toggle.classList.add("sh-sidebar-open");
  toggle.setAttribute("aria-controls", root.id);
  toggle.addEventListener("click", options.toggle);

  const wrap = document.createElement("div");
  wrap.className = "sh-blocks";
  const scroll = document.createElement("div");
  scroll.className = "sh-block sh-block-app";
  const nav = document.createElement("nav");
  nav.className = "sh-tree";
  scroll.append(nav);
  wrap.append(scroll);
  const inbox = document.createElement("div");
  inbox.className = "sh-block sh-block-inbox";
  wrap.append(inbox);
  const inboxMount = options.core.inboxMount;
  const previousInbox = { ...inboxMount };
  inboxMount.parent = inbox;
  inboxMount.before = null;
  const foot = createSidebarFoot({
    displayName: options.person?.name || options.person?.username || "Settings",
    ...(options.person?.username ? { secondary: options.person.username, stage: options.core.stage,
      menu: [
        { id: "settings", label: "Settings", icon: ICONS.gear, run: options.openSettings },
        { id: "sign-out", label: "Sign out", icon: ICONS.signOut, run() { askSignOut(foot.user, options.core.toast); } },
      ],
    } : {}),
    onOpen: options.openSettings,
    action: { label: "Search", icon: ICONS.search, run: () => options.core.showPalette() },
  });
  root.append(brand, wrap, foot.root);
  const edges = (["top", "bottom"] as const).map((side) => attachEdge(scroll, { side, size: () => side === "top" ? 20 : 30, run: () => side === "top" ? 20 : 30, fadeOnly: true }));
  const baseline = options.shell.style.getPropertyValue("--sh-sidebar");
  const split = createSplitHandle({
    axis: "x", label: "Sidebar width", variant: "faded",
    value: () => root.offsetWidth, min: () => 176, max: () => Math.max(176, Math.min(400, options.shell.clientWidth / 2)),
    change: (width) => options.shell.style.setProperty("--sh-sidebar", `${width}px`),
    reset: () => { if (baseline) options.shell.style.setProperty("--sh-sidebar", baseline); else options.shell.style.removeProperty("--sh-sidebar"); },
  });
  split.root.classList.add("sh-sidebar-edge");
  root.append(split.root);
  let tree: BranchedMenu | undefined;
  let drawn = "";
  let selected = "";

  return {
    root, toggle,
    render({ sections, active }) {
      const signature = JSON.stringify(sections);
      if (signature !== drawn) {
        drawn = signature;
        const focused = nav.contains(document.activeElement) ? (document.activeElement as HTMLElement).dataset.id : undefined;
        tree?.dispose();
        tree = branchedMenu(nav, sections, { active, onSelect: options.select });
        nav.setAttribute("aria-label", "App navigation");
        if (focused) [...nav.querySelectorAll<HTMLElement>("[data-id]")].find((row) => row.dataset.id === focused)?.focus({ preventScroll: true });
      } else if (active !== selected) tree?.select(active, true, false);
      selected = active;
    },
    dispose() {
      Object.assign(inboxMount, previousInbox);
      tree?.dispose();
      for (const edge of edges) edge.dispose();
      split.dispose();
      foot.dispose();
    },
  };
}
