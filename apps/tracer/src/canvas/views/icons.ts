/**
 * Icons of the canvas: one source for the glyphs the labels, the pills, the view list, the sidebar and the
 * palette share. Inner SVG markup on the shared 24 px grid (stroke styles come from packages/ui).
 */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import type { WindowModel } from "../model/types";

/** The glyphs of the canvas, by name. */
export const ICON = {
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  /** A question mark in a ring: "read about this window" (the first button of an action group, #304). */
  help: '<circle cx="12" cy="12" r="8.5"/><path d="M9.7 9.6a2.4 2.4 0 0 1 4.6.8c0 1.6-2.3 1.9-2.3 3.4M12 17h.01"/>',
  splitRight: ICONS.splitRight,
  splitDown: ICONS.splitDown,
  terminal: '<path d="m5 8 4 4-4 4M12 16h7"/>',
  containers: '<path d="M12 3 4 7v10l8 4 8-4V7z"/><path d="m4 7 8 4 8-4M12 11v10"/>',
  logs: '<path d="M5 6h14M5 10h10M5 14h14M5 18h8"/>',
  node: '<circle cx="12" cy="12" r="2.6"/><circle cx="5.5" cy="6" r="1.8"/><circle cx="18.5" cy="7" r="1.8"/><circle cx="17.5" cy="18" r="1.8"/><path d="m10 10.4-3-3M14.4 11l2.6-2.7M13.8 13.9l2.6 2.8"/>',
  tag: '<path d="M4 4h7l9 9-7 7-9-9z"/><circle cx="8" cy="8" r="1.2"/>',
  /** A network behind a machine (a subnet route): a small tree of boxes under one. */
  network: '<rect x="9" y="3.5" width="6" height="5" rx="1.2"/><rect x="3" y="15.5" width="6" height="5" rx="1.2"/><rect x="15" y="15.5" width="6" height="5" rx="1.2"/><path d="M12 8.5v3.5M6 15.5V12h12v3.5"/>',
  console: ICONS.terminal,
  chevron: '<path d="m9 6 6 6-6 6"/>',
  port: '<path d="M6 12h10m-4-4 4 4-4 4"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  retry: '<path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6"/>',
  offline: '<path d="M3 3l18 18M8.5 8.6A7 7 0 0 0 5 14.5M12 7a6.5 6.5 0 0 1 5.8 3.5A4.5 4.5 0 0 1 17.5 19H9M6.5 19a4 4 0 0 1-1.3-7.2"/>',
  views: ICONS.views,
  /** A machine: the details popover's Host tab and the Hosts settings section. */
  host: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  /** The device in the person's hand: Settings → This device. A phone, not a terminal or a host. */
  device: '<rect x="7" y="3" width="10" height="18" rx="2.5"/><path d="M11 18h2"/>',
} as const;
/** The session manager's glyphs (windows/session-ui.ts), on the same grid. */
export const SESSION_ICON = {
  sessions: '<rect x="4" y="9.5" width="16" height="10.5" rx="2.5"/><path d="M7 6h10M9.5 2.75h5"/>',
  end: '<rect x="7" y="7" width="10" height="10" rx="2"/>',
  rename: '<path d="M4.5 19.5l.9-3.9L16.4 4.6a2 2 0 0 1 2.8 2.8L8.2 18.4z"/><path d="M14.5 6.5l3 3"/>',
  pin: '<path d="M9 4.5h6l-.8 4.6 2.8 3.4H7l2.8-3.4z"/><path d="M12 12.5v7"/>',
  users: '<circle cx="9" cy="9" r="3"/><path d="M3.5 19c0-3 2.4-5 5.5-5s5.5 2 5.5 5"/><path d="M16 6.3a3 3 0 0 1 0 5.4M17.5 14.4c1.8.6 3 2.3 3 4.6"/>',
  again: '<path d="M5 12a7 7 0 1 1 2.1 5"/><path d="M5 18.5V13.5h5"/>',
  laptop: '<rect x="5" y="5" width="14" height="10" rx="2"/><path d="M3 19h18"/>',
  phone: '<rect x="8" y="3.5" width="8" height="17" rx="2.5"/><path d="M11 17.5h2"/>',
  retry: '<path d="M19 12a7 7 0 1 1-2.1-5"/><path d="M19 5.5v5h-5"/>',
  beside: '<rect x="3.5" y="5" width="17" height="14" rx="3"/><path d="M12 5v14"/><path d="M15 12h3M16.5 10.5v3"/>',
} as const;

export const lineIcon = (path: string): string => `<svg viewBox="0 0 24 24" class="is-line" aria-hidden="true">${path}</svg>`;
/** A book: the Docs view, its windows and its palette rows. */
const DOCS_ICON = '<path d="M6 4h12v13H8a2 2 0 0 0-2 2z"/><path d="M6 19a2 2 0 0 0 2 2h10v-4"/>';
/** The line mark of each section and view by id; a view with no entry gets the generic layout icon (`viewIcon`). */
export const VIEW_ICON: Record<string, string> = { docs: DOCS_ICON, secrets: ICONS.secrets, publish: ICONS.publish, console: ICON.console, containers: ICON.containers, mesh: ICON.node, settings: '<circle cx="12" cy="12" r="3"/><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8"/>' };
/** A shared or custom view has the generic layout icon. */
export const viewIcon = (id: string): string => VIEW_ICON[id] ?? ICON.views;
/**
 * The line marks of the Settings sections and pages by name, on the shared 24 px grid: the canvas reads them by section id
 * (`iconFor` below), and the shell's Settings sidebar picks its pages' own marks from here (shell/sections/settings.on-demand.ts
 * `PAGE_ICON`). Names that are not a canvas section (palette, plug, extension, certificate) exist only for those pages.
 */
export const SECTION_ICON: Record<string, string> = {
  windows: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M8 9v6M16 9v6M8 12h8"/>',
  appearance: '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M5.6 18.4 7 17M17 7l1.4-1.4"/>',
  hosts: ICON.host,
  toolbar: '<rect x="3" y="14" width="18" height="6" rx="3"/><path d="M7 17h.01M12 17h.01M17 17h.01"/><path d="M8 9h8M10 5h4"/>',
  shortcuts: '<rect x="3" y="6" width="18" height="12" rx="3"/><path d="M7 10h.01M11 10h.01M15 10h.01M8 14h8"/>',
  devices: '<rect x="7" y="3" width="10" height="18" rx="2.5"/><path d="M11 18h2"/>',
  account: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c1-4 4-5.5 7-5.5s6 1.5 7 5.5"/>',
  about: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  users: '<circle cx="9" cy="8" r="3"/><path d="M3 19c.8-3.4 3.2-5 6-5s5.2 1.6 6 5M16 5.5a3 3 0 0 1 0 5.5M18 14.5c1.7.6 2.7 2 3 4.5"/>',
  grants: '<circle cx="8" cy="12" r="3.5"/><path d="M11.5 12H21M18 12v3M15 12v2"/>',
  discovery: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4 4M11 8v3l2 1.5"/>',
  /**
   * A painter's palette with three dabs of paint: Settings → Appearance in the shell's sidebar. The sun stays the canvas's
   * Appearance mark; in the sidebar it sat right under the Settings head's own sun-like mark and read as a repeat.
   */
  palette: '<path d="M12 3.5a8.5 8.5 0 0 0 0 17c1.1 0 1.8-.8 1.8-1.8 0-.5-.2-.9-.5-1.2-.3-.3-.5-.8-.5-1.2 0-1 .8-1.8 1.8-1.8h2.1a3.8 3.8 0 0 0 3.8-3.8c0-4-3.8-7.2-8.5-7.2z"/><path d="M7.5 11.5h.01M9.5 7.5h.01M14.5 7.5h.01"/>',
  /**
   * A plug on its cord: Settings → Connection, this app's own link to the server. Not the mesh's node graph, which is the
   * top-level Mesh row's mark, and not the chain, which is Mesh → Connections.
   */
  plug: '<path d="M9 3.5v4M15 3.5v4"/><path d="M6.5 7.5h11v3a5.5 5.5 0 0 1-11 0z"/><path d="M12 16v4.5"/>',
  /**
   * A puzzle piece, the usual picture of something a browser adds on: Settings → Browser Extension. Round tabs on narrow necks
   * in the middle of the top and right edges, so it still reads as a piece at 16 px. The body and tabs span 3.7 to 20.3 both ways.
   */
  extension: '<path d="M3.7 7.3h5.3a2 2 0 1 1 2.4 0h5.3v5.3a2 2 0 1 1 0 2.4v5.3H3.7z"/>',
  /**
   * A certificate: a card with two lines of writing and a seal with ribbons at its lower right (Settings → Certificates).
   * Not the shield, which is Access's mark, nor a lock, which reads as Secrets in the same sidebar.
   */
  certificate: '<path d="M13 18.5H5.5a2 2 0 0 1-2-2v-10a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2v4"/><path d="M7 9h7M7 12.5h4"/><circle cx="17.5" cy="14" r="2.5"/><path d="m16 16.2-.7 3.8 2.2-1.7 2.2 1.7-.7-3.8"/>',
};

/** The icon in a window's pill: the host's OS mark for a terminal (the machine glyph until the system is known; never a terminal glyph), a glyph for the other kinds. */
export const iconFor = (m: WindowModel): string =>
  m.kind === "terminal" || m.kind === "app" || m.kind === "screen" ? hostIconMarkup(m.os ?? "unknown", "ui-host-mark")
    : m.kind === "settings" ? lineIcon(SECTION_ICON[m.id.slice(2)] ?? viewIcon("settings")) : m.kind === "containers" ? lineIcon(ICON.containers) : m.kind === "logs" ? lineIcon(ICON.logs) : m.kind === "flow" ? lineIcon(ICON.plus) : m.kind === "docs" ? lineIcon(DOCS_ICON) : lineIcon(ICON.node);
