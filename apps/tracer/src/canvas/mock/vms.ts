// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Virtual Machines canvas section mockup (#673).
 *
 * Renders the managed microVM lifecycle inside the real canvas alongside Console, Mesh and
 * Settings. Windows, sidebar entries, palette actions and test-double state live only in the
 * preview build (`?mock=1&proto=clusters&vms=1&vm-state=<state>`).
 */
import { hostIconMarkup, type HostPlatform } from "../../../../../packages/ui/src/host-icons";
import { ICON_ALERT, ICON_CHECK, ICON_X } from "../../../../../packages/ui/src/icons";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { springCheckbox } from "../../../../../packages/ui/src/tick";
import type { CoreScreen, PaletteEntry } from "../../core-screen";
import type { Ctx, WinRec } from "../context";
import type { Metrics } from "../layout/geometry";
import type { ColumnModel, ViewModel, WindowModel } from "../model/types";

/** User-facing name shared by the view, inventory and palette. */
const SECTION_NAME = "Virtual Machines";

/** Every named state the VMs mockup can open directly via `?vm-state=<state>`. */
export type VmMockState =
  | "empty"
  | "new"
  | "starting"
  | "running"
  | "move-pick"
  | "move-progress"
  | "move-done"
  | "move-failed"
  | "stop"
  | "remove"
  | "no-memory"
  | "no-disk"
  | "cli";

/** All supported mockup states in review order. */
export const VM_MOCK_STATES: readonly VmMockState[] = [
  "empty",
  "new",
  "starting",
  "running",
  "move-pick",
  "move-progress",
  "move-done",
  "move-failed",
  "stop",
  "remove",
  "no-memory",
  "no-disk",
  "cli",
] as const;

/** One curated guest image offered in the New machine flow. */
interface VmImage {
  id: string;
  label: string;
  detail: string;
  digest: string;
}

/** One resource preset offered in the New machine flow. */
interface VmSize {
  id: "small" | "medium" | "large";
  label: string;
  vcpu: number;
  ramGib: number;
  diskGib: number;
}

/** One enrolled host that can run or receive microVMs. */
interface VmHost {
  name: string;
  os: HostPlatform;
  arch: "x86_64" | "arm64";
  freeRamGib: number;
  totalRamGib: number;
  reserveRamGib: number;
  freeDiskGib: number;
  meshPath: "Direct" | "Relayed";
  estMoveSeconds: number;
}

/** One managed microVM record in the in-memory mockup store. */
interface VmRecord {
  id: string;
  name: string;
  host: string;
  os: HostPlatform;
  image: string;
  digest: string;
  state: "running" | "starting" | "stopped";
  vcpu: number;
  cpuPct: string;
  ramUsedGib: number;
  ramGib: number;
  diskUsedGib: number;
  diskGib: number;
  address: string;
  meshName?: string;
}

/** Curated Linux images verified by digest. */
const IMAGES: readonly VmImage[] = [
  { id: "debian-13", label: "Debian 13", detail: "Minimal Linux 6.12 · verified digest", digest: "sha256:8f3a…91c2" },
  { id: "ubuntu-24.04", label: "Ubuntu 24.04 LTS", detail: "Minimal cloud image · verified digest", digest: "sha256:4c1e…7b04" },
  { id: "alpine-3.21", label: "Alpine 3.21", detail: "Compact rootfs · fast cold boot", digest: "sha256:2a9d…3e11" },
];

/** Three simple resource sizes for the New machine flow. */
const SIZES: readonly VmSize[] = [
  { id: "small", label: "Small", vcpu: 2, ramGib: 2, diskGib: 20 },
  { id: "medium", label: "Medium", vcpu: 4, ramGib: 8, diskGib: 40 },
  { id: "large", label: "Large", vcpu: 8, ramGib: 16, diskGib: 80 },
];

/** Enrolled hosts with live free memory, free disk and mesh path state. */
const HOSTS: readonly VmHost[] = [
  { name: "build-01", os: "debian", arch: "x86_64", freeRamGib: 44.8, totalRamGib: 64, reserveRamGib: 2, freeDiskGib: 312, meshPath: "Direct", estMoveSeconds: 18 },
  { name: "nix-cache", os: "nixos", arch: "x86_64", freeRamGib: 22.4, totalRamGib: 32, reserveRamGib: 2, freeDiskGib: 64, meshPath: "Direct", estMoveSeconds: 18 },
  { name: "edge-arm", os: "ubuntu", arch: "x86_64", freeRamGib: 10.2, totalRamGib: 16, reserveRamGib: 2, freeDiskGib: 92, meshPath: "Relayed", estMoveSeconds: 95 },
];

/** Initial managed VMs shown in non-empty states. */
function initialVms(): VmRecord[] {
  return [
    {
      id: "vm_01j9x4m2k8",
      name: "app-server",
      host: "build-01",
      os: "debian",
      image: "debian-13",
      digest: "sha256:8f3a…91c2",
      state: "running",
      vcpu: 4,
      cpuPct: "14%",
      ramUsedGib: 1.4,
      ramGib: 8,
      diskUsedGib: 4.2,
      diskGib: 40,
      address: "100.64.12.4",
      meshName: "team-mesh",
    },
    {
      id: "vm_01j9x1p9q3",
      name: "api-staging",
      host: "nix-cache",
      os: "nixos",
      image: "ubuntu-24.04",
      digest: "sha256:4c1e…7b04",
      state: "running",
      vcpu: 2,
      cpuPct: "3%",
      ramUsedGib: 0.8,
      ramGib: 2,
      diskUsedGib: 2.1,
      diskGib: 20,
      address: "100.64.12.9",
      meshName: "team-mesh",
    },
    {
      id: "vm_01j9w8t4n1",
      name: "scratch-test",
      host: "build-01",
      os: "debian",
      image: "alpine-3.21",
      digest: "sha256:2a9d…3e11",
      state: "stopped",
      vcpu: 2,
      cpuPct: "0%",
      ramUsedGib: 0,
      ramGib: 2,
      diskUsedGib: 1.6,
      diskGib: 20,
      address: "Not assigned",
    },
  ];
}

/** Inline SVG glyphs used for icon buttons and status marks in the VMs section. */
const GLYPH = {
  plus: '<path d="M12 5v14M5 12h14"/>',
  back: '<path d="M15 6l-6 6 6 6"/>',
  console: '<path d="m5 8 4 4-4 4M12 16h7"/>',
  move: '<path d="M4 12h14m-4-4 4 4-4 4M20 5v14"/>',
  play: '<path d="M8 6.5v11l9-5.5z"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="2"/>',
  trash: '<path d="M4 7h16M9 7V5h6v2M7 7l1 12h8l1-12"/>',
  retry: '<path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6"/>',
  vm: '<rect x="4" y="5" width="16" height="14" rx="2.5"/><path d="M8 9.5h8M8 13.5h5"/>',
  spin: '<path d="M21 12a9 9 0 1 1-6.2-8.5"/>',
  circle: '<circle cx="12" cy="12" r="7"/>',
  check: ICON_CHECK,
  x: ICON_X,
  alert: ICON_ALERT,
} as const;

/** CLI preview transcript in the approved modern style (no bullets, → next actions). */
export const VM_CLI_TRANSCRIPT = `$ infraternal vm new --image debian-13 --size medium --host build-01
… Creating app-server on build-01 (4 vCPU, 8 GiB RAM, 40 GiB disk)
✓ Started app-server on build-01 in 0.4 s

  ID      vm_01j9x4m2k8
  HOST    build-01
  IMAGE   debian-13 (sha256:8f3a…91c2)
  MESH    team-mesh (100.64.12.4)

→ infraternal vm console app-server
→ infraternal vm move app-server --to nix-cache

$ infraternal vm list
┌───────────────┬───────────┬───────────┬────────────┬──────────────┐
│ NAME          │ HOST      │ STATE     │ MEMORY     │ DISK         │
├───────────────┼───────────┼───────────┼────────────┼──────────────┤
│ app-server    │ build-01  │ ● Running │ 1.4 / 8 GiB│ 4.2 / 40 GiB │
│ api-staging   │ nix-cache │ ● Running │ 0.8 / 2 GiB│ 2.1 / 20 GiB │
│ scratch-test  │ build-01  │ ● Stopped │ 0 / 2 GiB  │ 1.6 / 20 GiB │
└───────────────┴───────────┴───────────┴────────────┴──────────────┘

$ infraternal vm move app-server --to nix-cache
… Moving app-server from build-01 to nix-cache (direct mesh, ~18 s)
  Stopping guest… done (0.8 s)
  Copying 4.2 GiB allocated blocks… 100% (2.4 Gbit/s)
  Starting on nix-cache… done (0.4 s)
✓ Moved app-server to nix-cache

→ infraternal vm console app-server

$ infraternal vm move app-server --to edge-arm
… Moving app-server from nix-cache to edge-arm (relayed mesh, ~95 s)
✗ Failed to move app-server. Still running on nix-cache.

$ infraternal vm new --image debian-13 --size large --host edge-arm
✗ Could not start on edge-arm: needs 16 GiB memory, 8.2 GiB available.

→ infraternal vm new --image debian-13 --size large --host build-01
→ infraternal vm new --image debian-13 --size small --host edge-arm`;

/** Applies the approved CLI hues to state, names, sizes and paths in the fixed sample. */
function renderCliTranscript(pre: HTMLElement, plain: boolean): void {
  if (plain) {
    pre.textContent = VM_CLI_TRANSCRIPT
      .replace(/^[✓✗…] /gm, "")
      .replace(/● /g, "  ")
      .replace(/→/g, "->")
      .replace(/[┌┬┐├┼┤└┴┘]/g, "+")
      .replace(/─/g, "-")
      .replace(/│/g, "|")
      .replace(/…/g, "...");
    return;
  }

  const patterns = [
    String.raw`(?<good>✓|● Running|\b(?:running|Started|Moved|done)\b)`,
    String.raw`(?<idle>● Stopped|\b(?:app-server|api-staging|scratch-test|build-01|nix-cache|edge-arm|debian-13|team-mesh|direct mesh|relayed mesh)\b)`,
    String.raw`(?<attention>^…|\b(?:Creating|Moving|Stopping|Copying|Starting|small|medium|large|\d+(?:\.\d+)? (?:vCPU|GiB|Gbit/s|s))\b)`,
    String.raw`(?<failure>✗|\b(?:Failed|Could not start)\b)`,
  ];
  const accents = new RegExp(patterns.join("|"), "gm");
  let offset = 0;
  for (const match of VM_CLI_TRANSCRIPT.matchAll(accents)) {
    pre.append(VM_CLI_TRANSCRIPT.slice(offset, match.index));
    const span = document.createElement("span");
    span.dataset.cliTone = Object.keys(match.groups!).find((tone) => match.groups![tone] !== undefined);
    span.textContent = match[0];
    pre.append(span);
    offset = match.index + match[0].length;
  }
  pre.append(VM_CLI_TRANSCRIPT.slice(offset));
}

/** Parses a `?vm-state=` query parameter into a valid VMs mockup state. */
export function parseVmState(raw: string | null): VmMockState {
  if (raw && (VM_MOCK_STATES as readonly string[]).includes(raw)) return raw as VmMockState;
  return "running";
}

/** Wraps SVG inner markup in an accessible icon element. */
function svg(paths: string, extraClass?: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true"${extraClass ? ` class="${extraClass}"` : ""}>${paths}</svg>`;
}

/** Builds an icon-only action button with a warm tooltip and accessible label. */
function iconBtn(tip: string, paths: string, onClick: () => void, tone?: "primary" | "danger" | "danger-quiet"): HTMLButtonElement {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "vm-icon-btn";
  b.setAttribute("aria-label", tip);
  b.dataset.tip = tip;
  if (tone) b.dataset.tone = tone;
  b.innerHTML = svg(paths);
  b.addEventListener("click", (e) => { e.stopPropagation(); onClick(); });
  return b;
}

/** Builds a labelled button for primary flow actions whose meaning an icon cannot carry alone. */
function textBtn(label: string, onClick: () => void, tone?: "primary" | "danger", icon?: string): HTMLButtonElement {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "vm-btn";
  if (tone) b.dataset.tone = tone;
  if (icon) b.innerHTML = `${svg(icon)}<span>${label}</span>`;
  else b.textContent = label;
  b.addEventListener("click", (e) => { e.stopPropagation(); onClick(); });
  return b;
}

/** Builds a status badge with a recognisable icon instead of a bare dot. */
function statusBadge(label: string, tone: "ok" | "warn" | "danger" | "busy" | "muted", mark: "check" | "spin" | "alert" | "stop"): HTMLElement {
  const span = document.createElement("span");
  span.className = "vm-status";
  span.dataset.tone = tone;
  const markHtml = mark === "spin"
    ? '<span class="ui-spinner" aria-hidden="true"></span>'
    : svg(mark === "check" ? GLYPH.check : mark === "alert" ? GLYPH.alert : GLYPH.stop);
  span.innerHTML = `${markHtml}<span>${label}</span>`;
  return span;
}

/** Builds a transparent grouped card holding shared key-value rows (values never break mid-word). */
function kvGroup(heading: string, rows: ReadonlyArray<KeyValueRow & { statusTone?: "ok" | "warn" | "danger" }>, disposers: (() => void)[]): HTMLElement {
  const wrap = document.createElement("section");
  wrap.className = "vm-group";
  const head = document.createElement("div");
  head.className = "vm-group-head";
  head.textContent = heading;
  const card = document.createElement("div");
  card.className = "vm-group-card";
  const list = createKeyValueList(heading);
  list.set(rows.map(({ statusTone: _tone, ...rest }) => rest));
  const rowEls = list.root.querySelectorAll<HTMLElement>(".ui-kv-row");
  rows.forEach((r, idx) => {
    if (r.statusTone && rowEls[idx]) rowEls[idx]!.dataset.statusTone = r.statusTone;
  });
  card.append(list.root);
  wrap.append(head, card);
  disposers.push(() => list.dispose());
  return wrap;
}

/** Builds a plain-language notice box with a semantic icon. */
function noticeBox(text: string, tone: "neutral" | "ok" | "warn" | "danger"): HTMLElement {
  const box = document.createElement("div");
  box.className = "vm-notice";
  box.dataset.tone = tone;
  const icon = tone === "ok" ? GLYPH.check : tone === "neutral" ? GLYPH.vm : GLYPH.alert;
  const msg = document.createElement("span");
  msg.textContent = text;
  box.innerHTML = svg(icon);
  box.append(msg);
  return box;
}

/** Builds a grouped section with a heading and a custom inner card. */
function cardGroup(heading: string, inner: HTMLElement): HTMLElement {
  const wrap = document.createElement("section");
  wrap.className = "vm-group";
  const head = document.createElement("div");
  head.className = "vm-group-head";
  head.textContent = heading;
  wrap.append(head, inner);
  return wrap;
}

/** Reports the resource that would prevent a start on this host. */
function resourceShortage(host: VmHost, request: Pick<VmSize, "ramGib" | "diskGib">): "no-memory" | "no-disk" | undefined {
  if (host.freeRamGib - host.reserveRamGib < request.ramGib) return "no-memory";
  if (host.freeDiskGib < request.diskGib) return "no-disk";
  return undefined;
}

/** Public handle for the VMs canvas mockup. */
export interface VmMockController {
  /** Builds the VMs view placed beside Console, Mesh and Settings on the canvas. */
  buildView(m: Metrics, x: number, y: number): ViewModel;
  /** Renders one VMs window body inside the real window frame. */
  render(model: WindowModel, body: HTMLElement, rec: WinRec): (() => void) | void;
  /** Switches to a named review state and flies the canvas to VMs. */
  setState(state: VmMockState): void;
  /** Command palette entries for every VMs action and review state. */
  entries(): PaletteEntry[];
  /** Handles a `proto:vm:<action>` palette dispatch. */
  run(action: string): void;
  /** Cleans up the preview stylesheet and active mounts. */
  dispose(): void;
}

/** Creates the in-product VMs canvas mockup wired to the test-double canvas. */
export function createVmsMock(core: CoreScreen, getCtx: () => Ctx | undefined, initialState: VmMockState): VmMockController {
  const sheet = document.createElement("link");
  sheet.rel = "stylesheet";
  sheet.href = "./vms-mock.css";
  document.head.append(sheet);

  let state: VmMockState = initialState;
  const vms: VmRecord[] = initialVms();
  let selectedVmId = vms[0]!.id;
  let pickedImage = IMAGES[0]!.id;
  let pickedSize: VmSize["id"] = initialState === "no-memory" || initialState === "no-disk" ? "large" : "medium";
  let pickedHost = initialState === "no-memory" ? "edge-arm" : initialState === "no-disk" ? "nix-cache" : HOSTS[0]!.name;
  let moveTarget = "nix-cache";
  let keepData = true;
  let joinMesh = new URLSearchParams(location.search).get("join-mesh") !== "0";
  const mounts = new Map<string, { body: HTMLElement; cleanup: () => void }>();

  const selectedVm = (): VmRecord => vms.find((v) => v.id === selectedVmId) ?? vms[0]!;
  const hostOf = (name: string): VmHost => HOSTS.find((h) => h.name === name) ?? HOSTS[0]!;

  const rerenderAll = (): void => {
    for (const [id, entry] of mounts) {
      entry.cleanup();
      entry.cleanup = renderPane(id, entry.body);
    }
  };

  /** Shows the selected state and, on a narrow display, brings its window into view. */
  const setState = (next: VmMockState, vmId?: string): void => {
    state = next;
    if (vmId) selectedVmId = vmId;
    else if (next === "stop") selectedVmId = "vm_01j9w8t4n1";
    else if (next !== "empty") selectedVmId = "vm_01j9x4m2k8";
    if (next === "move-done") {
      vms[0]!.host = "nix-cache";
      vms[0]!.os = "nixos";
      vms[0]!.address = "100.64.14.8";
    } else {
      vms[0]!.host = "build-01";
      vms[0]!.os = "debian";
      vms[0]!.address = "100.64.12.4";
    }
    rerenderAll();
    const cx = getCtx();
    const view = cx?.views.get("vms");
    if (!cx || !view) return;
    const detail = view.wins.get("vm-detail");
    if (cx.state.metrics.narrow && next !== "empty" && detail) {
      cx.win.setActive(detail);
      cx.nav.focusWindow(detail, true);
    } else cx.nav.flyView("vms", true);
  };

  const openConsole = (vm: VmRecord): void => {
    const cx = getCtx();
    core.toast.show({ message: `Opening serial console for ${vm.name} on ${vm.host}.`, tone: "ok" });
    if (cx?.views.has("console")) cx.nav.flyView("console");
  };

  const renderInventory = (pane: HTMLElement): void => {
    const head = document.createElement("div");
    head.className = "vm-head";
    const text = document.createElement("div");
    text.className = "vm-head-text";
    const title = document.createElement("h2");
    title.className = "vm-title";
    title.textContent = SECTION_NAME;
    const sub = document.createElement("p");
    sub.className = "vm-sub";
    sub.textContent = state === "empty" ? "No machines yet" : `${vms.filter((v) => v.state === "running").length} running · ${vms.length} total`;
    text.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "vm-head-actions";
    actions.append(
      iconBtn("New machine", GLYPH.plus, () => setState("new"), "primary"),
    );
    head.append(text, actions);
    pane.append(head);

    if (state === "empty") {
      const box = document.createElement("div");
      box.className = "vm-empty";
      const ic = document.createElement("div");
      ic.className = "vm-empty-icon";
      ic.innerHTML = svg(GLYPH.vm);
      const p = document.createElement("p");
      p.className = "vm-sub";
      p.textContent = "Run Linux machines for services, development or AI workloads.";
      box.append(ic, p, textBtn("New machine", () => setState("new"), "primary", GLYPH.plus));
      pane.append(box);
      return;
    }

    const list = document.createElement("div");
    list.className = "vm-list-card";
    for (const vm of vms) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "vm-row";
      row.dataset.selected = String(vm.id === selectedVmId && state !== "new" && state !== "cli");
      const main = document.createElement("span");
      main.className = "vm-row-main";
      main.innerHTML = hostIconMarkup(vm.os, "ui-host-mark");
      const copy = document.createElement("span");
      copy.className = "vm-row-copy";
      const name = document.createElement("span");
      name.className = "vm-row-name";
      name.textContent = vm.name;
      const meta = document.createElement("span");
      meta.className = "vm-row-meta";
      meta.textContent = `${vm.host} · ${vm.ramGib} GiB`;
      copy.append(name, meta);
      main.append(copy);

      const tail = document.createElement("span");
      tail.className = "vm-row-tail";
      if (state === "starting" && vm.id === vms[0]!.id) {
        tail.append(statusBadge("Starting", "busy", "spin"));
      } else if (state === "move-progress" && vm.id === vms[0]!.id) {
        tail.append(statusBadge("Moving", "busy", "spin"));
      } else if (vm.state === "running") {
        tail.append(statusBadge("Running", "ok", "check"));
      } else {
        tail.append(statusBadge("Stopped", "muted", "stop"));
      }
      row.append(main, tail);
      row.addEventListener("click", () => {
        setState(vm.state === "stopped" ? "stop" : "running", vm.id);
      });
      list.append(row);
    }
    pane.append(list);
  };

  const renderDetail = (pane: HTMLElement, disposers: (() => void)[]): void => {
    const vm = selectedVm();

    if (state === "empty") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = "Start your first machine";
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = "Choose an image, a size and a host.";
      text.append(title, sub);
      head.append(text);
      pane.append(head);

      const card = document.createElement("div");
      card.className = "vm-empty";
      const p = document.createElement("p");
      p.className = "vm-sub";
      p.textContent = "The host checks free memory and disk before it starts a machine.";
      card.append(p, textBtn("New machine", () => setState("new"), "primary", GLYPH.plus));
      pane.append(card);
      pane.append(kvGroup("Ready hosts", HOSTS.filter((h) => h.arch === "x86_64").map((h) => ({
        key: h.name,
        value: `${h.freeRamGib} GiB free · ${h.freeDiskGib} GiB disk`,
        mark: "ok" as const,
        statusTone: "ok" as const,
      })), disposers));
      return;
    }

    if (state === "new") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = "New machine";
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = "Pick an image, size, and host.";
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(iconBtn("Cancel", GLYPH.x, () => setState("running")));
      head.append(text, actions);
      pane.append(head);

      const imgList = document.createElement("div");
      imgList.className = "vm-list-card";
      for (const img of IMAGES) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "vm-row";
        const sel = img.id === pickedImage;
        row.dataset.selected = String(sel);
        row.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${sel ? svg(GLYPH.check) : ""}</span><span class="vm-row-copy"><span class="vm-row-name">${img.label}</span><span class="vm-row-meta">${img.detail}</span></span></span><span class="vm-row-tail">${img.digest}</span>`;
        row.addEventListener("click", () => { pickedImage = img.id; rerenderAll(); });
        imgList.append(row);
      }
      pane.append(cardGroup("Image", imgList));

      const sizeList = document.createElement("div");
      sizeList.className = "vm-list-card";
      for (const sz of SIZES) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "vm-row";
        const sel = sz.id === pickedSize;
        row.dataset.selected = String(sel);
        row.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${sel ? svg(GLYPH.check) : ""}</span><span class="vm-row-copy"><span class="vm-row-name">${sz.label}</span><span class="vm-row-meta">${sz.vcpu} vCPU · ${sz.ramGib} GiB RAM · ${sz.diskGib} GiB disk</span></span></span>`;
        row.addEventListener("click", () => { pickedSize = sz.id; rerenderAll(); });
        sizeList.append(row);
      }
      pane.append(cardGroup("Size", sizeList));

      const hostList = document.createElement("div");
      hostList.className = "vm-list-card";
      const chosenSize = SIZES.find((s) => s.id === pickedSize) ?? SIZES[1]!;
      for (const h of HOSTS) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "vm-row";
        const sel = h.name === pickedHost;
        const shortage = resourceShortage(h, chosenSize);
        row.dataset.selected = String(sel);
        const tailTone = shortage ? "warn" : "ok";
        row.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${sel ? svg(GLYPH.check) : ""}</span>${hostIconMarkup(h.os, "ui-host-mark")}<span class="vm-row-copy"><span class="vm-row-name">${h.name}</span><span class="vm-row-meta">${h.freeRamGib} GiB RAM free · ${h.freeDiskGib} GiB disk free</span></span></span><span class="vm-row-tail" data-tone="${tailTone}">${shortage === "no-memory" ? "Low RAM" : shortage ? "Low disk" : "Fits"}</span>`;
        row.addEventListener("click", () => { pickedHost = h.name; rerenderAll(); });
        hostList.append(row);
      }
      const where = cardGroup("Where", hostList);
      const meshOption = document.createElement("label");
      meshOption.className = "check vm-mesh-option";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = joinMesh;
      checkbox.addEventListener("change", () => { joinMesh = checkbox.checked; });
      meshOption.append(checkbox, "Join the mesh");
      springCheckbox(checkbox);
      where.append(meshOption);
      pane.append(where);

      const host = hostOf(pickedHost);
      const btns = document.createElement("div");
      btns.className = "vm-btn-row";
      btns.append(
        textBtn("Create and start", () => {
          setState(resourceShortage(host, chosenSize) ?? "starting");
        }, "primary", GLYPH.play),
      );
      pane.append(btns);
      return;
    }

    if (state === "starting") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = "app-server";
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = `Starting on ${pickedHost} · 0.3 s elapsed`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(statusBadge("Starting", "busy", "spin"));
      head.append(text, actions);
      pane.append(head);

      const progCard = document.createElement("div");
      progCard.className = "vm-group-card";
      const track = document.createElement("div");
      track.className = "vm-progress-track";
      const fill = document.createElement("div");
      fill.className = "vm-progress-fill";
      fill.style.width = "72%";
      track.append(fill);

      const steps = document.createElement("div");
      steps.className = "vm-steps";
      const items: readonly { label: string; meta: string; st: "done" | "active" | "pending" }[] = [
        { label: "Verified image digest", meta: "42 ms", st: "done" },
        { label: "Allocated private disk", meta: "68 ms", st: "done" },
        { label: "Booting Linux 6.12 kernel", meta: "210 ms", st: "active" },
        { label: "Attach serial console", meta: "waiting", st: "pending" },
      ];
      for (const it of items) {
        const row = document.createElement("div");
        row.className = "vm-step";
        row.dataset.state = it.st;
        const markHtml = it.st === "active"
          ? '<span class="ui-spinner" aria-hidden="true"></span>'
          : svg(it.st === "done" ? GLYPH.check : GLYPH.circle);
        row.innerHTML = `<span class="vm-step-left">${markHtml}<span>${it.label}</span></span><span class="vm-step-meta">${it.meta}</span>`;
        steps.append(row);
      }
      progCard.append(steps, track);
      pane.append(cardGroup("Boot progress", progCard));

      const size = SIZES.find((s) => s.id === pickedSize) ?? SIZES[1]!;
      pane.append(kvGroup("Configuration", [
        { key: "Host", value: pickedHost },
        { key: "Image", value: pickedImage },
        { key: "Size", value: `${size.vcpu} vCPU · ${size.ramGib} GiB · ${size.diskGib} GiB` },
        { key: "Mesh", value: joinMesh ? "team-mesh" : "Not joined" },
      ], disposers));
      return;
    }

    if (state === "running" || state === "move-done") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = vm.name;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = `${vm.host} · ${vm.image}`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(
        iconBtn("Open console", GLYPH.console, () => openConsole(vm), "primary"),
        iconBtn("Move to another machine", GLYPH.move, () => setState("move-pick")),
        iconBtn("Stop machine", GLYPH.stop, () => setState("stop")),
        iconBtn("Remove machine", GLYPH.trash, () => setState("remove"), "danger-quiet"),
      );
      head.append(text, actions);
      pane.append(head);

      if (state === "move-done") {
        pane.append(noticeBox(`Moved ${vm.name} to ${vm.host} in 19.2 s. Previous copy on build-01 was removed.`, "ok"));
      }

      pane.append(kvGroup("Usage", [
        { key: "State", value: "Running", mark: "ok", statusTone: "ok" },
        { key: "CPU", value: `${vm.cpuPct} of ${vm.vcpu} vCPU` },
        { key: "Memory", value: `${vm.ramUsedGib} / ${vm.ramGib} GiB`, meter: Math.round((vm.ramUsedGib / vm.ramGib) * 100) },
        { key: "Disk", value: `${vm.diskUsedGib} / ${vm.diskGib} GiB`, meter: Math.round((vm.diskUsedGib / vm.diskGib) * 100) },
      ], disposers));

      pane.append(kvGroup("Network and host", [
        { key: "Mesh", value: vm.meshName ?? "Not joined" },
        { key: "Address", value: vm.address },
        { key: "Host", value: vm.host },
        { key: "Image", value: `${vm.image} (${vm.digest})` },
      ], disposers));
      return;
    }

    if (state === "move-pick") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = `Move ${vm.name}`;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = `Currently on ${vm.host} · 4.2 GiB allocated disk`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(iconBtn("Back", GLYPH.back, () => setState("running")));
      head.append(text, actions);
      pane.append(head);

      const list = document.createElement("div");
      list.className = "vm-list-card";
      for (const h of HOSTS.filter((x) => x.name !== vm.host)) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "vm-row";
        const shortage = resourceShortage(h, { ramGib: vm.ramGib, diskGib: vm.diskUsedGib });
        const compatible = h.arch === "x86_64" && !shortage;
        const sel = h.name === moveTarget;
        row.dataset.selected = String(sel);
        const tailText = h.arch !== "x86_64" ? "arm64 mismatch" : shortage === "no-memory" ? "Low RAM" : shortage ? "Low disk" : `${h.meshPath} · ~${h.estMoveSeconds} s`;
        const tailTone = !compatible ? "danger" : h.meshPath === "Relayed" ? "warn" : "ok";
        row.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${sel ? svg(GLYPH.check) : ""}</span>${hostIconMarkup(h.os, "ui-host-mark")}<span class="vm-row-copy"><span class="vm-row-name">${h.name}</span><span class="vm-row-meta">${h.freeRamGib} GiB RAM free · ${h.freeDiskGib} GiB disk free</span></span></span><span class="vm-row-tail" data-tone="${tailTone}">${tailText}</span>`;
        row.addEventListener("click", () => {
          if (compatible) { moveTarget = h.name; rerenderAll(); }
        });
        list.append(row);
      }
      pane.append(cardGroup("Choose target machine", list));

      const target = hostOf(moveTarget);
      if (target.meshPath === "Relayed") {
        pane.append(noticeBox("Relayed mesh path carries less bandwidth (~18–39 MB/s). Expect longer copy time.", "warn"));
      } else {
        pane.append(noticeBox(`Cold move stops ${vm.name}, streams 4.2 GiB over the direct mesh, and keeps the copy on ${vm.host} until ${target.name} boots.`, "neutral"));
      }

      const btns = document.createElement("div");
      btns.className = "vm-btn-row";
      btns.append(
        textBtn(`Move to ${moveTarget}`, () => setState("move-progress"), "primary", GLYPH.move),
      );
      pane.append(btns);
      return;
    }

    if (state === "move-progress") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = `Moving ${vm.name}`;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      const target = hostOf(moveTarget);
      sub.textContent = `${vm.host} → ${target.name} · ${target.meshPath} mesh · ~${Math.round(target.estMoveSeconds * 0.32)} s left`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(statusBadge("Copying", "busy", "spin"));
      head.append(text, actions);
      pane.append(head);

      const progCard = document.createElement("div");
      progCard.className = "vm-group-card";
      const track = document.createElement("div");
      track.className = "vm-progress-track";
      const fill = document.createElement("div");
      fill.className = "vm-progress-fill";
      fill.style.width = "68%";
      track.append(fill);

      const steps = document.createElement("div");
      steps.className = "vm-steps";
      const items: readonly { label: string; meta: string; st: "done" | "active" | "pending" }[] = [
        { label: "Stopped guest on build-01", meta: "0.8 s", st: "done" },
        { label: "Streaming allocated disk blocks", meta: "2.9 / 4.2 GiB", st: "active" },
        { label: `Start and verify on ${target.name}`, meta: "waiting", st: "pending" },
        { label: `Remove old copy on ${vm.host}`, meta: "waiting", st: "pending" },
      ];
      for (const it of items) {
        const row = document.createElement("div");
        row.className = "vm-step";
        row.dataset.state = it.st;
        const markHtml = it.st === "active"
          ? '<span class="ui-spinner" aria-hidden="true"></span>'
          : svg(it.st === "done" ? GLYPH.check : GLYPH.circle);
        row.innerHTML = `<span class="vm-step-left">${markHtml}<span>${it.label}</span></span><span class="vm-step-meta">${it.meta}</span>`;
        steps.append(row);
      }
      progCard.append(steps, track);
      pane.append(cardGroup("Transfer progress", progCard));

      pane.append(kvGroup("Transfer", [
        { key: "Path", value: `${target.meshPath} mesh` },
        { key: "Rate", value: target.meshPath === "Direct" ? "2.4 Gbit/s" : "0.31 Gbit/s" },
        { key: "Copied", value: "2.9 / 4.2 GiB (68%)" },
      ], disposers));
      return;
    }

    if (state === "move-failed") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = `Move failed for ${vm.name}`;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = "Still running on build-01";
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(
        iconBtn("Retry move", GLYPH.retry, () => setState("move-pick"), "primary"),
        iconBtn("Open console", GLYPH.console, () => openConsole(vm)),
      );
      head.append(text, actions);
      pane.append(head);

      pane.append(noticeBox("Could not finish copy to edge-arm: target host went offline at 1.8 GiB.", "danger"));
      pane.append(noticeBox("app-server and all of its data are still intact and running on build-01.", "ok"));

      pane.append(kvGroup("Current state", [
        { key: "Host", value: "build-01", mark: "ok", statusTone: "ok" },
        { key: "State", value: "Running", mark: "ok", statusTone: "ok" },
        { key: "Address", value: vm.address },
      ], disposers));
      return;
    }

    if (state === "stop") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = vm.name;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = `${vm.host} · Stopped`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(
        iconBtn("Start machine", GLYPH.play, () => setState("starting"), "primary"),
        iconBtn("Move to another machine", GLYPH.move, () => setState("move-pick")),
        iconBtn("Remove machine", GLYPH.trash, () => setState("remove"), "danger-quiet"),
      );
      head.append(text, actions);
      pane.append(head);

      pane.append(noticeBox(`${vm.name} is stopped. Memory is released back to ${vm.host}; its private disk is kept.`, "neutral"));

      pane.append(kvGroup("Resources", [
        { key: "State", value: "Stopped", mark: "off" },
        { key: "Memory", value: `0 / ${vm.ramGib} GiB` },
        { key: "Disk", value: `${vm.diskUsedGib} / ${vm.diskGib} GiB`, meter: Math.round((vm.diskUsedGib / vm.diskGib) * 100) },
        { key: "Host", value: vm.host },
        { key: "Image", value: vm.image },
      ], disposers));
      return;
    }

    if (state === "remove") {
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = `Remove ${vm.name}?`;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = `Choose what happens to its 4.2 GiB disk on ${vm.host}.`;
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(
        iconBtn("Cancel", GLYPH.x, () => setState("running")),
        iconBtn(keepData ? "Remove VM and keep disk" : "Delete VM and all data", GLYPH.check, () => {
          core.toast.show({ message: keepData ? `Removed ${vm.name}; project disk kept on ${vm.host}.` : `Deleted ${vm.name} and its disk on ${vm.host}.`, tone: "ok" });
          setState("empty");
        }, keepData ? "primary" : "danger"),
      );
      head.append(text, actions);
      pane.append(head);

      const choices = document.createElement("div");
      choices.className = "vm-list-card";
      const optKeep = document.createElement("button");
      optKeep.type = "button";
      optKeep.className = "vm-row";
      optKeep.dataset.selected = String(keepData);
      optKeep.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${keepData ? svg(GLYPH.check) : ""}</span><span class="vm-row-copy"><span class="vm-row-name">Keep project disk</span><span class="vm-row-meta">Stop and remove the VM, keep 4.2 GiB volume on ${vm.host}</span></span></span>`;
      optKeep.addEventListener("click", () => { keepData = true; rerenderAll(); });

      const optDel = document.createElement("button");
      optDel.type = "button";
      optDel.className = "vm-row";
      optDel.dataset.selected = String(!keepData);
      optDel.innerHTML = `<span class="vm-row-main"><span class="vm-radio">${!keepData ? svg(GLYPH.check) : ""}</span><span class="vm-row-copy"><span class="vm-row-name">Delete VM and all data</span><span class="vm-row-meta">Permanently erase the VM and its 4.2 GiB disk</span></span></span>`;
      optDel.addEventListener("click", () => { keepData = false; rerenderAll(); });
      choices.append(optKeep, optDel);
      pane.append(cardGroup("Data retention", choices));

      if (!keepData) {
        pane.append(noticeBox("Deleting all data cannot be undone. Confirm with ✓ above.", "danger"));
      }
      return;
    }

    if (state === "no-memory" || state === "no-disk") {
      const host = hostOf(pickedHost);
      const size = SIZES.find((s) => s.id === pickedSize) ?? SIZES[1]!;
      const memory = state === "no-memory";
      const resource = memory ? "memory" : "disk space";
      const requested = memory ? size.ramGib : size.diskGib;
      const available = memory ? host.freeRamGib - host.reserveRamGib : host.freeDiskGib;
      const head = document.createElement("div");
      head.className = "vm-head";
      const text = document.createElement("div");
      text.className = "vm-head-text";
      const title = document.createElement("h2");
      title.className = "vm-title";
      title.textContent = `Not enough ${resource} on ${host.name}`;
      const sub = document.createElement("p");
      sub.className = "vm-sub";
      sub.textContent = "The machine did not start.";
      text.append(title, sub);
      const actions = document.createElement("div");
      actions.className = "vm-head-actions";
      actions.append(iconBtn("Back to New machine", GLYPH.back, () => setState("new")));
      head.append(text, actions);
      pane.append(head);

      pane.append(kvGroup(`Available ${resource}`, [
        { key: "Requested", value: `${requested} GiB`, mark: "warn", statusTone: "danger" },
        { key: "Available", value: `${available.toFixed(1)} GiB` },
        ...(memory ? [{ key: "Host reserve", value: `${host.reserveRamGib} GiB` }] : []),
      ], disposers));

      const btns = document.createElement("div");
      btns.className = "vm-btn-row";
      btns.append(
        textBtn("Start on build-01", () => { pickedHost = "build-01"; setState(resourceShortage(hostOf(pickedHost), size) ?? "starting"); }, "primary", GLYPH.play),
        textBtn("Use Small", () => { pickedSize = "small"; setState(resourceShortage(host, SIZES[0]!) ?? "starting"); }),
      );
      pane.append(btns);
      return;
    }

    // state === "cli"
    const head = document.createElement("div");
    head.className = "vm-head";
    const text = document.createElement("div");
    text.className = "vm-head-text";
    const title = document.createElement("h2");
    title.className = "vm-title";
    title.textContent = "infraternal vm CLI";
    const sub = document.createElement("p");
    sub.className = "vm-sub";
    const plain = new URLSearchParams(location.search).get("no-color") === "1";
    sub.textContent = plain ? "Plain output (NO_COLOR)" : "Colour terminal output";
    text.append(title, sub);
    head.append(text);
    pane.append(head);

    const pre = document.createElement("pre");
    pre.className = "vm-cli-pre";
    renderCliTranscript(pre, plain);
    pane.append(pre);
  };

  const renderPane = (winId: string, body: HTMLElement): (() => void) => {
    const disposers: (() => void)[] = [];
    body.replaceChildren();
    const pane = document.createElement("div");
    pane.className = "vm-pane";
    if (winId === "vm-list") renderInventory(pane);
    else renderDetail(pane, disposers);
    body.append(pane);
    return () => { disposers.forEach((d) => d()); };
  };

  return {
    buildView(m: Metrics, x: number, y: number): ViewModel {
      const listW = Math.round(m.colW * 0.85);
      const detailW = Math.round(m.colW * 1.15);
      const cols: ColumnModel[] = [
        { id: "vm-c-list", w: listW, wins: [{ id: "vm-list", kind: "vms", host: SECTION_NAME }] },
        { id: "vm-c-detail", w: detailW, wins: [{ id: "vm-detail", kind: "vms", host: "Details" }] },
      ];
      return { id: "vms", name: SECTION_NAME, layout: "tiled", cols, nodes: [], x, y };
    },
    render(model: WindowModel, body: HTMLElement): () => void {
      const cleanup = renderPane(model.id, body);
      mounts.set(model.id, { body, cleanup });
      return () => {
        const entry = mounts.get(model.id);
        entry?.cleanup();
        mounts.delete(model.id);
      };
    },
    setState,
    entries(): PaletteEntry[] {
      const labels: Record<VmMockState, string> = {
        empty: "Empty inventory",
        new: "New machine",
        starting: "Starting progress",
        running: "Running machine",
        "move-pick": "Move — choose host",
        "move-progress": "Move — in progress",
        "move-done": "Move — done",
        "move-failed": "Move — failed (still on old host)",
        stop: "Stopped machine",
        remove: "Remove (keep or delete data)",
        "no-memory": "Not enough memory on host",
        "no-disk": "Not enough disk space on host",
        cli: "CLI preview",
      };
      return VM_MOCK_STATES.map((st) => ({
        group: SECTION_NAME,
        glyph: "◫",
        label: `${SECTION_NAME}: ${labels[st]}`,
        hint: st,
        action: `proto:vm:${st}`,
      }));
    },
    run(action: string): void {
      const next = parseVmState(action);
      if (next === "no-memory" || next === "no-disk") {
        pickedHost = next === "no-memory" ? "edge-arm" : "nix-cache";
        pickedSize = "large";
      }
      setState(next);
    },
    dispose(): void {
      for (const entry of mounts.values()) entry.cleanup();
      mounts.clear();
      sheet.remove();
    },
  };
}
