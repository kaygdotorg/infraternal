// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The host page's Roles card, with the "Store vaults on this host" switch (#830 S3, a D452 mockup in the preview build only).
 *
 * The card sits under the host's facts on its page (the Mesh node page) and draws each role as the shared switch row
 * (`createSettingRow`): the title and what the role does on the left, the switch on the title's first line, and the
 * description making the row taller. The states it shows:
 * - off, and on: "Only your devices can open them, never this host." (COPY.md §2a: the outcome, never how it is done);
 * - on with vaults kept here: the count in words ("Keeps 3 of your vaults.");
 * - turning off while vaults are kept here: the shared confirmation, pointing at the switch and opening clear of its row, says
 *   exactly what happens, with the host as its entity chip. The host stops serving at once and the files stay on it until
 *   storage is turned on again (jsec-node-host 5c8d33b3fa, `set_role`); nothing is moved or deleted, so the confirmation
 *   promises neither. With no vault here it turns off at once;
 * - off with vaults still here: the description says they are closed until it is turned on;
 * - the host offline: the switch cannot change, and the description says why (TASTE "No control looks dead without a reason").
 *
 * Relay (Linux hosts) and Screen sharing (Macs) stand beside it only so the card reads as the host's roles. They are not part
 * of S3, their words are placeholders, and their switches change memory only.
 *
 * A production build never loads this module: mesh.on-demand.ts imports it inside `if (__CLUSTERS_PREVIEW__) {}`, and only when
 * the address has `?storage=` (vault-storage-preview.ts).
 */
import { createInsetGroup } from "../../../../../packages/ui/src/inset-group";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { mountConfirmTip, type ConfirmTipController } from "../../../../../packages/ui/src/tooltip";
import { createSay } from "../../canvas/mesh/entities";
import type { MeshSource } from "../../canvas/mesh/source";
import type { MeshNodeRow } from "./mesh-host-row";
import type { VaultStoragePreview } from "./vault-storage-preview";

/**
 * What the storage switch's description says. It says what the switch does for this host, with the count when vaults are kept
 * here, and why the switch cannot change while the host is offline. The page is the host's own, so it says "This host" rather
 * than its name (a name such as build-01 could otherwise break at its hyphen on a narrow phone). Exported for its test.
 */
export function storageHelp(on: boolean, vaults: number, offline: boolean): string {
  const what = vaults === 0 ? "Only your devices can open them, never this host."
    : on ? `Keeps ${vaults === 1 ? "1 of your vaults" : `${vaults} of your vaults`}. Only your devices can open them.`
      : `${vaults === 1 ? "1 of your vaults is" : `${vaults} of your vaults are`} still here, closed until you turn this on.`;
  return offline ? `${what} This host is offline, so the switch can't change now.` : what;
}

/**
 * The words of the confirmation before storage is turned off on a host that keeps vaults, as templates whose `{host}` becomes
 * the host's entity chip (D160), so the name stays whole when the line wraps. Exported for its test.
 */
export function turnOffWords(vaults: number): { title: string; effect: string } {
  return {
    title: "Stop storing vaults on {host}?",
    effect: vaults === 1
      ? "Your vault stays on {host}, but no device can open or change it until you turn this back on."
      : `Your ${vaults} vaults stay on {host}, but no device can open or change them until you turn this back on.`,
  };
}

/** The mounted card: its root goes on the page, `dispose` stops its listeners. */
export interface HostRolesCard { readonly root: HTMLElement; dispose(): void }

/** Builds the Roles card for the node `ref` of `mesh`, kept in step with the mesh and the storage stand-in. */
export function mountHostRoles(mesh: MeshSource, ref: string, storage: VaultStoragePreview): HostRolesCard {
  const group = createInsetGroup("Roles");
  group.root.classList.add("sh-host-roles");
  let rows: { neighbour: SettingRow; store: SettingRow } | undefined;
  let drawnFor = "";
  let asking: ConfirmTipController | undefined;
  const neighbours = new Map<string, boolean>();
  const say = createSay(mesh);

  const nodeOf = (): MeshNodeRow | undefined => mesh.status() === "ready" && mesh.canView()
    ? [...mesh.data().nodes.values()].find((node) => String(node.id) === ref) : undefined;

  /** Draws the rows for this host once (its system decides the neighbour row), then keeps their state in step. */
  const update = (): void => {
    const node = nodeOf();
    group.root.hidden = !node;
    if (!node) return;
    const mac = node.os === "apple";
    const offline = node.state === "offline";
    const state = storage.of(node.name);
    if (drawnFor !== `${node.id}/${mac}`) {
      rows?.neighbour.dispose();
      rows?.store.dispose();
      drawnFor = `${node.id}/${mac}`;
      const neighbourId = mac ? "screen" : "relay";
      const neighbour = createSettingRow({
        id: `host-role-${neighbourId}`, layout: "inline", help: "inside",
        title: mac ? "Screen sharing" : "Relay",
        explain: mac ? "People you allow can see and use this host's screen." : "Carries traffic for hosts that can't reach each other directly.",
        spec: { kind: "switch", default: false }, value: neighbours.get(neighbourId) ?? mac,
        onSave: (on) => { neighbours.set(neighbourId, on === true); },
      });
      const store = createSettingRow({
        id: "host-role-vaults", layout: "inline", help: "inside",
        title: "Store vaults on this host", explain: "",
        spec: { kind: "switch", default: false }, value: state.on,
        onSave: (on) => { decide(on === true); },
      });
      for (const row of [neighbour, store]) row.root.classList.add("ui-list-tint");
      group.card.replaceChildren(neighbour.root, store.root);
      rows = { neighbour, store };
    }
    rows!.store.set(state.on);
    rows!.store.setDisabled(offline);
    rows!.neighbour.setDisabled(offline);
    rows!.store.root.querySelector(".ui-setting-explain")!.textContent = storageHelp(state.on, state.vaults, offline);
  };

  /**
   * The switch moved. On is kept at once. Off on a host that keeps vaults asks first, anchored on the switch; Keep on, Escape or a
   * press elsewhere put the switch back on. Off on a host with no vault is kept at once.
   */
  const decide = (on: boolean): void => {
    const node = nodeOf();
    if (!node || !rows) return;
    const { vaults } = storage.of(node.name);
    if (on || vaults === 0) { storage.set(node.name, on); return; }
    const keep = (): void => { asking = undefined; rows?.store.set(true); };
    const words = turnOffWords(vaults);
    const title = say(words.title, { host: node.name });
    const effect = say(words.effect, { host: node.name });
    asking = mountConfirmTip(rows.store.root.querySelector<HTMLElement>(".ui-setting-switch"), {
      title: title.plain, titleNode: title.node, effect: effect.plain, effectNode: effect.node, named: true,
      // The question opens clear of the row, so its title and description stay readable beside it on every width.
      avoid: rows.store.root, confirmLabel: "Turn off", cancelLabel: "Keep on",
      onConfirm: () => { asking = undefined; storage.set(node.name, false); },
      onCancel: keep, onReplace: keep,
    });
  };

  const offMesh = mesh.onChange(update);
  const offStorage = storage.onChange(update);
  update();
  // Opened from New vault's "turn it on" rows: point at the switch with the same quiet highlight ⌘K uses.
  const node = nodeOf();
  if (node && rows && storage.takePoint(node.name)) {
    requestAnimationFrame(() => { rows?.store.root.scrollIntoView({ block: "nearest" }); rows?.store.found(); });
  }
  return {
    root: group.root,
    dispose() { offMesh(); offStorage(); asking?.close(false); rows?.neighbour.dispose(); rows?.store.dispose(); group.root.remove(); },
  };
}
