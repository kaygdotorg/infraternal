// SPDX-License-Identifier: AGPL-3.0-only
/**
 * New vault with a "Store on" choice (#830 S3, a D452 mockup in the preview build only).
 *
 * New vault on the Secrets page opens a short form in place, at the top of the page:
 * - **New vault**: the name, in the same field as an item's Name in Edit (D495 Q3);
 * - **Store on**: the hosts that store vaults, drawn as the Mesh list draws them (mark, name, mesh address, path word; see
 *   mesh-host-row.ts), in the shared grouped list. Only hosts whose storage is on are offered. The chosen host is the list's
 *   one selected row: its tint and accent mark are the only selection mark (TASTE "One selection mark");
 * - Cancel and Create under them. Create stays disabled until there is a name and a chosen host.
 *
 * The choice follows store-on-choice.ts: one host comes chosen, two or more choose nothing until the owner picks, and the app
 * never picks between them. With no host storing vaults, the form says so where the hosts would be and lists the hosts that
 * could (a second group of the same list), each opening its host page with the storage switch pointed at; it offers no name and no Create, since nothing could
 * be made. It updates live: turning a host on beside it brings the choice in.
 *
 * Keys: Return in the name creates when Create is ready; Escape anywhere in the form cancels. The pieces are put straight into
 * the page body, after the place they are given, so the page's own group rhythm spaces them (TASTE "One vertical rhythm").
 *
 * A production build never loads this module: secrets.on-demand.ts imports it inside `if (__CLUSTERS_PREVIEW__) {}`, and only
 * when the address has `?storage=`.
 */
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { ensureHostMarks } from "../../../../../packages/ui/src/host-icons";
import { createInsetGroup } from "../../../../../packages/ui/src/inset-group";
import { el } from "../../canvas/dom";
import { hostListItem, type MeshNodeRow } from "./mesh-host-row";
import { canCreateVault, storeOnChoice } from "./store-on-choice";
import type { VaultStoragePreview } from "./vault-storage-preview";

/** What the form needs from the Secrets page. */
export interface NewVaultFormOptions {
  /** The form's pieces go into the page body right after this element, in order. */
  after: HTMLElement;
  stage: HTMLElement;
  storage: VaultStoragePreview;
  /** Makes the vault (the page's source) and resolves with its id. */
  create(name: string): Promise<string>;
  /** The vault was made: open it. */
  created(id: string): void;
  /** Making it failed; nothing changed. */
  refused(): void;
  /** Opens a host's page beside, by its mesh node id. */
  openHost(ref: string): void;
  /** The form is gone (Cancel, Escape, Create, or the page closing). Called once. */
  closed(): void;
}

/** A form in progress: `finish(false)` takes it away without making anything. */
export interface NewVaultForm { finish(commit: boolean): void }

/**
 * The few rules this mockup adds, injected while a form is open so none of it ships in the product's stylesheet. The last one
 * keeps "Turn it on for a host" one group gap under "Store on": inside one grouped list the flex gap already spaces the groups,
 * and the heading's own top margin would double it (TASTE "a group heading adds no space of its own").
 */
const STYLE = `
.sh-root .sh-content > .sh-new-vault-actions { display: flex; justify-content: flex-end; gap: var(--sh-space-8); margin: var(--sh-space-12) 0 var(--sh-group-gap); }
.sh-root[data-phone] .sh-content > .sh-new-vault-actions .ui-btn { min-height: 2.75rem; min-width: 5.5rem; }
.sh-root .sh-content > .sh-new-vault-name .ui-item-name { padding-inline: var(--sh-row-pad, 0.75rem); }
.sh-root .sh-content > .sh-new-vault-hosts > .ui-grouped-section + .ui-grouped-section > .ui-kv-group:first-child { margin-top: 0; }
`;

/** The id prefix of a "turn it on" row, ahead of the host's node id. */
const TURN_ON = "turn-on:";

/** Opens the form; it stays until it is finished. */
export function startNewVaultForm(options: NewVaultFormOptions): NewVaultForm {
  const { storage } = options;
  const style = el("style");
  style.textContent = STYLE;
  document.head.append(style);

  const nameGroup = createInsetGroup("New vault");
  nameGroup.root.classList.add("sh-new-vault-name");
  const nameRow = el("div", "ui-item-name");
  const name = el("input", "ui-field-input");
  name.type = "text";
  name.placeholder = "Vault name";
  name.setAttribute("aria-label", "Vault name");
  name.autocomplete = "off";
  name.spellcheck = false;
  nameRow.append(name);
  nameGroup.card.append(nameRow);

  /** The host the owner picked by hand, if any. A host chosen for being alone is never kept here (store-on-choice.ts). */
  let picked = "";
  /**
   * One grouped list for both groups, so the shared group gap spaces them: "Store on" (a row is a choice), and, only while no
   * host stores vaults, "Turn it on for a host" (a row opens that host's page at its switch). An arrow key only moves through
   * those rows; a press or Return opens one.
   */
  const picker = createGroupedList({
    label: "Store on", stage: options.stage, wheelSwipe: false,
    onSelect: (id, from) => {
      if (id.startsWith(TURN_ON)) { if (from === "pointer") openAt(id.slice(TURN_ON.length)); else render(id); return; }
      picked = id;
      render();
    },
    onOpen: (id) => { if (id.startsWith(TURN_ON)) openAt(id.slice(TURN_ON.length)); },
  });

  picker.root.classList.add("sh-new-vault-hosts");
  const actions = el("div", "sh-new-vault-actions");
  const cancel = el("button", "ui-btn ui-btn-secondary", "Cancel");
  const create = el("button", "ui-btn ui-btn-primary", "Create");
  for (const button of [cancel, create]) button.type = "button";
  actions.append(cancel, create);

  const pieces = [nameGroup.root, picker.root, actions];
  options.after.after(...pieces);

  /** The mesh's hosts, or none while it is not ready. */
  const nodes = (): MeshNodeRow[] => {
    const mesh = storage.mesh;
    return mesh && mesh.status() === "ready" && mesh.canView() ? [...mesh.data().nodes.values()] : [];
  };
  const offered = (): MeshNodeRow[] => nodes().filter((node) => storage.of(node.name).on);
  let chosen = "";

  function openAt(id: string): void {
    const node = nodes().find((candidate) => String(candidate.id) === id);
    if (!node) return;
    storage.pointAt(node.name);
    options.openHost(id);
  }

  /** Draws the form from the storage stand-in and the mesh. `focused` keeps a "turn it on" row selected while arrows move over it. */
  function render(focused = ""): void {
    const hosts = offered();
    void ensureHostMarks(nodes().map((node) => node.os));
    chosen = storeOnChoice(hosts.map((node) => ({ id: String(node.id) })), picked);
    const none = hosts.length === 0;
    const loading = !storage.mesh || storage.mesh.status() === "loading";
    // Taken out rather than hidden: a hidden block still counts for the page's sibling spacing.
    if (none) nameGroup.root.remove(); else if (!nameGroup.root.isConnected) picker.root.before(nameGroup.root);
    const others: ListItem[] = none && !loading ? nodes().map((node) => ({ ...hostListItem(node), id: TURN_ON + String(node.id) })) : [];
    picker.set([
      { id: "store-on", heading: "Store on", items: hosts.map(hostListItem), empty: loading ? "Loading your hosts…" : "No host stores vaults yet." },
      ...(others.length ? [{ id: "turn-on", heading: "Turn it on for a host", items: others }] : []),
    ], focused || chosen);
    create.hidden = none;
    create.disabled = !canCreateVault(name.value, chosen, hosts.map((node) => ({ id: String(node.id) })));
  }

  let done = false;
  const finish = (commit: boolean): void => {
    if (done) return;
    if (commit) {
      const hosts = offered();
      if (!canCreateVault(name.value, chosen, hosts.map((node) => ({ id: String(node.id) })))) return;
      const host = hosts.find((node) => String(node.id) === chosen)!;
      const vault = name.value.trim();
      create.disabled = true;
      void options.create(vault).then((id) => { storage.addVault(host.name); close(); options.created(id); }, () => { create.disabled = false; options.refused(); });
      return;
    }
    close();
  };
  const close = (): void => {
    if (done) return;
    done = true;
    off();
    picker.dispose();
    for (const piece of pieces) piece.remove();
    style.remove();
    options.closed();
  };

  name.addEventListener("input", () => render());
  name.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing) { event.preventDefault(); finish(true); }
  });
  for (const piece of pieces) {
    piece.addEventListener("keydown", (event) => { if (event.key === "Escape" && !event.defaultPrevented) { event.preventDefault(); finish(false); } });
  }
  cancel.addEventListener("click", () => finish(false));
  create.addEventListener("click", () => finish(true));
  const off = storage.onChange(() => render());
  render();
  if (!nameGroup.root.hidden) name.focus({ preventScroll: true });
  return { finish };
}
