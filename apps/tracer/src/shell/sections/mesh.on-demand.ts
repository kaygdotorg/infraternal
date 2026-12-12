// SPDX-License-Identifier: AGPL-3.0-only
/** Live Mesh inventory and the Access and People entry points in the signed-in shell. */
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { ensureHostMarks, hostIconMarkup, hostPlatformName } from "../../../../../packages/ui/src/host-icons";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { el } from "../../canvas/dom";
import type { MeshSource } from "../../canvas/mesh/source";
import { ICON_OF } from "../../canvas/settings-rows/model";
import { ICON } from "../../canvas/views/icons";
import type { CoreScreen } from "../../core-screen";
import type { NavigationTarget } from "../index";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { registerAccess } from "./access";
import type { AccessActions } from "./access-api";
import { suffixRoute } from "../route";
import { mountShellPeople } from "./shell-people";
import { sectionHeading } from "./section-heading";
import { hostListItem, pathWord } from "./mesh-host-row";

/** True in the preview build only (build.ts `define`); a production build drops every branch it guards. */
declare const __CLUSTERS_PREVIEW__: boolean;

/** The signed-in services shared with the existing Mesh and People surfaces. */
export interface MeshSectionServices {
  readonly mesh: MeshSource;
  readonly actions: AccessActions;
  readonly core: CoreScreen;
  /** Administrator permission from the session identity. */
  readonly peopleAdmin: boolean;
}

/** Registers the live section and its exact deep-link patterns. */
export function registerMesh(registry: WindowRegistry, services: MeshSectionServices): void {
  const { mesh, actions, core, peopleAdmin } = services;
  registry.register({
    section: "mesh", kind: "nodes", title: "Mesh", icon: ICON.node, route: suffixRoute([]),
    navigation: () => mesh.canView() ? "" : undefined,
    mount: (context) => mountNodes(context, mesh),
  });
  registry.register({
    section: "mesh", kind: "node", list: "nodes", title: "Mesh node", icon: ICON.host, route: suffixRoute(["nodes"], "required"),
    mount: (context) => mountNode(context, mesh),
  });
  registry.register({
    section: "settings", kind: "people", title: "People", icon: ICON_OF.people, order: 30, route: suffixRoute(["people"]),
    navigation: () => peopleAdmin ? "" : undefined,
    mount: (context) => mountShellPeople(context, core),
  });
  registry.register({
    section: "settings", kind: "people-invite", title: "Invite someone", icon: ICONS.plus,
    route: suffixRoute(["people", "invite"]), persist: false,
    mount: (context) => mountShellPeople(context, core, true),
  });
  registerAccess(registry, mesh, actions, peopleAdmin);
}

/** The nodes as rows of the sidebar, under Mesh. */
export function meshNavigation(mesh: MeshSource): NavigationTarget[] {
  if (mesh.status() !== "ready" || !mesh.canView()) return [];
  return [...mesh.data().nodes.values()].map((node) => ({ target: { section: "mesh", kind: "node", ref: String(node.id) }, label: node.name, icon: ICON.host }));
}

/** Render one live node list. Pushes update it and the list keeps its own selection and focus. */
function mountNodes(context: ViewContext, mesh: MeshSource): MountedView {
  const { body, signal } = context;
  sectionHeading(context, "Mesh");
  const status = el("p");
  status.setAttribute("role", "status");
  const retry = el("button", "ui-btn ui-btn-quiet", "Try again");
  retry.type = "button";
  retry.addEventListener("click", () => { status.textContent = "Loading the mesh…"; retry.hidden = true; mesh.retry(); }, { signal });
  /** Shows the chosen node beside the list. A finger's tap opens it, and a mouse's press or an arrow only moves what is beside. */
  const open = (ref: string): void => context.open({ section: "mesh", kind: "node", ref }, "follow");
  const list = createGroupedList({
    label: "Mesh nodes", stage: context.stage,
    // On a phone the choice takes the whole page, so there only a tap makes it.
    onSelect: (id, source) => { if (source === "pointer" || !matchMedia("(max-width: 639px)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => [{ id: "details", label: "Show details", icon: ICONS.next, run: () => open(id) }],
  });
  context.setActions([{ id: "access", label: "Access rules", icon: ICONS.shield, run: () => context.open({ section: "mesh", kind: "rules", ref: "" }, "beside") }]);
  body.append(status, retry, list.root);
  /** Read only the permission-filtered source. When access is withdrawn, clear cached rows at once. */
  const update = (): void => {
    const state = mesh.status();
    retry.hidden = state !== "error";
    const nodes = state !== "ready" || !mesh.canView() ? [] : [...mesh.data().nodes.values()];
    void ensureHostMarks(nodes.map((node) => node.os));
    const items: ListItem[] = nodes.map(hostListItem);
    status.textContent = state === "loading" ? "Loading the mesh…"
      : state === "unavailable" ? "Mesh is unavailable for this account."
        : state === "error" ? "Couldn’t load the mesh. Try again."
          : !items.length ? "No nodes on this mesh yet." : "";
    status.hidden = status.textContent === "";
    list.set(items.length ? [{ id: "nodes", items }] : [], list.selected || items[0]?.id || "");
  };
  const off = mesh.onChange(update);
  update();
  return { focus: list.focus, dispose: () => { off(); list.dispose(); } };
}

/** Keep a node link stable across renames and omit fields the server did not report. */
function mountNode(context: ViewContext, mesh: MeshSource): MountedView {
  const { body, target } = context;
  const heading = sectionHeading(context, "Mesh node");
  const status = el("p");
  status.setAttribute("role", "status");
  const facts = createKeyValueList("Node details");
  body.append(status, facts.root);
  /** Clear details immediately if the node leaves the visible inventory. */
  const update = (): void => {
    const node = mesh.status() === "ready" && mesh.canView()
      ? [...mesh.data().nodes.values()].find((item) => String(item.id) === target.ref) : undefined;
    context.setTitle(node?.name ?? "Mesh node", "Mesh");
    heading(node?.name ?? "Mesh node");
    status.textContent = mesh.status() === "loading" ? "Loading this node…"
      : node ? "" : "This node is unavailable.";
    status.hidden = status.textContent === "";
    const rows: KeyValueRow[] = [];
    if (node) {
      const group = "Connection";
      rows.push({ group, key: "Path", value: pathWord(node), mark: node.state === "offline" ? "off" : "ok" });
      if (node.address) rows.push({ group, key: "Mesh address", value: node.address });
      if (node.os && node.os !== "unknown") rows.push({ group: "Device", key: "Operating system", value: hostPlatformName(node.os) });
      if (node.tags.length) rows.push({ group: "Device", key: "Tags", value: node.tags.join(", ") });
      context.setIcon(hostIconMarkup(node.os ?? "unknown", "ui-host-mark"));
    }
    context.setActions(node ? [{ id: "access", label: "Access rules", icon: ICONS.shield, run: () => context.open({ section: "mesh", kind: "rules-for-node", ref: target.ref }, "beside") }] : []);
    facts.set(rows);
    facts.root.hidden = !node;
  };
  const off = mesh.onChange(update);
  update();
  // The S3 mockup of a host's Roles card (#830, D452), under the facts. Preview build only, and only with `?storage=`: the
  // import sits inside the flag's block so a production build drops it and its chunks.
  let roles: { dispose(): void } | undefined;
  if (__CLUSTERS_PREVIEW__) {
    if (new URLSearchParams(location.search).has("storage")) {
      void Promise.all([import("./vault-storage-preview"), import("./host-roles-mockup.on-demand")]).then(([{ vaultStoragePreview }, { mountHostRoles }]) => {
        const storage = vaultStoragePreview();
        if (!storage || context.signal.aborted) return;
        storage.attachMesh(mesh);
        const card = mountHostRoles(mesh, target.ref, storage);
        body.append(card.root);
        roles = card;
      });
    }
  }
  return { dispose: () => { off(); facts.dispose(); roles?.dispose(); } };
}
