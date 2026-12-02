// SPDX-License-Identifier: AGPL-3.0-only
/** The live Access list and stable links to rules, notes and removal review. */
import { entityChip } from "../../../../../packages/ui/src/entity-chip";
import { meshEntity } from "../../canvas/mesh/entities";
import type { Grant } from "../../canvas/model/types";
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { el } from "../../canvas/dom";
import { endName, type MeshSource } from "../../canvas/mesh/source";
import { createSearchIndex } from "../../search";
import { createListSearch } from "../list-search";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import type { AccessActions } from "./access-api";
import { registerAddRule } from "./add-rule";
import { registerApiKeys } from "./api-keys";
import { suffixRoute } from "../route";
import { mountRuleDetails } from "./rule-details";
import { registerStarterRule } from "./starter-rule";
import { sectionHeading } from "./section-heading";

/** The single list is shared between Mesh and Settings. Each retains its own deep links. */
const RULE_ROUTES = [
  { section: "mesh", prefix: "access-rules", kind: "rules", title: "Access rules" },
  { section: "settings", prefix: "access", kind: "access", title: "Access" },
] as const;

/** The entry and stable-ID routes for each of the two Access views. */
type RuleRoutes = typeof RULE_ROUTES[number];

/** Register the shared list and its distinct detail states. */
export function registerAccess(registry: WindowRegistry, mesh: MeshSource, actions: AccessActions, admin: boolean): void {
  const canEdit = (): boolean => mesh.canView() && (admin || mesh.canEdit());
  for (const route of RULE_ROUTES) {
    const { section, kind, prefix, title } = route;
    registry.register({
      section, kind, title, icon: ICONS.shield, order: 20, route: suffixRoute([prefix]),
      navigation: () => section === "settings" || mesh.canView() ? "" : undefined,
      mount: (context) => mountRules(context, mesh, route, canEdit),
    });
    registry.register({
      section, kind: `${kind}-for-node`, title: "Access rules", icon: ICONS.shield, route: suffixRoute([prefix, "for"], "required"),
      mount: (context) => mountRules(context, mesh, route, canEdit),
    });
    for (const state of ["rule", "notes", "remove"] as const) {
      const path = suffixRoute(state === "rule" ? [prefix] : [prefix, state], "required");
      registry.register({
        section, kind: `${kind}-${state}`, title: state === "rule" ? "Access rule" : state === "notes" ? "Edit notes" : "Remove rule",
        icon: ICONS.shield, route: {
          format: path.format,
          parse(parts) { const ref = path.parse(parts); return ref && /^g\d+$/.test(ref) ? ref : undefined; },
        },
        mount: (context) => mountRuleDetails(context, mesh, actions, route, state, canEdit),
      });
    }
    registerAddRule(registry, mesh, actions, route, canEdit);
    registerStarterRule(registry, mesh, actions, route, admin);
  }
  registerApiKeys(registry);
}

/** Stable detail target for a saved network rule. */
function ruleTarget(routes: { section: RuleRoutes["section"]; kind: string }, ref: string, state = "rule"): WindowTarget {
  return { section: routes.section, kind: `${routes.kind}-${state}`, ref };
}

/** Pick a stable ID for a new flow from either Access entry. */
function addRuleTarget(routes: { section: RuleRoutes["section"]; kind: string }): WindowTarget {
  return { section: routes.section, kind: `${routes.kind}-add-rule`, ref: "who" };
}

/** A rule as a sentence: the two ends are the same chips as everywhere else, and the words between them are quiet. */
function sentence(mesh: MeshSource, grant: Grant): HTMLElement {
  const wrap = el("span", "sh-rule-sentence");
  wrap.append(entityChip(meshEntity(mesh, grant.from)), el("span", "sh-rule-verb", "can reach"), entityChip(meshEntity(mesh, grant.to)));
  if (grant.both) wrap.append(el("span", "sh-rule-qual", "in both directions"));
  return wrap;
}

/** Render real network grants with the same instant matcher as the palette. */
function mountRules(context: ViewContext, mesh: MeshSource, route: RuleRoutes, canEdit: () => boolean): MountedView {
  const { body, signal, target } = context;
  // The place first, as in the mockup: "Mesh → Access rules", "Settings → Access". Both lists have the heading Access.
  context.setTitle(route.title, route.section === "mesh" ? "Mesh" : "Settings");
  sectionHeading(context, "Access");
  const filter = el("input", "sh-access-search");
  filter.type = "search";
  filter.placeholder = "Filter rules";
  filter.setAttribute("aria-label", "Filter access rules");
  const add = el("button", "ui-btn ui-btn-primary sh-access-add-btn", "Add rule");
  add.type = "button";
  add.addEventListener("click", () => context.open(addRuleTarget(route), matchMedia("(pointer: coarse)").matches ? "current" : "beside"), { signal });
  const keys = el("a", "ui-btn ui-btn-quiet", "API keys");
  keys.href = context.link({ section: "settings", kind: "api-keys", ref: "" }) ?? "";
  const status = el("p");
  status.setAttribute("role", "status");
  const open = (ref: string, state?: string): void => {
    if (ref === "starter") context.open({ section: route.section, kind: `${route.kind}-starter`, ref: "" });
    else context.open(ruleTarget(route, ref, state), state ? "current" : "follow");
  };
  const list = createGroupedList({
    label: "Access rules", stage: context.stage,
    onSelect: (id, source) => { if (source === "pointer" || !matchMedia("(max-width: 639px)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    onType: (key) => {
      if (!search.type(key)) return false;
      filter.value = search.query;
      return true;
    },
    actions: (id) => [
      { id: "details", label: "Show details", icon: ICONS.next, run: () => open(id) },
      ...(id !== "starter" && canEdit() ? [{ id: "remove", label: "Remove rule…", icon: ICONS.close, danger: true, run: () => open(id, "remove") }] : []),
    ],
  });
  const tools = el("div", "sh-access-toolbar");
  tools.append(filter, add);
  if (route.section === "settings") tools.append(keys);
  body.append(tools);
  body.append(status, list.root);
  let sourceVersion: number | undefined;
  let baseMessage = "";
  /** The search and network state use the same announcement without replacing the input. */
  const showStatus = (message: string): void => {
    status.textContent = message;
    status.hidden = !message;
  };
  const search = createListSearch(createSearchIndex, list, (query, message) => {
    showStatus(query ? (message === "No matching items." ? "No rules match this search." : message) : baseMessage);
  });
  /** Reuse the live rule corpus until the Mesh source publishes a new version. */
  const update = (): void => {
    const state = mesh.status();
    const data = mesh.data();
    const visible = state === "ready" && mesh.canView();
    const node = target.ref ? [...data.nodes.values()].find((item) => String(item.id) === target.ref) : undefined;
    const missingNode = Boolean(target.ref && !node);
    filter.hidden = !visible || missingNode;
    add.hidden = !visible || !canEdit() || data.starterOpen === undefined;
    if (filter.hidden) {
      sourceVersion = undefined;
      filter.value = "";
      search.setQuery("");
      search.set([]);
      baseMessage = state === "loading" ? "Loading access rules…"
        : state === "error" ? "Couldn’t load access rules. Open Mesh to try again." : "Access rules are unavailable here.";
      showStatus(baseMessage);
      return;
    }
    if (sourceVersion === data.version) return;
    sourceVersion = data.version;
    const endpointMatches = (endpoint: string): boolean => node !== undefined
      && (endpoint === node.name || node.tags.some((tag) => endpoint === `tag:${tag}`));
    const items: ListItem[] = mesh.grants()
      .filter((grant) => !node || endpointMatches(grant.from) || endpointMatches(grant.to))
      .map((grant) => ({
        id: grant.id, title: `${endName(grant.from)} can reach ${endName(grant.to)}${grant.both ? " in both directions" : ""}`,
        content: () => sentence(mesh, grant), icon: ICONS.next,
      }));
    if (data.starterOpen !== undefined) items.unshift({
      id: "starter", title: "Starter rule", detail: data.starterOpen ? "Mesh members can reach one another" : "Explicit rules grant access", icon: ICONS.next,
    });
    baseMessage = items.length ? "" : "No access rules yet.";
    if (!filter.value) showStatus(baseMessage);
    search.set(items.length ? [{ id: "rules", heading: "Rules", items }] : []);
  };
  filter.addEventListener("input", () => search.setQuery(filter.value), { signal });
  body.addEventListener("scroll", () => {
    if (body.scrollHeight - body.scrollTop - body.clientHeight < 96) search.more();
  }, { signal, passive: true });
  const off = mesh.onChange(update);
  update();
  return { focus: list.focus, dispose: () => { off(); search.dispose(); list.dispose(); } };
}
