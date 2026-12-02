// SPDX-License-Identifier: AGPL-3.0-only
/** The live Access list and stable links to rules, notes and removal review. */
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { el } from "../../canvas/dom";
import { endName, grantLabel, type MeshSource } from "../../canvas/mesh/source";
import { paletteSearchDocument, paletteSearchMatches, paletteSearchWords } from "../../palette-search";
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
      section, kind, title, icon: ICONS.lock, route: suffixRoute([prefix]),
      navigation: () => section === "settings" || mesh.canView() ? "" : undefined,
      mount: (context) => mountRules(context, mesh, route, canEdit),
    });
    registry.register({
      section, kind: `${kind}-for-node`, title: "Access rules", icon: ICONS.lock, route: suffixRoute([prefix, "for"], "required"),
      mount: (context) => mountRules(context, mesh, route, canEdit),
    });
    for (const state of ["rule", "notes", "remove"] as const) {
      const path = suffixRoute(state === "rule" ? [prefix] : [prefix, state], "required");
      registry.register({
        section, kind: `${kind}-${state}`, title: state === "rule" ? "Access rule" : state === "notes" ? "Edit notes" : "Remove rule",
        icon: ICONS.lock, route: {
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

/** Render real network grants with the same instant matcher as the palette. */
function mountRules(context: ViewContext, mesh: MeshSource, route: RuleRoutes, canEdit: () => boolean): MountedView {
  const { body, signal, target } = context;
  sectionHeading(context, route.title);
  const filter = el("input", "ui-setting-input");
  filter.type = "search";
  filter.placeholder = "Filter rules";
  filter.setAttribute("aria-label", "Filter access rules");
  const add = el("button", "ui-btn ui-btn-primary", "Add rule");
  add.type = "button";
  add.addEventListener("click", () => context.open(addRuleTarget(route), matchMedia("(pointer: coarse)").matches ? "current" : "beside"), { signal });
  const keys = el("a", "ui-btn ui-btn-quiet", "API keys");
  keys.href = context.link({ section: "settings", kind: "api-keys", ref: "" }) ?? "";
  const status = el("p");
  status.setAttribute("role", "status");
  const open = (ref: string, state?: string): void => {
    if (ref === "starter") context.open({ section: route.section, kind: `${route.kind}-starter`, ref: "" });
    else context.open(ruleTarget(route, ref, state));
  };
  const list = createGroupedList({
    label: "Access rules", stage: context.stage,
    onSelect: (id, source) => { if (source === "pointer" && matchMedia("(pointer: coarse)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => [
      { id: "details", label: "Show details", icon: ICONS.next, run: () => open(id) },
      ...(id !== "starter" && canEdit() ? [{ id: "remove", label: "Remove rule…", icon: ICONS.close, danger: true, run: () => open(id, "remove") }] : []),
    ],
  });
  const tools = el("div", "ui-button-pair");
  tools.append(filter, add);
  if (route.section === "settings") tools.append(keys);
  body.append(tools);
  body.append(status, list.root);
  let sourceVersion: number | undefined;
  let indexed: { item: ListItem; doc: ReturnType<typeof paletteSearchDocument> }[] = [];
  let missingNode = false;
  /** Rebuild the index only when Mesh publishes a different source version. */
  const update = (): void => {
    const state = mesh.status();
    const data = mesh.data();
    const visible = state === "ready" && mesh.canView();
    if (!visible || sourceVersion !== data.version) {
      sourceVersion = visible ? data.version : undefined;
      const node = target.ref ? [...data.nodes.values()].find((item) => String(item.id) === target.ref) : undefined;
      missingNode = Boolean(target.ref && !node);
      const endpointMatches = (endpoint: string): boolean => node !== undefined
        && (endpoint === node.name || node.tags.some((tag) => endpoint === `tag:${tag}`));
      indexed = !visible || missingNode ? [] : mesh.grants()
        .filter((grant) => !node || endpointMatches(grant.from) || endpointMatches(grant.to))
        .map((grant) => {
          const name = grantLabel(grant);
          const sentence = `${endName(grant.from)} can reach ${endName(grant.to)}${grant.both ? " in both directions" : ""}`;
          return { item: { id: grant.id, title: name, detail: sentence, icon: ICONS.lock }, doc: paletteSearchDocument(`${name} ${sentence}`) };
        });
    }
    const words = paletteSearchWords(filter.value);
    const starter: ListItem | undefined = visible && !missingNode && data.starterOpen !== undefined ? {
      id: "starter", title: "Starter rule", detail: data.starterOpen ? "Mesh members can reach one another" : "Explicit rules grant access", icon: ICONS.lock,
    } : undefined;
    const items = indexed.filter(({ doc }) => paletteSearchMatches(doc, words)).map(({ item }) => item);
    if (starter && paletteSearchMatches(paletteSearchDocument(`${starter.title} ${starter.detail}`), words)) items.unshift(starter);
    filter.hidden = !visible || missingNode;
    add.hidden = !visible || !canEdit() || data.starterOpen === undefined;
    status.textContent = state === "loading" ? "Loading access rules…"
      : state === "error" ? "Couldn’t load access rules. Open Mesh to try again."
        : !visible || missingNode ? "Access rules are unavailable here."
          : !items.length ? (words.length ? "No rules match this search." : "No access rules yet.") : "";
    status.hidden = status.textContent === "";
    list.set(items.length ? [{ id: "rules", items }] : [], items.some(({ id }) => id === list.selected) ? list.selected : items[0]?.id ?? "");
  };
  filter.addEventListener("input", update, { signal });
  const off = mesh.onChange(update);
  update();
  return { focus: list.focus, dispose: () => { off(); list.dispose(); } };
}
