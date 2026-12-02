// SPDX-License-Identifier: AGPL-3.0-only
/** The guided, additive network-rule flow using live mesh choices and server review. */
import { entityChip, type EntityRef } from "../../../../../packages/ui/src/entity-chip";
import { createGroupedList, type GroupedList } from "../../../../../packages/ui/src/grouped-list";
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { PaneStepper } from "../../../../../packages/ui/src/pane-stepper";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { el } from "../../canvas/dom";
import { derivedGrantName, type MeshSource } from "../../canvas/mesh/source";
import { createSearchIndex } from "../../search";
import { createListSearch } from "../list-search";
import type { ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { addRule, previewRule, ruleRefusal, type AccessActions, type RuleCursor, type RuleDraft, type RuleEndpoint } from "./access-api";
import { sectionHeading } from "./section-heading";

/** Steps are kept in the URL. A direct link without the earlier answers can restart the draft. */
const STEPS = ["who", "action", "where", "conditions", "review"] as const;
/** The name of each step, on the window's pill and in the step bar. */
const STEP_TITLE: Readonly<Record<typeof STEPS[number], string>> = { who: "Who", action: "Action", where: "Where", conditions: "Conditions", review: "Review" };
/** One addressable point in the guided flow. */
type Step = typeof STEPS[number];
/** Each endpoint carries the live label and its exact server identity. */
interface Choice { id: string; chip: EntityRef; endpoint: RuleEndpoint }
/** Answers for the current window. Drafts never go into the URL or workspace store. */
interface Draft {
  from?: string; to?: string; name: string; both: boolean; port: string; protocol: "Tcp" | "Udp";
  /** The step that was just left, as a picture, and the step it was. The next mount slides it away and forgets it. */
  leaving?: { pane: HTMLElement; step: Step };
}
/** The Access entry the flow replaces with the saved rule. */
interface Location { section: "mesh" | "settings"; kind: string; prefix: string }

/** Start routes for either occurrence of the Access list. */
export function registerAddRule(registry: WindowRegistry, mesh: MeshSource, actions: AccessActions, location: Location, canEdit: () => boolean): void {
  const drafts = new Map<string, Draft>();
  const kind = `${location.kind}-add-rule`;
  const path = suffixRoute([location.prefix, "add"], "required");
  /** Every draft step replaces the same window. */
  const target = (step: Step): WindowTarget => ({ section: location.section, kind, ref: step });
  registry.register({
    section: location.section, kind, title: "Add rule", icon: ICONS.shield, persist: false,
    route: { format: path.format, parse: (parts) => STEPS.find((step) => step === path.parse(parts)) },
    mount(context) {
      const step = STEPS.find((part) => part === context.target.ref) ?? "who";
      const draft = drafts.get(context.id) ?? { name: "", both: false, port: "", protocol: "Tcp" };
      drafts.set(context.id, draft);
      // Keep a bounded set for browser Back and Forward. The account's registry owns its lifetime.
      if (drafts.size > 16) for (const id of drafts.keys()) { drafts.delete(id); break; }
      const forget = (): void => { drafts.delete(context.id); };
      const listTarget: WindowTarget = { section: location.section, kind: location.kind, ref: "" };
      return mountAdd(context, mesh, actions, draft, step, target, listTarget, forget, canEdit);
    },
  });
}

/** Read permission-filtered nodes and tags as stable choices for a new grant. */
function choices(mesh: MeshSource): Choice[] {
  return [
    ...[...mesh.data().nodes.values()].map((node): Choice => ({
      id: `node:${node.id}`, endpoint: { Node: node.id },
      chip: { kind: "host", name: node.name, via: node.tags, ...(node.os ? { platform: node.os } : {}) },
    })),
    ...Object.keys(mesh.data().tags).map((tag): Choice => ({ id: `tag:${tag}`, endpoint: { Tag: tag }, chip: { kind: "tag", name: tag } })),
    ...(mesh.data().networks ?? []).filter((route) => route.state === "approved").map((route): Choice => ({
      id: route.id, endpoint: { Network: route.routeId }, chip: { kind: "route", name: route.cidr },
    })),
  ];
}

/** Buttons share the product's action styles and only do work on input. */
function button(label: string, run: () => void, primary = false): HTMLButtonElement {
  const control = el("button", primary ? "ui-btn ui-btn-primary" : "ui-btn ui-btn-secondary", label);
  control.type = "button";
  control.addEventListener("click", run);
  return control;
}

/**
 * A lifeless copy of a step for the slide: no names for assistive technology or scripts, and no listeners. Each step is an
 * address that mounts its window anew, so the real pane is gone when the next one arrives.
 */
function pictureOf(pane: HTMLElement): HTMLElement {
  const copy = pane.cloneNode(true) as HTMLElement;
  const fields = pane.querySelectorAll("input");
  copy.querySelectorAll("input").forEach((field, index) => { field.value = fields[index]!.value; });
  for (const named of copy.querySelectorAll("[id], [name]")) { named.removeAttribute("id"); named.removeAttribute("name"); }
  copy.setAttribute("aria-hidden", "true");
  copy.inert = true;
  return copy;
}

/** Draw one step and keep the selected rule exactly as it will be sent to the server. */
function mountAdd(context: ViewContext, mesh: MeshSource, actions: AccessActions, draft: Draft, step: Step,
  stepTarget: (step: Step) => WindowTarget, listTarget: WindowTarget, forget: () => void, canEdit: () => boolean) {
  const { body, signal } = context;
  const heading = sectionHeading(context, "Add rule");
  const status = el("p");
  status.setAttribute("role", "status");
  const content = el("div", "sh-step-pane");
  const steps = el("ol", "sh-step-bar");
  steps.setAttribute("aria-label", "Add rule steps");
  const at = STEPS.indexOf(step);
  for (const [index, name] of STEPS.entries()) {
    const item = el("li", "sh-step-item");
    item.dataset.state = index < at ? "done" : index === at ? "current" : "todo";
    const pill = el("button", "sh-step-pill", STEP_TITLE[name]);
    pill.type = "button";
    pill.disabled = index > at;
    if (index === at) pill.setAttribute("aria-current", "step");
    else pill.addEventListener("click", () => go(name), { signal });
    item.append(pill);
    steps.append(item);
  }
  // The panes of two steps overlap here while one slides in for the other, as in the mockup (#691).
  const viewport = el("div", "sh-step-viewport");
  const stepper = new PaneStepper(viewport);
  body.append(steps, viewport, status);
  let picker: GroupedList | undefined;
  let pickerSearch: ReturnType<typeof createListSearch> | undefined;
  let review: ImpactReview | undefined;
  let settings: SettingRow[] = [];
  let rendered = false;
  const go = (next: Step): void => {
    draft.leaving = { pane: pictureOf(content), step };
    context.replaceTarget(stepTarget(next));
  };
  const cancel = (): void => { forget(); context.replaceTarget(listTarget); };

  /** Clear the old pane and release its input listeners. */
  const clear = (): void => {
    pickerSearch?.dispose();
    picker?.dispose();
    review?.dispose();
    for (const row of settings) row.dispose();
    settings = [];
    pickerSearch = undefined;
    picker = undefined;
    review = undefined;
    content.replaceChildren();
  };

  /** Move forward or back using the standard action pair. */
  const move = (previous: Step | undefined, next: Step, label = "Continue"): HTMLButtonElement => {
    const controls = el("div", "ui-action-pair");
    const forward = button(label, () => go(next), true);
    controls.append(button(previous ? "Back" : "Cancel", previous ? () => go(previous) : cancel), forward);
    content.append(controls);
    return forward;
  };

  /** A shared list lets the user pick by mouse, touch or keyboard. */
  const choose = (items: Choice[], part: "from" | "to", next: Step): void => {
    const filter = el("input", "sh-access-search");
    filter.type = "search";
    filter.placeholder = part === "from" ? "Find a machine or tag" : "Find a machine, tag or network";
    filter.setAttribute("aria-label", filter.placeholder);
    content.append(filter);
    const select = (id: string): void => {
      if (draft[part] === id) return;
      draft[part] = id;
      forward.disabled = false;
      show();
    };
    const list = createGroupedList({
      label: "Mesh endpoints", stage: context.stage,
      onSelect: select, onOpen: (id) => { select(id); go(next); },
    });
    picker = list;
    content.append(list.root);
    const forward = move(part === "from" ? undefined : "action", next);
    forward.disabled = !items.some((item) => item.id === draft[part]);
    list.select(draft[part] ?? "");
    const search = createListSearch(createSearchIndex, list, (_query, message) => {
      status.textContent = message || (items.length ? "" : "No choices are available here.");
    });
    pickerSearch = search;
    /** Each choice is the chip it has everywhere else; the chosen one says so. */
    const show = (): void => search.set([{ id: "choices", items: items.map((item) => ({
      id: item.id, title: item.chip.name, content: () => entityChip(item.chip),
      ...(draft[part] === item.id ? { trailing: "Selected" } : {}),
    })) }]);
    show();
    if (!items.length) status.textContent = "No choices are available here.";
    filter.addEventListener("input", () => search.setQuery(filter.value), { signal });

  };

  /** Ask for the exact rule name and direction, preserving answers when going back. */
  const conditions = (from: Choice, to: Choice): void => {
    draft.name ||= derivedGrantName(from.chip.name, to.chip.name);
    const field = (label: string, help?: string): HTMLInputElement => {
      const group = el("label", "sh-field-group");
      const control = el("input", "sh-access-search");
      group.append(el("span", "ui-kv-group", label), control);
      if (help) group.append(el("span", "sh-field-help", help));
      content.append(group);
      return control;
    };
    const input = field("Rule name");
    input.value = draft.name;
    input.maxLength = 63;
    input.autocapitalize = "none";
    input.spellcheck = false;
    const port = field("Port (optional)", "Leave blank for all ports.");
    port.inputMode = "numeric";
    port.value = draft.port;
    const card = el("div", "ui-row-card");
    const protocol = createSettingRow({
      id: "rule-protocol", title: "Protocol", explain: "", layout: "inline", value: draft.protocol,
      spec: { kind: "choice", default: "Tcp", options: [{ id: "Tcp", label: "TCP" }, { id: "Udp", label: "UDP" }] },
      onSave: (value) => { draft.protocol = value === "Udp" ? "Udp" : "Tcp"; },
    });
    settings.push(protocol);
    card.append(protocol.root);
    if (!("Network" in to.endpoint)) {
      const both = createSettingRow({
        id: "rule-both", title: "Both directions", explain: "", layout: "inline", value: draft.both,
        spec: { kind: "switch", default: false }, onSave: (value) => { draft.both = value === true; },
      });
      settings.push(both);
      card.append(both.root);
    }
    content.append(card);
    const forward = move("where", "review", "Review rule");
    const validate = (): void => {
      draft.name = input.value;
      draft.port = port.value.trim();
      protocol.root.hidden = !draft.port;
      card.hidden = [...card.children].every((row) => (row as HTMLElement).hidden);
      const validName = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(draft.name);
      const validPort = !draft.port || (/^\d{1,5}$/.test(draft.port) && Number(draft.port) >= 1 && Number(draft.port) <= 65535);
      forward.disabled = !validName || !validPort;
      status.textContent = !validName ? "Use lowercase letters, numbers and hyphens. Start and end with a letter or number."
        : !validPort ? "Enter a port from 1 to 65535, or leave the field empty for all ports." : "";
    };
    input.addEventListener("input", validate, { signal });
    port.addEventListener("input", validate, { signal });
    validate();
  };

  /** A review page must succeed before its next action is available. */
  const check = async (rule: RuleDraft, cursor?: RuleCursor): Promise<void> => {
    status.textContent = "Checking this rule…";
    try {
      const page = await previewRule(actions, rule, cursor);
      if (signal.aborted || !canEdit()) return;
      status.textContent = "";
      review?.dispose();
      review?.root.remove();
      const next = page.next;
      const save = async (): Promise<void> => {
        review?.dispose();
        status.textContent = "Adding this rule…";
        try {
          const id = await addRule(actions, rule);
          if (signal.aborted) return;
          forget();
          context.replaceTarget({ section: listTarget.section, kind: `${listTarget.kind}-rule`, ref: id });
        } catch (error) {
          if (signal.aborted) return;
          status.textContent = ruleRefusal(error, "Couldn’t add this rule. Check the details and try again.");
          review?.root.remove();
          content.append(button("Back to conditions", () => go("conditions")));
        }
      };
      review = createImpactReview({
        sections: [
          { title: "What this rule allows", points: page.points.map((text) => ({ text })) },
          ...(page.effects.length ? [{ title: "Affected access", points: page.effects.map((text) => ({ text })) }] : []),
        ],
        actions: [
          { label: "Back", tone: "secondary", run: () => go("conditions") },
          next ? { label: "Review more machines", tone: "primary", run: () => { review?.dispose(); void check(rule, next); } }
            : { label: "Add rule", tone: "primary", run: () => { void save(); } },
        ],
      });
      content.append(review.root);
    } catch (error) {
      if (signal.aborted) return;
      status.textContent = ruleRefusal(error, "Couldn’t review this rule. Go back and try again.");
      review?.root.remove();
      content.append(button("Back to conditions", () => go("conditions")));
    }
  };

  /** Wake only on inventory events while waiting or after losing permission. */
  const update = (): void => {
    if (mesh.status() !== "ready" || !canEdit() || mesh.data().starterOpen === undefined) {
      if (rendered) clear();
      rendered = false;
      status.textContent = mesh.status() === "loading" ? "Loading mesh choices…" : "Your account cannot add a rule here.";
      return;
    }
    if (rendered) return;
    rendered = true;
    status.textContent = "";
    const items = choices(mesh);
    const from = items.find((item) => item.id === draft.from);
    const to = items.find((item) => item.id === draft.to);
    context.setTitle(STEP_TITLE[step], "Add rule");
    if (step === "who") { heading("Who gets access?"); choose(items.filter((item) => !("Network" in item.endpoint)), "from", "action"); return; }
    if (!from) { status.textContent = "Choose who gets access first."; content.append(button("Choose a source", () => go("who"), true)); return; }
    if (step === "action") {
      heading(`What can ${from.chip.name} do?`);
      // The server has one action for a rule that a person adds, so the step shows it chosen.
      const card = el("div", "ui-row-card sh-picker-list");
      const choice = el("div", "sh-picker-row sh-picker-row-two");
      const words = el("span", "sh-picker-col");
      words.append(el("span", "sh-picker-title", "Reach a service"), el("span", "sh-picker-hint", "Start mesh network connections on chosen ports"));
      choice.append(words, el("span", "sh-picker-check", "Selected"));
      card.append(choice);
      content.append(card);
      move("who", "where");
      return;
    }
    if (step === "where") { heading(`Which machine can ${from.chip.name} reach?`); choose(items.filter(({ id }) => id !== from.id), "to", "conditions"); return; }
    if (!to || to.id === from.id) { status.textContent = "Choose a different destination first."; content.append(button("Choose a destination", () => go("where"), true)); return; }
    if (step === "conditions") { heading(`When can ${from.chip.name} reach ${to.chip.name}?`); conditions(from, to); return; }
    heading("Review rule");
    if (!draft.name) { content.append(button("Set the rule name", () => go("conditions"), true)); return; }
    const both = draft.both && !("Network" in to.endpoint);
    const sentence = el("div", "ui-row-card sh-review-sentence");
    const words = el("span", "sh-rule-sentence");
    words.append(entityChip(from.chip), el("span", "sh-rule-verb", "can reach"), entityChip(to.chip));
    const limits = [...(draft.port ? [`on ${draft.protocol.toUpperCase()} ${draft.port}`] : []), ...(both ? ["in both directions"] : [])];
    if (limits.length) words.append(el("span", "sh-rule-qual", limits.join(" ")));
    sentence.append(words);
    content.append(sentence);
    void check({ from: from.endpoint, to: to.endpoint, name: draft.name, both_ways: both,
      ...(draft.port ? { ports: { Ports: [{ protocol: draft.protocol, number: Number(draft.port) }] } } : {}),
    });
  };
  body.addEventListener("scroll", () => {
    if (body.scrollHeight - body.scrollTop - body.clientHeight < 96) pickerSearch?.more();
  }, { signal, passive: true });
  const off = mesh.onChange(update);
  update();
  const { leaving } = draft;
  delete draft.leaving;
  if (leaving && leaving.step !== step) {
    stepper.show(leaving.pane, 0);
    stepper.show(content, STEPS.indexOf(leaving.step) < at ? 1 : -1);
  } else stepper.show(content, 0);
  return { dispose: () => { off(); clear(); } };
}
