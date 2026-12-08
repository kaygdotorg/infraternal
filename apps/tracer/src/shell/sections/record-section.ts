// SPDX-License-Identifier: AGPL-3.0-only
/**
 * One section of grouped records with a page for each: the list is the shared grouped list (a group per machine), the page is
 * the shared key/value list. Publish and Containers are both this shape, so they share this file and differ only in the
 * {@link RecordSectionSpec} they hand it (one definition per concept, owner rule 2026-11-30).
 *
 * Like the Secrets section it reads a {@link RecordSource} only. A source that says `unavailable` hides the section, and a
 * production build has none yet (see secrets-source.ts for why). Nothing here runs on a timer: it redraws on the source's change.
 */
import { createGroupedList, type ListGroup, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import type { RowAction } from "../../../../../packages/ui/src/row-menu";
import type { CapsuleAction } from "../../../../../packages/ui/src/toolbar-capsule";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { el } from "../../canvas/dom";
import { lineIcon } from "../../canvas/views/icons";
import type { NavigationTarget } from "../index";
import type { MountedView, ViewContext, WindowRegistry } from "../registry";
import { suffixRoute } from "../route";
import { sectionHeading } from "./section-heading";

/** Where a record source stands. Only `ready` has records to show. */
export type RecordSourceStatus = "loading" | "ready" | "unavailable" | "error";

/** The live records of one kind, read by the section and refreshed by `onChange`. */
export interface RecordSource<T> {
  status(): RecordSourceStatus;
  records(): readonly T[];
  onChange(listener: () => void): () => void;
  retry(): void;
}

/** What makes one section differ from another. */
export interface RecordSectionSpec<T> {
  readonly section: string;
  /** The section's name and the list's heading ("Containers"). */
  readonly title: string;
  /** One record's name for words like "Loading this container…" and the page's window title. */
  readonly noun: string;
  /** The shared icon (inner SVG) of the section and its records. */
  readonly icon: string;
  readonly source: RecordSource<T>;
  readonly id: (record: T) => string;
  /** The words a record is called by: its row title and its page heading. */
  readonly name: (record: T) => string;
  /** The machine (or other group) the record sits under. */
  readonly group: (record: T) => string;
  /** The row's own words: detail, trailing, tone. */
  readonly row: (record: T) => Omit<ListItem, "id" | "title" | "icon">;
  readonly facts: (record: T) => KeyValueRow[];
  /** Row menu and page actions of a record. An action with `confirm` stays in the row menu only. */
  readonly actions: (record: T) => RowAction[];
  readonly empty: string;
}

/** Registers a section's list and record page: `#/<section>` and `#/<section>/<noun, lower case>/<id>`. */
export function registerRecordSection<T>(registry: WindowRegistry, spec: RecordSectionSpec<T>): void {
  const { section, source } = spec;
  registry.register({
    section, kind: "list", title: spec.title, icon: lineIcon(spec.icon), route: suffixRoute([]),
    navigation: () => source.status() === "unavailable" ? undefined : "",
    mount: (context) => mountList(context, spec),
  });
  registry.register({
    section, kind: "record", list: "list", title: spec.noun, icon: lineIcon(spec.icon), route: suffixRoute([spec.noun.toLowerCase()], "required"),
    mount: (context) => mountRecord(context, spec),
  });
}

/** The records as rows of the sidebar, under their section. */
export function recordNavigation<T>(spec: RecordSectionSpec<T>): NavigationTarget[] {
  if (spec.source.status() !== "ready") return [];
  return spec.source.records().map((record) => ({ target: { section: spec.section, kind: "record", ref: spec.id(record) }, label: spec.name(record), icon: spec.icon }));
}

/** The list page: records grouped by machine; a tap on a phone and a press or arrow on a wide screen open the record beside. */
function mountList<T>(context: ViewContext, spec: RecordSectionSpec<T>): MountedView {
  const { body, signal } = context;
  const { source } = spec;
  sectionHeading(context, spec.title);
  const status = el("p");
  status.setAttribute("role", "status");
  const retry = el("button", "ui-btn ui-btn-quiet", "Try again");
  retry.type = "button";
  retry.addEventListener("click", () => { status.textContent = `Loading ${spec.title.toLowerCase()}…`; retry.hidden = true; source.retry(); }, { signal });
  const open = (id: string): void => context.open({ section: spec.section, kind: "record", ref: id }, "follow");
  const list = createGroupedList({
    label: spec.title, stage: context.stage,
    onSelect: (id, from) => { if (from === "pointer" || !matchMedia("(max-width: 639px)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => {
      const record = source.records().find((candidate) => spec.id(candidate) === id);
      return [{ id: "open", label: "Show details", icon: ICONS.next, run: () => open(id) }, ...(record ? spec.actions(record) : [])];
    },
  });
  body.append(status, retry, list.root);
  const update = (): void => {
    const state = source.status();
    retry.hidden = state !== "error";
    const records = state === "ready" ? source.records() : [];
    const groups = new Map<string, ListItem[]>();
    for (const record of records) {
      const name = spec.group(record);
      const items = groups.get(name) ?? [];
      items.push({ id: spec.id(record), title: spec.name(record), icon: spec.icon, ...spec.row(record) });
      groups.set(name, items);
    }
    const drawn: ListGroup[] = [...groups].map(([name, items]) => ({ id: name, heading: name, items }));
    status.textContent = state === "loading" ? `Loading ${spec.title.toLowerCase()}…`
      : state === "unavailable" ? `${spec.title} is not available for this account.`
        : state === "error" ? `Couldn’t load ${spec.title.toLowerCase()}. Try again.`
          : !records.length ? spec.empty : "";
    status.hidden = status.textContent === "";
    list.set(drawn, list.selected || drawn[0]?.items[0]?.id || "");
  };
  const off = source.onChange(update);
  update();
  return { focus: list.focus, dispose: () => { off(); list.dispose(); } };
}

/** One record's page: its facts, and the actions that need no question as the window's actions. */
function mountRecord<T>(context: ViewContext, spec: RecordSectionSpec<T>): MountedView {
  const { body, target } = context;
  const { source } = spec;
  const heading = sectionHeading(context, spec.noun);
  const status = el("p");
  status.setAttribute("role", "status");
  const facts = createKeyValueList(`${spec.noun} details`);
  body.append(status, facts.root);
  const render = (): void => {
    const record = source.status() === "ready" ? source.records().find((candidate) => spec.id(candidate) === target.ref) : undefined;
    context.setTitle(record ? spec.name(record) : spec.noun, spec.title);
    heading(record ? spec.name(record) : spec.noun);
    status.textContent = source.status() === "loading" ? `Loading this ${spec.noun.toLowerCase()}…` : record ? "" : `This ${spec.noun.toLowerCase()} is unavailable.`;
    status.hidden = status.textContent === "";
    facts.set(record ? spec.facts(record) : []);
    facts.root.hidden = !record;
    const actions: CapsuleAction[] = record ? spec.actions(record).filter((action) => !action.confirm).map(({ id, label, icon, run }) => ({ id, label, icon, run: () => run(body) })) : [];
    context.setActions(actions);
  };
  const off = source.onChange(render);
  render();
  return { dispose: () => { off(); facts.dispose(); } };
}
