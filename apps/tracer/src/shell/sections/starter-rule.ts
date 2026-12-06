// SPDX-License-Identifier: AGPL-3.0-only
/** The visible Mesh starter and the separate, revision-bound review for replacing it. */
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createNoteEditor, renderSafeMarkdown, type NoteEditor } from "../../../../../packages/ui/src/markdown-note";
import { el } from "../../canvas/dom";
import type { MeshSource } from "../../canvas/mesh/source";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { explainRule, ruleRefusal, saveRuleNote, type AccessActions, type RuleCursor } from "./access-api";
import { sectionHeading } from "./section-heading";

/** The Access route family that presents the rule. */
interface Location { section: "mesh" | "settings"; kind: string; prefix: string }

/** Exact pages for the starter, editing its notes, and reviewing the replacement. */
export function registerStarterRule(registry: WindowRegistry, mesh: MeshSource, actions: AccessActions, location: Location, admin: boolean): void {
  const root = `${location.kind}-starter`;
  const target = (state = "details"): WindowTarget => ({ section: location.section, kind: state === "details" ? root : `${root}-${state}`, ref: "" });
  for (const state of ["details", "notes", "replace"] as const) {
    registry.register({
      ...target(state), title: state === "details" ? "Starter rule" : state === "notes" ? "Edit notes" : "Replace starter rule",
      icon: ICONS.lock, route: suffixRoute([location.prefix, "starter", ...(state === "details" ? [] : [state])]),
      mount: (context) => mountStarter(context, mesh, actions, target, state, admin),
    });
  }
}

/** The actual policy after a starter replacement, for one initiating machine and destination. */
interface ChangedReach {
  from: number;
  to: { kind: "machine" | "network"; id: number };
  after: unknown;
}

/** The server's revision binds a reviewed starter page to its eventual write. */
interface StarterPage {
  revision: number;
  pairs: ChangedReach[];
  next_cursor: RuleCursor | null;
  loses_ssh_to_server: number[];
  /** Confirms this exact change, on the last page. */
  review?: string;
  /** Proves the next page belongs to the same review. */
  continuation?: string;
}

/** Describe the after state without treating an unknown wire value as open access. */
function afterLabel(after: unknown): string {
  if (after === "None") return "loses access";
  if (after === "All") return "can connect on all ports";
  if (typeof after === "object" && after && "Ports" in after && Array.isArray(after.Ports)) {
    const labels = after.Ports.flatMap((value: unknown) => {
      if (typeof value !== "object" || !value || !("number" in value) || !("protocol" in value)
        || !Number.isSafeInteger(value.number) || (value.protocol !== "Tcp" && value.protocol !== "Udp")) return [];
      return `${value.protocol.toUpperCase()} ${String(value.number)}`;
    });
    if (labels.length === after.Ports.length && labels.length) return `keeps access on ${labels.join(", ")}`;
  }
  throw new Error("Unrecognized policy in starter review");
}

/** Read afresh on deliberate entry. Only an administrator receives replacement and edit controls. */
function mountStarter(context: ViewContext, mesh: MeshSource, actions: AccessActions, target: (state?: string) => WindowTarget,
  state: "details" | "notes" | "replace", admin: boolean): MountedView {
  const { body, signal } = context;
  sectionHeading(context, state === "details" ? "Starter rule" : state === "notes" ? "Edit notes" : "Replace starter rule");
  const status = el("p", "", "Loading the starter rule…");
  status.setAttribute("role", "status");
  const content = el("div");
  body.append(status, content);
  let review: ImpactReview | undefined;
  let editor: NoteEditor | undefined;
  let rendered: boolean | undefined;
  let generation = 0;
  const open = (next?: string): void => context.replaceTarget(target(next));
  /** Clear all controls when the visible rule changes. */
  const clear = (): void => { review?.dispose(); editor?.dispose(); review = undefined; editor = undefined; content.replaceChildren(); };
  /** Ignore stale work after navigation or a Mesh update. */
  const live = (version: number): boolean => !signal.aborted && version === generation;

  /** Show each page before allowing the commit. A changed revision forces a new review. */
  const preview = async (current: boolean, version: number, cursor?: RuleCursor, continuation?: string): Promise<void> => {
    const policy = current ? "Deny" : "Allow";
    status.textContent = "Checking who is affected…";
    clear();
    try {
      const reply = await actions.call("mesh.default.preview", { default_policy: policy, ...(cursor ? { cursor, ...(continuation ? { continuation } : {}) } : {}) });
      if (!live(version)) return;
      const page = reply as unknown as StarterPage;
      if (!Number.isSafeInteger(page.revision) || !Array.isArray(page.pairs) || !Array.isArray(page.loses_ssh_to_server)
        || (page.next_cursor !== null && (!Number.isSafeInteger(page.next_cursor?.revision) || !Number.isSafeInteger(page.next_cursor?.offset)))) {
        throw new Error("Incomplete starter review");
      }
      const nodes = new Map([...mesh.data().nodes.values()].map((node) => [node.id, node.name]));
      const networks = new Map((mesh.data().networks ?? []).map((route) => [route.routeId, route.cidr]));
      const machine = (id: number): string => nodes.get(id) ?? `Machine ${id}`;
      const points = page.pairs.map((pair) => ({ text: `${machine(pair.from)} ${afterLabel(pair.after)} to ${pair.to.kind === "machine"
        ? machine(pair.to.id) : networks.get(pair.to.id) ?? `network ${pair.to.id}`}.` }));
      points.push(...page.loses_ssh_to_server.map((id) => ({ text: `${machine(id)} loses SSH access to the server.` })));
      status.textContent = "";
      const commit = async (): Promise<void> => {
        clear();
        status.textContent = "Replacing this rule…";
        try {
          await actions.call("mesh.default.set", { default_policy: policy, expected_revision: page.revision, ...(page.review ? { review: page.review } : {}) });
          if (live(version)) open();
        } catch (error) {
          if (live(version)) {
            status.textContent = ruleRefusal(error, "Couldn’t replace the starter rule. Review the change again.");
            retry(current, version);
          }
        }
      };
      review = createImpactReview({
        sections: [{ title: current ? "Who loses access" : "Who gains access", points: points.length ? points : [{ text: "No affected machines on this page." }] },
          { title: "Live connections", points: [{ text: "The server cannot report live connection counts for the starter rule." }] }],
        actions: [
          { label: "Keep starter rule", tone: "secondary", run: () => open() },
          page.next_cursor ? { label: "Review more machines", tone: "primary", run: () => { void preview(current, version, page.next_cursor!, page.continuation); } }
            : { label: "Replace starter rule", tone: current ? "danger" : "primary", run: () => { void commit(); } },
        ],
      });
      content.append(review.root);
    } catch (error) {
      if (!live(version)) return;
      status.textContent = ruleRefusal(error, "Couldn’t review this change. The starter rule is still in place.");
      retry(current, version);
    }
  };

  /** Retrying an interrupted review starts from its first page. */
  const retry = (current: boolean, version: number): void => {
    const control = el("button", "ui-btn ui-btn-quiet", "Review again");
    control.type = "button";
    control.addEventListener("click", () => { void preview(current, version); }, { signal });
    content.append(control);
  };

  /** Read the current server wording and retain the server's note preconditions. */
  const details = async (version: number): Promise<void> => {
    try {
      const result = await explainRule(actions);
      if (!live(version)) return;
      status.textContent = "";
      if (state === "notes") {
        let saving = false;
        editor = createNoteEditor({
          value: result.note?.markdown ?? "", label: "Starter rule notes", onCancel: () => open(),
          onSave(markdown) {
            if (saving) return;
            saving = true;
            void saveRuleNote(actions, undefined, markdown, result).then(() => {
              if (live(version)) open();
            }, (error: unknown) => {
              if (live(version)) status.textContent = ruleRefusal(error, "Couldn’t save the notes. Your draft is still here.");
            }).finally(() => { saving = false; });
          },
        });
        content.append(editor.root);
        return;
      }
      review = createImpactReview({
        sections: [{ title: "What this means", points: result.points.map((text) => ({ text })) }],
        ...(admin ? { actions: [
          { label: result.note?.markdown ? "Edit notes" : "Add notes", tone: "secondary", run: () => open("notes") },
          { label: "Replace starter rule…", tone: "secondary", run: () => open("replace") },
        ] } : {}),
      });
      content.append(review.root);
      if (result.note?.markdown) {
        const note = el("section", "ui-impact-section");
        note.append(el("h3", "ui-impact-heading", "Notes"), renderSafeMarkdown(result.note.markdown));
        content.append(note);
      }
    } catch (error) {
      if (live(version)) status.textContent = ruleRefusal(error, "Couldn’t read the starter rule. Open Access and try again.");
    }
  };

  /** A server push or completed load determines whether this rule is available. */
  const update = (): void => {
    const current = mesh.status() === "ready" && mesh.canView() ? mesh.data().starterOpen : undefined;
    if (rendered !== undefined && rendered === current) return;
    rendered = current;
    const version = ++generation;
    clear();
    if (current === undefined) status.textContent = mesh.status() === "loading" ? "Loading the starter rule…" : "The starter rule is unavailable.";
    else if (state !== "details" && !admin) status.textContent = "Your account cannot change the starter rule.";
    else if (state === "replace") void preview(current, version);
    else void details(version);
  };
  const off = mesh.onChange(update);
  update();
  return { dispose: () => { ++generation; off(); clear(); } };
}
