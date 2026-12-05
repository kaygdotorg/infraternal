// SPDX-License-Identifier: AGPL-3.0-only
/** Saved access rules, their notes, and the server's review before removing a rule. */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { createNoteEditor, renderSafeMarkdown, type NoteEditor } from "../../../../../packages/ui/src/markdown-note";
import { el } from "../../canvas/dom";
import { lineIcon } from "../../canvas/views/icons";
import { grantLabel, type MeshSource } from "../../canvas/mesh/source";
import type { MountedView, ViewContext } from "../registry";
import { deleteRule, explainRule, previewRule, ruleRefusal, saveRuleNote, type AccessActions, type RuleCursor, type RuleExplanation } from "./access-api";
import { ruleSentence } from "./rule-sentence";
import { sectionHeading } from "./section-heading";

/** A route family that contains the list and its three detail states. */
interface RuleLocation {
  section: "mesh" | "settings";
  kind: string;
}

/** Keep each detail mounted on its stable rule ID and revoke it if the rule goes out of view. */
export function mountRuleDetails(context: ViewContext, mesh: MeshSource, actions: AccessActions, route: RuleLocation,
  state: "rule" | "notes" | "remove", editable: () => boolean): MountedView {
  const { body, signal, target } = context;
  const heading = sectionHeading(context, "Access rule");
  const status = el("p");
  status.setAttribute("role", "status");
  const content = el("div");
  const back = el("button", "ui-btn ui-btn-quiet sh-back");
  back.type = "button";
  back.innerHTML = lineIcon(ICONS.previous);
  back.append(state === "rule" ? "Access" : "Rule");
  /** Switch to a related state without adding another window to the arrangement. */
  const open = (next: "rule" | "notes" | "remove" | "list"): void => {
    const kind = next === "list" ? route.kind : `${route.kind}-${next}`;
    context.replaceTarget({ section: route.section, kind, ref: next === "list" ? "" : target.ref });
  };
  back.addEventListener("click", () => open(state === "rule" ? "list" : "rule"), { signal });
  const subnav = el("div", "sh-subnav");
  subnav.append(back);
  body.append(subnav, status, content);
  let activeName: string | undefined;
  let canEdit = false;
  let review: ImpactReview | undefined;
  let editor: NoteEditor | undefined;
  let generation = 0;

  /** Replacing a subview releases its listeners before the next async result can paint. */
  const clear = (): void => {
    review?.dispose();
    editor?.dispose();
    review = undefined;
    editor = undefined;
    content.replaceChildren();
  };

  /** Check that an async reply belongs to this rule, view lifetime and reviewed generation. */
  const current = (version: number): boolean => !signal.aborted && version === generation;

  /** Show a failed read or write in the same window, keeping the current draft or review. */
  const fail = (error: unknown, fallback: string): void => { status.textContent = ruleRefusal(error, fallback); };

  /** The rule under review, in the same words and chips as its row. */
  const sentenceCard = (): HTMLElement[] => {
    const grant = mesh.grants().find((item) => item.id === target.ref);
    if (!grant) return [];
    const card = el("div", "ui-row-card sh-review-sentence");
    card.append(ruleSentence(mesh, grant));
    return [card];
  };

  /** A button of the rule's page. */
  const pageButton = (label: string, tone: "quiet" | "danger-quiet", run: () => void): HTMLButtonElement => {
    const control = el("button", `ui-btn ui-btn-${tone}`, label);
    control.type = "button";
    control.addEventListener("click", run, { signal });
    return control;
  };

  /** Load and display a complete page before any removal can be confirmed. */
  const removal = async (name: string, version: number, cursor?: RuleCursor, receipt?: string): Promise<void> => {
    status.textContent = "Checking who loses access…";
    try {
      // The first page carries the receipt; every later page is sent with it, and the removal confirms with it.
      const page = await previewRule(actions, name, cursor, receipt);
      const confirmation = receipt ?? page.receipt;
      if (!confirmation) throw new Error("The server did not confirm the review.");
      if (!current(version)) return;
      clear();
      status.textContent = "";
      const destination = page.next;
      const remove = async (): Promise<void> => {
        review?.dispose();
        status.textContent = "Removing this rule…";
        try {
          // The receipt binds this exact removal, the current policy and this browser session: if access changed, the server refuses.
          await deleteRule(actions, name, confirmation);
          if (!signal.aborted) open("list");
        } catch (error) {
          if (!current(version)) return;
          fail(error, "Couldn’t remove this rule. Review it again before retrying.");
          restartRemoval(name, version);
        }
      };
      // The count comes first, so a rule that cuts a thousand paths never shows a few lines and a Remove button alone (same words as the canvas).
      const total = page.total === undefined ? "" : page.morePairs
        ? `More than ${page.total.toLocaleString()} directed pairs to review.`
        : page.total > 1 ? `${page.total.toLocaleString()} directed pairs to review.` : "";
      review = createImpactReview({
        sections: [
          { title: "What this rule allows", points: page.points.map((text) => ({ text })) },
          { title: "Who loses access", points: [...(total ? [total] : []), ...(page.effects.length ? page.effects : ["No affected machines on this page."])].map((text) => ({ text })) },
          { title: "Live connections", points: [{ text: "The server cannot report live connections for this rule." }] },
        ],
        actions: [
          { label: "Keep rule", tone: "secondary", run: () => open("rule") },
          // Later pages are optional: the receipt of the first page already covers every affected pair.
          ...(destination ? [{ label: "Review more machines", tone: "secondary" as const, run: () => { review?.dispose(); void removal(name, version, destination, confirmation); } }] : []),
          { label: "Remove rule", tone: "danger", run: () => { void remove(); } },
        ],
      });
      content.append(...sentenceCard(), review.root);
    } catch (error) {
      if (!current(version)) return;
      fail(error, "Couldn’t check who loses access. The rule is still in place.");
      restartRemoval(name, version);
    }
  };

  /** A failed or stale preview requires a fresh review from its first page. */
  const restartRemoval = (name: string, version: number): void => {
    clear();
    const retry = el("button", "ui-btn ui-btn-quiet", "Review again");
    retry.type = "button";
    retry.addEventListener("click", () => { retry.disabled = true; void removal(name, version); }, { signal });
    content.append(retry);
  };

  /** Keep the attempted text if another session saves while this editor is open. */
  const edit = (name: string, read: RuleExplanation, version: number, draft?: string): void => {
    clear();
    const conflict = draft === undefined ? undefined : read.note;
    editor = createNoteEditor({
      value: draft ?? read.note?.markdown ?? "", label: `Notes for ${name}`,
      ...(conflict ? { conflictNote: { author: conflict.author, editedAt: new Date(conflict.editedAt * 1000).toLocaleString(), body: conflict.markdown } } : {}),
      onCancel: () => open("rule"),
      onSave(next) {
        if (content.getAttribute("aria-busy") === "true") return;
        content.setAttribute("aria-busy", "true");
        void saveRuleNote(actions, name, next, read).then(() => {
          if (current(version)) open("rule");
        }, async (error: unknown) => {
          if (!current(version)) return;
          fail(error, "Couldn’t save the notes. Your draft is still here.");
          if (error instanceof Error && "reason" in error && error.reason === "conflict") {
            try {
              const latest = await explainRule(actions, name);
              if (current(version)) edit(name, latest, version, editor?.draft() ?? next);
            } catch { /* Keep the existing draft if the refresh also fails. */ }
          }
        }).finally(() => { if (current(version)) content.removeAttribute("aria-busy"); });
      },
    });
    content.append(...sentenceCard(), editor.root);
  };

  /** Read the explanation at open. Only the server's text and Markdown are rendered. */
  const details = async (name: string, version: number): Promise<void> => {
    status.textContent = "Loading this rule…";
    try {
      const result = await explainRule(actions, name);
      if (!current(version)) return;
      status.textContent = "";
      if (state === "notes") { edit(name, result, version); return; }
      review = createImpactReview({ sections: [{ title: "What this means", points: result.points.map((text) => ({ text })) }] });
      const notes = el("section", "sh-notes-block");
      const head = el("div", "sh-notes-head");
      head.append(el("h3", "ui-impact-heading", "Notes"));
      notes.append(head);
      if (canEdit) head.append(pageButton(result.note?.markdown ? "Edit notes" : "Add notes", "quiet", () => open("notes")));
      if (result.note?.markdown) {
        const note = el("div", "ui-note-body");
        note.append(renderSafeMarkdown(result.note.markdown));
        const stamp = el("p", "sh-note-stamp", `Edited by ${result.note.author}, `);
        const edited = new Date(result.note.editedAt * 1000);
        const time = el("time", "", edited.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }));
        time.dateTime = edited.toISOString();
        stamp.append(time);
        notes.append(note, stamp);
      } else notes.append(el("p", "sh-note-empty", "No notes yet."));
      content.append(...sentenceCard(), review.root, notes);
      if (canEdit) {
        const foot = el("div", "sh-rule-detail-foot");
        foot.append(pageButton("Remove rule", "danger-quiet", () => open("remove")));
        content.append(foot);
      }
    } catch (error) {
      if (current(version)) fail(error, "Couldn’t load this rule. Open the list and try again.");
    }
  };

  /** Change the mounted rule only when its identity or edit access changes. */
  const update = (): void => {
    const ready = mesh.status() === "ready" && mesh.canView();
    const live = ready ? mesh.grants().find((item) => item.id === target.ref) : undefined;
    const name = live ? grantLabel(live) : undefined;
    const editAllowed = editable();
    if (name && name === activeName && editAllowed === canEdit) return;
    activeName = name;
    canEdit = editAllowed;
    const version = ++generation;
    clear();
    context.setTitle(state === "rule" ? "Rule" : state === "notes" ? "Edit notes" : "Remove rule", state === "rule" ? "Access" : "Rule");
    heading(name && state === "remove" ? `Remove ${name}?` : state === "notes" ? "Edit notes" : name ?? "Access rule");
    if (!name) status.textContent = mesh.status() === "loading" ? "Loading this rule…" : "This rule is unavailable.";
    else if (state !== "rule" && !editAllowed) status.textContent = "Your account cannot change this rule.";
    else if (state === "remove") void removal(name, version);
    else void details(name, version);
  };
  const off = mesh.onChange(update);
  update();
  return { dispose: () => { ++generation; off(); clear(); } };
}
