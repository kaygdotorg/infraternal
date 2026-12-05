// SPDX-License-Identifier: AGPL-3.0-only
/** Read and write access rules through the same actions used by other infraternal surfaces. */
import type { MeshTrafficPolicy } from "../../../../../packages/protocol/src/mesh";
import { ActionRefused } from "../../connection";

/** The signed-in action transport. The service checks all rule permissions. */
export interface AccessActions {
  call(action: string, input: Record<string, unknown>): Promise<Record<string, unknown>>;
}

/** The wire representation of a node, tag or approved route in a network rule. */
export type RuleEndpoint = { Node: number } | { Tag: string } | { Network: number };

/** The network grant reviewed under the additive policy. Omitted ports allow all traffic. */
export interface RuleDraft {
  name: string;
  from: RuleEndpoint;
  to: RuleEndpoint;
  both_ways: boolean;
  ports?: MeshTrafficPolicy;
}

/** Markdown and the last edit version the server stored. */
export interface RuleNote {
  readonly markdown: string;
  readonly author: string;
  readonly editedAt: number;
  readonly version: number;
}

/** The server's plain explanation and edit preconditions for one saved rule. */
export interface RuleExplanation {
  readonly points: readonly string[];
  readonly note?: RuleNote;
  readonly stamp: number;
}

/** A position in a bounded preview tied to the server's review snapshot. */
export interface RuleCursor {
  readonly revision: number;
  readonly offset: number;
}

/** A page of who is affected and the server's words for each pair. */
export interface RuleReview {
  readonly revision: number;
  readonly points: readonly string[];
  readonly effects: readonly string[];
  readonly next?: RuleCursor;
  /** How many directed pairs the whole review covers, as the server counts them. Absent when the server sent no count. */
  readonly total?: number;
  /** The server stopped counting: there are more pairs than `total`. */
  readonly morePairs?: boolean;
  /** The server's confirmation of exactly this removal (first page only). A write must send it back. */
  readonly receipt?: string;
  /** Proves the next page belongs to the same review. Send it with `next`. */
  readonly continuation?: string;
}

/** Read a dictionary from a JSON reply without treating arrays as objects. */
function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

/** Revisions, timestamps and numeric cursors must round-trip through JavaScript. */
function natural(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Copy the server's plain, ordered point text. Reject an incomplete reply. */
function points(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error("Couldn’t read the rule review from the server.");
  return value.map((row: unknown) => {
    const text = record(row)?.text;
    if (typeof text !== "string" || !text) throw new Error("Couldn’t read a point in the rule review.");
    return text;
  });
}

/** Translate stable refusal reasons without exposing client or server internals. */
export function ruleRefusal(error: unknown, fallback: string): string {
  if (error instanceof ActionRefused) {
    switch (error.reason) {
      case "confirm with your passkey again": return "Your admin window ended. Unlock with your passkey and try again.";
      case "forbidden": return "Your account cannot make this change.";
      case "conflict": return "The rule changed since you opened it. Review the latest version and try again.";
      case "not found": return "This rule is unavailable.";
      case "invalid input": return "The server could not use these rule details. Check them and try again.";
    }
  }
  return fallback;
}

/** Read the explanation and note for exactly the network rule selected in the list. */
export async function explainRule(actions: AccessActions, name?: string): Promise<RuleExplanation> {
  const reply = await actions.call("mesh.rule.explain", name === undefined ? { kind: "starter" } : { kind: "network", name });
  if (!natural(reply.edit_stamp)) throw new Error("Couldn’t read the rule version.");
  const note = record(reply.note);
  if (reply.note !== null && (!note || typeof note.markdown !== "string" || typeof note.author_name !== "string"
    || !natural(note.edited_at) || !natural(note.version))) throw new Error("Couldn’t read the rule note.");
  const parsed = note ? {
    markdown: note.markdown as string, author: note.author_name as string,
    editedAt: note.edited_at as number, version: note.version as number,
  } : undefined;
  return { points: points(reply.points), stamp: reply.edit_stamp, ...(parsed ? { note: parsed } : {}) };
}

/** Save with both the note version and the rule lifetime stamp to preserve concurrent drafts. */
export async function saveRuleNote(actions: AccessActions, name: string | undefined, markdown: string, read: RuleExplanation): Promise<void> {
  await actions.call("mesh.rule.note.edit", {
    rule: name === undefined ? { kind: "starter" } : { kind: "network", name }, markdown, expected_version: read.note?.version ?? 0, edit_stamp: read.stamp,
  });
}

/** Read the exact signed-in preview for one proposed change and one page. */
export async function previewRule(actions: AccessActions, change: RuleDraft | string, cursor?: RuleCursor, continuation?: string): Promise<RuleReview> {
  const reply = await actions.call("mesh.rule.preview", {
    change: typeof change === "string" ? { operation: "remove", name: change } : { operation: "add", rule: change },
    ...(cursor ? { cursor, ...(continuation ? { continuation } : {}) } : {}),
  });
  if (reply.complete === false || !natural(reply.revision) || !Array.isArray(reply.pairs)) {
    throw new Error("The server could not review this rule yet.");
  }
  const next = record(reply.next_cursor);
  if (reply.next_cursor !== undefined && (!next || !natural(next.revision) || !natural(next.offset))) {
    throw new Error("Couldn’t read more affected machines.");
  }
  if (reply.total_pairs !== undefined && (!natural(reply.total_pairs) || reply.total_pairs < reply.pairs.length)) throw new Error("Couldn’t read how many machines are affected.");
  const effects = reply.pairs.flatMap((pair: unknown) => points(record(pair)?.points));
  if ((reply.review !== undefined && typeof reply.review !== "string") || (reply.continuation !== undefined && typeof reply.continuation !== "string")) {
    throw new Error("Couldn’t read the review receipt.");
  }
  return {
    revision: reply.revision, points: points(reply.points), effects,
    ...(reply.total_pairs !== undefined ? { total: reply.total_pairs as number, morePairs: reply.more_pairs === true } : {}),
    ...(reply.review ? { receipt: reply.review as string } : {}),
    ...(reply.continuation ? { continuation: reply.continuation as string } : {}),
    ...(next ? { next: { revision: next.revision as number, offset: next.offset as number } } : {}),
  };
}

/** Delete by the server's canonical name, with the receipt of the removal preview the person read. The server refuses a delete without it. */
export async function deleteRule(actions: AccessActions, name: string, receipt: string): Promise<void> {
  const { ACTION } = await import("../../canvas/mesh/api-load.on-demand");
  await actions.call(ACTION.remove, { name, review: receipt });
}

/** Send the same rule that the person reviewed. */
export async function addRule(actions: AccessActions, draft: RuleDraft): Promise<string> {
  const { ACTION, networkGrantId } = await import("../../canvas/mesh/api-load.on-demand");
  const reply = await actions.call(ACTION.create, { ...draft });
  if (!natural(reply.grant_id)) throw new Error("The server did not return the new rule ID.");
  return networkGrantId(reply.grant_id);
}
