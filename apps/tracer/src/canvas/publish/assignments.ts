// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The web canvas's calls for the Publish role (#686, D410): list the publish nodes, and mark or unmark one.
 *
 * This is the hook for the Publish nodes list, which is not built yet; nothing in the product imports it. It runs the same
 * `mesh.publish.assignment.*` actions as the `infraternal publish node` commands, an API key and the MCP server, over the
 * canvas connection. The server decides everything: who may act (the owner, an administrator, or a Mesh role with `mesh.manage_nodes` that
 * covers the node), which nodes the list names, and which node is eligible (a Linux node installed as root).
 *
 * A change needs a passkey tap in the last 15 minutes (D333). The server refuses a missing tap and a missing grant with the
 * same words, so a refused change asks for the passkey once and tries again; a second refusal is final. Any other refusal is
 * passed on at once with the server's own words.
 */

/** What these calls need from the canvas: the action call and a fresh passkey sign-in. */
export interface PublishLink {
  /** Runs an action; rejects with an error whose `reason` is the server's sentence when it refuses. */
  call(actionId: string, input: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Signs in with a passkey and resolves once the connection carries it. */
  confirmAndReconnect(): Promise<void>;
}

/** One node that holds, or was just given or relieved of, the Publish role. */
export interface PublishNode {
  /** The node's number, which a rename does not change. */
  nodeId: number;
  /** Its mesh name now. */
  name: string;
  /** How the server knows it runs Linux: it checked at enrollment, or the node reported it. Unknown when neither. */
  linux: "verified" | "reported" | undefined;
}

/** What a mark or unmark did. */
export interface PublishChange {
  node: PublishNode;
  assigned: boolean;
  /** False when the node already was as asked. */
  changed: boolean;
}

/** The three publish node calls. */
export interface PublishAssignments {
  /** Every publish node this person covers, in node-number order. */
  list(): Promise<PublishNode[]>;
  /** Gives the node (a mesh name or node number) the Publish role. */
  mark(node: string): Promise<PublishChange>;
  /** Takes the Publish role away. */
  unmark(node: string): Promise<PublishChange>;
}

/** The server's one refusal sentence for authority; a passkey tap lifts it when only the tap was missing. */
const REFUSED = "not permitted";
/** A bound on pages, far above the server's 256 nodes a page for any real mesh, so a broken cursor cannot loop. */
const MAX_PAGES = 128;
/** What an answer that does not have the expected shape says. */
const UNREADABLE = "The server's publish node answer could not be read.";

/** Reads one node of an answer, refusing anything that is not a node. */
function node(value: unknown): PublishNode {
  const raw = value as { node_id?: unknown; name?: unknown; linux_source?: unknown } | null | undefined;
  if (typeof raw?.node_id !== "number" || !Number.isSafeInteger(raw.node_id) || raw.node_id < 1 || typeof raw.name !== "string" || raw.name === "") throw new Error(UNREADABLE);
  const linux = raw.linux_source === "verified" || raw.linux_source === "reported" ? raw.linux_source : undefined;
  return { nodeId: raw.node_id, name: raw.name, linux };
}

/** The publish node calls over `link`. */
export function publishAssignments(link: PublishLink): PublishAssignments {
  const change = async (action: string, target: string): Promise<PublishChange> => {
    let answer: Record<string, unknown>;
    try {
      answer = await link.call(action, { node: target });
    } catch (error) {
      if ((error as { reason?: unknown } | undefined)?.reason !== REFUSED) throw error;
      await link.confirmAndReconnect();
      answer = await link.call(action, { node: target });
    }
    if (typeof answer.assigned !== "boolean" || typeof answer.changed !== "boolean") throw new Error(UNREADABLE);
    return { node: node(answer.publish_node), assigned: answer.assigned, changed: answer.changed };
  };
  return {
    async list() {
      const nodes: PublishNode[] = [];
      let after = 0;
      for (let page = 0; page < MAX_PAGES; page++) {
        const answer = await link.call("mesh.publish.assignment.list", { after });
        if (!Array.isArray(answer.publish_nodes)) throw new Error(UNREADABLE);
        nodes.push(...answer.publish_nodes.map(node));
        const next = answer.next_after;
        if (next === undefined || next === null) return nodes;
        if (typeof next !== "number" || next <= after) throw new Error(UNREADABLE);
        after = next;
      }
      throw new Error(UNREADABLE);
    },
    mark: (target) => change("mesh.publish.assignment.mark", target),
    unmark: (target) => change("mesh.publish.assignment.unmark", target),
  };
}
