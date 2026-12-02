/** Tests of the publish node calls against a scripted server: paging, the passkey retry, refusals and unreadable answers. */
import { describe, expect, test } from "bun:test";
import { ActionRefused } from "../../connection";
import { publishAssignments, type PublishLink } from "./assignments";

/** One node as the server sends it. */
const wire = (id: number) => ({ node_id: id, name: `node-${id}`, linux_source: "verified" });

/** A link whose answers come from `answer`; every call and passkey confirmation is recorded. */
function link(answer: (action: string, input: Record<string, unknown>) => Record<string, unknown> | { refuse: string; renewal?: boolean }) {
  const calls: Array<[string, Record<string, unknown>]> = [];
  let confirmed = 0;
  const l: PublishLink = {
    async call(action, input) {
      calls.push([action, input]);
      const reply = answer(action, input);
      if ("refuse" in reply && typeof reply.refuse === "string") {
        const challenge = reply.renewal === true ? {
          code: "proof_required", actionId: action, proof: { kind: "passkey", purpose: "renew_admin_window" },
        } as const : undefined;
        throw new ActionRefused(undefined, reply.refuse, undefined, undefined, challenge);
      }
      return reply as Record<string, unknown>;
    },
    async confirmAndReconnect() { confirmed++; },
  };
  return { l, calls, confirmed: () => confirmed };
}

describe("publish node calls", () => {
  test("the list follows the cursor and returns every node once", async () => {
    const server = link((_, input) => (input.after === 0 ? { publish_nodes: [wire(1), wire(2)], next_after: 2 } : { publish_nodes: [wire(3)] }));
    expect((await publishAssignments(server.l).list()).map((n) => n.nodeId)).toEqual([1, 2, 3]);
    expect(server.calls).toEqual([["mesh.publish.assignment.list", { after: 0 }], ["mesh.publish.assignment.list", { after: 2 }]]);
  });

  test("a cursor that does not advance, or an answer that is not a node list, is refused", async () => {
    await expect(publishAssignments(link(() => ({ publish_nodes: [], next_after: 0 })).l).list()).rejects.toThrow("could not be read");
    await expect(publishAssignments(link(() => ({ publish_nodes: [{ name: "x" }] })).l).list()).rejects.toThrow("could not be read");
  });

  test("a change that needs a passkey asks once and tries again", async () => {
    let tapped = false;
    const server = link(() => {
      if (!tapped) { tapped = true; return { refuse: "confirm with your passkey again", renewal: true }; }
      return { publish_node: wire(7), assigned: true, changed: true };
    });
    expect(await publishAssignments(server.l).mark("node-7")).toEqual({ node: { nodeId: 7, name: "node-7", linux: "verified" }, assigned: true, changed: true });
    expect(server.confirmed()).toBe(1);
    expect(server.calls).toEqual([["mesh.publish.assignment.mark", { node: "node-7" }], ["mesh.publish.assignment.mark", { node: "node-7" }]]);
  });

  test("a second refusal after the passkey is final", async () => {
    const server = link(() => ({ refuse: "confirm with your passkey again", renewal: true }));
    await expect(publishAssignments(server.l).unmark("7")).rejects.toMatchObject({ reason: "confirm with your passkey again" });
    expect(server.confirmed()).toBe(1);
    expect(server.calls.length).toBe(2);
  });

  test("a refusal a passkey cannot lift is final at once", async () => {
    const server = link(() => ({ refuse: "not permitted" }));
    await expect(publishAssignments(server.l).mark("7")).rejects.toMatchObject({ reason: "not permitted" });
    expect(server.confirmed()).toBe(0);
    expect(server.calls.length).toBe(1);
  });
});
