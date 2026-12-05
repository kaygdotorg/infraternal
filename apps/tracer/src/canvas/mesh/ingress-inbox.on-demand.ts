// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Inbox lines for infraternal listeners that an outside machine could not reach (#705, J1856).
 *
 * The server checks each of infraternal's own listeners once, from another mesh machine outside the listener's
 * network: the server's HTTPS port, and the mesh port of the server's machine and of publish nodes. The result rides
 * on each node of the mesh list (`ingress`), so this source needs no request or timer of its own: it reads the mesh
 * source on each change. A line appears only for a failure ("blocked" or "refused"). A pass, a running check and
 * "not checked" add nothing here; the owner reads those on the node.
 *
 * It is its own on-demand chunk, loaded when the browser is idle, so it adds nothing to the first screen or to the
 * deferred class (transfer budget, D188).
 *
 * Dismiss hides a line in this page until that listener's result changes (a new address or port, or a new check
 * after the machine reconnects). The server keeps no Inbox state for it.
 */
import { ICONS } from "../../../../../packages/ui/src/icons";
import type { InboxItem } from "../../../../../packages/ui/src/inbox";
import type { CoreScreen } from "../../core-screen";
import { existingInbox, inboxFor } from "../inbox-host";
import type { WireIngress, WireNode } from "./protocol";
import type { MeshSource } from "./source";

/** The Inbox source id these lines are published under. */
const SOURCE = "mesh-ingress";

/** The listener's name as the owner reads it. */
function listenerWords(ingress: WireIngress): string {
  return ingress.listener === "https" ? "The server's HTTPS port" : "The mesh port";
}

/** A key that changes whenever the listener's result could mean something new. */
function resultKey(node: WireNode, ingress: WireIngress): string {
  return `${node.id}:${ingress.listener}:${ingress.address ?? ""}:${ingress.port}:${ingress.state}`;
}

/** The Inbox line for one failed listener, or nothing when it did not fail. */
export function ingressItem(node: WireNode, ingress: WireIngress, sourceName: string | undefined, dismiss: () => void): InboxItem | undefined {
  if (ingress.state !== "blocked" && ingress.state !== "refused") return undefined;
  const port = `${ingress.port}/${ingress.protocol}`;
  const from = sourceName ? `${sourceName}, outside this network,` : "A machine outside this network";
  const where = ingress.address ?? `port ${port}`;
  const body = ingress.state === "blocked"
    ? `Reachable on this machine, blocked before it (cloud firewall or NAT?). ${from} got no answer from ${where}. ${listenerWords(ingress)} ${port} needs to be open in the provider's firewall or forwarded by the NAT.`
    : `${from} reached ${where}, but the connection was refused. Something in front of this machine, or its own firewall, rejects ${port}.`;
  return {
    id: `mesh-ingress:${node.id}:${ingress.listener}`,
    icon: ICONS.warning,
    title: `${node.name}: ${port} ${ingress.state === "blocked" ? "blocked from outside" : "refused from outside"}`,
    body,
    details: ["It is checked again when the address or port changes, or when the machine reconnects."],
    actions: [{ label: "Dismiss", run: dismiss }],
  };
}

/** Publish the mesh source's failed listeners as Inbox lines while it lives. Returns the stop function. */
export function createIngressInbox(core: CoreScreen, mesh: MeshSource): () => void {
  const dismissed = new Set<string>();
  const publish = (): void => {
    const nodes = mesh.data().nodes;
    const nameOf = new Map<number, string>();
    for (const node of nodes.values()) nameOf.set(node.id, node.name);
    const items: InboxItem[] = [];
    const live = new Set<string>();
    for (const node of nodes.values()) {
      for (const ingress of node.ingress ?? []) {
        const key = resultKey(node, ingress);
        live.add(key);
        if (dismissed.has(key)) continue;
        const sourceName = ingress.source === undefined ? undefined : nameOf.get(ingress.source);
        const item = ingressItem(node, ingress, sourceName, () => { dismissed.add(key); publish(); });
        if (item) items.push(item);
      }
    }
    // A dismissal only lasts while its result stands.
    for (const key of [...dismissed]) if (!live.has(key)) dismissed.delete(key);
    const inbox = items.length ? inboxFor(core) : existingInbox(core);
    inbox?.set(SOURCE, items);
  };
  const off = mesh.onChange(publish);
  publish();
  return () => {
    off();
    existingInbox(core)?.set(SOURCE, []);
  };
}
