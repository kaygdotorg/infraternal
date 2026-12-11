// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How a host of the mesh looks as a row and in one word, wherever hosts are listed: the Mesh list, the host page's Path fact,
 * and any picker that offers hosts. One builder, so a host reads the same in every list (TASTE "One behaviour, one component").
 */
import type { ListItem } from "../../../../../packages/ui/src/grouped-list";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import type { MeshSource } from "../../canvas/mesh/source";

/** One node of the permission-filtered mesh source. */
export type MeshNodeRow = ReturnType<MeshSource["data"]>["nodes"] extends ReadonlyMap<string, infer Row> ? Row : never;

/** How a node is reached, in one word: the path while it is online, else that it is not. */
export const pathWord = (node: MeshNodeRow): string => node.state === "offline" ? "Offline" : node.path === "direct" ? "Direct" : node.path === "relay" ? "Relayed" : "Online";

/**
 * A host as a grouped-list row: its OS mark with a status badge, its name, its mesh address under the name and its path word at
 * the end. The row's id is the node's id. Call `ensureHostMarks` for the nodes' systems before drawing, so the marks are loaded.
 */
export const hostListItem = (node: MeshNodeRow): ListItem => ({
  id: String(node.id), title: node.name,
  ...(node.address ? { detail: node.address } : {}),
  trailing: pathWord(node),
  mark: hostIconMarkup(node.os ?? "unknown", "ui-host-mark"),
  tone: node.state === "offline" ? "off" : "ok",
});
