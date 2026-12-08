// SPDX-License-Identifier: AGPL-3.0-only
/** A saved rule in words and chips, as its row, its notes and its removal review show it. */
import { entityChip } from "../../../../../packages/ui/src/entity-chip";
import { el } from "../../canvas/dom";
import { meshEntity } from "../../canvas/mesh/entities";
import type { MeshSource } from "../../canvas/mesh/source";
import type { Grant } from "../../canvas/model/types";

/** A rule as a sentence: the two ends are the same chips as everywhere else, and the words between them are quiet. */
export function ruleSentence(mesh: MeshSource, grant: Grant): HTMLElement {
  const wrap = el("span", "sh-rule-sentence");
  wrap.append(entityChip(meshEntity(mesh, grant.from)), el("span", "sh-rule-verb", "can reach"), entityChip(meshEntity(mesh, grant.to)));
  if (grant.both) wrap.append(el("span", "sh-rule-qual", "in both directions"));
  return wrap;
}
