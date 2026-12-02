// SPDX-License-Identifier: AGPL-3.0-only
/** Connects an in-memory approval request to a transient shell view. */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { mountScopedApproval, type ScopedApproval } from "../../action-approval.on-demand";
import type { WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { consoleTarget } from "./console-targets";
import { sectionHeading } from "./section-heading";

/** Registers the approval only for the account and page that opened the request. */
export function registerScopedApproval(registry: WindowRegistry, request: ScopedApproval): WindowTarget {
  const target = { section: "settings", kind: "scoped-approval", ref: "" };
  registry.register({
    section: target.section, kind: target.kind, title: "Approve this action", icon: ICONS.lock,
    persist: false, shareable: false, navigation: () => undefined, route: suffixRoute(["approval"]),
    mount(context) {
      sectionHeading(context, "Approve this action");
      return { dispose: mountScopedApproval(context.body, request, () => {
        context.close();
        context.open(consoleTarget);
      }) };
    },
  });
  return target;
}
