// SPDX-License-Identifier: AGPL-3.0-only
/** Opens live documentation fragments in the same reader the canvas uses. */
import type { ToastController } from "../../../../../packages/ui/src/toast";
import { viewIcon, lineIcon } from "../../canvas/views/icons";
import { onDemand } from "../../on-demand";
import type { WindowRegistry, WindowTarget } from "../registry";

/** Checks the published page slug before it becomes a path to the document server. */
const PAGE = /^[a-z0-9]+(?:[-/][a-z0-9]+)*$/;

/** Returns the canonical target for a page or a heading in that page. */
export function docsPageTarget(page: string, heading = ""): WindowTarget {
  return { section: "docs", kind: "page", ref: heading ? `${page}#${heading}` : page === "index" ? "" : page };
}

/** Registers the documentation index, its pages and heading links. */
export function registerDocs(registry: WindowRegistry, toast: ToastController): void {
  registry.register({
    section: "docs", kind: "page", title: "Docs", ownHeading: true, icon: lineIcon(viewIcon("docs")), navigation: () => "",
    route: {
      format(ref) {
        const [page, heading] = ref.split("#");
        const parts = page ? page.split("/") : [];
        return heading ? [...parts, "@", heading] : parts;
      },
      parse(parts) {
        if (!parts.length) return "";
        const at = parts.indexOf("@");
        const slug = (at < 0 ? parts : parts.slice(0, at)).join("/");
        if (!PAGE.test(slug)) return undefined;
        if (at < 0) return slug;
        const heading = parts[at + 1];
        return at === parts.length - 2 && heading && !heading.includes("#") ? `${slug}#${heading}` : undefined;
      },
    },
    async mount(context) {
      const [page, heading] = context.target.ref.split("#");
      const slug = page || "index";
      const { mountDocsReader } = await onDemand(() => import("../../canvas/docs/docs-body.on-demand"));
      if (context.signal.aborted) return { dispose() {} };
      // The page scrolls in the window's own content, so the header's blur, the bars' blur and the title pill work as on any page.
      context.body.classList.add("sh-docs");
      const stop = mountDocsReader({
        scroller: context.body,
        open(next, id) {
          if (!PAGE.test(next)) return false;
          context.open(docsPageTarget(next, id));
          return true;
        },
        failed() { toast.show({ message: "The page couldn't load. Check your connection and try again.", tone: "error" }); },
      }, slug, context.body, heading);
      return { dispose: stop };
    },
  });
}
