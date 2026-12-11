// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Mock data for the fill menu mockup (#830 B4, D452). Packaged only by the preview build.
 *
 * The menu is made by the real fill flow (`fill/flow.ts`) over the release test double (`fill/release-double.ts`) and a
 * fake page, so the mockup shows what the flow would decide, not hand-drawn states. The address picks the case:
 *
 * - `?state=choose` (default): `login.example.com`, two exact logins and one saved for `example.com`;
 * - `?state=locked`, `?state=absent`: Secrets locked, no infraternal tab;
 * - `?state=no-match`: a page nothing is saved for;
 * - `?state=insecure`: a plain HTTP page;
 * - `?state=port`: `login.example.com:8443`, one login saved for that port (the menu names the port);
 * - `?state=user-only`: `forms.shop.co.uk`, a form that asks only for a user name, so one login of three has nothing to fill;
 * - `?state=many`: 50 logins with long titles for a long punycode host, to show the line stays in view;
 * - `?state=punycode`: `еxample.com` with a Cyrillic "е", which the browser spells `xn--xample-2of.com`; no match;
 * - `&theme=ink` or `&theme=paper` picks the product theme; with neither the system decides between the two.
 */
import { THEMES, applyTheme } from "../../../packages/ui/src/themes";
import { installFocusRing } from "../../../packages/ui/src/focus-ring";
import { renderFillMenu } from "./fill-menu";
import { fillChosen, openMenu, type FillPage } from "./fill/flow";
import type { FieldKind } from "./fill/forms";
import { releaseDouble } from "./fill/release-double";
import { parseSuffixList } from "./fill/suffix-list";

/** The page address's options: `state` and `theme`. */
const params = new URLSearchParams(location.search);
/** Ink or Paper: the one asked for, else the one matching the system's light or dark setting. */
const theme = params.get("theme") === "paper" || (params.get("theme") !== "ink" && matchMedia("(prefers-color-scheme: light)").matches)
  ? THEMES.paper! : THEMES.ink!;
applyTheme(theme, document.documentElement);
installFocusRing();

/** The host of the `many` case: five punycode labels and a registrable domain, long enough to wrap in the title line. */
const MANY_HOST = "xn--bcher-kva.xn--caf-dma.xn--mnchen-3ya.xn--ber-goa.xn--sdn-wra.xn--e-1fa.bigsite.co.uk";
/** The made-up vault: three logins on one site and one elsewhere, plus the logins the `user-only` and `many` cases use. */
const double = releaseDouble([
  { ref: "personal/1", title: "Example", username: "alex@example.com", password: "mock-1", otp: "482913", urls: ["https://login.example.com"] },
  { ref: "work/2", title: "Example (work)", username: "alex@work.example", password: "mock-2", urls: ["https://login.example.com/sso"] },
  { ref: "personal/3", title: "Example forum", username: "alex", password: "mock-3", urls: ["https://example.com"] },
  { ref: "personal/4", title: "Bank", username: "alex", password: "mock-4", urls: ["https://bank.co.uk"] },
  { ref: "dev/5", title: "Example (dev server)", username: "alex", password: "mock-5", otp: "771205", urls: ["https://login.example.com:8443"] },
  { ref: "shared/6", title: "Shop (shared password)", password: "mock-6", urls: ["https://forms.shop.co.uk"] },
  { ref: "shop/7", title: "Shop", username: "alex", password: "mock-7", urls: ["https://forms.shop.co.uk"] },
  { ref: "shop/8", title: "Shop (work)", username: "sam", password: "mock-8", urls: ["https://forms.shop.co.uk"] },
  ...Array.from({ length: 50 }, (_, i) => ({
    ref: `many/${i + 1}`, title: `Account ${i + 1} with a title as long as a hostile tab can make it, going on and on`, username: `user-${i + 1}@bigsite.example`,
    password: `mock-m${i + 1}`, ...(i % 7 === 3 ? { otp: "553018" } : {}), urls: [`https://${MANY_HOST}`],
  })),
], { suffixes: parseSuffixList("com\nco.uk\nuk\n") });

/** Each case: the page's address and the double's state. A fake page has a user name, password and code field unless the case says otherwise. */
const cases: Record<string, { url: string; status?: "absent" | "locked"; fields?: FieldKind[] }> = {
  choose: { url: "https://login.example.com/signin" },
  locked: { url: "https://login.example.com/signin", status: "locked" },
  absent: { url: "https://login.example.com/signin", status: "absent" },
  "no-match": { url: "https://shop.example.org/account/login" },
  insecure: { url: "http://login.example.com/signin" },
  punycode: { url: "https://xn--xample-2of.com/login" },
  port: { url: "https://login.example.com:8443/signin" },
  "user-only": { url: "https://forms.shop.co.uk/login", fields: ["username"] },
  many: { url: `https://${MANY_HOST}/login` },
};
/** The case the address asked for; an unknown name shows the list. */
const chosen = cases[params.get("state") ?? "choose"] ?? cases.choose!;
double.status = chosen.status ?? "ready";

/** The fields the fake page offers: a user name, a password and a code unless the case says otherwise. */
const fields: FieldKind[] = chosen.fields ?? ["username", "password", "otp"];
/** The fake page the person "is on": scanning finds `fields`, filling reports them filled and writes nothing. */
const page: FillPage = {
  url: chosen.url,
  topLevel: true,
  scan: async () => ({ fields }),
  fill: async (values) => ({ filled: Object.keys(values) as FieldKind[], skipped: [] }),
};
/** What the flow needs: the double and a small suffix list. */
const deps = { release: double, match: { suffixes: parseSuffixList("com\norg\nco.uk\nuk\n") } };

/** The pop-up's one element; the menu is drawn into it. */
const root = document.querySelector<HTMLElement>("#menu")!;
/** What the real flow decides to show for this case. */
const menu = await openMenu(page, deps);
renderFillMenu(root, menu, {
  // The real pop-up closes once the page is filled; the mockup marks the outcome for the capture and stays open.
  fill: (ref) => {
    if (menu.state !== "choose") return;
    void fillChosen(page, menu, ref, deps).then((result) => { root.dataset.filled = result.state; });
  },
  openApp: () => { root.dataset.opened = "true"; },
});
document.documentElement.dataset.ready = "true";
