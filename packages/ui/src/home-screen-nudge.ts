// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The "Add to Home Screen" nudge for iPhone Safari tabs: why it matters, and three pictured steps (Share, Add to Home Screen, Add).
 *
 * Why it exists (owner, 2026-12-05): Safari deletes a website's data after seven days without a visit, so the offline copy of a person's
 * machines would vanish; a Home Screen app keeps it. The nudge is friendly and rare: only in an iPhone Safari tab (never in the Home
 * Screen app), never on the very first visit, only at a calm moment, and one tap on "Don't show again" ends it for good. The same guide is
 * reachable later from Settings → This device (`homeScreenGuide` with `reminder: false` has no dismissal, only "Done").
 *
 * The decision helpers are plain functions of the environment, so the shell and its checks can ask them without a sheet on screen.
 */

/** Where the person's "don't show again" is kept. */
export const NUDGE_DISMISSED = "infraternal.home-nudge.dismissed";
/** How many separate visits (browser sessions) this device has made. */
const VISITS = "infraternal.visits";
/** Marks this browser session as already counted. */
const COUNTED = "infraternal.visit-counted";

/** True in a Home Screen app (iOS's own flag, or the standalone display mode). */
export function isHomeScreenApp(): boolean {
  return (navigator as Navigator & { standalone?: boolean }).standalone === true || matchMedia("(display-mode: standalone)").matches;
}

/** True in an iPhone's Safari tab: an iPhone, and not the Home Screen app. Another browser on an iPhone (Chrome, Firefox) cannot add a web app the same way, so it is left alone. */
export function isIphoneSafariTab(): boolean {
  const ua = navigator.userAgent;
  return /iPhone/.test(ua) && /Safari\//.test(ua) && !/CriOS|FxiOS|EdgiOS|OPiOS/.test(ua) && !isHomeScreenApp();
}

/** Counts this browser session as one visit (once per session) and returns how many visits there have been. */
export function countVisit(): number {
  try {
    const before = Number(localStorage.getItem(VISITS)) || 0;
    if (sessionStorage.getItem(COUNTED) === "1") return before;
    sessionStorage.setItem(COUNTED, "1");
    localStorage.setItem(VISITS, String(before + 1));
    return before + 1;
  } catch { return 1; }
}

/** True once the person has asked not to be reminded. */
export const nudgeDismissed = (): boolean => { try { return localStorage.getItem(NUDGE_DISMISSED) === "1"; } catch { return false; } };

/** Ends the nudge for good. */
export function dismissNudge(): void { try { localStorage.setItem(NUDGE_DISMISSED, "1"); } catch { /* storage may be blocked: it shows again next time */ } }

/** Whether the nudge may show now: an iPhone Safari tab, not dismissed, and not the first visit. Automated browsers never get it unless `force` asks (review links, checks); the Home Screen app never gets it, forced or not. */
export function nudgeDue(force = false): boolean {
  if (nudgeDismissed() || isHomeScreenApp()) return false;
  if (force) return true;
  if (navigator.webdriver || !isIphoneSafariTab()) return false;
  return countVisit() >= 2;
}

/** The pictured steps: a small drawing of the iOS control, and what to do with it. */
const STEPS: readonly { icon: string; title: string; text: string }[] = [
  { icon: '<path d="M12 15V4m0 0L8.5 7.5M12 4l3.5 3.5"/><path d="M7 11H6a1.5 1.5 0 0 0-1.5 1.5v6A1.5 1.5 0 0 0 6 20h12a1.5 1.5 0 0 0 1.5-1.5v-6A1.5 1.5 0 0 0 18 11h-1"/>', title: "Tap Share", text: "The square with an arrow (under ⋯ on a newer iPhone)." },
  { icon: '<rect x="4.5" y="4.5" width="15" height="15" rx="3.5"/><path d="M12 8.5v7M8.5 12h7"/>', title: "Add to Home Screen", text: "Scroll the list if you do not see it." },
  { icon: '<path d="M5 12.5l4.5 4.5L19 7.5"/>', title: "Tap Add", text: "It opens like an app and keeps your machines offline." },
];

/** Options of the guide. */
export interface HomeScreenGuideOptions {
  /** True for the nudge itself (offers "Don't show again"); false for the copy in Settings (only "Done"). */
  reminder: boolean;
  /** Called when the person closes the guide with a button; `forever` is true after "Don't show again". */
  close(forever: boolean): void;
}

/** Builds the guide's content (for the shared bottom sheet): a friendly heading, the reason in one sentence, three pictured steps, and the buttons. */
export function homeScreenGuide(options: HomeScreenGuideOptions): HTMLElement {
  const root = document.createElement("div");
  root.className = "ui-a2hs";
  const head = document.createElement("div");
  head.className = "ui-a2hs-head";
  const title = document.createElement("h2");
  title.className = "ui-a2hs-title";
  title.textContent = "Keep infraternal on your iPhone";
  const why = document.createElement("p");
  why.className = "ui-a2hs-why";
  why.textContent = "Add it to your Home Screen to use it offline. Safari clears a website's data after 7 days without a visit; a Home Screen app keeps it.";
  head.append(title, why);
  const list = document.createElement("ol");
  list.className = "ui-a2hs-steps";
  STEPS.forEach((step, index) => {
    const item = document.createElement("li");
    item.className = "ui-a2hs-step";
    const picture = document.createElement("span");
    picture.className = "ui-a2hs-pic";
    picture.setAttribute("aria-hidden", "true");
    picture.innerHTML = `<svg viewBox="0 0 24 24">${step.icon}</svg><b>${index + 1}</b>`;
    const words = document.createElement("span");
    words.className = "ui-a2hs-words";
    const strong = document.createElement("strong");
    strong.textContent = step.title;
    const small = document.createElement("span");
    small.textContent = step.text;
    words.append(strong, small);
    // Step 1 is a real button where the browser can share: it opens the system's share sheet for this page, so the person need not hunt for the control (owner, 2026-12-06).
    if (index === 0 && typeof navigator.share === "function") {
      const press = document.createElement("button");
      press.type = "button";
      press.className = "ui-a2hs-press";
      // The iPhone Simulator's share sheet (opened this way) lists no "Add to Home Screen", so the step also says where else to look.
      small.textContent = "Tap here to open Share. If Add to Home Screen is not in its list, use Safari's own Share button (under ⋯ on a newer iPhone).";
      press.append(picture, words);
      press.addEventListener("click", () => { void navigator.share({ title: document.title, url: location.href.split("#")[0] ?? location.href }).catch(() => undefined); });
      item.append(press);
    } else item.append(picture, words);
    list.append(item);
  });
  const buttons = document.createElement("div");
  buttons.className = "ui-a2hs-buttons";
  const done = document.createElement("button");
  done.type = "button";
  done.className = "ui-a2hs-done";
  done.textContent = options.reminder ? "Later" : "Done";
  done.addEventListener("click", () => options.close(false));
  buttons.append(done);
  if (options.reminder) {
    const never = document.createElement("button");
    never.type = "button";
    never.className = "ui-a2hs-never";
    never.dataset.dismissForever = "";
    never.textContent = "Don't show again";
    never.addEventListener("click", () => { dismissNudge(); options.close(true); });
    buttons.prepend(never);
  }
  root.append(head, list, buttons);
  return root;
}
