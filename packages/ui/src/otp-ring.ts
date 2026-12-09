// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The countdown ring of a one-time code (D455) and the one clock that renews every code on the page.
 *
 * What wakes up (owner rule 2026-12-02, battery first):
 * - the ring is one Web Animation of 60 steps over the 30 seconds of a code, so the page repaints a 20 px icon twice a
 *   second, and only while a ring is drawn, connected and the page is visible. A smooth ring would repaint every frame
 *   (120 times a second on a ProMotion phone) for no gain in meaning;
 * - the clock is a single timeout, set for the next 30-second boundary, and only while someone watches and the page is
 *   visible. A page in the background has no timer at all; coming back renews everything once.
 */
import { TOTP_PERIOD_MS as OTP_PERIOD_MS, totpRemaining as otpRemaining } from "./totp";

/** The SVG namespace. */
const SVG = "http://www.w3.org/2000/svg";
/** The ring's size in viewBox units and its stroke; the radius leaves room for the stroke inside the box. */
const BOX = 20, STROKE = 2.25, RADIUS = (BOX - STROKE) / 2, CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/** Callbacks that want to know when a new code starts. */
const watchers = new Set<() => void>();
/** The one shared tick timer, running only while some ring is on screen. */
let timer: number | undefined;

/** Sets the timeout for the next boundary when there is something to wake and the page can be seen. */
function arm(): void {
  if (timer !== undefined || watchers.size === 0 || document.hidden) return;
  // A few milliseconds past the boundary, so a clock that reads slightly early never draws the old code again.
  timer = window.setTimeout(() => { timer = undefined; fire(); }, otpRemaining(Date.now()) + 15);
}

/** Tells every watcher that a new period began, then waits for the next one. */
function fire(): void {
  for (const watcher of [...watchers]) watcher();
  arm();
}

/** Pauses the clock while the page is hidden and renews every code once when it shows again. */
const onVisibility = (): void => {
  if (document.hidden) { window.clearTimeout(timer); timer = undefined; return; }
  fire();
};
/** Whether `onVisibility` is listening: set on the first watcher, so loading this module touches no page. */
let listening = false;

/** Calls `callback` at the start of every code period while the page is visible; returns the stop. */
export function watchOtp(callback: () => void): () => void {
  if (!listening) { listening = true; document.addEventListener("visibilitychange", onVisibility); }
  watchers.add(callback);
  arm();
  return () => {
    watchers.delete(callback);
    if (watchers.size === 0) { window.clearTimeout(timer); timer = undefined; }
  };
}

/** A built ring: put `root` in a row, call `sync` when it is shown and at each new period. */
export interface OtpRing { readonly root: SVGElement; sync(): void }

/** Builds a ring that empties over the rest of the current period and turns to the warning colour for the last five seconds. */
export function createOtpRing(): OtpRing {
  const root = document.createElementNS(SVG, "svg");
  root.setAttribute("class", "ui-otp-ring");
  root.setAttribute("viewBox", `0 0 ${BOX} ${BOX}`);
  root.setAttribute("aria-hidden", "true");
  const track = document.createElementNS(SVG, "circle");
  const arc = document.createElementNS(SVG, "circle");
  for (const [circle, name] of [[track, "ui-otp-track"], [arc, "ui-otp-arc"]] as const) {
    circle.setAttribute("class", name);
    circle.setAttribute("cx", String(BOX / 2));
    circle.setAttribute("cy", String(BOX / 2));
    circle.setAttribute("r", String(RADIUS));
  }
  // The arc starts at twelve o'clock and its dash is the time left.
  arc.setAttribute("transform", `rotate(-90 ${BOX / 2} ${BOX / 2})`);
  arc.setAttribute("stroke-dasharray", String(CIRCUMFERENCE));
  root.append(track, arc);
  let animation: Animation | undefined;
  return {
    root,
    sync() {
      animation?.cancel();
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
        // Reduced motion still shows how much is left, as a still arc that the next period redraws.
        arc.setAttribute("stroke-dashoffset", String(CIRCUMFERENCE * (1 - otpRemaining(Date.now()) / OTP_PERIOD_MS)));
        return;
      }
      arc.removeAttribute("stroke-dashoffset");
      const elapsed = OTP_PERIOD_MS - otpRemaining(Date.now());
      animation = arc.animate(
        [
          { strokeDashoffset: 0, stroke: "var(--accent)", offset: 0 },
          { strokeDashoffset: CIRCUMFERENCE * (25 / 30), stroke: "var(--accent)", offset: 25 / 30 },
          { strokeDashoffset: CIRCUMFERENCE * (25 / 30), stroke: "var(--warn)", offset: 25 / 30 + 0.0001 },
          { strokeDashoffset: CIRCUMFERENCE, stroke: "var(--warn)", offset: 1 },
        ],
        { duration: OTP_PERIOD_MS, delay: -elapsed, easing: "steps(60, end)", fill: "both" },
      );
    },
  };
}
