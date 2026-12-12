// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The unfinished-setup line on the signed-in page (#801 U5, D498; orch GO 2026-12-12 on review
 * P2-B). `roster-setup.ts` decides when the server's setup is unfinished; this draws it.
 *
 * The line is one persistent toast in the shared toast surface (TASTE "No rogue notifications"
 * and "Pending actions come to the person"): it says {@link SETUP_LINE} for as long as the setup
 * is unfinished, cannot be swiped away (it is a state, not news), and leaves by itself once a
 * roster exists. While quiet attempts run it carries the clock glyph (waiting, not done); once
 * they gave up it carries the alert glyph and a Retry action that starts them again. A later
 * sign-in that may not sign shows the line alone.
 */
import { ICON_ALERT, ICON_CLOCK } from "../../../../packages/ui/src/icons";
import type { ToastController } from "../../../../packages/ui/src/toast";
import { retryRosterSetup, SETUP_LINE, SETUP_RETRY, type SetupPhase, watchRosterSetup } from "../roster-setup";

/** The toast key: every phase updates one toast in place instead of stacking a second. */
export const SETUP_NOTICE_KEY = "roster-setup";

/** What the line shows in each phase; `undefined` is no line. */
export function setupNotice(phase: SetupPhase): { icon: string; retry: boolean } | undefined {
  if (phase === "none") return undefined;
  return { icon: phase === "stopped" ? ICON_ALERT : ICON_CLOCK, retry: phase === "stopped" };
}

/**
 * Keep the setup line on `toast` in step with the setup phase, and ask the server again whenever
 * the page is shown (`recheck`). Returns the call that takes the line down and stops listening.
 */
export function watchSetupNotice(toast: ToastController, recheck: () => void): () => void {
  let shown: string | undefined;
  const off = watchRosterSetup((phase) => {
    const notice = setupNotice(phase);
    if (!notice) {
      if (shown !== undefined) toast.dismiss(shown);
      shown = undefined;
      return;
    }
    shown = toast.show({
      key: SETUP_NOTICE_KEY, message: SETUP_LINE, duration: 0, icon: notice.icon,
      ...(notice.retry ? { action: { label: SETUP_RETRY, onSelect: () => { void retryRosterSetup(); } } } : {}),
    });
  });
  const onVisible = (): void => { if (document.visibilityState === "visible") recheck(); };
  document.addEventListener("visibilitychange", onVisible);
  return () => {
    off();
    document.removeEventListener("visibilitychange", onVisible);
    if (shown !== undefined) toast.dismiss(shown);
    shown = undefined;
  };
}
