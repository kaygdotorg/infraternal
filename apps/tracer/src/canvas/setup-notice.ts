// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The unfinished-setup line on the signed-in page (#801 U5, D498; orch GO 2026-12-12 on review
 * P2-B, wording approved for review P3-2). `roster-setup.ts` decides when the server's setup is
 * unfinished; this draws it.
 *
 * The line is one persistent toast in the shared toast surface (TASTE "No rogue notifications"
 * and "Pending actions come to the person"): it stays for as long as the setup is unfinished,
 * cannot be swiped away (it is a state, not news), and leaves by itself once a roster exists.
 * While quiet attempts run it says "Finishing server setup…" with the clock glyph (waiting, not
 * done). Once they gave up, and on the owner's later sign-in, it says the server isn't fully set up,
 * with the alert glyph and the owner's "Finish setup" action; anyone else is asked to ask the owner,
 * with no action. The action runs the owner's setup ceremony, which asks the person to
 * authenticate: meanwhile the line says "Waiting for you to authenticate…" (orch Q2, 2026-12-12).
 * When a passkey prompt right after making the passkey needs a fresh press, the line says "One more
 * step to finish setting up." with "Continue" (r4 review P3-2), whose press runs that prompt. A
 * "Finish setup" press that made nothing says why: the server could not be reached, or setup is
 * ready and the next press finishes it (r6 P3-F).
 */
import { ICON_ALERT, ICON_CLOCK } from "../../../../packages/ui/src/icons";
import type { ToastController } from "../../../../packages/ui/src/toast";
import {
  runSetupCeremony, SETUP_ASK_OWNER, SETUP_AUTHENTICATE, SETUP_FINISHING, SETUP_ONE_MORE, SETUP_UNFINISHED, setupAction, type SetupPhase,
  setupPressNote, watchRosterSetup,
} from "../roster-setup";

/** The toast key: every phase updates one toast in place instead of stacking a second. */
export const SETUP_NOTICE_KEY = "roster-setup";

/**
 * What the line shows in `phase`: its words, its glyph and the label of its action (`action`, from
 * `setupAction`, absent for no action); `undefined` is no line.
 */
export function setupNotice(
  phase: SetupPhase, action = setupAction(), note = setupPressNote(),
): { message: string; icon: string; action?: string } | undefined {
  if (phase === "none") return undefined;
  if (phase === "finishing") return { message: SETUP_FINISHING, icon: ICON_CLOCK };
  if (phase === "authenticating") return { message: SETUP_AUTHENTICATE, icon: ICON_CLOCK };
  // A step that needs one more press: the press is the person's next move, so the alert glyph.
  if (phase === "continue") return action ? { message: SETUP_ONE_MORE, icon: ICON_ALERT, action } : undefined;
  // Given up, or a later sign-in: the owner can finish it; anyone else can only ask the owner.
  // After a press that made nothing, the owner's line says why (r6 P3-F).
  return action ? { message: note ?? SETUP_UNFINISHED, icon: ICON_ALERT, action } : { message: SETUP_ASK_OWNER, icon: ICON_ALERT };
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
    // The action runs the ceremony straight from the click, so the passkey prompt keeps the activation.
    shown = toast.show({
      key: SETUP_NOTICE_KEY, message: notice.message, duration: 0, icon: notice.icon,
      ...(notice.action ? { action: { label: notice.action, onSelect: () => { void runSetupCeremony(); } } } : {}),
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
