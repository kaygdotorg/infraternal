// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The inside of Settings › Machines › Updates (#211, S5): what this server's update is doing, the settings that steer it,
 * the buttons the owner can press, and the history. It is drawn from an `UpdatesSource` and repaints when the source
 * says something changed, so the window needs nothing else.
 *
 *   Status       ✓ Up to date                       one row, the value is the state; pressing it checks now
 *   Running      0.4.2 · stable
 *   Last checked 2 minutes ago
 *   [Update now] [Check now] [Roll back]            only the buttons that can act are enabled
 *   Channel      ( Stable | Edge )                  the shared settings rows
 *   Automatic updates  [on]
 *   Quiet window  5 min
 *   History      0.5.0 installed · from 0.4.2 · 2 hours ago
 *
 * Roll back is offered for 24 hours after an install, asks first and says what is lost (D295). Switching to Edge asks first too and
 * names the risk. Every call needs the owner or an administrator, and a change needs a fresh sign-in; the server says no in a sentence and the window shows it under the
 * buttons: an update never raises a toast (owner, 2026-11-22). On demand (D188): Settings loads this with the window.
 */
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { createSettingRow } from "../../../../../packages/ui/src/setting-row";
import { createButton } from "../../../../../packages/ui/src/button-label";
import { heading } from "../../../../../packages/ui/src/settings-panels";
import type { SettingValue, ValueSpec } from "../../../../../packages/ui/src/setting-value";
import { mountConfirmTip } from "../../../../../packages/ui/src/tooltip";
import { el } from "../dom";
import { TYPING_CAP_MINUTES, type Channel, type UpdatesSource } from "./source";
import { ago, buttons, edgeConfirm, historyLine, rollbackConfirm, rollbackOffered, statusLine } from "./words";

/** The channel: stable by default, edge opt-in and "may break" (D185, D186). */
const CHANNEL: ValueSpec = { kind: "choice", default: "stable", options: [{ id: "stable", label: "Stable" }, { id: "edge", label: "Edge" }] };
/** Whether a downloaded update installs by itself (D251: on unless the owner turns it off). */
const AUTOMATIC: ValueSpec = { kind: "switch", default: true };
/** How long nothing may be typed before an update applies (the quiet window of the plan: 5 minutes). */
const QUIET: ValueSpec = { kind: "duration", unit: "min", default: 5, min: 1, max: 120 };

/** How many history lines the window shows before "older ones are kept". */
const HISTORY_SHOWN = 8;

/** Makes a button of the shared button style with a plain verb as its label. */
function button(label: string, kind: "primary" | "secondary"): HTMLButtonElement {
  return createButton(label, kind, "cl-up-button");
}

/** Draws the Updates window into `pane`. Returns the cleanup. */
export function renderUpdates(pane: HTMLElement, source: UpdatesSource): () => void {
  const root = el("div", "ui-sp cl-up");
  const status = createKeyValueList("Updates");
  const detail = el("p", "cl-up-detail");
  /** The sentence of the last refusal, until the next press or change of state. */
  const refusal = el("p", "cl-up-refusal");
  refusal.setAttribute("role", "status");
  refusal.hidden = true;
  const actions = el("div", "cl-up-actions");
  const apply = button("Update now", "primary");
  const check = button("Check now", "secondary");
  const back = button("Roll back", "secondary");
  actions.append(apply, check, back);

  const settings = el("div", "ui-setting-list ui-row-card");
  // The shared setting rows are inline; their help belongs to one note below the card.
  const settingsNote = el("div", "ui-row-card-note");
  const refuse = (error: unknown): string => (error instanceof Error ? error.message : "Update action failed. Check your connection and try again.");
  const channel = createSettingRow({
    id: "update-channel", title: "Channel", spec: CHANNEL, value: source.facts().channel,
    explain: "Stable is the tested release. Edge gets every build first and may break.",
    layout: "inline",
    onSave: (v: SettingValue) => {
      if (v !== "edge") return source.setChannel(v as Channel).then(() => undefined, refuse);
      // Edge asks first, naming the risk (owner, 2026-11-22). Staying on Stable puts the switch back; nothing was sent.
      return new Promise<string | void>((resolve) => {
        let answered = false;
        const settle = (work?: Promise<string | void>): void => { if (answered) return; answered = true; if (work) void work.then(resolve); else { channel.set("stable"); resolve(); } };
        mountConfirmTip(channel.root, { ...edgeConfirm(), named: true, onConfirm: () => settle(source.setChannel("edge").then(() => undefined, refuse)), onCancel: () => settle() });
      });
    },
  });
  const automatic = createSettingRow({
    id: "update-automatic", title: "Automatic updates", spec: AUTOMATIC, value: source.facts().automatic,
    explain: "Install a downloaded update by itself once nobody is typing. When off, it waits until you choose Update now.",
    layout: "inline",
    onSave: (v: SettingValue) => source.setAutomatic(v === true).then(() => undefined, refuse),
  });
  const quiet = createSettingRow({
    id: "update-quiet", title: "Quiet window", spec: QUIET, value: source.facts().quietMinutes,
    explain: `An update installs only after nobody has typed or opened a session for this long. Updates wait at most ${TYPING_CAP_MINUTES} minutes while you type.`,
    layout: "inline",
    onSave: (v: SettingValue) => source.setQuietMinutes(Number(v)).then(() => undefined, refuse),
  });
  channel.root.classList.add("ui-list-tint");
  automatic.root.classList.add("ui-list-tint");
  quiet.root.classList.add("ui-list-tint");
  settings.append(channel.root, automatic.root, quiet.root);
  if (channel.note) settingsNote.append(channel.note);
  if (automatic.note) settingsNote.append(automatic.note);
  if (quiet.note) settingsNote.append(quiet.note);

  const historyHead = heading("History");
  const history = createKeyValueList("Update history");
  const older = el("p", "cl-settings-later");
  root.append(status.root, detail, actions, refusal, settings, settingsNote, historyHead, history.root, older);
  pane.append(root);

  /** Runs one update action; a refusal (not permitted, no fresh sign-in, nothing to do) is said under the buttons, in the server's sentence. */
  const run = (work: () => Promise<void>): void => {
    refusal.hidden = true;
    void work().catch((error: unknown) => { refusal.textContent = refuse(error); refusal.hidden = false; });
  };

  apply.addEventListener("click", () => run(() => source.apply()));
  check.addEventListener("click", () => run(() => source.check()));
  back.addEventListener("click", () => {
    const { rollback } = source.facts();
    if (!rollback.available || !rollbackOffered(rollback, Date.now())) return;
    mountConfirmTip(back, { ...rollbackConfirm(rollback.to, rollback.lost), named: true, onConfirm: () => run(() => source.rollback(rollback)) });
  });

  const paint = (): void => {
    const facts = source.facts();
    const now = Date.now();
    const line = statusLine(facts.state, facts.quietMinutes, facts.automatic, now);
    const can = buttons(facts, now);
    const rows: KeyValueRow[] = [
      { key: "Status", value: line.value, ...(line.mark ? { mark: line.mark } : {}), ...(line.meter !== undefined ? { meter: line.meter } : {}),
        ...(can.check ? { press: { tip: "Check for updates now", run: () => run(() => source.check()) } } : {}) },
      { key: "Running", value: facts.running },
      { key: "Channel", value: facts.channel },
    ];
    if (facts.checkedAt !== undefined) rows.push({ key: "Last checked", value: ago(facts.checkedAt, now) });
    status.set(rows);
    detail.textContent = line.detail ?? "";
    detail.toggleAttribute("hidden", !line.detail);
    detail.dataset.tone = line.mark ?? "";
    apply.disabled = !can.apply;
    check.disabled = !can.check;
    back.disabled = !can.rollback;
    back.dataset.tip = rollbackOffered(facts.rollback, now) && facts.rollback.available ? `Go back to ${facts.rollback.to}` : "Roll back is offered for 24 hours after an update";
    // A value the owner is typing is left alone: only a different stored value is put on screen.
    if (channel.value() !== facts.channel) channel.set(facts.channel);
    if (automatic.value() !== facts.automatic) automatic.set(facts.automatic);
    if (quiet.value() !== facts.quietMinutes) quiet.set(facts.quietMinutes);
    history.set(facts.history.slice(0, HISTORY_SHOWN).map((entry): KeyValueRow => {
      const text = historyLine(entry, now);
      return { key: text.title, value: ago(entry.at, now), hint: text.sub.split("\n").slice(1).join(" ") || (entry.from ? `from ${entry.from}` : "") };
    }));
    historyHead.hidden = history.root.hidden = facts.history.length === 0;
    older.textContent = facts.history.length > HISTORY_SHOWN ? `${facts.history.length - HISTORY_SHOWN} older updates are kept.` : "";
    older.toggleAttribute("hidden", !older.textContent);
  };
  paint();
  const stop = source.onChange(paint);
  return () => { stop(); channel.dispose(); automatic.dispose(); quiet.dispose(); status.dispose(); history.dispose(); root.remove(); };
}
