// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the product backs in the Settings rows (issue #304), and nothing else. A setting appears in the table (`catalog.ts`) before
 * the server can store it; it gets a control here only once something real stands behind it. That includes the API key inactivity limit and the browser admin window, which each need the owner's passkey. The server's
 * App Windows feature (`server-features.ts`, owner only, #146), plus the
 * client-side panels (Appearance, Window sizes, Shortcuts, ...), which the table reuses and which need no backing here.
 *
 * The settings that wait for a server setting, each to be an issue of its own: connection-keys, host-identity, renewal-window,
 * name-suffix, browser-session, add-link, join-code, install-mode, sign-in-account, join-mesh, renew-early, scrollback-lines,
 * multiplexer-offer; and the lists behind Access, Connections, Published Services and the Devices window. (The Updates window
 * is filled by the live update source, `../updates/source.ts`, and appears with it.)
 */
import type { SettingsSource } from "../views/settings-body.on-demand";
import { onDemand } from "../../on-demand";
import { createRowsSource } from "./source";
import { lookBridge } from "../themes/controller";
import type { VaultSource } from "../../shell/sections/secrets-source";
import { setUpdatesSource, updatesSource } from "../updates/source";
import { previewUpdatesSource } from "../updates/double.preview";

/** True only in builds made with INFRATERNAL_CLUSTERS_PREVIEW=1 (see build.ts); undefined under `bun test`. */
declare const __CLUSTERS_PREVIEW__: boolean;

/**
 * In a preview build opened with `?updates=<scene>`, register the updates double (`double.preview.ts`) so the Updates window
 * shows that scene (#935). Nothing in a production build: the define is false there and `build.ts` empties the module.
 */
function previewUpdates(): void {
  if (typeof __CLUSTERS_PREVIEW__ === "undefined" || !__CLUSTERS_PREVIEW__ || !previewUpdatesSource || updatesSource()) return;
  const source = previewUpdatesSource(new URLSearchParams(location.search).get("updates"));
  if (source) setUpdatesSource(source);
}

/** Durations are held in minutes (packages/ui/src/setting-value.ts); the server stores whole days. */
const DAY = 1440;
const auth = () => onDemand(() => import("../../auth"));

/** The "Keys Last" setting: the server's API key lifetime in days, shown and edited in minutes. */
const keyLifetime: NonNullable<ReturnType<NonNullable<SettingsSource["backing"]>>> = {
  read: async () => { const days = await (await auth()).readKeyLifetime(); return days === undefined ? undefined : days * DAY; },
  write: async (value) => {
    const days = Number(value) / DAY;
    // The server stores whole days; the row has already checked the range.
    if (!Number.isInteger(days)) return "Use whole days. Still using the old value.";
    const { writeKeyLifetime } = await auth();
    const { deviceName } = await onDemand(() => import("../../onboarding"));
    await writeKeyLifetime(days, deviceName());
  },
};

/** The new shell's admin-window row can read and write the server's whole-minute value. */
const adminWindow: typeof keyLifetime = {
  read: async () => (await auth()).readAdminWindow(),
  write: async (value) => {
    const minutes = Number(value);
    if (!Number.isInteger(minutes) || minutes < 5 || minutes > 1440) return "Use a whole number from 5 to 1440 minutes.";
    const { writeAdminWindow } = await auth();
    const { deviceName } = await onDemand(() => import("../../onboarding"));
    await writeAdminWindow(minutes, deviceName());
  },
};

/** The open-source licence applies to the software. */
const data: NonNullable<SettingsSource["data"]> = (component, group) => component === "about" && group === "licences"
  ? { facts: [{ title: "infraternal", rows: [{ key: "Licence", value: "AGPL-3.0-only" }] }] }
  : undefined;

/**
 * The rows of Settings with what the product can store. `admin` is whether the viewer sees the administrator rows.
 *
 * The server-wide Screen Sharing switch (the server's `desktop` feature, `server-features.ts`) is not backed any more: screen
 * sharing can't run until it has a private path (#893, D422, D491), so its window shows a note instead of a switch.
 *
 * `secrets` reads the account's vault source; the Secrets Unlock window draws this device's preset (#830, D503) whenever it
 * returns a source that is not `unavailable`. It is a reader, not a value, because the live source is built after these rows
 * (`product.ts` loads the vault module on demand, D188), and the window must appear once it exists.
 */
export const createProductRows = (admin: () => boolean, people = false, secrets?: () => VaultSource | undefined) => {
  previewUpdates();
  const backing: NonNullable<SettingsSource["backing"]> = (id) => id === "app-key" ? keyLifetime : id === "admin-window" ? adminWindow : undefined;
  return createRowsSource({
    admin, backing, data, value: liveValue,
    ...(people ? { people: renderPeople } : {}),
    ...(secrets ? { secretsPreset: {
      shown: () => { const source = secrets(); return source !== undefined && source.status() !== "unavailable"; },
      render: renderSecretsPreset(secrets),
    } } : {}),
  });
};

/**
 * The Secrets Unlock window (#830, D503): this device's preset, drawn by its own chunk the first time the window draws
 * (D188). A chunk that fails to load leaves one line saying so.
 */
const renderSecretsPreset = (secrets: () => VaultSource | undefined) => (pane: HTMLElement): (() => void) => {
  let gone = false;
  let stop: (() => void) | undefined;
  void onDemand(() => import("../../shell/sections/secrets-preset-row.on-demand")).then(({ mountSecretsPreset }) => {
    // The window is drawn only while a source exists (`shown`), so a missing one here means the shell is going away.
    const source = secrets();
    if (!gone && source) stop = mountSecretsPreset(pane, source);
  }).catch(() => {
    if (gone) return;
    const line = document.createElement("p");
    line.className = "cl-settings-later";
    line.textContent = "Couldn't load this setting. Reopen this window to try again.";
    pane.append(line);
    stop = () => line.remove();
  });
  return () => { gone = true; stop?.(); };
};

/**
 * The value ⌘K shows beside a setting that a panel saves rather than a backing: Ligatures is the account look's switch (J1854), so its
 * hint reads the look. Before the look has started, and for every other setting, the hint shows the default.
 */
const liveValue: NonNullable<Parameters<typeof createRowsSource>[0]["value"]> = (setting, standard) =>
  setting.id === "ligatures" ? lookBridge()?.ligatures() ?? standard : standard;

/** Load the roster and its panel only when the administrator opens People. */
const renderPeople: SettingsSource["render"] = (_section, pane, cx) => {
  let disposed = false;
  let stop: (() => void) | undefined;
  let invite: (() => void) | undefined;
  let inviteWhenReady = false;
  const openInvite = (): void => { if (invite) invite(); else inviteWhenReady = true; };
  window.addEventListener("tracer:people-invite", openInvite);
  const loading = document.createElement("p");
  loading.setAttribute("role", "status");
  loading.textContent = "Loading people";
  pane.append(loading);
  void onDemand(() => import("../people/mount.on-demand")).then(async ({ mountPeople }) => {
    const panel = await mountPeople(pane, cx.core, () => disposed);
    loading.remove();
    if (!panel) return;
    stop = () => panel.dispose();
    invite = () => panel.invite();
    if (inviteWhenReady) invite();
  }).catch(() => {
    loading.textContent = "Couldn't load People. Reopen this window to try again.";
  });
  return () => {
    disposed = true;
    stop?.();
    loading.remove();
    window.removeEventListener("tracer:people-invite", openInvite);
  };
};
