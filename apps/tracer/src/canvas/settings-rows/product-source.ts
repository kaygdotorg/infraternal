// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the product backs in the Settings rows (issue #304), and nothing else. A setting appears in the table (`catalog.ts`) before
 * the server can store it; it gets a control here only once something real stands behind it. That includes the API key inactivity limit and the browser admin window, which each need the owner's passkey. The server's
 * App Windows feature (`server-features.ts`, owner only, #146), plus the
 * client-side panels (Appearance, Window sizes, Shortcuts, ...), which the table reuses and which need no backing here.
 *
 * The settings that wait for a server setting, each to be an issue of its own: connection-keys, machine-identity, renewal-window,
 * name-suffix, browser-session, add-link, join-code, install-mode, sign-in-account, join-mesh, renew-early, scrollback-lines,
 * multiplexer-offer; and the lists behind Access, Connections, Published Services and the Devices window. (The Updates window
 * is filled by the live update source, `../updates/source.ts`, and appears with it.)
 */
import type { SettingsSource } from "../views/settings-body.on-demand";
import { onDemand } from "../../on-demand";
import { createRowsSource } from "./source";
import { appWindowsBacking, type FeatureLink } from "./server-features";
import { groupKeys, type KeysSource } from "./keys";
import { lookBridge } from "../themes/controller";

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

/**
 * The signed-in person's API keys, read from and revoked on the server over the same-origin session (`/auth/api-list`,
 * `/auth/api-revoke`). Read once when the window draws and again after a revoke: nothing polls. A refusal becomes one plain
 * sentence, because the generic sign-in wording of `auth.ts` does not fit a key list.
 */
const keys: KeysSource = {
  list: async () => {
    try { return groupKeys(await (await auth()).listApiKeys(), Math.floor(Date.now() / 1000)); }
    catch { throw new Error("Couldn't load your keys."); }
  },
  revoke: async (id) => {
    try { await (await auth()).revokeApiKey(id); }
    catch { throw new Error("Couldn't revoke this key. It may already be gone."); }
  },
};

/**
 * The Ligatures row: the account look's switch (J1854). It is read and saved through the look bridge, so it follows the account to every device
 * and applies at once to every open terminal. Nothing remote is needed, so a write never fails; before the look has started the row has no value.
 */
export const ligaturesBacking: typeof keyLifetime = {
  read: async () => lookBridge()?.ligatures(),
  write: async (value) => {
    if (typeof value !== "boolean") return "Choose on or off. Still using the old value.";
    lookBridge()?.setLigatures(value);
  },
};

/** The open-source licence applies to the software. */
const data: NonNullable<SettingsSource["data"]> = (component, group) => component === "about" && group === "licences"
  ? { facts: [{ title: "infraternal", rows: [{ key: "Licence", value: "AGPL-3.0-only" }] }] }
  : undefined;

/**
 * The rows of Settings with what the product can store. `admin` is whether the viewer sees the administrator rows; `features`
 * reaches the server's feature switches (App Windows) over the canvas connection, and without it those rows show no control.
 */
export const createProductRows = (admin: () => boolean, features?: FeatureLink, people = false) => {
  const appWindows = features ? appWindowsBacking(features) : undefined;
  const backing: NonNullable<SettingsSource["backing"]> = (id) => id === "app-key" ? keyLifetime : id === "admin-window" ? adminWindow : id === "app-windows" ? appWindows : id === "ligatures" ? ligaturesBacking : undefined;
  return createRowsSource({ admin, backing, data, keys: (comp, group) => comp === "you" && group === "apps" ? keys : undefined, ...(people ? { people: renderPeople } : {}) });
};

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
