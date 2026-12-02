// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the product backs in the Settings rows (issue #304), and nothing else. A setting appears in the table (`catalog.ts`) before
 * the server can store it; it gets a control here only once something real stands behind it. Today that is one server setting,
 * how long an API key may go unused (`api_key_lifetime_days`, 1 to 365, owner only, changed with a fresh passkey), the server's
 * App Windows feature (`server-features.ts`, owner only, #146), plus the
 * client-side panels (Appearance, Window sizes, Shortcuts, ...), which the table reuses and which need no backing here.
 *
 * The settings that wait for a server setting, each to be an issue of its own: connection-keys, machine-identity, renewal-window,
 * name-suffix, browser-session, add-link, join-code, install-mode, sign-in-account, join-mesh, renew-early, scrollback-lines,
 * multiplexer-offer; and the lists behind Updates, Access, Connections, Published Services and the Devices window.
 */
import type { SettingsSource } from "../views/settings-body.on-demand";
import { onDemand } from "../../on-demand";
import { createRowsSource } from "./source";
import { appWindowsBacking, type FeatureLink } from "./server-features";
import { isBrowserMeshPeerEnabled, setBrowserMeshPeerEnabled } from "../../browser-peer-flag";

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

/** The licences are facts of the product itself, not of a server. */
const data: NonNullable<SettingsSource["data"]> = (component, group) => component === "about" && group === "licences"
  ? { facts: [{ title: "infraternal", rows: [{ key: "Licence", value: "AGPL-3.0-only" }, { key: "Commercial Features", value: "separate licence" }] }] }
  : undefined;

/** The "Browser mesh peer" developer switch (D163, #580): stored per browser, off by default. */
const browserMeshPeer: NonNullable<ReturnType<NonNullable<SettingsSource["backing"]>>> = {
  read: async () => isBrowserMeshPeerEnabled(),
  write: async (value) => { setBrowserMeshPeerEnabled(value === true); },
};

/**
 * The rows of Settings with what the product can store. `admin` is whether the viewer sees the administrator rows; `features`
 * reaches the server's feature switches (App Windows) over the canvas connection, and without it those rows show no control.
 */
export const createProductRows = (admin: () => boolean, features?: FeatureLink, people = false) => {
  const appWindows = features ? appWindowsBacking(features) : undefined;
  const backing: NonNullable<SettingsSource["backing"]> = (id) =>
    id === "app-key" ? keyLifetime : id === "app-windows" ? appWindows : id === "browser-mesh-peer" ? browserMeshPeer : undefined;
  return createRowsSource({ admin, backing, data, ...(people ? { people: renderPeople } : {}) });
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
