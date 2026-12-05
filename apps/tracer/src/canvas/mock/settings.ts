/**
 * Mockup Settings: the rows of windows (`settings-rows/source.ts`) with a test double behind them. Every setting is "backed" by
 * memory for the session, and the groups the server cannot list yet are filled with example facts and keys, so the whole of
 * Settings can be seen and tested before the server can say it. The product backs only what its server stores.
 */
import { renderDevices } from "../../../../../packages/ui/src/settings-panels";
import type { SettingValue } from "../../../../../packages/ui/src/setting-value";
import type { SettingsSource } from "../views/settings-body.on-demand";
import type { ViewId } from "../model/types";
import { SETTINGS_MAP, type ComponentDef, type GroupData } from "../settings-rows/catalog";
import { onDemand } from "../../on-demand";
import { createRowsSource } from "../settings-rows/source";
import { groupKeys, type KeysSource } from "../settings-rows/keys";
import type { ApiKeyRow } from "../../auth";
import type { MockWorld } from "./world";

/** Every setting's value, kept for the session so a window that is rebuilt (a role change) keeps what was typed. */
const values = new Map<string, SettingValue>();
/**
 * `?settingread=fail` refuses the first read of "Keys Last" (`app-key`) once, so the browser test can reach the failed-read
 * message and its Try again button (#568). Later reads succeed, as a store that came back does. Test double only.
 */
const failFirstKeyRead = new URLSearchParams(location.search).get("settingread") === "fail";
/**
 * `?settingempty=you.apps` (component.group) gives that window nothing to show: no setting of it has a store and the double
 * lists nothing for it, so the browser test can check that the window is hidden (#568). Test double only.
 */
const emptied = new URLSearchParams(location.search).get("settingempty");
/** Whether the one refused read has happened, so the retry reads normally. */
let keyReadRefused = false;
/** The wording and rules of each setting load on demand, as they do in the product (D188). */
const defs = () => onDemand(() => import("../settings-rows/entries.on-demand"));

/**
 * Static preview data keyed by `<component>.<group>` for Settings windows that
 * have no live backend in the mockup.
 */
const EXAMPLE: Readonly<Record<string, GroupData>> = {
  "mesh.keys": { facts: [{ title: "Machine Authority", rows: [{ key: "Expires", value: "in 9 years" }, { key: "Lock", value: "locked until an administrator confirms with a passkey" }] }] },
  "mesh.access": { facts: [{ title: "Who Can Reach What", rows: [{ key: "Rules", value: "14" }, { key: "Through A Relay", value: "3" }, { key: "Open To Everyone", value: "none" }] }] },
  "mesh.connections": { facts: [{ title: "Now", rows: [{ key: "Direct", value: "5" }, { key: "Through A Relay", value: "3" }, { key: "Offline", value: "1" }] }] },
  "machines.updates": { facts: [{ title: "Machines", rows: [{ key: "Channel", value: "stable" }, { key: "Last Checked", value: "2 hours ago" }, { key: "Behind", value: "1 machine" }] }] },
  "sharing.published-services": { facts: [{ title: "Reachable From Outside", rows: [{ key: "grafana", value: "monitor01:3000" }, { key: "docs", value: "build-01:8080" }] }] },
  "about.licences": { facts: [{ title: "infraternal", rows: [{ key: "Licence", value: "AGPL-3.0-only" }] }] },
};

/**
 * The test double's API keys, kept in memory for the session: the same shape the product reads from the server, so the
 * live list, its groups and Revoke can be seen and tested without a server. Revoking one answers after a short wait, as a
 * server would. `?keysfail=revoke` makes every revoke refuse once, so the failure toast can be checked. Test double only.
 */
const mockKeys = (() => {
  /** Each key with the days it has left; `endsAt` is worked out when the list is read. */
  const keys: Array<Omit<ApiKeyRow, "endsAt"> & { days: number }> = [
    { id: "k1", device: "laptop", scopes: ["hosts:read", "sessions:read", "status:read"], hardEndsAt: undefined, days: 28 },
    { id: "k2", device: "Claude Code", scopes: ["hosts:read", "terminal:connect", "keys:read", "keys:write"], hardEndsAt: undefined, days: 21 },
    { id: "k3", device: "build script", scopes: ["hosts:read", "status:read"], hardEndsAt: undefined, days: 24 },
  ];
  let refuse = new URLSearchParams(location.search).get("keysfail") === "revoke";
  const source: KeysSource = {
    list: async () => { const now = Math.floor(Date.now() / 1000); return groupKeys(keys.map(({ days, ...k }) => ({ ...k, endsAt: now + days * 86_400, hardEndsAt: now + days * 86_400 })), now); },
    revoke: async (id) => {
      await new Promise((r) => setTimeout(r, 250));
      if (refuse) { refuse = false; throw new Error("Couldn't revoke this key. It may already be gone."); }
      const at = keys.findIndex((k) => k.id === id);
      if (at >= 0) keys.splice(at, 1);
    },
  };
  return source;
})();

/**
 * The test double's Settings source: every setting backed in memory for the session, example facts and keys for the groups
 * the server cannot list yet, and the `settingread=fail` switch on Keys Last (#568). Its rows and windows come from the same
 * table the product uses, so the double shows the same layout.
 */
export function createMockSettings(world: MockWorld): SettingsSource & { map(): ComponentDef[] } {
  const rows = createRowsSource({
      admin: () => world.role === "operator",
      sections: ["devices"],
      backing: (id) => emptied && SETTINGS_MAP.some((c) => c.groups.some((g) => `${c.id}.${g.id}` === emptied && g.settings?.includes(id))) ? undefined : ({
        read: async () => {
          if (id === "app-key" && failFirstKeyRead && !keyReadRefused) { keyReadRefused = true; throw new Error("test double: the setting could not be read"); }
          const m = await defs(), def = m.SETTING_DEFS[id]; return def ? values.get(id) ?? m.defaultOf(def) : undefined;
        },
        write: async (v) => { const m = await defs(), def = m.SETTING_DEFS[id]; if (def && v === m.defaultOf(def)) values.delete(id); else values.set(id, v); },
      }),
      keys: (comp, group) => `${comp}.${group}` === emptied || `${comp}.${group}` !== "you.apps" ? undefined : mockKeys,
      data: (comp, group) => `${comp}.${group}` === emptied ? undefined : EXAMPLE[`${comp}.${group}`],
      value: (s, standard) => values.get(s.id) ?? standard,
  });
  return {
    sections: ["devices"],
    ...rows,
    accountFacts: () => [
      { title: "Passkeys", rows: [{ key: "iPhone 15", value: "added 2 weeks ago" }, { key: "MacBook Pro", value: "added 3 months ago" }] },
      { title: "Recovery key", rows: [{ key: "Status", value: "saved" }, { key: "Last checked", value: "6 days ago" }] },
    ],
    render(section, pane, cx) {
      if (section === "devices") return renderDevices(pane, {
        get devices() { return world.devices; },
        jump: (view) => { const id = view.toLowerCase() as ViewId; if (cx.views.has(id)) cx.nav.flyView(id); },
        signOut: (d) => { world.devices = world.devices.filter((x) => x.id !== d.id); cx.toast.show({ message: `${d.name} signed out` }); },
        rename: (_d, name) => { cx.toast.show({ message: `Renamed to ${name}` }); },
      });
      return rows.render(section, pane, cx);
    },
  };
}
