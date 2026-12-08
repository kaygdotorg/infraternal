// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The preview build's Secrets source: three invented vaults held in memory, so the section can be seen and tried
 * without a server. Nothing here is a real credential, and a production build never imports this file
 * (`__CLUSTERS_PREVIEW__` is false there, so the import is cut). Saving changes memory only.
 */
import type { Vault, VaultItem, VaultSource } from "./secrets-source";

/** A sign-in item with the three usual fields. The password is an obvious placeholder. */
const login = (id: string, name: string, user: string, site: string, changed: string): VaultItem => ({
  id, name, kind: "login", changed,
  fields: [{ key: "Username", value: user }, { key: "Password", value: `example-${id}-9f2c`, secret: true }, { key: "Website", value: site }],
});

/** The invented vaults the preview starts with. */
const seed = (): Vault[] => [
  { id: "personal", name: "Personal", items: [
    login("mail", "Mail", "kayg", "mail.example.com", "Nov 30"),
    login("bank", "Bank", "kayg@example.com", "bank.example.com", "Nov 12"),
    login("forge", "Forge", "kayg", "git.example.com", "Oct 02"),
    { id: "wifi", name: "Home Wi-Fi", kind: "note", changed: "Sep 18", fields: [{ key: "Network", value: "example-home" }, { key: "Passphrase", value: "example-wifi-passphrase", secret: true }] },
  ] },
  { id: "team", name: "Team", shared: "Shared with 3 people", items: [
    login("registry", "Container registry", "ci", "registry.mesh.example.com", "Nov 27"),
    login("dns", "DNS account", "ops@example.com", "dns.example.com", "Nov 03"),
    { id: "oncall", name: "On-call notes", kind: "note", changed: "Nov 29", fields: [{ key: "Note", value: "Restart the worker first. Then read the logs." }] },
  ] },
  { id: "servers", name: "Servers", items: [
    login("database", "Database owner", "postgres", "build-01:5432", "Aug 21"),
    login("grafana", "Grafana admin", "admin", "grafana.example.com", "Jul 15"),
  ] },
];

/** A ready source over the invented vaults. A save replaces the item's field values and its `changed` words. */
export function createPreviewVaultSource(): VaultSource {
  let vaults = seed();
  const listeners = new Set<() => void>();
  return {
    status: () => "ready",
    vaults: () => vaults,
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    retry() { /* the preview never fails */ },
    async save(vaultId, itemId, values) {
      vaults = vaults.map((vault) => vault.id !== vaultId ? vault : {
        ...vault,
        items: vault.items.map((item) => item.id !== itemId ? item : {
          ...item, changed: "Today", fields: item.fields.map((field, index) => ({ ...field, value: values[index] ?? field.value })),
        }),
      });
      for (const listener of [...listeners]) listener();
    },
  };
}
