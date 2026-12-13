// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What each setting of the table is (issue #304): its plain title, one line of help, its allowed values and the technical names ⌘K matches.
 * On demand (D188): the sidebar, the breadcrumb and the window frames need only where a setting lives (`catalog.ts`), so the wording and
 * the rules load with the first Settings window or the first ⌘K, never with the page.
 */
import { settingDisplay } from "../../../../../packages/ui/src/setting-row";
import type { SettingValue, ValueSpec } from "../../../../../packages/ui/src/setting-value";

/** One setting with a value that can be changed: it shows its default, its allowed range, a Reset and one line of help. */
export interface SettingDef {
  id: string;
  title: string;
  /** One line, plain words. */
  explain: string;
  spec: ValueSpec;
  /** Extra words ⌘K matches (technical names). */
  keywords?: string;
}

const days = (d: number, min: number, max: number): ValueSpec => ({ kind: "duration", unit: "d", default: d, min, max });
const minutes = (m: number, min: number, max: number): ValueSpec => ({ kind: "duration", unit: "min", default: m, min, max });

/** Every setting the table names, by id: its title, help, allowed values and search words. */
export const SETTING_DEFS: Readonly<Record<string, SettingDef>> = Object.fromEntries(([
{ id: "secrets-unlock", title: "How often to unlock", explain: "Asks now and then. Good for most people.", keywords: "secrets vault preset relaxed balanced careful passkey ask unlock lock",
        spec: { kind: "choice", options: [{ id: "relaxed", label: "Relaxed" }, { id: "balanced", label: "Balanced" }, { id: "careful", label: "Careful" }], default: "balanced" } },
{ id: "ligatures", title: "Ligatures", explain: "Join symbols such as -> and != into one shape, in fonts that have them.", spec: { kind: "switch", default: true }, keywords: "ligatures font code arrows operators calt typography" },
{ id: "scrollback-lines", title: "Lines kept", explain: "How many lines each terminal keeps for you to scroll back through.", spec: { kind: "number", unit: "lines", default: 10000, min: 1000, max: 100000 }, keywords: "scrollback history buffer" },
{ id: "multiplexer-offer", title: "Offer to switch", explain: "Ask, in a new shell, whether to switch to the Infraternal Multiplexer.", spec: { kind: "switch", default: true }, keywords: "multiplexer tmux switch" },
{ id: "app-key", title: "Keys last", explain: "Resets on each use. Unused keys stop working after this time.", spec: days(30, 1, 365), keywords: "cli mcp api key token sliding" },
{ id: "admin-window", title: "Admin window", explain: "How long your passkey lets you run ordinary admin actions.", spec: minutes(60, 5, 1440), keywords: "passkey security approval confirmation timeout" },
{ id: "browser-session", title: "Browser session length", explain: "Resets on each visit. Idle browsers sign out after this time.", spec: days(30, 1, 90), keywords: "login session browser cookie sliding browsers stay" },
{ id: "add-link", title: "Add link lasts", explain: "How long the one-time link for adding a device works.", spec: minutes(15, 1, 60), keywords: "add device host token enrol enroll link" },
      { id: "join-code", title: "Join code lasts", explain: "How long the short code you type after “up” works.", spec: minutes(10, 1, 30), keywords: "up code join" },
      { id: "install-mode", title: "Install for", explain: "Whether a new device gets infraternal for the whole system or for one user.", spec: { kind: "choice", options: [{ id: "system", label: "System" }, { id: "user", label: "User" }], default: "system" }, keywords: "install mode root rootless" },
      { id: "sign-in-account", title: "Sign in as", explain: "The account used to sign in to a new device.", spec: { kind: "choice", options: [{ id: "mine", label: "Mine" }, { id: "root", label: "Root" }], default: "mine" }, keywords: "ssh account user login" },
      { id: "join-mesh", title: "Join the mesh", explain: "A new device joins the mesh as soon as it is added.", spec: { kind: "switch", default: true }, keywords: "mesh automatically" },
{ id: "connection-keys", title: "Connection keys", explain: "How often every device swaps the keys that encrypt mesh traffic (WireGuard).", spec: days(7, 1, 30), keywords: "wireguard rotation rotate encryption" },
      { id: "host-identity", title: "Device identity", explain: "How often each device replaces the key that proves who it is.", spec: days(7, 1, 90), keywords: "identity rotation rotate key" },
      { id: "renewal-window", title: "Renewal grace period", explain: "How long a device whose access ran out can still renew it on its own. After that, add it again.", spec: days(90, 1, 365), keywords: "certificate renew expiry self-renewal" },
{ id: "name-suffix", title: "Device names end in", explain: "Devices answer to name.internal inside the mesh; change it only to avoid a clash.", keywords: "dns suffix domain internal",
        spec: { kind: "text", default: ".internal", pattern: /^\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/, rule: "Start with a dot, then lowercase letters, digits and hyphens." } },
{ id: "renew-early", title: "Renew early", explain: "Certificates for published services are renewed this long before they run out.", spec: days(30, 1, 60), keywords: "proxy certificate renew acme tls" }
] satisfies SettingDef[]).map((d) => [d.id, d]));

/** The value a setting has until something stores another. */
export const defaultOf = (s: SettingDef): SettingValue => settingDisplay.defaultValue(s.spec);
