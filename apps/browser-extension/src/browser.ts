// SPDX-License-Identifier: AGPL-3.0-only
/** The common WebExtensions interfaces used by both MV3 packages. */

/** Browser callback registrar. */
interface BrowserEvent<Callback> { addListener(callback: Callback): void }

/** A long-lived channel owned by a single top-level extension content script. */
export interface Port {
  readonly name: string;
  /** Who opened the port, as the browser says: `id` is the extension it came from, `url` the document's address. */
  readonly sender?: { id?: string; url?: string; frameId?: number; tab?: { incognito?: boolean } };
  readonly onMessage: BrowserEvent<(message: unknown) => void>;
  readonly onDisconnect: BrowserEvent<() => void>;
  postMessage(message: unknown): void;
  disconnect(): void;
}

/** Only declare the APIs that the extension uses. */
interface ExtensionBrowser {
  runtime: {
    /** This extension's own id, which the browser puts in `Port.sender.id` for ports from this extension. */
    readonly id: string;
    connect(details: { name: string }): Port;
    getURL(path: string): string;
    onConnect: BrowserEvent<(port: Port) => void>;
    /** Fires after an install, an update, or a reload of the unpacked folder. */
    onInstalled: BrowserEvent<() => void>;
    /** Fires when the browser starts with this extension already installed. */
    onStartup: BrowserEvent<() => void>;
  };
  /** The toolbar click carries the active tab; its address is visible because the click grants temporary access. */
  action: { onClicked: BrowserEvent<(tab?: { url?: string }) => void> };
  commands: { onCommand: BrowserEvent<(command: string) => void> };
  permissions: {
    request(details: { origins: string[] }): Promise<boolean>;
    contains(details: { origins: string[] }): Promise<boolean>;
    remove(details: { origins: string[] }): Promise<boolean>;
    onAdded: BrowserEvent<(details: { origins?: string[] }) => void>;
    onRemoved: BrowserEvent<(details: { origins?: string[] }) => void>;
  };
  scripting: {
    getRegisteredContentScripts(filter: { ids: string[] }): Promise<unknown[]>;
    unregisterContentScripts(filter: { ids: string[] }): Promise<void>;
    registerContentScripts(scripts: {
      id: string; matches: string[]; js: string[]; runAt: "document_start";
    }[]): Promise<void>;
    /** Runs a packaged script file once in one tab's top frame. */
    executeScript(details: { target: { tabId: number }; files: string[] }): Promise<unknown>;
  };
  tabs: {
    create(details: { url: string }): Promise<unknown>;
    /** Lists tabs whose address matches; only tabs on granted hosts report their address. */
    query(details: { url: string[] }): Promise<{ id?: number; incognito?: boolean }[]>;
  };
  /**
   * The extension's small key/value store. Content scripts can write it, so it holds nothing trusted: the chosen server
   * address only used to live here, and `deployment.ts` moves it out once (#830, extension-auth.md Appendix C).
   */
  storage: {
    local: {
      get(key: string): Promise<Record<string, unknown>>;
      remove(key: string): Promise<void>;
    };
  };
}

/** The build names the browser family it packages for: "chromium" or "firefox". */
declare const TARGET_BROWSER: string;

/** Chromium can limit a host grant to one port; Firefox grants a host across ports (`hostPattern`). */
export const exactPortGrants = TARGET_BROWSER === "chromium";

/** Both manifest targets expose this promise-based subset. */
const api = globalThis as typeof globalThis & { browser?: ExtensionBrowser; chrome: ExtensionBrowser };

/** Prefer the promise-based namespace when the browser offers it. */
export const extension = api.browser ?? api.chrome;
