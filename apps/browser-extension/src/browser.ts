// SPDX-License-Identifier: AGPL-3.0-only
/** The common WebExtensions interfaces used by both MV3 packages. */

/** Browser callback registrar. */
interface BrowserEvent<Callback> { addListener(callback: Callback): void }

/** A long-lived channel owned by a single top-level extension content script. */
export interface Port {
  readonly name: string;
  readonly sender?: { url?: string; frameId?: number; tab?: { incognito?: boolean } };
  readonly onMessage: BrowserEvent<(message: unknown) => void>;
  readonly onDisconnect: BrowserEvent<() => void>;
  postMessage(message: unknown): void;
  disconnect(): void;
}

/** Only declare the APIs that the extension uses. */
interface ExtensionBrowser {
  runtime: {
    connect(details: { name: string }): Port;
    getURL(path: string): string;
    onConnect: BrowserEvent<(port: Port) => void>;
  };
  action: { onClicked: BrowserEvent<() => void> };
  commands: { onCommand: BrowserEvent<(command: string) => void> };
  permissions: {
    request(details: { origins: string[] }): Promise<boolean>;
    contains(details: { origins: string[] }): Promise<boolean>;
    onRemoved: BrowserEvent<(details: { origins?: string[] }) => void>;
  };
  scripting: {
    getRegisteredContentScripts(filter: { ids: string[] }): Promise<unknown[]>;
    registerContentScripts(scripts: {
      id: string; matches: string[]; js: string[]; runAt: "document_start";
    }[]): Promise<void>;
  };
  tabs: { create(details: { url: string }): Promise<unknown> };
}

/** The build replaces this constant with the single approved deployment for this package. */
declare const DEPLOYMENT_ORIGIN: string | undefined;
/** The build provides the browser-specific optional host pattern. */
declare const DEPLOYMENT_GRANT: string | undefined;

/** Compare the origin of every browser-supplied sender against the exact deployment. */
export const origin = DEPLOYMENT_ORIGIN;
/** Share one host permission descriptor between the toolbar and worker. */
export const hostGrant = DEPLOYMENT_GRANT && { origins: [DEPLOYMENT_GRANT] };

/** Both manifest targets expose this promise-based subset. */
const api = globalThis as typeof globalThis & { browser?: ExtensionBrowser; chrome: ExtensionBrowser };

/** Prefer the promise-based namespace when the browser offers it. */
export const extension = api.browser ?? api.chrome;
