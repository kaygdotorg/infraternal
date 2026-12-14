// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The production Secrets source, assembled (#830): the real source (`secrets-vault-source.ts`) over the vault module loaded
 * on the first unlock, the relayed owner actions on the signed-in connection, and the passkey tap.
 *
 * The product shell imports this only in a build that carries the vault module (`__SECRETS_MODULE__`), so a build without
 * it never fetches this code. The source says `unavailable`, and the section stays hidden, until a host that stores vaults
 * answers over the relayed owner actions (`secrets-transport.ts`, `secrets-vault-list.ts`).
 *
 * The source comes with clock A running over it (`secrets-idle-wire.ts`): once unlocked, it locks after this device's
 * preset's time without use. The clock stops when the source is disposed, before the source's own lock.
 */
import { loadVaultModule } from "./secrets-module";
import { createConnectionTransport, type CallAction } from "./secrets-transport";
import { createIndexedDbPins } from "./secrets-pins";
import { withPasskeyPrf } from "./secrets-unlock";
import { createOwnerListSource } from "./secrets-vault-list";
import { wireIdleLock } from "./secrets-idle-wire";
import type { IdleLockPage } from "./secrets-idle-lock";
import { createVaultSource, withoutCreates, type LiveVaultSource } from "./secrets-vault-source";

/**
 * What the signed-in page hands over: the account, the connection's action call, the account's hosts in order, and where
 * the Secrets windows report a press or a key (a use, for the idle lock).
 */
export interface LiveSecretsDeps {
  readonly accountId: string;
  readonly call: CallAction;
  hosts(): readonly string[];
  /**
   * Where the Secrets windows report each real press, key or entered text inside them (`reportUses` in
   * `secrets.on-demand.ts`): the uses that keep the idle lock from locking. The product page makes one EventTarget and
   * hands it to both the shell and here.
   */
  readonly activity: IdleLockPage["activity"];
  /**
   * Starts the idle lock over the new source and returns the way to stop it. {@link pageIdleLock} unless a test passes its
   * own, to prove the product starts it without a browser.
   */
  readonly wire?: (source: LiveVaultSource, activity: IdleLockPage["activity"]) => () => void;
}

/** The idle lock over `source` in this page: uses on `activity`, returns to the tab on the document and the window. */
export const pageIdleLock = (source: LiveVaultSource, activity: IdleLockPage["activity"]): (() => void) =>
  wireIdleLock(source, { page: { activity, document, window } });

/**
 * Runs clock A over `source` and hands it back with a `dispose` that stops the clock first. Every unlock of the source is
 * covered; a lock, a sign-out and a teardown all end the hold, because the clock follows the source's status.
 */
export function withIdleLock(source: LiveVaultSource, start: (source: LiveVaultSource) => () => void): LiveVaultSource {
  const stop = start(source);
  const dispose = source.dispose.bind(source);
  return Object.assign(source, { dispose() { stop(); dispose(); } });
}

/**
 * The real source for the signed-in account. The owner disposes it on sign-out, which locks Secrets. It cannot make vaults
 * until the tab signs creates (#830 S3, S4): the page says so instead of sending a create every host refuses.
 */
export function createLiveSecrets(deps: LiveSecretsDeps): LiveVaultSource {
  const transport = createConnectionTransport(deps.call);
  const source = withoutCreates(createVaultSource({
    accountId: deps.accountId,
    loadModule: () => loadVaultModule(),
    transport,
    list: createOwnerListSource(transport, () => deps.hosts()),
    // The device's rollback pins outlive the page (IndexedDB), so a reload cannot be served an older vault.
    pins: createIndexedDbPins(),
    // Leaving the page (into the back-forward cache, or for good) locks Secrets.
    page: window,
    // The PRF output exists only for this one call; the module opens the account key inside itself and wipes its copy.
    unlockKey: (session) => withPasskeyPrf((prf, wrap) => session.unlockWithPasskey(prf, wrap)),
  }));
  const wire = deps.wire ?? pageIdleLock;
  return withIdleLock(source, (live) => wire(live, deps.activity));
}
