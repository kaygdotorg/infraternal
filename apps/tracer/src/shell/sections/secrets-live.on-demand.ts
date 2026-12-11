// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The production Secrets source, assembled (#830): the real source (`secrets-vault-source.ts`) over the vault module loaded
 * on the first unlock, the relayed owner actions on the signed-in connection, and the passkey tap.
 *
 * The product shell imports this only in a build that carries the vault module (`__SECRETS_MODULE__`), so a build without
 * it never fetches this code. The source says `unavailable`, and the section stays hidden, until a host that stores vaults
 * answers over the relayed owner actions (`secrets-transport.ts`, `secrets-vault-list.ts`).
 */
import { loadVaultModule } from "./secrets-module";
import { createConnectionTransport, type CallAction } from "./secrets-transport";
import { createIndexedDbPins } from "./secrets-pins";
import { withPasskeyPrf } from "./secrets-unlock";
import { createOwnerListSource } from "./secrets-vault-list";
import { createVaultSource, type LiveVaultSource } from "./secrets-vault-source";

/** What the signed-in page hands over: the account, the connection's action call, and the account's hosts in order. */
export interface LiveSecretsDeps {
  readonly accountId: string;
  readonly call: CallAction;
  hosts(): readonly string[];
}

/** The real source for the signed-in account. The owner disposes it on sign-out, which locks Secrets. */
export function createLiveSecrets(deps: LiveSecretsDeps): LiveVaultSource {
  const transport = createConnectionTransport(deps.call);
  return createVaultSource({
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
  });
}
