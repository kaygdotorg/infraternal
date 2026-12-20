/** Bundles the production auth/recovery adapter for port-free native browser verification. */
import { registerOwner, loginWithPasskey, recoveryAuth } from '../../apps/tracer/src/auth.ts';
import { startRecovery, replacePasskey } from '../../apps/tracer/src/recovery-auth.ts';
// The owner's setup signs a roster genesis with the signer WASM (#1171); the probe loads it from
// the path its page route serves before registerOwner asks for it.
import { loadBrowserSignerWasm } from '../../packages/browser-signer/src/index.ts';
import { mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
globalThis.recoveryBrowser = { registerOwner, loginWithPasskey, startRecovery, replacePasskey, recoveryAuth, loadBrowserSignerWasm,
  entropy: words => mnemonicToEntropy(words, wordlist) };
