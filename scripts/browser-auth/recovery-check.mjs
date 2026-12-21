/** Exercises production recovery crypto in native Chromium against the Rust verifier and SQLite [D113,40]. */
import { chromium } from 'playwright';
import { responseHeaders } from './response-headers.mjs';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const target = resolve(process.env.CARGO_TARGET_DIR || resolve(root, 'target'));
/**
 * The roster signer WASM: registerOwner finishes the owner setup with a roster genesis signed in it
 * (D26 as amended on 2026-12-12, #1171). The page route serves it.
 */
const signerWasm = await readFile(resolve(root, 'packages/browser-signer/vendor/infraternal_browser_signer_bg.wasm'));
const browser = await chromium.launch({ headless: true });
try {
  for (const live of [true, false]) {
    const child = spawn(resolve(target, 'debug/examples/browser_auth'), [], { stdio: ['pipe', 'pipe', 'inherit'] });
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const initial = JSON.parse((await lines.next()).value);
    const authenticatorOptions = {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal',
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
      automaticPresenceSimulation: true, hasPrf: true,
    };
    // Every request the page sends to /auth/recovery-resume, and whether it carried a cookie: the
    // only session the server could waive the delay for (D113).
    const resumes = [];
    /**
     * A fresh browser context (its own cookie jar) with a virtual passkey authenticator, the fixture
     * routes and the recovery bundle loaded. Each context is one device.
     */
    const openDevice = async () => {
      const context = await browser.newContext();
      // Set just before the context closes: a request still in flight then cannot be answered, which
      // is expected and not a failure of the check.
      const state = { closing: false };
      const page = await context.newPage();
      const cdp = await context.newCDPSession(page);
      await cdp.send('WebAuthn.enable');
      const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticatorOptions });
      await page.route('https://auth.example.test/**', async route => {
        const request = route.request();
        if (request.method() === 'GET') {
          if (new URL(request.url()).pathname === '/signer.wasm') {
            await route.fulfill({ contentType: 'application/wasm', body: signerWasm });
            return;
          }
          await route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Native recovery verification</title>' });
          return;
        }
        const path = new URL(request.url()).pathname;
        if (path === '/auth/recovery-resume') resumes.push({ cookie: 'cookie' in request.headers() });
        child.stdin.write(JSON.stringify({ path, headers: request.headers(), body: request.postDataJSON() }) + '\n');
        const response = JSON.parse((await lines.next()).value);
        try {
          await route.fulfill({ status: response.status, headers: responseHeaders(response.headers), body: JSON.stringify(response.body) });
        } catch (error) {
          if (!state.closing) throw error;
        }
      });
      await page.goto('https://auth.example.test/');
      // The bundle finds its WASM through `import.meta.url`, which only a module may use: as a
      // classic script it fails to parse, silently (#1171). An inline module runs after the tag is
      // added, so wait for the API it publishes.
      await page.addScriptTag({ content: await readFile(resolve(target, 'auth-rework/recovery.js'), 'utf8'), type: 'module' });
      await page.waitForFunction(() => globalThis.recoveryBrowser !== undefined, null, { timeout: 15000 });
      return { context, page, cdp, authenticatorId, state };
    };
    let device = await openDevice();
    try {
      const owner = await device.page.evaluate(async token => {
        const api = globalThis.recoveryBrowser;
        await api.loadBrowserSignerWasm('/signer.wasm');
        globalThis.recoveryUser = await api.registerOwner(token, 'recovery_owner', 'Recovery owner', async (words, finish) => {
          globalThis.recoveryWords = words;
          await finish();
        });
        const wraps = await api.recoveryAuth.post('wraps', {});
        const entropy = api.entropy(globalThis.recoveryWords);
        globalThis.originalDek = await api.recoveryAuth.unwrapRecoveryDek(globalThis.recoveryWords, wraps.find(w => w.kind === 'recovery').wrap, globalThis.recoveryUser);
        entropy.fill(0);
        return { user: globalThis.recoveryUser, words: globalThis.recoveryWords, dek: Array.from(globalThis.originalDek) };
      }, initial.setup_token);
      if (!live) {
        // No session: the owner's words are carried to another device that never signed in. Clearing
        // the first page's cookies is not enough: its owner setup keeps working in the background
        // after registerOwner returns, and a late answer could put a session cookie back.
        device.state.closing = true;
        await device.context.close();
        device = await openDevice();
        await device.page.evaluate(owner => {
          globalThis.recoveryUser = owner.user;
          globalThis.recoveryWords = owner.words;
          globalThis.originalDek = Uint8Array.from(owner.dek);
        }, owner);
        owner.words = ''; owner.dek.fill(0);
        if ((await device.context.cookies()).length !== 0) throw new Error('the second device has cookies before recovery');
      }
      const { page, cdp, authenticatorId } = device;
      const delay = await page.evaluate(async () => {
        const api = globalThis.recoveryBrowser;
        globalThis.recoveryRequest = await api.startRecovery('recovery_owner', globalThis.recoveryWords);
        return globalThis.recoveryRequest.delay_seconds;
      });
      // The server derives the delay from one sample of its elapsed clock (ready minus now), so a
      // fresh request reports exactly 0 with a live session and exactly 86400 without one; no
      // wall-clock window is involved. The cookie record says which one the server was shown.
      const sent = resumes.at(-1);
      if (!sent || resumes.length !== 1) throw new Error(`expected one recovery-resume request, saw ${resumes.length}`);
      if (sent.cookie !== live) throw new Error(`recovery-resume ${sent.cookie ? 'carried' : 'lacked'} a session cookie in the ${live ? 'live-session' : 'no-session'} scenario`);
      if (delay !== (live ? 0 : 86400)) throw new Error(`incorrect session-dependent recovery delay: ${delay} (cookie sent: ${sent.cookie})`);
      if (!live) {
        await page.evaluate(async () => {
          const api = globalThis.recoveryBrowser;
          // Before the delay ends the server refuses the capability.
          let denied = false;
          try { await api.replacePasskey(globalThis.recoveryRequest.token, globalThis.recoveryWords, async () => {}); }
          catch (error) { denied = error.status === 401; }
          if (!denied) throw new Error('recovery bypassed 24-hour delay');
          // Only the private fixture advances stored ready time; production has no such route.
          const response = await fetch('/__test/recovery-elapse', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
          if (!response.ok) throw new Error('fixture could not advance recovery time');
        });
      }
      // Model the replacement authenticator: the old credential remains excluded on the server.
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
      await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticatorOptions });
      await page.evaluate(async () => {
        const api = globalThis.recoveryBrowser;
        const recovered = await api.replacePasskey(globalThis.recoveryRequest.token, globalThis.recoveryWords, async (words, finish) => {
          globalThis.nextRecoveryWords = words;
          await finish();
        });
        if (recovered.userId !== globalThis.recoveryUser) throw new Error('replacement changed account');
        const wraps = await api.recoveryAuth.post('wraps', {});
        const entropy = api.entropy(globalThis.nextRecoveryWords);
        const dek = await api.recoveryAuth.unwrapRecoveryDek(globalThis.nextRecoveryWords, wraps.find(w => w.kind === 'recovery').wrap, globalThis.recoveryUser);
        if (!dek.every((value, i) => value === globalThis.originalDek[i])) throw new Error('replacement changed original DEK');
        entropy.fill(0); dek.fill(0); globalThis.originalDek.fill(0);
        const replay = await fetch('/auth/recovery-ready', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: globalThis.recoveryRequest.token }) });
        if (replay.status !== 401) throw new Error('consumed recovery capability survived');
        if (await api.loginWithPasskey('Recovered native browser') !== globalThis.recoveryUser) throw new Error('new passkey login failed');
        globalThis.recoveryWords = globalThis.nextRecoveryWords = '';
      });
      console.log(`native recovery ${live ? 'same-account live session' : 'no session, enforced delay then elapsed'}: PASS (original DEK preserved, capability consumed, replacement passkey signs in)`);
    } finally {
      device.state.closing = true;
      await device.context.close(); child.stdin.end();
      await new Promise(resolve => child.on('exit', resolve));
    }
  }
  console.log(`native recovery: PASS (2 real-verifier scenarios; Chromium ${browser.version()})`);
} finally { await browser.close(); }
