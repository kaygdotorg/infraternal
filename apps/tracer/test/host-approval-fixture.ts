// SPDX-License-Identifier: AGPL-3.0-only
/** A routed host removal challenge and platform credential for product browser specs. */
import { createHash, generateKeyPairSync } from "node:crypto";
import type { Page } from "playwright/test";

/** Install one test credential in Chromium for the server-origin passkey tap. */
export async function addHostApprovalPasskey(page: Page): Promise<void> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  await cdp.send("WebAuthn.addCredential", { authenticatorId, credential: {
    credentialId: Buffer.from("fixture-host-approval").toString("base64"),
    isResidentCredential: true, rpId: "localhost", userHandle: "AQID", signCount: 0,
    privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  } });
}

/** Return an exact challenge first and send the fixture's write result only after a proof. */
export async function routeHostApproval(
  page: Page,
  name: (host: string) => string,
  finish: (host: string) => unknown | Promise<unknown>,
  asked: (host: string) => void = () => {},
  refused: (host: string) => void = () => {},
): Promise<void> {
  const pending = new Map<string, string>();
  let sequence = 0;
  await page.route("**/remote/hosts/remove/finish", (route) => {
    const { host_id: host } = route.request().postDataJSON() as { host_id: string };
    const token = createHash("sha256").update(`${host}:${++sequence}`).digest("base64url");
    pending.set(token, host);
    asked(host);
    return route.fulfill({ status: 428, json: {
      type: "challenge", code: "approval_needed", action_id: "remote.host.remove", request_id: token,
      challenge: { kind: "passkey", purpose: "approve_action" },
    } });
  });
  await page.route("**/auth/action-approval-review", (route) => {
    const { token } = route.request().postDataJSON() as { token: string };
    const host = pending.get(token);
    return host ? route.fulfill({ json: { action: {
      kind: "remote.host.remove", host_id: host, host: name(host), uninstall: true,
      effect: "This host loses access. Its infraternal agent, service and data are removed.",
    } } }) : route.fulfill({ status: 403 });
  });
  await page.route("**/auth/action-approve-start", (route) => {
    const { token } = route.request().postDataJSON() as { token: string };
    return pending.has(token) ? route.fulfill({ json: {
      ceremony: token, options: { publicKey: { challenge: "AQID", rpId: "localhost", allowCredentials: [] } },
    } }) : route.fulfill({ status: 403 });
  });
  await page.route("**/auth/action-approval-refuse", (route) => {
    const { token } = route.request().postDataJSON() as { token: string };
    const host = pending.get(token);
    if (!host) return route.fulfill({ status: 403 });
    pending.delete(token);
    refused(host);
    return route.fulfill({ json: { state: "refused" } });
  });
  await page.route("**/auth/action-approve-finish", async (route) => {
    const { token, ceremony, proof } = route.request().postDataJSON() as { token: string; ceremony: string; proof?: object };
    const host = pending.get(token);
    if (!host || ceremony !== token || !proof) return route.fulfill({ status: 403 });
    pending.delete(token);
    return route.fulfill({ json: await finish(host) });
  });
}
