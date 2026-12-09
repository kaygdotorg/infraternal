// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The test link's throwaway TLS certificate (#580, JLOAD): `localhost` only, made fresh for each browser run, never kept
 * in the repository.
 *
 * The browser trusts it by its public key's hash (`--ignore-certificate-errors-spki-list`). That flag makes Chromium
 * treat the certificate as valid, so the page is a secure context with a working service worker. A blanket "ignore
 * certificate errors" would show an error page state that production never has.
 */
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** Where a run's certificate lives, and the value Chromium's SPKI allow-list flag takes for it. */
export interface TestCertificate {
  readonly dir: string;
  readonly spki: string;
}

/**
 * Returns the certificate in `dir`, making it first if it is not there. The config runs in the runner and in every worker,
 * so the first call creates it and the later ones read the same files.
 */
export function testCertificate(dir: string): TestCertificate {
  const cert = join(dir, "cert.pem");
  if (!existsSync(cert)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      execFileSync("openssl", [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", join(dir, "key.pem"), "-out", cert, "-days", "2", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
      ], { stdio: ["ignore", "ignore", "pipe"] });
    } catch (error) {
      throw new Error(`The HTTP/2 test link needs openssl to make its certificate (${String(error)}). Set TRACER_TEST_HTTP=1 for the plain HTTP/1.1 link.`);
    }
  }
  const der = createPublicKey(readFileSync(cert)).export({ type: "spki", format: "der" });
  return { dir, spki: createHash("sha256").update(der).digest("base64") };
}
