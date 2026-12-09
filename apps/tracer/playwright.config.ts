/** Runs browser checks against the production tracer build through the test latency proxy [#55, D122, D130]. */
import { defineConfig, devices } from "playwright/test";
import { tracerEvidencePath } from "./test/evidence-path";
import { sharedDoubleWorkersError } from "./test/shared-double-workers";
import { testCertificate } from "./test/tls-cert";

/** Why this run must not start, or `undefined`: more than one worker would share one test double and its single `/__mock/reset` (#377). Checked before the build. */
const tooManyWorkers = sharedDoubleWorkersError(process.argv.slice(2), process.env);
if (tooManyWorkers !== undefined) throw new Error(tooManyWorkers);

/** The port of the test server; `TRACER_TEST_PORT`, default 4621. */
const port = Number(process.env.TRACER_TEST_PORT ?? "4621");
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("TRACER_TEST_PORT must be an integer TCP port");
}
/** The pixel ratio of the test browser; `TRACER_TEST_DPR`, 1, 2 or 3. */
const deviceScaleFactor = Number(process.env.TRACER_TEST_DPR ?? "1");
if (![1, 2, 3].includes(deviceScaleFactor)) {
  throw new Error("TRACER_TEST_DPR must be 1, 2, or 3");
}
/** Set to `chrome` to run app-window checks in a branded Chrome instead of the bundled Chromium. */
const appWindowBrowser = process.env.TRACER_APPWIN_BROWSER;
if (appWindowBrowser !== undefined && appWindowBrowser !== "chrome") {
  throw new Error("TRACER_APPWIN_BROWSER must be unset or chrome");
}
/** A path to a Chrome binary to use with `TRACER_APPWIN_BROWSER=chrome`. */
const appWindowChromeExecutable = process.env.TRACER_CHROME_EXECUTABLE;
if (appWindowChromeExecutable !== undefined && appWindowBrowser !== "chrome") {
  throw new Error("TRACER_CHROME_EXECUTABLE requires TRACER_APPWIN_BROWSER=chrome");
}
// The evidence root is named after the process id (evidence-path.ts), and a worker is another process than this config.
// Export the root so specs resolve the same directory the test server writes its reports to; otherwise a spec that reads
// a server-written file (perf-hud's incident file) looks in a directory that does not exist.
process.env.INFRATERNAL_EVIDENCE_DIR ??= tracerEvidencePath(".");
// Browser reports and frame incidents stay outside the checkout.
const perfDir = process.env.INFRATERNAL_PERF_DIR ?? tracerEvidencePath("perf");
/**
 * The HTTP version of the test link: `2` (the default) serves the app over HTTPS with HTTP/2, as production does; `1` keeps
 * the plain HTTP/1.1 link. Over HTTP/1.1 a browser queues a page's many chunks six connections at a time, so load times
 * measured there were far from what a person sees (#580). The same port still answers plain HTTP either way, so a spec
 * that builds its own `http://localhost` address works on both.
 */
const httpVersion = process.env.TRACER_TEST_HTTP ?? "2";
if (httpVersion !== "1" && httpVersion !== "2") {
  throw new Error("TRACER_TEST_HTTP must be 1 or 2");
}
/** The run's certificate on the HTTP/2 link (made once, under the evidence folder); none on the plain link. */
const certificate = httpVersion === "2" ? testCertificate(process.env.TRACER_TLS_DIR ??= tracerEvidencePath("tls")) : undefined;
/** The address the tests open. */
const origin = `${certificate ? "https" : "http"}://localhost:${port}`;
/** The browser trusts the run's own certificate by its key, and nothing else (test/tls-cert.ts). */
const trustFlags = certificate ? [`--ignore-certificate-errors-spki-list=${certificate.spki}`] : [];

/**
 * The browser test setup: the specs in `test/`, one worker (they share one test-double server), no retries, and no traces or
 * screenshots by default. The web server builds the app and serves it through the latency proxy on {@link port}.
 */
export default defineConfig({
  testDir: "./test",
  testMatch: "*.spec.ts",
  // Specs tagged `@perf` assert frame or motion budgets (PROCESS section 1). They only mean something on a quiet machine, so
  // every shared host leaves them out; the perf VM sets `TRACER_PERF=1` and runs `--grep @perf`.
  ...(process.env.TRACER_PERF === "1" ? {} : { grepInvert: /@perf/ }),
  fullyParallel: false,
  // All workers share one auth/terminal test-double process and its owner state.
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  // These are functional checks, not a timing gate (speed is measured on the perf VM). Several specs open pages with 20-45 s
  // helper waits and one runs three scenes of 8-12 s each, so the 30 s default made a loaded build host fail them for being slow.
  timeout: 90_000,
  reporter: "list",
  // Pixel baselines are exact (`maxDiffPixels: 0`), and the browser's software rasteriser blurs shadows and anti-aliases text
  // differently on x86-64 and arm64. So a baseline belongs to one platform and one CPU architecture, and each build host
  // records its own (`--update-snapshots` writes the one for the architecture it runs on).
  snapshotPathTemplate: `{snapshotDir}/{testFileDir}/{testFileName}-snapshots/{arg}{-projectName}-{platform}-${process.arch}{ext}`,
  outputDir: tracerEvidencePath("playwright"),
  use: {
    ...devices["Desktop Chrome"],
    deviceScaleFactor,
    baseURL: origin,
    // `page.request` and other API calls run in the test process, which knows nothing of the browser's allow-list flag.
    // The browser itself already trusts the certificate, so this changes nothing a page sees.
    ...(certificate ? { ignoreHTTPSErrors: true } : {}),
    launchOptions: {
      // Keep a headless visible-surface probe on the renderer's foreground frame cadence.
      ...(appWindowBrowser === "chrome"
        ? appWindowChromeExecutable === undefined ? { channel: "chrome" } : { executablePath: appWindowChromeExecutable }
        : {}),
      args: [...(process.env.TRACER_CHROMIUM_FLAGS === undefined
        ? ["--disable-renderer-backgrounding"]
        : process.env.TRACER_CHROMIUM_FLAGS.split(/\s+/).filter(Boolean)), ...trustFlags],
    },
    // Ceremonies contain capabilities and recovery words. Capture only explicit
    // access/terminal screenshots, never network traces or arbitrary failure pages.
    trace: "off",
    screenshot: "off",
  },
  webServer: {
    command: "bun run build && python3 ../../scripts/latency_proxy.py serve-tracer",
    env: { TRACER_TEST_PORT: String(port), INFRATERNAL_CLUSTERS_PREVIEW: "1", INFRATERNAL_PERF_DIR: perfDir, ...(certificate ? { TRACER_TLS_DIR: certificate.dir } : {}) },
    // Plain HTTP on the same port: the readiness probe needs no certificate.
    url: `http://localhost:${port}/health`,
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: "pipe",
    stderr: "pipe",
  },
});
