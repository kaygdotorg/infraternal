/**
 * Serves the built WebAssembly core on this machine only and runs exchange.js in
 * browsers (#609). See README.md.
 *
 * Usage: node run.mjs <wasm-out-dir> [iterations] [chromium,webkit,safari]
 * `safari` needs no Playwright: it drives the safaridriver that listens at
 * SAFARIDRIVER_URL (README.md).
 */

import { createReadStream } from "node:fs";
import { createServer } from "node:http";
import { cpus, loadavg } from "node:os";
import { extname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";

/** This folder. */
const here = fileURLToPath(new URL(".", import.meta.url));

const [wasmDir, rounds = "500", engines = "chromium,webkit"] = process.argv.slice(2);
if (!wasmDir) throw new Error("usage: node run.mjs <wasm-out-dir> [iterations] [engines]");

/** Content types of the three kinds of file served. */
const types = { ".js": "text/javascript", ".wasm": "application/wasm", ".html": "text/html" };
/** The only paths served, each from a fixed file. */
const files = new Map([
    ["/exchange.js", join(here, "exchange.js")],
    ["/wasm/infraternal_secrets_wasm.js", join(wasmDir, "infraternal_secrets_wasm.js")],
    ["/wasm/infraternal_secrets_wasm_bg.wasm", join(wasmDir, "infraternal_secrets_wasm_bg.wasm")],
]);
/** Serves the page on this machine only. */
const server = createServer((request, response) => {
    // Cross-origin isolation gives the page its finest timer.
    response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    response.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
    response.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'");
    if (request.url === "/") {
        response.setHeader("Content-Type", "text/html");
        response.end('<!doctype html><title>QR unlock</title><script type="module" src="/exchange.js"></script>');
        return;
    }
    const file = files.get(request.url);
    if (!file) {
        response.statusCode = 404;
        response.end();
        return;
    }
    response.setHeader("Content-Type", types[extname(file)]);
    createReadStream(file).pipe(response);
});
await new Promise((ready) => server.listen(0, "127.0.0.1", ready));
/** Where the browsers load the page. */
const url = `http://127.0.0.1:${server.address().port}/`;

/**
 * Runs the page in one of Playwright's headless browsers. Playwright and its
 * browsers are the ones the web app's tests use.
 */
async function headless(name, count) {
    const playwright = createRequire(resolve(here, "../../apps/tracer/package.json"))("playwright");
    const browser = await playwright[name].launch();
    try {
        const page = await browser.newPage();
        page.on("pageerror", (error) => console.error(`${name} page error: ${error.message}`));
        await page.goto(url);
        await page.waitForFunction(() => typeof window.run === "function");
        return { version: browser.version(), ...(await page.evaluate((rounds) => window.run(rounds), count)) };
    } finally {
        await browser.close();
    }
}

/** Runs the page in the real Safari through the WebDriver protocol. */
async function safari(count) {
    const driver = process.env.SAFARIDRIVER_URL ?? "http://127.0.0.1:4444";
    const call = async (method, path, body) => {
        const reply = await fetch(`${driver}${path}`, { method, body: body && JSON.stringify(body) });
        const { value } = await reply.json();
        if (!reply.ok) throw new Error(`webdriver ${path}: ${value?.message ?? reply.status}`);
        return value;
    };
    const session = await call("POST", "/session", { capabilities: { alwaysMatch: { browserName: "safari" } } });
    const at = `/session/${session.sessionId}`;
    try {
        await call("POST", `${at}/timeouts`, { script: 300000 });
        await call("POST", `${at}/url`, { url });
        const script = (source, args = []) => ({ script: source, args });
        while (!(await call("POST", `${at}/execute/sync`, script("return typeof window.run === 'function'")))) await pause(100);
        const result = await call("POST", `${at}/execute/async`, script(
            "const done = arguments[arguments.length - 1]; window.run(arguments[0]).then((ok) => done({ ok }), (error) => done({ error: String(error) }));",
            [count],
        ));
        if (result.error) throw new Error(result.error);
        return { version: session.capabilities.browserVersion, ...result.ok };
    } finally {
        await call("DELETE", at);
    }
}

console.log(`host cpus=${cpus().length} load=${loadavg().map((value) => value.toFixed(1)).join(",")} iterations=${rounds}`);
/** Whether any browser failed, for the exit code. */
let failed = false;
for (const name of engines.split(",")) {
    try {
        const result = name === "safari" ? await safari(Number(rounds)) : await headless(name, Number(rounds));
        console.log(`${name} ${result.version} isolated=${result.isolated} load_and_compile_ms=${result.load.toFixed(2)}`);
        for (const [step, mean] of result.steps) console.log(`${name} | ${step} | mean_ms=${mean.toFixed(3)}`);
        console.log(`${name} checks=PASS`);
    } catch (error) {
        failed = true;
        console.log(`${name} checks=FAIL ${error.message.split("\n")[0]}`);
    }
}
console.log(`host load=${loadavg().map((value) => value.toFixed(1)).join(",")}`);
server.close();
process.exitCode = failed ? 1 : 0;
