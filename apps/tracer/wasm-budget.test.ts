/** Proves the WebAssembly transfer gate (#882) goes red on growth, on an unbudgeted file and on a missing one. */
import { test, expect } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkWasm, WASM_BUDGETS, type WasmBudget } from "./wasm-budget";

/** Two small budgets, so the fixtures stay tiny: one at the top level, one in a folder. */
const budgets: WasmBudget[] = [
  { label: "engine", path: /^engine-[0-9a-z]{8}\.wasm$/, loads: "every signed-in user", gzip: 1000, brotli: 800 },
  { label: "search", path: /^search\/search_bg\.wasm$/, loads: "on demand", gzip: 600, brotli: 500 },
];

/**
 * Runs `body` with a scratch build folder holding `files` (path to content). A `.wasm` entry may come with
 * `.gz` / `.br` sidecars, given as their own paths, as precompress.ts writes them.
 */
async function withDist(files: Record<string, Uint8Array>, body: (dist: string) => Promise<void>): Promise<void> {
  const dist = await mkdtemp(join(tmpdir(), "wasm-budget-"));
  try {
    for (const [path, bytes] of Object.entries(files)) {
      await mkdir(join(dist, path, ".."), { recursive: true });
      await writeFile(join(dist, path), bytes);
    }
    await body(dist);
  } finally {
    await rm(dist, { recursive: true, force: true });
  }
}

/** `size` bytes of filler: the content does not matter, only the sizes the sidecars stand for. */
const bytes = (size: number): Uint8Array => new Uint8Array(size);

/** Both files within their limits, each with its sidecars: the gate passes and logs both. */
const within = {
  "engine-abcd1234.wasm": bytes(5000),
  "engine-abcd1234.wasm.gz": bytes(990),
  "engine-abcd1234.wasm.br": bytes(800),
  "search/search_bg.wasm": bytes(2000),
  "search/search_bg.wasm.gz": bytes(600),
  "search/search_bg.wasm.br": bytes(400),
};

test("files within their budgets pass and are reported with who loads them", async () => {
  await withDist(within, async (dist) => {
    const report = await checkWasm(dist, budgets);
    expect(report.failures).toEqual([]);
    expect(report.lines).toEqual([
      "WebAssembly engine engine-abcd1234.wasm (every signed-in user): identity=5000 gzip=990/1000 brotli=800/800 bytes",
      "WebAssembly search search/search_bg.wasm (on demand): identity=2000 gzip=600/600 brotli=400/500 bytes",
    ]);
  });
});

test("a file that grows past its Brotli or gzip budget turns the gate red", async () => {
  await withDist({ ...within, "engine-abcd1234.wasm.br": bytes(801) }, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual([
      "engine-abcd1234.wasm exceeds its WebAssembly transfer budget (every signed-in user): gzip=990/1000 brotli=801/800 bytes",
    ]);
  });
  await withDist({ ...within, "search/search_bg.wasm.gz": bytes(601) }, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual([
      "search/search_bg.wasm exceeds its WebAssembly transfer budget (on demand): gzip=601/600 brotli=400/500 bytes",
    ]);
  });
});

test("without sidecars the size as written is what goes over the wire, and is limited", async () => {
  await withDist({ "engine-abcd1234.wasm": bytes(1001), "search/search_bg.wasm": bytes(10) }, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual([
      "engine-abcd1234.wasm exceeds its WebAssembly transfer budget (every signed-in user): gzip=1001/1000 brotli=1001/800 bytes",
    ]);
  });
});

test("a shipped WebAssembly file without a budget turns the gate red", async () => {
  await withDist({ ...within, "new_module_bg-zzzz9999.wasm": bytes(10) }, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual(["new_module_bg-zzzz9999.wasm has no WebAssembly transfer budget"]);
  });
});

test("a budgeted file that is missing, or there twice, turns the gate red", async () => {
  const { ["search/search_bg.wasm"]: _gone, ...noSearch } = within;
  await withDist(noSearch, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual(["WebAssembly budget search matched 0 files: none"]);
  });
  await withDist({ ...within, "engine-wxyz5678.wasm": bytes(10) }, async (dist) => {
    expect((await checkWasm(dist, budgets)).failures).toEqual([
      "WebAssembly budget engine matched 2 files: engine-abcd1234.wasm, engine-wxyz5678.wasm",
    ]);
  });
});

test("the shipped budgets name the three modules the tracer builds, each with who loads it", () => {
  const names = ["ghostty-vt-q6298p4v.wasm", "infraternal_browser_peer_bg-a2dyspaa.wasm", "search/infraternal_search_bg.wasm"];
  for (const name of names) expect(WASM_BUDGETS.filter((budget) => budget.path.test(name)).length).toBe(1);
  expect(WASM_BUDGETS.map((budget) => [budget.label, budget.loads])).toEqual([
    ["terminal engine", "every signed-in user"],
    ["browser peer", "on demand"],
    ["search", "on demand"],
  ]);
});
