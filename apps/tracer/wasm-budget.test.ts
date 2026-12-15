/** Proves the WebAssembly transfer gate (#882) goes red on growth, on an unbudgeted file and on a missing one. */
import { test, expect } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkWasm, checkWasmFloors, WASM_BUDGETS, WASM_FLOORS, type WasmBudget } from "./wasm-budget";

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

test("the shipped budgets name the five modules the tracer builds, each with who loads it", () => {
  const names = [
    "ghostty-vt-q6298p4v.wasm", "infraternal_browser_peer_bg-a2dyspaa.wasm", "secrets/infraternal_secrets_wasm_bg.0123456789.wasm",
    "infraternal_browser_signer_bg-4swqeqke.wasm", "search/infraternal_search_bg.wasm",
  ];
  for (const name of names) expect(WASM_BUDGETS.filter((budget) => budget.path.test(name)).length).toBe(1);
  expect(WASM_BUDGETS.map((budget) => [budget.label, budget.loads, budget.optional === true])).toEqual([
    ["terminal engine", "every signed-in user", false],
    ["browser peer", "on demand", false],
    ["secrets vault", "on demand", true],
    ["roster signer", "on demand", false],
    ["search", "on demand", false],
  ]);
});

test("the roster signer row is the build-std measurement plus 5%, as the owner approved", () => {
  // #801 L1 b (D534): measured 182929 B gzip / 127780 B Brotli on build-std at f40be670ab with the join answer;
  // the owner set measured + 5% (2026-12-12 for U5, again in D534).
  const row = WASM_BUDGETS.find((budget) => budget.label === "roster signer")!;
  expect([row.gzip, row.brotli]).toEqual([Math.ceil(182929 * 1.05), Math.ceil(127780 * 1.05)]);
  expect([row.gzip, row.brotli]).toEqual([192076, 134169]);
  expect(row.path.test("infraternal_browser_peer_bg-a2dyspaa.wasm")).toBe(false);
});

test("the Secrets vault row takes only the content-hashed name secrets-assets.ts writes (#830)", () => {
  const row = WASM_BUDGETS.find((budget) => budget.label === "secrets vault")!;
  expect(row.path.test("secrets/infraternal_secrets_wasm_bg.0123456789.wasm")).toBe(true);
  for (const name of ["secrets/infraternal_secrets_wasm_bg.wasm", "infraternal_secrets_wasm_bg.0123456789.wasm", "secrets/other_bg.0123456789.wasm"]) {
    expect(row.path.test(name)).toBe(false);
  }
});

/** The two test budgets plus an optional one, as a module only some builds carry. */
const withOptional: WasmBudget[] = [...budgets, { label: "vault", path: /^vault\/vault_bg\.[0-9a-f]{4}\.wasm$/, loads: "on demand", gzip: 300, brotli: 200, optional: true }];

test("an optional budget may match no file: a build without that module passes", async () => {
  await withDist(within, async (dist) => {
    const report = await checkWasm(dist, withOptional);
    expect(report.failures).toEqual([]);
    expect(report.lines.length).toBe(2);
  });
});

test("an optional budget that matches a file holds it to its limits", async () => {
  await withDist({ ...within, "vault/vault_bg.ab12.wasm": bytes(900), "vault/vault_bg.ab12.wasm.gz": bytes(300), "vault/vault_bg.ab12.wasm.br": bytes(201) }, async (dist) => {
    expect((await checkWasm(dist, withOptional)).failures).toEqual([
      "vault/vault_bg.ab12.wasm exceeds its WebAssembly transfer budget (on demand): gzip=300/300 brotli=201/200 bytes",
    ]);
  });
  await withDist({ ...within, "vault/vault_bg.ab12.wasm": bytes(900), "vault/vault_bg.ab12.wasm.gz": bytes(300), "vault/vault_bg.ab12.wasm.br": bytes(200) }, async (dist) => {
    const report = await checkWasm(dist, withOptional);
    expect(report.failures).toEqual([]);
    expect(report.lines).toContain("WebAssembly vault vault/vault_bg.ab12.wasm (on demand): identity=900 gzip=300/300 brotli=200/200 bytes");
  });
});

test("an optional budget that matches two files turns the gate red", async () => {
  await withDist({ ...within, "vault/vault_bg.ab12.wasm": bytes(10), "vault/vault_bg.cd34.wasm": bytes(10) }, async (dist) => {
    expect((await checkWasm(dist, withOptional)).failures).toEqual([
      "WebAssembly budget vault matched 2 files: vault/vault_bg.ab12.wasm, vault/vault_bg.cd34.wasm",
    ]);
  });
});

test("the Secrets vault row holds the size kayg set over its measured size, and a module one byte over fails (#830)", async () => {
  const row = WASM_BUDGETS.find((budget) => budget.label === "secrets vault")!;
  expect([row.gzip, row.brotli]).toEqual([424 * 1024, 318 * 1024]);
  const name = "secrets/infraternal_secrets_wasm_bg.0123456789.wasm";
  await withDist({ [name]: bytes(10), [`${name}.gz`]: bytes(row.gzip), [`${name}.br`]: bytes(row.brotli) }, async (dist) => {
    expect((await checkWasm(dist, [row])).failures).toEqual([]);
  });
  await withDist({ [name]: bytes(10), [`${name}.gz`]: bytes(row.gzip + 1), [`${name}.br`]: bytes(row.brotli) }, async (dist) => {
    expect((await checkWasm(dist, [row])).failures).toEqual([
      `${name} exceeds its WebAssembly transfer budget (on demand): gzip=${row.gzip + 1}/${row.gzip} brotli=${row.brotli}/${row.brotli} bytes`,
    ]);
  });
});

test("the roster signer floor refuses a placeholder or empty module and passes a real-sized one (#801 U5)", async () => {
  const signer = "infraternal_browser_signer_bg-4swqeqke.wasm";
  // The placeholder a checkout carries: the 8-byte wasm header.
  await withDist({ [signer]: new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]) }, async (dist) => {
    const report = await checkWasmFloors(dist);
    expect(report.failures).toEqual([`${signer} is 8 bytes, below the roster signer floor of 65536: a placeholder or empty module`]);
  });
  await withDist({ [signer]: bytes(0) }, async (dist) => {
    expect((await checkWasmFloors(dist)).failures).toHaveLength(1);
  });
  await withDist({ [signer]: bytes(64 * 1024) }, async (dist) => {
    const report = await checkWasmFloors(dist);
    expect(report.failures).toEqual([]);
    expect(report.lines).toEqual([`WebAssembly floor roster signer ${signer}: identity=65536/65536 bytes at least`]);
  });
  // A build that dropped the module altogether fails too.
  await withDist({ "engine-abcd1234.wasm": bytes(10) }, async (dist) => {
    expect((await checkWasmFloors(dist)).failures).toEqual(["WebAssembly floor roster signer matched 0 files: none"]);
  });
  expect(WASM_FLOORS.map((floor) => floor.label)).toEqual(["roster signer"]);
});
