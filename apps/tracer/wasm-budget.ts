/**
 * The transfer budget for the WebAssembly the tracer ships (#882), next to the JavaScript (D188) and font (D175)
 * budgets in `transfer-budget.ts`.
 *
 * Every `.wasm` file in the build output must match exactly one row below, and every row must match exactly one file,
 * except a row marked `optional`, which may match none: a module that only some builds carry (the Secrets vault module
 * ships only when the build is handed one, `secrets-assets.ts`). An optional row still matches at most one file, and
 * a file it matches is held to its limits like any other.
 * A WebAssembly file nobody budgeted fails the gate, the same rule as a font family without a budget: a new module
 * cannot ship unseen. Each row is limited on the wire, gzip and Brotli. The sizes come from the `.gz` and `.br` copies
 * `precompress.ts` writes (gzip 9, Brotli 11), or the file itself when an encoding would not save bytes. The size as
 * written is reported, not limited.
 *
 * Each row says who pays for the file: every signed-in user, or only someone who asks for its feature. That is what
 * the number costs, so a reviewer weighing a raise can see it.
 */
import { readdir, stat } from "node:fs/promises";

/** Bytes in a kibibyte. */
const KIB = 1024;

/** Who downloads a WebAssembly file: every signed-in user, or only someone who opens its feature. */
export type WasmLoad = "every signed-in user" | "on demand";

/** One budgeted WebAssembly file. */
export interface WasmBudget {
  /** A short name for the log and for errors. */
  label: string;
  /** Matches the file's path below the build output (`/` separators), content hash included. */
  path: RegExp;
  /** Who downloads it, and when. */
  loads: WasmLoad;
  /** The largest gzip size allowed, in bytes. */
  gzip: number;
  /** The largest Brotli size allowed, in bytes. */
  brotli: number;
  /** True for a module only some builds carry: the row may match no file. It never matches more than one. */
  optional?: boolean;
}

/**
 * The budgets. Each limit is the size on origin/dev when the gate was added (2026-12-11, base 68be8b99a7),
 * rounded up to a whole KiB, plus 4 KiB: the margin the deferred JavaScript budget uses. 4 KiB lets a dependency
 * patch or a compiler update through and stops anything that adds a feature's worth of code; the measured sizes are
 * in each row's comment and in #882. Raising a limit is a reviewed change to this table.
 */
export const WASM_BUDGETS: readonly WasmBudget[] = [
  {
    // The terminal engine (#573). Measured 205,143 B gzip / 148,700 B Brotli (702,900 B as written).
    label: "terminal engine",
    path: /^ghostty-vt-[0-9a-z]{8}\.wasm$/,
    loads: "every signed-in user",
    gzip: 205 * KIB,
    brotli: 150 * KIB,
  },
  {
    // The browser mesh peer (#580): fetched only when the Developer switch turns the browser into a mesh peer
    // (browser-peer.on-demand.ts). With the first-anchor codec (FA2, #897) it measured 308,372 B gzip / 226,833 B
    // Brotli (897,787 B as written), up 4,293 / 3,402 B on dev's 304,079 / 223,431. That growth is over the +4 KB gzip /
    // +3 KB Brotli allowance FA2 was given; kayg accepted it on 2026-12-13 ("that's fine"). The row below still has
    // 11,116 / 7,663 B of room, so it is unchanged. With the join-link stack wipe and the wiped-secret refusal
    // (#801 L1 b, l1-cut2, x86 build on hd01) it measures 313,327 / 229,698 B (910,487 B as written), up 479 / 146
    // on dev's 312,848 / 229,552, leaving 6,161 / 4,798 B of room.
    label: "browser peer",
    path: /^infraternal_browser_peer_bg-[0-9a-z]{8}\.wasm$/,
    loads: "on demand",
    gzip: 312 * KIB,
    brotli: 229 * KIB,
  },
  {
    // The Secrets vault module (#830, secrets-assets.ts): fetched, checked against its SHA-256 and run only when Secrets
    // opens. Only a build handed the prebuilt module (TRACER_SECRETS_WASM_DIR) has it, so the row is optional.
    // Raised by kayg on 2026-12-12: composite ML-DSA-65 + Ed25519 signing in the vault module (D434, #830 PQFIX);
    // measured 2026-12-12 at 186f43a7a4 424,691/318,894 (B gzip / B Brotli, 1,211,059 B as written), from the vault
    // build `scripts/build-secrets-wasm` makes. Before PQFIX it measured 380,692 / 293,351 at eb2a8a661a.
    label: "secrets vault",
    path: /^secrets\/infraternal_secrets_wasm_bg\.[0-9a-f]{10}\.wasm$/,
    loads: "on demand",
    gzip: 424 * KIB,
    brotli: 318 * KIB,
    optional: true,
  },
  {
    // The roster signer (#801 U5, packages/browser-signer): fetched only inside a passkey ceremony that signs the
    // roster: owner setup, when the server says a genesis is needed (roster-genesis.on-demand.ts), and approving a
    // device's join link (join-engine.ts, D533). Never at sign-in. Its own module apart from the browser peer (D-M4,
    // provisional until D-M4's layout is final). The owner sets this row at measured + 5% (2026-12-12, again in
    // D534), not the + 4 KiB of the rows above.
    // Measured 182,929 B gzip / 127,780 B Brotli (625,474 B as written) on build-std (aarch64) at f40be670ab, with
    // the join answer (#801 L1 b); the row is that + 5%, rounded up. Before it: 138,487 / 93,851 (453,684 B).
    // At the l1-cut2 head (x86 build on hd01, the bytes vendored): 182,850 / 126,770 (628,180 B as written).
    label: "roster signer",
    path: /^infraternal_browser_signer_bg-[0-9a-z]{8}\.wasm$/,
    loads: "on demand",
    gzip: 192076,
    brotli: 134169,
  },
  {
    // Search (search-wire.ts): loaded by the search worker on the first search. Measured 88,745 B gzip /
    // 72,393 B Brotli (200,151 B as written).
    label: "search",
    path: /^search\/infraternal_search_bg\.wasm$/,
    loads: "on demand",
    gzip: 91 * KIB,
    brotli: 75 * KIB,
  },
];

/** What {@link checkWasm} found: one log line per file, and every reason the gate fails (empty when it passes). */
export interface WasmReport {
  /** One line per budgeted file, with its sizes and limits. */
  lines: string[];
  /** Why the gate fails; empty when every file is budgeted, present and within its limits. */
  failures: string[];
}

/**
 * Measures every `.wasm` file under `dist` against `budgets`. Never throws for a size or a missing budget; the
 * caller decides (transfer-budget.ts fails the build when `failures` is not empty).
 */
export async function checkWasm(dist: string, budgets: readonly WasmBudget[] = WASM_BUDGETS): Promise<WasmReport> {
  const lines: string[] = [];
  const failures: string[] = [];
  const files = (await readdir(dist, { recursive: true }))
    .map((name) => name.split("\\").join("/"))
    .filter((name) => name.endsWith(".wasm"))
    .sort();
  const seen = new Map<WasmBudget, string[]>(budgets.map((budget) => [budget, []]));
  for (const name of files) {
    const matches = budgets.filter((budget) => budget.path.test(name));
    if (matches.length !== 1) {
      failures.push(matches.length === 0 ? `${name} has no WebAssembly transfer budget` : `${name} matches more than one WebAssembly budget`);
      continue;
    }
    const budget = matches[0]!;
    seen.get(budget)!.push(name);
    const identity = (await stat(`${dist}/${name}`)).size;
    const gzip = await stat(`${dist}/${name}.gz`).then((file) => file.size).catch(() => identity);
    const brotli = await stat(`${dist}/${name}.br`).then((file) => file.size).catch(() => identity);
    lines.push(`WebAssembly ${budget.label} ${name} (${budget.loads}): identity=${identity} gzip=${gzip}/${budget.gzip} brotli=${brotli}/${budget.brotli} bytes`);
    if (gzip > budget.gzip || brotli > budget.brotli) {
      failures.push(`${name} exceeds its WebAssembly transfer budget (${budget.loads}): gzip=${gzip}/${budget.gzip} brotli=${brotli}/${budget.brotli} bytes`);
    }
  }
  for (const [budget, names] of seen) {
    if (names.length > 1 || (names.length === 0 && !budget.optional)) failures.push(`WebAssembly budget ${budget.label} matched ${names.length} files: ${names.join(", ") || "none"}`);
  }
  return { lines, failures };
}

/**
 * A WebAssembly module that must be at least `bytes` long as written (#801 U5, review P2-1). A checkout holds
 * placeholder modules until a build-std run makes the real ones (the roster signer's placeholder is the 8-byte wasm
 * header); a floor keeps a placeholder, or an empty module from a broken build, from ever shipping in its place.
 */
export interface WasmFloor {
  /** A short name for the log and for errors. */
  label: string;
  /** Matches the file's path below the build output (`/` separators), content hash included. */
  path: RegExp;
  /** The smallest size allowed as written, in bytes. */
  bytes: number;
}

/**
 * The floors. The roster signer carries a post-quantum signing key and the genesis builder, hundreds of KiB as
 * written; 64 KiB is far below any real build and far above a placeholder or an empty module. The row expects the
 * signer as its own module (D-M4 split); if the signer folds into the browser peer, remove the row with it.
 */
export const WASM_FLOORS: readonly WasmFloor[] = [
  { label: "roster signer", path: /^infraternal_browser_signer_bg-[0-9a-z]{8}\.wasm$/, bytes: 64 * KIB },
];

/**
 * Checks every floor against the `.wasm` files under `dist`: each floor must match exactly one file, at least its size
 * as written. Never throws for a size; the caller decides (transfer-budget.ts fails the build when `failures` is not
 * empty).
 */
export async function checkWasmFloors(dist: string, floors: readonly WasmFloor[] = WASM_FLOORS): Promise<WasmReport> {
  const lines: string[] = [];
  const failures: string[] = [];
  const files = (await readdir(dist, { recursive: true }))
    .map((name) => name.split("\\").join("/"))
    .filter((name) => name.endsWith(".wasm"))
    .sort();
  for (const floor of floors) {
    const names = files.filter((name) => floor.path.test(name));
    if (names.length !== 1) {
      failures.push(`WebAssembly floor ${floor.label} matched ${names.length} files: ${names.join(", ") || "none"}`);
      continue;
    }
    const name = names[0]!;
    const size = (await stat(`${dist}/${name}`)).size;
    lines.push(`WebAssembly floor ${floor.label} ${name}: identity=${size}/${floor.bytes} bytes at least`);
    if (size < floor.bytes) {
      failures.push(`${name} is ${size} bytes, below the ${floor.label} floor of ${floor.bytes}: a placeholder or empty module`);
    }
  }
  return { lines, failures };
}
