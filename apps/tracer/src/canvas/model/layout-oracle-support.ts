// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Test support for the canvas reducer property tests: builds the Rust `layout_oracle` example once and runs it.
 *
 * The oracle is the shipping Rust reducer behind a JSON-lines interface. The tests compare the browser reducer with it.
 * Building it is setup, not behaviour under test. On a shared build host a cold build takes minutes, and any `cargo`
 * call, even one that only runs a binary that is already built, can wait minutes on the build directory's lock while a
 * parallel Rust lane holds it (#1037). So the build happens once, in a test file's `beforeAll` with its own long bound,
 * and the timed tests run the built executable directly. They never call cargo.
 *
 * Only tests import this module. The app never does, so it is never bundled.
 */

/** Repository root, the working directory for the oracle build. */
const repo = new URL("../../../../../", import.meta.url).pathname;

/** Cargo arguments that select the layout oracle example. */
const oracleArgs = ["-p", "infraternal-canvas-model", "--example", "layout_oracle"];

/**
 * Bound for {@link buildLayoutOracle}, for a test file's `beforeAll`. A cold build on a loaded shared host, waiting on
 * the target lock behind other lanes, has taken minutes. This bound is only a hang guard, not a speed check.
 */
export const LAYOUT_ORACLE_BUILD_BOUND_MS = 1_800_000;

/** Largest oracle output a test reads. The longest sequences produce several MiB of JSON. */
const ORACLE_OUTPUT_LIMIT = 128 * 1024 * 1024;

/** The one build of this process, shared by every test file that runs in it. */
let built: Promise<string> | undefined;

/**
 * Builds the layout oracle once per process and resolves to the path of its executable.
 *
 * The path comes from cargo's own build messages, so it follows `CARGO_TARGET_DIR` and the build profile. A failed
 * build is not kept, so a later caller tries again and reports its own error.
 */
export function buildLayoutOracle(): Promise<string> {
  if (!built) {
    const attempt = build();
    built = attempt;
    attempt.catch(() => {
      if (built === attempt) built = undefined;
    });
  }
  return built;
}

/** Runs `cargo build` for the oracle and picks the example's executable out of cargo's JSON messages. */
async function build(): Promise<string> {
  const cargo = Bun.spawn(["cargo", "build", "--quiet", "--message-format=json-render-diagnostics", ...oracleArgs], {
    cwd: repo, stdout: "pipe", stderr: "pipe",
  });
  const [stdout, stderr, status] = await Promise.all([new Response(cargo.stdout).text(), new Response(cargo.stderr).text(), cargo.exited]);
  if (status !== 0) throw Error(`layout_oracle did not build:\n${stderr}`);
  for (const line of stdout.split("\n")) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line) as { reason?: string; target?: { name?: string }; executable?: string | null };
    if (message.reason === "compiler-artifact" && message.target?.name === "layout_oracle" && message.executable) return message.executable;
  }
  throw Error(`cargo built layout_oracle but named no executable:\n${stderr}`);
}

/**
 * Runs the built oracle at `executable` on `cases`, one JSON object per line on its stdin. It returns its stdout split
 * into lines, one per case, in order. Throws with the oracle's stderr if it exits non-zero.
 */
export function runLayoutOracle(executable: string, cases: readonly unknown[]): string[] {
  const oracle = Bun.spawnSync([executable], {
    cwd: repo,
    stdin: new TextEncoder().encode(cases.map((entry) => JSON.stringify(entry)).join("\n") + "\n"),
    maxBuffer: ORACLE_OUTPUT_LIMIT,
  });
  if (oracle.exitCode !== 0) throw Error(new TextDecoder().decode(oracle.stderr));
  return new TextDecoder().decode(oracle.stdout).trim().split("\n");
}
