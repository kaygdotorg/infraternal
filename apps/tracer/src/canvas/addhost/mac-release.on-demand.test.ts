// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Shell compatibility tests for every printed install command (#580).
 *
 * Checks each command's syntax under `zsh -n`, `bash -n`, and `sh -n`, and runs it under
 * `zsh -c` with a `curl` stub on `PATH` to verify that zsh does not mangle arguments such
 * as `--proto-redir '=https'` via `EQUALS` command-path expansion.
 */
import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_SITE_ORIGIN, installCommandFor } from "../../../install-release";
import { macJoinCommand } from "./mac-release.on-demand";

/** One printed install command case with its expected `curl` and `sh` argument invariants. */
interface CommandCase {
  label: string;
  command: string;
  expectProtoRedir: boolean;
  expectedUrl: string;
  expectedShArgs: string[];
}

/** Runs `shell -n -c <command>` and asserts the shell accepts the command's syntax cleanly. */
function assertShellSyntax(shell: "zsh" | "bash" | "sh", command: string): void {
  const proc = Bun.spawnSync([shell, "-n", "-c", command], {
    stdout: "pipe",
    stderr: "pipe",
  });
  expect({
    shell,
    exitCode: proc.exitCode,
    stderr: proc.stderr.toString("utf8"),
  }).toEqual({
    shell,
    exitCode: 0,
    stderr: "",
  });
}

/**
 * Executes `command` under `zsh -c` with a stub `curl` first on `PATH`.
 * The stub records its exact `argv` and feeds `sh` a one-line script that records `sh`'s `argv`,
 * avoiding any network access while testing real zsh word-splitting and quoting.
 */
function runUnderZshWithCurlStub(command: string): {
  exitCode: number;
  stderr: string;
  curlArgv: string[];
  shArgv: string[];
} {
  const dir = mkdtempSync(join(tmpdir(), "infraternal-zsh-cmd-"));
  try {
    const curlArgvFile = join(dir, "curl-argv");
    const shArgvFile = join(dir, "sh-argv");
    const stubPath = join(dir, "curl");
    writeFileSync(
      stubPath,
      [
        "#!/usr/bin/env sh",
        'printf \'%s\\n\' "$@" > "$CURL_ARGV_FILE"',
        'printf \'printf "%%s\\\\n" "$@" > "$SH_ARGV_FILE"\\n\'',
        "",
      ].join("\n"),
      "utf8",
    );
    chmodSync(stubPath, 0o755);

    const proc = Bun.spawnSync(["zsh", "-c", command], {
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        PATH: `${dir}:${process.env.PATH ?? ""}`,
        CURL_ARGV_FILE: curlArgvFile,
        SH_ARGV_FILE: shArgvFile,
      },
    });

    const readLines = (path: string): string[] => {
      if (!existsSync(path)) return [];
      const text = readFileSync(path, "utf8");
      if (text === "" || text === "\n") return [];
      return text.replace(/\n$/, "").split("\n");
    };

    return {
      exitCode: proc.exitCode,
      stderr: proc.stderr.toString("utf8"),
      curlArgv: readLines(curlArgvFile),
      shArgv: readLines(shArgvFile),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Every install one-liner printed by the app or install page, checked across shells. */
const PRINTED_COMMANDS: readonly CommandCase[] = [
  {
    label: "Add a Mac (stable)",
    command: macJoinCommand("https://ssh.example.test", "stable"),
    expectProtoRedir: true,
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "stable", "--join", "https://ssh.example.test"],
  },
  {
    label: "Add a Mac (edge)",
    command: macJoinCommand("https://test.ssh.example.test", "edge"),
    expectProtoRedir: true,
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "edge", "--join", "https://test.ssh.example.test"],
  },
  {
    label: "Add a Mac (origin with apostrophe)",
    command: macJoinCommand("https://kay's.example.test", "stable"),
    expectProtoRedir: true,
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "stable", "--join", "https://kay's.example.test"],
  },
  {
    label: "Install page (stable)",
    command: installCommandFor(DEFAULT_SITE_ORIGIN, "stable"),
    expectProtoRedir: false,
    expectedUrl: "https://infraternal.com/install.sh",
    expectedShArgs: [],
  },
  {
    label: "Install page (edge)",
    command: installCommandFor(DEFAULT_SITE_ORIGIN, "edge"),
    expectProtoRedir: false,
    expectedUrl: "https://infraternal.com/install.sh",
    expectedShArgs: ["--channel", "edge"],
  },
];

test("every printed install command parses cleanly under zsh, bash, and sh", () => {
  for (const entry of PRINTED_COMMANDS) {
    assertShellSyntax("zsh", entry.command);
    assertShellSyntax("bash", entry.command);
    assertShellSyntax("sh", entry.command);
  }
});

test("every printed install command passes exact curl argv under zsh without EQUALS expansion", () => {
  for (const entry of PRINTED_COMMANDS) {
    const result = runUnderZshWithCurlStub(entry.command);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe("");
    expect(result.curlArgv).toContain(entry.expectedUrl);
    expect(result.shArgv).toEqual(entry.expectedShArgs);
    if (entry.expectProtoRedir) {
      const flagIndex = result.curlArgv.indexOf("--proto-redir");
      expect(flagIndex).toBeGreaterThanOrEqual(0);
      expect(result.curlArgv[flagIndex + 1]).toBe("=https");
    }
  }
});

test("unquoted --proto-redir =https fails under zsh EQUALS expansion (regression guard)", () => {
  const broken = macJoinCommand("https://ssh.example.test", "stable").replace("'=" + "https'", "=https");
  const result = runUnderZshWithCurlStub(broken);
  expect(result.stderr).toContain("https not found");
  expect(result.curlArgv).toEqual([]);
});
