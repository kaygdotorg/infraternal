// SPDX-License-Identifier: AGPL-3.0-only
/** Exposes inspection and sample text when a terminal fixture is explicitly requested. */
import type { ProbeTraceSample } from "./perf-probe.on-demand";
import type { TerminalClient } from "./terminal";
import { setLigaturesEnabled } from "./terminal-ligatures";

/** Installs the inspection hooks after the caller verifies the signed-in lifetime. */
export function exposeTerminalFixture(current: () => TerminalClient | undefined, trace: () => ProbeTraceSample[]): void {
  window.__tracerTestDouble = {
    isConnected: () => current()?.isConnected === true,
    dropConnection: () => current()?.forceDrop(),
    screenText: () => current()?.readScreenText() ?? "",
    graphemeText: () => current()?.readGraphemeText() ?? "",
    selectionText: () => current()?.readSelectionText() ?? "",
    injectInput: (data) => current()?.injectInput(data),
    seedPrompt: () => current()?.seedPromptForTest() ?? Promise.resolve(),
    writeText: (text) => current()?.writeTextForTest(text) ?? Promise.resolve(),
    setPredictiveEcho: (enabled) => current()?.setPredictiveEchoForTest(enabled),
    setLigatures: (enabled) => { setLigaturesEnabled(enabled); },
    baselineScreenText: (bytes) => current()?.baselineScreenText(Uint8Array.from(bytes)) ?? Promise.resolve(""),
    predictiveEcho: () => current()?.predictiveEchoState,
    themeHistoryColors: () => current()?.readThemeHistoryColors() ?? { rows: 0, indexed: [], truecolor: [] },
    rendererMetrics: () => current()?.rendererMetrics,
    benchmarkFullRedraw: (iterations) => {
      const client = current();
      if (!client) return undefined;
      return (client as unknown as { benchmarkFullRedraw: (count: number) => number[] }).benchmarkFullRedraw(iterations);
    },
    freezeCursorForTest: () => current()?.freezeCursorForTest(),
    cursorLayerState: () => current()?.cursorLayerState,
    benchmarkOutputAt10MBps: () => {
      const client = current();
      if (!client) return undefined;
      return (client as unknown as {
        benchmarkOutputAt10MBps: () => Promise<{
          bytes: number;
          elapsedMs: number;
          writeCpuMs: number;
          p95FrameMs: number;
          maxFrameMs: number;
          wasmMemoryBytes: number;
        }>;
      }).benchmarkOutputAt10MBps();
    },
    trace,
  };
}

/**
 * Preview only: writes a prompt line and italic, bold and bold-italic output into the fresh mock
 * terminal, so every font in the picker can be judged on slanted text (a font without a real italic
 * is slanted by the browser, which is part of what the owner compares). `?fixture=none` skips it.
 */
export async function seedItalicFixture(client: TerminalClient): Promise<void> {
  for (let attempt = 0; attempt < 40 && !client.isConnected; attempt++) await new Promise((resolve) => setTimeout(resolve, 100));
  const text = [
    "infraternal-dev:~$ printf '\\e[3mitalic\\e[0m'",
    "\u001b[3mitalic: the quick brown fox jumps over the lazy dog\u001b[0m",
    "\u001b[1mbold\u001b[0m regular \u001b[1;3mbold italic\u001b[0m \u001b[3m0123456789 -> => != ===\u001b[0m",
    "",
    "infraternal-dev:~$ ",
  ].join("\r\n");
  try {
    await fetch("/__mock/text-output", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
  } catch { /* a resumed session or a closed socket: the fixture is a convenience, never an error */ }
}
