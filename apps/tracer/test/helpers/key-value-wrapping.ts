/** Browser assertions for the shared key/value list: short values stay together and no word breaks inside itself. */
import { expect, type Locator } from "playwright/test";

/** Checks the rendered rows of one shared key/value list at the page's current size. */
export async function expectKeyValueWrapping(rows: Locator, surface: string): Promise<void> {
  const problems = await rows.evaluateAll((items) => items.flatMap((item) => {
    const row = item as HTMLElement;
    if (row.getBoundingClientRect().width === 0) return [];
    const key = row.querySelector<HTMLElement>(".ui-kv-key")?.textContent?.trim() ?? "(wide row)";
    const run = row.querySelector<HTMLElement>(".ui-kv-value .ui-kv-text");
    if (!run) return [`${key}: missing value text`];
    const text = run.textContent?.trim() ?? "";
    const found: string[] = [];
    const short = [...text].length <= 16;
    if (short && run.getClientRects().length > 1) found.push(`${key}: short value wraps “${text}”`);
    for (const token of run.querySelectorAll<HTMLElement>(".ui-kv-token")) {
      if (getComputedStyle(token).whiteSpace !== "nowrap") found.push(`${key}: token can wrap “${token.textContent ?? ""}”`);
      if (token.getClientRects().length > 1) found.push(`${key}: split “${token.textContent ?? ""}”`);
    }
    return found;
  }));
  expect(problems, `${surface}: short values stay on one line and words stay whole`).toEqual([]);
}
