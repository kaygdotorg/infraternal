/** Timing probe for the production confirmation in the mock canvas. */
import { mountConfirmTip } from "../../../../../packages/ui/src/tooltip";
import type { FakeMeshServer } from "./mesh-server";

/** Wait for one browser frame so the probe can measure each paint separately. */
const nextFrame = (): Promise<number> => new Promise(requestAnimationFrame);

/** Compare the same dialog with eight impact rows and no rows. */
export async function measureRemovalDialog(server: FakeMeshServer) {
  server.removalReviewPairs = 1_000;
  const grant = server.grantList().find((grant) => grant.from.startsWith("tag:"));
  if (!grant) throw new Error("Tag grant fixture missing");
  const response = await server.call("mesh.rule.preview", { change: { operation: "remove", name: grant.name } }) as {
    pairs: Array<{ points: Array<{ text: string }> }>;
    total_pairs: number;
  };
  const anchor = document.createElement("span");
  Object.assign(anchor.style, { position: "fixed", left: "50%", top: "50%" });
  document.body.append(anchor);
  const bounds = (dialog: Element): string => JSON.stringify(
    [dialog, ...dialog.querySelectorAll("button")].map((item) => {
      const el = item as HTMLElement;
      return [el.offsetLeft, el.offsetTop, el.offsetWidth, el.offsetHeight];
    }),
  );
  // Count raw shifts inside this dialog even when nearby input suppresses the
  // browser's normal navigation CLS score.
  let shift = 0;
  let active: Element | null = null;
  const record = (entries: PerformanceEntry[]) => {
    for (const entry of entries) {
      const row = entry as PerformanceEntry & { value: number; sources: Array<{ node: Node | null }> };
      if (row.sources.some(({ node }) => node && active?.contains(node))) shift += row.value;
    }
  };
  const shifts = new PerformanceObserver((list) => record(list.getEntries()));
  shifts.observe({ type: "layout-shift" });
  const samples = { rows: [] as number[][], control: [] as number[][] };
  // An offset read flushes pending style and layout in the actual dialog.
  // Time those reads independently from the wait for the next animation frame.
  let layout = 0;
  const properties = (["offsetWidth", "offsetHeight"] as const).map((name) => {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLElement.prototype, name);
    if (!descriptor?.get) throw new Error(`Cannot profile ${name}`);
    const getter = descriptor.get;
    Object.defineProperty(HTMLElement.prototype, name, { ...descriptor, get(this: HTMLElement) {
      if (!this.classList.contains("ui-confirm-tip")) return getter.call(this);
      const start = performance.now();
      const size = getter.call(this);
      layout += performance.now() - start;
      return size;
    } });
    return { name, descriptor };
  });
  try {
    for (let trial = -4; trial < 100; trial++) {
      for (const variant of (trial % 2 ? ["control", "rows"] : ["rows", "control"]) as ("rows" | "control")[]) {
        const bytes = new TextEncoder().encode(JSON.stringify(variant === "rows" ? response : { ...response, pairs: [] }));
        await nextFrame();
        layout = 0;
        const start = performance.now();
        const decoded = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as typeof response;
        const effect = decoded.pairs.map((row) => row.points[0]?.text ?? "").join("\n");
        const parsed = performance.now();
        const controller = mountConfirmTip(anchor, {
          title: "Remove the rule from Builders to Cache?",
          page: {
            summary: `${decoded.total_pairs.toLocaleString()} directed pairs to review.`, effect,
            next: async () => ({ effect: "" }),
          },
          confirmLabel: "Remove rule", cancelLabel: "Keep it", onConfirm: () => undefined,
        });
        const mounted = performance.now();
        await nextFrame();
        const open = performance.now();
        const shellLayout = layout;
        const shell = document.querySelector(".ui-confirm-tip");
        if (!shell) throw new Error("Dialog frame did not mount");
        const initialBounds = bounds(shell);
        shift = 0;
        active = shell;
        await nextFrame();
        const filled = performance.now();
        const dialog = document.querySelector(".ui-confirm-tip");
        if (!dialog || dialog.getAttribute("data-open") !== "true") throw new Error("Dialog did not open");
        const rowLayout = layout - shellLayout;
        await nextFrame();
        record(shifts.takeRecords());
        if (bounds(dialog) !== initialBounds) throw new Error("Filling impact rows moved the dialog or its controls");
        if (trial >= 0) samples[variant].push([parsed - start, mounted - parsed, open - start, filled - open, shellLayout, rowLayout, shift]);
        active = null;
        controller.close(false);
        dialog.remove();
      }
    }
    return samples;
  } finally {
    shifts.disconnect();
    for (const { name, descriptor } of properties) Object.defineProperty(HTMLElement.prototype, name, descriptor);
    anchor.remove();
  }
}
