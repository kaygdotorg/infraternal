/** Exercises the pinned renderer's optional Node file loader and keeps the engine's wasm out of the bundle. */
import { expect, test } from "bun:test";
import { browserFileLoader } from "./browser-build";

test("the browser renderer has no unresolved Vite Node-file shim request", async () => {
  const result = await Bun.build({
    entrypoints: ["vendor/ghostty-web/dist/ghostty-web.js"],
    target: "browser",
    splitting: true,
    plugins: [browserFileLoader],
  });
  expect(result.success).toBe(true);
  const outputs = await Promise.all(result.outputs.map((output) => output.text()));
  expect(outputs.join("\n")).not.toContain("__vite-browser-external-2447137e.js");
  expect(outputs.join("\n")).toContain("Node filesystem unavailable in browser");
  // The engine's wasm is a file of its own (src/engine-wasm.ts): the artifact's base64 copy must not ride in the bundle.
  expect(outputs.join("\n")).not.toMatch(/data:application\/wasm;base64,[A-Za-z0-9+/=]{100}/);
});
