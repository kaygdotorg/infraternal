/** D312: the offline shell worker holds public files only, so registering it never touches private browser storage. */
import { expect, test } from "bun:test";
import { registerOfflineShell } from "./offline-cache";
test("registering the offline shell never accesses private browser storage", () => {
  const prior = Object.getOwnPropertyDescriptor(globalThis, "localStorage"); let accesses = 0;
  Object.defineProperty(globalThis, "localStorage", { configurable: true, get() { accesses++; throw Error("blocked"); } });
  try { registerOfflineShell(); expect(accesses).toBe(0); }
  finally { if (prior) Object.defineProperty(globalThis, "localStorage", prior); else Reflect.deleteProperty(globalThis, "localStorage"); }
});
