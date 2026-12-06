// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The two page-wide services the background drawers share (#691, J1636): the Paper shader driver, loaded the first time anything
 * asks for it, and the one motion state of the page (charging, reduced motion, visibility). The page host and the picker's tiles
 * use the same instances, so a shader is fetched once and the page listens for battery changes once.
 */
import { createBackdropMotion, pageEnvironment, type BackdropMotion } from "../../../../../packages/ui/src/backdrop-motion";
import { readLocal, writeLocal } from "../../../../../packages/ui/src/local-pref";
import type { PaperDriver } from "../../../../../packages/ui/src/shader-backdrop";
import { onDemand } from "../../on-demand";

/** The driver once requested; every caller shares the one load. */
let driver: Promise<PaperDriver> | undefined;
/** Loads the Paper shader driver (a separate chunk, D188) on first use. */
export function loadPaperDriver(): Promise<PaperDriver> {
  driver ??= onDemand(() => import("./paper-shaders.on-demand")).then((module) => module.paperDriver, (error: unknown) => {
    driver = undefined;
    throw error;
  });
  return driver;
}

/** Where this device remembers "Animate only on power". */
const POWER_ONLY_KEY = "tracer.bg-power-only";
/** The page's motion state, made on first use. */
let motion: BackdropMotion | undefined;
/** The motion service lives only while a host or picker subscribes. */
let motionUsers = 0;
/** Borrows the page's motion state, releasing its listeners after the last user. */
export function acquirePageMotion(): { motion: BackdropMotion; release(): void } {
  motion ??= createBackdropMotion(pageEnvironment(), {
    onlyOnPower: readLocal(POWER_ONLY_KEY) === "1",
    save: (on) => writeLocal(POWER_ONLY_KEY, on ? "1" : "0"),
  });
  motionUsers++;
  let released = false;
  return { motion, release() {
    if (released) return;
    released = true;
    if (--motionUsers) return;
    motion?.dispose();
    motion = undefined;
  } };
}
