// SPDX-License-Identifier: AGPL-3.0-only
/** The optional Developer frame meter. It samples only while visible and explicitly enabled. */

/** Adds the current screen's frame rate until the Developer switch turns it off. */
export function mountFrameMeter(stage: HTMLElement): () => void {
  const meter = document.createElement("output");
  meter.className = "sh-frame-meter ui-pill";
  meter.setAttribute("aria-label", "Frame rate");
  meter.setAttribute("aria-live", "off");
  stage.append(meter);
  // The windows leave room under their last line while it shows (clusters.css).
  stage.dataset.frameMeter = "";
  let frame = 0;
  let start: number | undefined;
  let frames = 0;

  /** Updates the readout at most twice a second, using the frames the browser delivered. */
  const sample = (now: number): void => {
    start ??= now;
    const interval = now - start;
    if (interval >= 500) {
      const text = `${Math.round(frames * 1000 / interval)} fps`;
      if (meter.value !== text) meter.value = text;
      start = now;
      frames = 0;
    }
    frames += 1;
    frame = requestAnimationFrame(sample);
  };

  /** Stops sampling when the document goes to sleep. */
  const sync = (): void => {
    cancelAnimationFrame(frame);
    frame = 0;
    start = undefined;
    frames = 0;
    if (!document.hidden) frame = requestAnimationFrame(sample);
  };
  document.addEventListener("visibilitychange", sync);
  sync();
  return () => {
    document.removeEventListener("visibilitychange", sync);
    cancelAnimationFrame(frame);
    meter.remove();
    delete stage.dataset.frameMeter;
  };
}
