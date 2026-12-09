/**
 * The light or dark scheme of the sign-in style pages: the product's sign-in, setup and recovery cards, and the
 * browser extension's own setup page, which is the same card (#784).
 *
 * The cards are monochrome in both schemes, so a scheme only decides which way round. A page may know a saved choice
 * (the app's saved theme); with none, the system's `prefers-color-scheme` decides. The result is written to the root
 * as `data-auth-scheme` (apps/tracer/auth.css reads it) and to the browser chrome colour, and handed to the backdrop so
 * its glyphs follow.
 *
 * Only the sign-in style screens own the attribute: `release` removes it when the app takes over, so the app's own
 * theme code is the only thing that paints the signed-in page.
 *
 * This module has no theme table, so a page that never has a saved theme (the extension) does not ship one.
 */

/** The pages' own backgrounds, also the meta theme colour, so the browser chrome blends in. */
export const AUTH_PAGE = { light: "#f6f6f4", dark: "#101113" } as const;

/** One page's scheme: read it, apply it and hear changes, or give the root back. */
export interface AuthScheme {
  /** True when the page should be light now. */
  isLight(): boolean;
  /**
   * Writes the scheme to the page once and returns it, without listening for changes: for a script that runs before
   * the first paint while the page's own code, loaded later, calls `use` (#784: one set of listeners per page).
   */
  apply(): boolean;
  /** Applies the scheme and returns it; `onChange` (the latest caller's) hears later changes of the system or storage. */
  use(onChange?: (light: boolean) => void): boolean;
  /** The app takes over: stop painting the page. */
  release(): void;
}

/**
 * Makes the scheme for a page. `saved` returns the page's saved choice (true light, false dark), or undefined when it
 * has none and the system decides.
 */
export function createAuthScheme(saved: () => boolean | undefined = () => undefined): AuthScheme {
  const system = (): MediaQueryList => matchMedia("(prefers-color-scheme: light)");
  const isLight = (): boolean => saved() ?? system().matches;
  /** The callback of the latest `use` caller, told when the scheme changes. */
  let listener: ((light: boolean) => void) | undefined;
  /** Whether the system and storage listeners are already installed; they are added once. */
  let bound = false;
  /** Writes the scheme to the root attribute and the browser chrome colour, and returns whether it is light. */
  const apply = (): boolean => {
    const light = isLight();
    document.documentElement.dataset.authScheme = light ? "light" : "dark";
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", AUTH_PAGE[light ? "light" : "dark"]);
    return light;
  };
  return {
    isLight,
    apply,
    use(onChange) {
      if (onChange) listener = onChange;
      const light = apply();
      if (!bound) {
        bound = true;
        const changed = (): void => {
          if (document.documentElement.dataset.authScheme === undefined) return;
          listener?.(apply());
        };
        system().addEventListener("change", changed);
        addEventListener("storage", changed);
      }
      return light;
    },
    release() { delete document.documentElement.dataset.authScheme; },
  };
}
