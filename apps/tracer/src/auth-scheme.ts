/**
 * Which scheme the sign-in pages use: light or dark.
 *
 * The scheme itself (root attribute, browser chrome colour, live system changes) is the shared
 * `createAuthScheme` (packages/ui/src/auth-scheme.ts), which the browser extension's setup page uses too, so the
 * two cannot drift (#784). What only the app has is a saved theme: a theme chosen with `?theme=` or saved by the
 * app (`tracer.theme`) wins; with none, the system's `prefers-color-scheme` decides.
 */
import { THEMES } from "../../../packages/ui/src/themes";
import { createAuthScheme } from "../../../packages/ui/src/auth-scheme";

/** The theme id from `?theme=` or the saved `tracer.theme`, whichever is a known theme (the URL wins); `undefined` when neither is. */
function savedTheme(): string | undefined {
  const asked = new URLSearchParams(location.search).get("theme");
  let saved: string | null = null;
  try { saved = localStorage.getItem("tracer.theme"); } catch { /* storage may be blocked */ }
  return [asked, saved].find((id): id is string => id !== null && Object.hasOwn(THEMES, id));
}

/** The app's scheme: its saved theme decides when there is one. */
const scheme = createAuthScheme(() => {
  const id = savedTheme();
  return id ? !THEMES[id]!.dark : undefined;
});

/** True when the sign-in pages should be light. */
export const authIsLight = (): boolean => scheme.isLight();

/** Applies the scheme for an auth screen and returns it; `onChange` hears later changes (system, storage). */
export const useAuthScheme = (onChange?: (light: boolean) => void): boolean => scheme.use(onChange);

/** The app takes over: stop painting the page. */
export const releaseAuthScheme = (): void => scheme.release();
