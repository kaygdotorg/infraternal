/**
 * When a sign-in style page starts its glyph-field backdrop (packages/ui/src/faulty-terminal.ts).
 *
 * The sign-in screen and the browser extension's setup page both read this, so they look the same as they appear
 * (#784). It is its own module so a page that loads the backdrop on demand can read it without loading the backdrop.
 */

/**
 * How long a page waits after it appears before it mounts the backdrop: shader compilation stays off the first paint,
 * and the field's own intro reveal starts while the card is already readable.
 */
export const BACKDROP_START_MS = 600;
