// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The few rules the basic-invites mockup adds (#643). They live in a string so the product's style sheets stay as they
 * are; the mockup puts them on the stage and removes them with itself. Colours, type, corners and timing are the shared
 * tokens (D372), so Ink and Paper need nothing of their own.
 */

/** The text of the mockup's style element. */
export const PEOPLE_STYLES = `
  /* The People window. Rows reuse the signed-in devices list (ui-sp-*). */
  .pp-root { font-size: var(--ui-size-body); }
  .pp-action { display: grid; justify-items: start; }
  .pp-invite-button { gap: 0.5rem; --ui-button-height: var(--ui-control-h); --ui-button-padding: 0 1rem 0 0.75rem; --ui-button-radius: 999px; }
  @media (pointer: coarse) { .pp-invite-button { --ui-button-height: 2.75rem; } }
  .pp-line svg, .pp-invite-button svg { width: var(--ui-icon); height: var(--ui-icon); flex: none; fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
  .pp-full { margin: 0; color: var(--ui-text-secondary); font: var(--ui-type-label); letter-spacing: var(--ui-tracking); text-wrap: pretty; }
  .pp-list > li { position: relative; border-bottom: 1px solid var(--line); }
  .pp-list > li:last-child { border-bottom: 0; }
  .pp-line { display: flex; width: 100%; min-height: 3.25rem; align-items: center; gap: 0.625rem; padding: 0.375rem 0; border: 0; background: none; color: inherit; font: inherit; letter-spacing: inherit; text-align: left; }
  button.pp-line { cursor: pointer; }
  button.pp-line[data-fixed] { cursor: default; }
  .pp-line .ui-sp-name, .pp-line .ui-sp-sub { overflow-wrap: anywhere; }
  .pp-root .ui-sp-kind { margin-left: 0; }
  .pp-avatar { width: 1.75rem; height: 1.75rem; }
  .pp-role { flex: none; color: var(--fg-2); font-size: var(--ui-size-label); }
  .pp-chevron { display: grid; flex: none; color: var(--fg-3); transition: transform var(--t-pop) var(--ease-out); }
  .pp-person[data-open] .pp-chevron { transform: rotate(180deg); }
  .pp-line[data-fixed] .pp-chevron { visibility: hidden; }

  /* A person's row opens in place; its parts start on the names' edge. */
  .pp-reveal { display: grid; grid-template-rows: 0fr; opacity: 0; transition: grid-template-rows var(--t-panel) var(--ease-out), opacity var(--t-panel) var(--ease-out); }
  .pp-person[data-open] > .pp-reveal { grid-template-rows: 1fr; opacity: 1; }
  .pp-person[data-instant] > .pp-reveal, .pp-person[data-instant] .pp-chevron { transition: none; }
  @media (prefers-reduced-motion: reduce) { .pp-reveal { transition: opacity var(--t-pop) var(--ease-out); } .pp-chevron { transition: none; } }
  .pp-reveal-in { min-height: 0; overflow: hidden; }
  .pp-detail { display: grid; grid-template-columns: minmax(0, 1fr); gap: 0.75rem; padding: var(--focus-ring-room) var(--focus-ring-room) 0.75rem 2.375rem; }
  .pp-roles .ui-tabs { display: flex; }
  .pp-roles .ui-tab { flex: 1 1 0; justify-content: center; }
  @media (pointer: coarse) { .pp-roles .ui-tab { height: 2.75rem; } }
  .pp-effect, .pp-hint { margin: 0; color: var(--ui-text-secondary); font-size: var(--ui-size-label); line-height: 1.5; text-wrap: pretty; }
  .pp-danger-line { position: relative; }
  .pp-danger { display: grid; width: 100%; min-height: var(--row); gap: 2px; padding: 0.375rem 0; border: 0; background: none; font: inherit; letter-spacing: inherit; text-align: left; cursor: pointer; transition: opacity var(--t-press) var(--ease-out); }
  .pp-danger-name { color: var(--danger); font-weight: var(--fw-label); overflow-wrap: anywhere; }
  .pp-danger-hint { color: var(--ui-text-secondary); font-size: var(--ui-size-label); line-height: 1.5; text-wrap: pretty; }
  .pp-danger-line[data-asking] > .pp-danger { opacity: 0; }
  .pp-danger-line > .ui-row-ask, .pp-pending > .ui-row-ask { padding-block: 0; }
  .pp-pending .pp-line > :not(.ui-sp-kind) { transition: opacity var(--t-press) var(--ease-out); }
  .pp-pending[data-asking] .pp-line > :not(.ui-sp-kind) { opacity: 0; }

  /* The invite card: the add-host card, centred in the People window with the window's own inset. */
  .ui-window-body[data-pp-flow] .pp-root { filter: blur(0.5rem); opacity: 0.4; }
  .pp-root { transition: opacity var(--t-pop) var(--ease-out); }
  /* The card shrinks with a narrow window instead of taking its content's width. */
  .pp-flow .ah-stage { grid-template-columns: minmax(0, 1fr); padding: 0.5rem; }
  .pp-flow .ah-float { min-width: 0; }
  @media (max-width: 360px) { .pp-flow :is(.ah-scroll, .ah-foot) { padding-inline: 1rem; } .pp-flow .ah-foot { gap: 0.5rem; } .pp-flow .ah-foot .ah-primary { --ui-button-padding: 0 0.875rem; } }
  .pp-pane { display: grid; grid-template-columns: minmax(0, 1fr); align-content: start; gap: 0.5rem; }
  .pp-pane .ah-title { margin-bottom: 0.25rem; overflow-wrap: anywhere; }
  .pp-pane .ah-lede { margin: 0 0 0.5rem; }
  .pp-pane .ah-input { margin: 0; font-size: var(--text-input, var(--ui-size-body)); }
  .pp-label { margin-top: 0.5rem; font-weight: var(--fw-label); }
  .pp-mesh { margin-top: 0.5rem; }
  .pp-pane .ah-error { margin: 0.5rem 0 0; }
  .pp-qr { justify-self: center; width: 11rem; max-width: 100%; aspect-ratio: 1; overflow: hidden; border-radius: var(--r-md); }
  .pp-qr svg { display: block; width: 100%; height: 100%; }
  .pp-link .ui-kv { margin: 0; }
  .pp-link .ui-kv-value { overflow-wrap: anywhere; text-align: left; }
  .pp-copy-touch, .pp-flow .ui-button.pp-share { display: none; }
  @media (pointer: coarse) { .pp-copy-fine { display: none; } .pp-copy-touch { display: block; } .pp-flow .ui-button.pp-share { display: inline-flex; } }
  .pp-flow .ah-foot .ah-primary { --ui-button-min-width: 0; margin-left: auto; white-space: nowrap; }
`;
