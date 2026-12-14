<!-- Shared browser primitives for the infraternal interface. -->
# @infraternal/ui

AGPL-3.0-only browser modules shared by the tracer and future interface packages.
The source modules document their timing, motion and lifecycle contracts. Include
`styles.css` when using the tick, glitch, count-up or copy-swap primitives.

### App shell

Load `shell.css` in surfaces that use the shell controls. Keep the existing
component stylesheet loaded. See the shell module's layout tokens for size and
safe-area defaults.

- `createInsetGroup` builds a labelled card for existing rows.
  `createGroupedList` adds selection and row navigation to those cards.
- `attachEdge` takes a scrolling element and a side. Keep its parent
  positioned. Dispose the handle when the scroller leaves the surface.
  To lay or move several edges at once, use `attachEdges` and `updateEdges`:
  they read every edge before they write any, so the page is laid out once.
- `createSplitHandle` and `createToolbarCapsule` take callbacks owned by the
  surface. They share focus and press styles with other controls.
- `createSelect` and `createAccentPicker` take the current choice and report
  changes through callbacks. Persist the choice with the owning setting.
- `impact-review` renders the supplied effects. `markdown-note` renders plain
  note data and offers an editor driven by caller-owned save and conflict hooks.
- `createFollowTerminal` gets available sessions from the host. Its body
  attaches when opened and detaches after a ten-second closed grace period.
  The terminal session stays live on the host.
- `createShaderBackdropHost` draws a still frame and releases WebGL. It clears
  its pixel buffer when hidden and restores it on visibility changes.
