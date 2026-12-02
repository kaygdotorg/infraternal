<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# App shell port

J1616 · [#691](https://git.kayg.org/kayg/infraternal/issues/691) · D418, D423–D425

The signed-in Tracer entry mounts the real shell when the device-local
Developer switch is on. The switch starts off. Switching surfaces remounts
the signed-in UI and releases its previous subscriptions and keyboard
capture. The port starts from preview commit `e8b454510` and carries the
corrected content edges and menu wrapping from `6696cb978`.

## Parity target

The current target is `fce9d6ae0` on `j1522-app-shell-mockup`. The delta
from `50d224ffd` includes these changes.

- The header uses one row. The heading folds into the title pill on scroll.
  A heading that repeats the pill is shown once. Group headings align with
  their cards. Side fades affect the content, so the window fill stays visible.
- Quick Terminal is one floating card. It remembers its bounds and has one
  session picker. Search morphs into the card. Dock by drag, key or button.
  The iPhone keeps its right-edge swipe and floating sheet. Search uses the
  shared progressive edges. D428 reserves second product windows for Mac.
- Drag and resize share one pointer shield. Edges measure before they write.
  The strip draws only on change, and settled cards rest on whole pixels.
  The frame meter mounts only after the Developer control is on.
- The theme picker shows each background, including distinct Mesh and Silk
  pictures and seven Paper presets. Paper uses still frames on battery or when
  charging status is unavailable. Motion while charging stops when the page
  hides or reduced motion turns on. OpenMono is a shared font choice.
- D425 approval links open an account-owned review. The browser removes the
  token from the address before loading the review. The pending action uses
  the same bound passkey request as J1615. Reported claims and server
  observations have separate fields. Cancel sends no decision request.
  The service returns a generic denial when it cannot provide a review.
  The page can only show the exact final outcome it observed in that session.
- D431 calls the feature Screen sharing. Screen and App appear when the
  inventory provides them. The wire names and stable routes stay in place.

## Module map

All paths below are relative to `apps/tracer/src/shell/` unless stated.

| Module | Owner | Role |
| --- | --- | --- |
| `registry.ts`, `route.ts` | J1616 | Window definitions, hash codec, browser history |
| `product.on-demand.ts` | J1616 | Opt-in composition using the existing signed-in services |
| `index.ts`, `frame.ts`, `title-pill.ts`, `sidebar.ts` | J1616 | Signed-in mount and teardown, window slots and heading, sidebar, shared controls |
| `sections/console.on-demand.ts` | J1617 | Session inventory and live terminal, app and screen mounts |
| `sections/mesh.on-demand.ts` | J1618 | Nodes, rules and guided flows using existing permissions |
| `sections/settings.on-demand.ts` | J1619 | Live settings catalog, appearance and palette adapters |
| `layout.ts`, `workspaces.ts`, `phone.on-demand.ts` | J1620 | Layout adapter, encrypted sync, workspace commands and phone gestures |
| `sections/connection.ts` | J1616 | Connection status and live path from the existing transport |
| `packages/ui` | J1616 | Shared preview components and styles, with tests and usage docs |

Section modules export `registerConsole`, `registerMesh`, or
`registerSettings`. These take the shared registry and the section's live
dependencies. The shell composition root owns those dependencies and the
per-account lifetime. It passes existing services through the section
registration, so views use the same inventory, access checks, and connection
as the signed-in app. J1616 owns the shared primitives, including Follow
Terminal, the grouped list, inset group, window card, title pill support,
edge, split handle, row menu, toolbar capsule, capsule tabs, access picker,
impact review and Markdown note. Sections own their data and actions.

J1620 owns the browser workspace transport and the layout adapter. J1598
owns the layout model. Expose it at the existing WASM boundary when that
binding is approved; use one TypeScript implementation behind `layout.ts`
until then. J1608 owns the authenticated store and its envelope. J1620
consumes `workspace.state` / `workspace.save` through the existing plugin
stream with account-owned keys and expected head. Save committed changes
only. Clear the adapter on account change. A failed or locked load leaves
saving disabled until a head is known. The browser currently starts without
an account-owned workspace binding. It can open and arrange live windows
during the session. Workspace storage waits for that binding and J1608
server support.

## Window registry

A persisted content reference consists of `section`, `kind` and `ref`.
These map to J1598's `Content`, where `ref` is `reference`. The layout owns
a separate UUID for each window instance. One resource can appear in many
windows. `ref` is an opaque stable ID, or the empty string for a singleton.
Use IDs from the live service.

```ts
interface WindowTarget {
  readonly section: SectionId;
  readonly kind: string;
  readonly ref: string;
}

interface WindowDefinition {
  readonly section: SectionId;
  readonly kind: string;
  readonly title: string;
  readonly icon: string; // Trusted shared icon markup.
  readonly route?: WindowRoute;
  readonly shareable?: false;
  readonly order?: number;
  readonly list?: string;
  readonly landing?: boolean;
  readonly phoneOnly?: boolean;
  readonly persist?: boolean;
  readonly interactive?: boolean;
  readonly ownHeading?: boolean;
  readonly splitTarget?: (ref: string) => WindowTarget;
  readonly navigation?: () => string | undefined;
  mount(context: ViewContext): MountedView | Promise<MountedView>;
}

type WindowPlacement = "current" | "beside" | "below" | "split-right" | "split-down" | "follow";

interface WindowRoute {
  format(ref: string): readonly string[];
  parse(parts: readonly string[]): string | undefined;
}

interface MountedView {
  setActive?(active: boolean): void;
  setVisible?(visible: boolean): void;
  setCapture?(active: boolean): void;
  focus?(): void;
  dispose(): void;
}

interface ViewContext {
  readonly id: string;
  readonly target: WindowTarget;
  readonly body: HTMLElement;
  readonly stage: HTMLElement;
  readonly pill: HTMLButtonElement;
  readonly signal: AbortSignal;
  setTitle(title: string, parent?: string, session?: string): void;
  setPageHeading(heading: string): void;
  setIcon(icon: string): void;
  setStatus(status: WindowStatus): void;
  setActions(actions: readonly CapsuleAction[]): void;
  focus(): void;
  close(): void;
  replaceTarget(target: WindowTarget): void;
  open(target: WindowTarget, where?: WindowPlacement): void;
  link(target: WindowTarget): string | undefined;
  setCapture(active: boolean): void;
}

interface WindowRegistry {
  register(definition: WindowDefinition): void;
  get(target: WindowTarget): WindowDefinition | undefined;
  inSection(section: SectionId): readonly WindowDefinition[];
  sections(): readonly SectionId[];
}
```

`frame.ts` owns the window card and header. The body can update the title
as live data arrives. An information view can set the current visible
heading, which takes the place of the title in the pill while it applies.
Interactive views use the resource title. The pill keeps the same menu and
accessible name across those changes. The section owns body semantics,
including heading levels. Use the shared inset group for grouped settings
rows.

`body` is specific to a mount. Mounts live while their window remains in
the active arrangement. Layout edits, focus changes, scrolling and phone
steps keep the same mount when the instance ID and target match. Phone
steps use visibility and `setActive` to keep the terminal alive. Closing,
changing target, changing arrangement or ending the signed-in UI aborts
the signal and disposes the instance. A late async mount is disposed as
soon as it resolves. Disposal releases the view and its listeners. A
terminal session ends only through its existing explicit close action.
A route-less window opens provisionally. It stays out of the saved view
and the address. Once the service gives a new terminal a stable target,
`replaceTarget` promotes it and retains its mounted body. A window with a
route and `persist: false` can be linked during the resource's lifetime.
Its result can adopt the same slot. When a guided flow becomes a different
view, only the slot is retained.
The shell releases capture if the captured window loses focus. The view
owns terminal input and existing transport hooks.

## Addresses and launch

The shell owns `#/section/…` and `#/workspaces/<workspace-id>`. Each
registered window route matches the complete suffix after the section.
Formatters return unescaped segments. The codec encodes and decodes each
segment once, so an ID may contain a slash. Route patterns within a
section must be disjoint. View registration controls whether a route can
mount. Access comes from the same live service as the view.

| Target | Address |
| --- | --- |
| Console inventory | `#/console` |
| Terminal session | `#/console/terminal/<host-id%2Fsession-id>` |
| Screen sharing (App or Screen) | `#/app-windows/app/<id>` or `#/app-windows/screen/<id>` |
| Mesh nodes or a node | `#/mesh` or `#/mesh/nodes/<node-id>` |
| Access rules or a rule | `#/mesh/access-rules` or `#/mesh/access-rules/<rule-id>` |
| Connection | `#/settings/connection` |
| Settings page or group | `#/settings/<page>` or `#/settings/<page>/<group>` |
| Add hosts | `#/mesh/add-host` |
| Docs | `#/docs` or `#/docs/<path-segment>/…` |
| Named workspace | `#/workspaces/<workspace-id>` or `#/workspaces/<workspace-id>/window/<slot-id>` |

Use the active URL on launch when it resolves, then the saved place and
focus, then Console. Back and Forward apply a route without adding another
history entry. Direct opening and explicit navigation write history. A
restored page can replace the current address. Reopening a workspace
already open in a separate app window should focus that instance where
the platform supports it. The phone bar stays within the same horizontal
viewport, shows up to four chosen sections plus Settings, and keeps Search
as a separate action.

For palette actions, Return focuses or opens the target in place and
Cmd+Return opens it beside the focused window. Standard web links retain
their browser actions. D428 reserves second product windows for Mac.
Search uses the existing palette entry and
uses the D425 search worker. The backdrop mounts once
below the shell frame. Input, resize, focus, theme, stream and store events
can wake the frame. Consecutive frames come from an active drag or finite
transition, the explicit Developer frame meter, or a selected animated
background while visible and charging.

The frame uses a content fade at information edges. A pointer shield
routes scroll gestures while those edges cover content. Terminal bodies
start below the header. An open section can wake its own live transport.
The phone and layout code use events for resize and navigation.

The frame keeps one title button and its menu while the heading changes.
The title module loads the pinned MIT text morph on the first eligible
transition and skips it under Reduce Motion. The window menu sizes to its
labels and wraps within the stage. These rules follow the project design
foundations and the guidance on fast, interruptible motion and optical
alignment.
[Motion guidance](https://github.com/emilkowalski/skills)
[UI detail guidance](https://www.ui-skills.com/skills/jakubkrehel/better-ui)
