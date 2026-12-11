# Secrets release for browser fill (B3)

JSEC-CHROMEFILL, 2026-12-10. Issues
[#830](https://git.kayg.org/kayg/infraternal/issues/830) (Secrets plan,
B1 to B4) and [#784](https://git.kayg.org/kayg/infraternal/issues/784)
(browser extension).

The extension fills a login on a website. It holds no vault. The
signed-in, unlocked infraternal tab holds the vaults and gives the
extension **one item for one origin** when the person asks for it.
This note sets out that exchange. The extension side is built and tested
(`apps/browser-extension/src/fill/release.ts`, `flow.ts`). The tab's
guard, which enforces the rules below on every request, is built and
tested (`apps/tracer/src/shell/sections/secrets-fill-guard.ts`), and the
extension's test double (`release-double.ts`) runs that same guard. The
tab's wiring to its vaults and to the bridge is not built yet. It needs
the owner's answers below.

Related: the AutoFill plan's "Match and release" and "Chromium and
Firefox" sections (`docs/design/autofill-plan.md` on
`j1641-autofill-plan`), D491 (the server is untrusted), D452 (mockup
first).

## Parties

| Party | Holds | Trusted for |
|---|---|---|
| The website being filled | its own page | nothing. It never learns that a fill exists until the values land in its fields. |
| The fill content script | element references in that one page | finding fields and writing values (`forms.ts`). It reads no values and sends no page content. |
| The extension worker | the chosen server's origin, the tab id of the page being filled | the trusted menu, the user gesture, the second match check |
| The infraternal tab | the unlocked vaults (in memory, after the passkey tap) | listing candidates and releasing one item |

## The exchange

1. **Press.** The person presses the toolbar button or the shortcut on
   the website's tab. That press gives the extension temporary access
   to that one tab (`activeTab`). There is no blanket host access and no
   script on every page.
2. **Page check.** The worker reads the tab's address from the browser,
   not from the page, and runs the match policy with no items. A plain
   HTTP page, a frame, a local file or an opaque page stops here
   (`refused`). Nothing is asked of Secrets.
3. **Scan.** The worker injects the fill script into the tab's top-level
   document only. It returns the kinds of field it found (user name,
   password, one-time code) and nothing else. No form stops here
   (`no-form`).
4. **Candidates.** The worker asks the infraternal tab
   `candidates(origin)`. The tab runs the same match policy
   (`match.ts`) over its unlocked items and answers with at most 50
   candidates: reference, title, user name, matched host, exact or same
   site, and whether the item has a one-time code. **No password and no
   code.** With the list it gives a **one-time ticket**: 128 random bits,
   bound to this origin and to the matches on this list, valid for 60
   seconds.
5. **Choice.** The worker shows the candidates in its own menu (B4). Under the
   list one line names what a press will fill for the highlighted login, in the
   extension's own words ("username", "password", "one-time code") and never text
   from the page, and it follows the highlight and the focus. A page on a port
   other than 443 shows the port in the title and in that line. The line stays in
   view whatever the list's length: the list scrolls inside a pop-up of at most
   600 px. The person presses one, and a press fills only when the line already
   drawn on screen (after one completed paint, which is two chained animation
   frames, while the pop-up is visible) names
   exactly that login's kinds, and never a login with nothing to write. A pointer
   press fills only when the line was also on screen when the press began (a
   snapshot taken before focus moves, only for a primary-button press on a login's
   row, and cleared when that press ends: a click, a cancel, a release anywhere
   but over the login it began on, or the window losing focus), so a press whose
   own mousedown changed the line only selects; a second press fills. A second
   finger or another button going down during the hold is not the press and
   leaves it alone. A pointer click with no press on record (the snapshot is
   gone) fills nothing. Return never looks at that snapshot, so a right click or a
   press released outside the list leaves nothing behind that blocks the next key;
   Space only selects. A list of
   logins that all have the same kinds fills on one press. With
   exactly one login, saved for the page's exact host and port, and no one-time
   code in the fill, a press of the shortcut may skip the menu (`directFill`; it
   is decided by a pure function and not wired to a handler yet).
6. **Release.** The worker checks that the tab is still on the same
   origin, then asks `release({origin, ticket, ref})` with the list's
   ticket. The tab spends the ticket on this first use, whatever the
   answer, and releases only if the ticket is under 60 seconds old, was
   given for this origin, and listed this item, and if the item still
   matches the origin the way the list showed it. It answers with that
   item's user name, password, the one-time code for now (never the
   setup key) and its stored addresses. One menu can release one item.
7. **Second check and fill.** The worker runs the match policy again on
   the released addresses. If they do not match the origin, nothing is
   filled (`mismatch`). Otherwise it sends only the kinds the menu's line named for that login
   (the page's kinds cut to what the listed login has) to the fill script, bound
   to the same document. The release request itself names one item and no
   kinds, so the cap is applied after the release, in the extension. The script refuses if
   the document or its origin changed, finds the form again and fills
   it. It never submits.
8. **Forget.** The worker and the script drop the values when the call
   returns. Nothing is stored, logged or cached.

## Rules

**Origin binding.** Every request carries the exact HTTPS origin of the
page (scheme, ASCII host, port) as the *browser* reports it for the tab.
The tab matches against that origin, and the extension checks the
answer against it again. The fill script checks its own
`location.origin` before writing. A navigation between press and fill
changes the origin, and the fill stops (`changed`). Same-site matches
(another host of the same registrable domain) are shown with both hosts
so the person can see the difference. A punycode host is shown in its
ASCII spelling. A page whose host ends in a dot (`example.com.`) is refused as
unsupported before the tab is asked anything: the browser treats it as an origin of
its own, and nothing downstream spells it that way. The extension also checks the
tab's list against the page: each candidate's host must be plain (no control,
format or separator characters), and the match policy, run on that host at the
page's port, must give the kind and host the tab claimed, or the answer is refused.

**One item per request.** `release` takes exactly one reference. There
is no batch form. `candidates` carries no secret values. The tab answers
only these two messages on this route. Any other message is refused.

**User gesture.** A release happens only after a press in the
extension's own menu, which the page cannot draw over or script. The
first press (toolbar or shortcut) is itself a browser gesture: without
it the extension has no access to the tab. The tab cannot see the
gesture, so it ties every release to a list it gave out: a ticket works
once, for one item on its list, for the origin it was given for, and not
60 seconds or more after the list. At most 16 tickets are live, so a
loop asking for lists cannot grow the tab's memory. A request in any
other shape (two references, extra keys) is refused and spends its
ticket. This does not stop a buggy extension from asking for a list and
then one item, once per list; the fill list and rate limit in owner
question 2 are for that.

**Tickets and sleep.** The ticket's 60 seconds are counted on the
monotonic clock (`performance.now`), which pauses while the computer
sleeps on Linux and macOS (High Resolution Time 3 §4). A ticket issued
before a suspend can therefore outlive 60 seconds of wall time. The risk
is low: a ticket works once, for one origin and one listed item, and
lives in the tab's memory only. The idle lock (S7) must lock across
sleep, using wall time or wake detection, so a vault that stayed
unlocked through a suspend is not what lets the stale ticket pay out. The
clock is not changed.

**Hidden fields.** Known limit: text that is colour-matched to its background is not checked; a field a person cannot read but can see the box of is still filled. A field with a computed `font-size` under 1 px is refused, since it draws no glyph, but a field with transparent text, no border, no background, no outline and a transparent caret is a box that is invisible too and is not detected: nothing in computed style says what is behind a box, so the fill does not try to judge colours. The menu's line names every kind that will be filled, which is what covers this for a person who reads it (see the open gap under "What counts as hidden").

**What counts as hidden (`forms.ts`, round 10).** Owner choice (b), D491: the
browser decides geometry, clipping, modals and occlusion, and the fill asks it,
for the few fields it may write. The script does not rebuild any of it. The rules,
all measured on Chromium 158:

- *Placement and the hit test.* A field the fill may write must be in place: if it
  fits in the viewport its own middle must be in view and at least half of each
  axis showing; if it is longer than the viewport on an axis, at least half the
  viewport's length of it must show. Otherwise the page is scrolled to it, the way
  a person scrolls (the viewport only, never an inner scroller, and never a
  viewport axis that is `overflow: hidden` or `clip`: a script's scroll ignores
  that, a wheel does not, so this is the one piece of reach that stays, read from
  `html`, or from `body` when `html` is `visible` and neither has layout, paint,
  content or strict containment, which stops that propagation). A sliver at the viewport's
  edge is therefore no field: a 4 px strip or a 4 x 4 px corner of a fixed box
  that cannot be scrolled is refused. Then `elementFromPoint` must answer the
  field first, at nine random points of its box, every one of them: the middle,
  four points in the inner quadrants (a quarter and three quarters across and
  down) and four points just inside the top and bottom edges (4 px, or a quarter
  of the height), each drawn with `crypto.getRandomValues` inside a cell of an
  eighth of the box around that place, descending through open and closed shadow
  roots (`ShadowRoot.elementFromPoint` answers what its `elementsFromPoint` lists
  first, an element outside the root that covers its host included). The box
  probed is the whole field, clamped to the viewport only on an axis where the
  field is longer than the viewport, so a field that runs off the edge fails its
  probes. Why random: a fixed public set (the middle and two of four corners)
  lets a cover leave pinholes where the points land; random points can only be
  beaten by covering less than they sample. A cover of a third of the field is
  missed by all nine about 3 times in 100, a cover of half about 2 in 1000, so
  a slit or a few pinholes refuse on almost every draw. Why all nine: a field
  that a person can use is the topmost element wherever the probes land. The
  left and right edges are not probed on purpose: a lock icon, a show-password
  button or a clear button is the topmost element there in a real login (guards
  in the check cover a lock on the left, a button on the right and a label that
  does not take the pointer). The cost of "all": a header that covers the top
  third of a field the page cannot scroll away is refused, though a person sees
  two thirds of it. A field that is in
  place but fails the paint or hit checks gets one more scroll that centres it
  (a sticky header over it clears) and the same checks again, then is refused.
  Overflow, `clip-path`, `clip`, paint containment, containing blocks, viewport
  propagation, writing modes, the top layer's escape, a modal's backdrop and
  `inert` all show up as "something else is on top", so none is modelled. A field
  clipped to a 4 px strip is refused (its middle is clipped away). A scan puts the
  scroll position back (an instant scroll, so no animation); a fill leaves the
  page where it moved it, and `focus()` uses `preventScroll` so the fill alone
  decides.
- *The open gap: a cover that takes no pointer events (owner choice, 2026-12-11,
  #830, D491).* The browser's hit test skips an element with `pointer-events: none`,
  so an opaque white box with that one declaration over a field leaves the field
  "the topmost element" while a person sees only the box. The fill reads this as a
  visible field and writes it. It does not try to judge what other elements paint:
  that means rebuilding the browser's drawing engine, and every review round found
  more ways to paint (and some, such as a shadow or an outline that spills from a
  neighbour, or text in the page's own background colour, cannot be found at all).
  The owner chose on 2026-12-11 to stop chasing them and to show the person what
  will be filled instead. What stays open, plainly:
  - **On the menu path** the menu's line names every kind it will fill ("Fills
    username, password and one-time code on login.example.com"), so a person who
    reads it sees a hidden password or code box named before anything is written.
    The line is the defence; the person has to read it.
  - **On direct fill** (one exact login, no one-time code, no menu) there is no line.
    A script on another page of the same host, such as a support page, a comment
    or an ad, can hide a password box under a cover and get the password when the
    person presses Fill there. It needs a deliberate press on that exact host. A
    script already running on the real login page can read the password anyway.
    **Requirement on wiring direct fill (owner choice, 2026-12-11, #830, D491):** the
    menu, with its line, is shown instead whenever any label tied to a field that
    would be filled overlaps that field at all. So direct fill happens only on forms
    whose labels sit clear of their fields, and the person sees what will be filled on
    every path where the label paint check could be fooled. "Overlaps" means the boxes
    meet, not that a probe point hit the label: every label tied to the field counts,
    a wrapping `<label>` too (so such a form always shows the menu), whatever its
    `pointer-events`, and a box that cannot be read counts as overlapping.
  - **A related subdomain** (a login saved for `login.example.com` also matches
    `blog.example.com`, same site) always shows the menu, never direct fill, so its
    line names the kinds.
  A fill that includes a one-time code never skips the menu, since a covered code box
  would count as a successful fill and the clipboard fallback would not start.
  Frames are refused, as before. The untrusted-server threat (D491) is separate.
  What the fill does check on a box that the hit test can see is unchanged and listed
  below.
  What is above the field is judged by what the browser says is on top, not by what it
  paints. The one exception is **the labels the page ties to the field** (`<label
  for>`, or one that wraps it), which are part of it within a budget, because
  refusing them refused real logins: a floating label whose white pad appears on
  focus (a `::after` with content and a background), a label pill laid over the top
  border and a long placeholder-like label. Every such label's painted box together
  may cover 35% of the field's area (its own box when it draws one, each `::before` and
  `::after` with content by its computed size scaled by what the label's transforms do
  to it, and a size that is not a length counts as the whole field), and the line
  boxes of their text 60%. At 35% a person still sees two thirds of the field; a
  full-size label, one of 36%, two of 30% each, a tiny label with a full-size
  `::after` and a label of white block characters stay refused when they take pointer
  events (check rows keep each visible). A label's painted border counts as ink too (the ring
  between its rectangle and its padding edge, for the sides with a width, a style other than
  none and a colour that is not transparent), and what a label paints past its box or in place
  of it fails closed, in this order. A border image on the label counts as the whole field
  before anything else is asked, even when the label also paints its own box, and so does one
  on a `::before` or `::after`, whatever their size (an image fills and spreads by its outset).
  A label whose own `content` is an image counts its whole rectangle. A label that paints its own
  box has that rectangle grown by how far its outline (width plus a positive offset) and its
  outer shadows (offset plus blur plus spread; an inset shadow stays inside) reach, scaled by its
  transforms; a shadow this cannot read, or a label in warped space, counts as the whole field.
  The field's own `content` is not refused, because Chromium 158 paints none on an input
  (measured for an image, a gradient and a string on text, password and email fields). A `::before`
  or `::after` with a transform, scale, zoom or motion path of its own counts as the whole field.
  A pseudo-element with content other than an empty string draws text at a size no computed box
  bounds, so it counts as the whole field, except in two cases where something clips it. One that
  clips its own content (both overflow axes `hidden`, or `clip` with no clip margin, on a box whose
  `display` honours overflow: block, inline-block, flow-root, flex, inline-flex, grid, inline-grid or
  list-item) is counted by its own box. One that is in its label's flow (`static` or `relative`) inside
  a label that clips the same way is counted by the label's box, once for the label. An inline label, a
  table box (`table-row` and the like), ruby, any other or unreadable `display` and an
  `overflow: clip` with a clip margin clip nothing, so they bound nothing. A required mark, a colon or an icon glyph in a clipped floating label therefore fills,
  and the same pseudo-element in a label the size of the field, or in one that does not clip, is
  still refused. The measuring stops at the first label that finds the budget already passed, so a
  page that ties thousands of labels to one field costs the work of the few that tip it. A label on top is not enough on its own: on that path only, the browser's
  stack at the point (from the field's own root) must contain the field, with nothing above it
  but its own labels, or the field is clipped away or covered by an element of the page and is
  refused. Over the budget nothing is relaxed.
  *Known limit: paint the label check does not read (owner choice, 2026-12-11, #830,
  D491).* A page can still make a label look small to this check while it paints over
  the field: a shadow or outline on the label's `::before` or `::after`, a `text-shadow`
  on the label, or a `filter: drop-shadow()` on it. The owner accepted these as a known
  limit, the same as the `pointer-events: none` cover above, and stopped the paint
  rounds: there is always one more way to paint. In plain words: the menu line names
  what will be filled, and the fill writes nothing else, but a page can hide where on
  the page it lands. Direct fill must not skip that line on such a page (see the
  requirement under the open gap). Any other
  element the browser reports on top of the field at a probe point refuses it, whatever it
  paints, so a transparent wrapper that takes pointer events over a field is a
  refusal (it would block a click on the field too). **The probes** keep clear of
  what real logins draw at a field's edge: the top and bottom rows are 6 px in (a
  quarter of the height if less), so a 4 to 5 px strength bar or focus underline is
  not hit, and the right-hand probes stop short of the larger of 64 px and 22% of
  the width (never left of 55%), where a "Show" button or two icons sit. A white
  cover only in that right band, which leaves three quarters of a 260 px field in
  plain sight, is therefore filled; one that reaches past it is refused. That is the
  accepted cost of not refusing a Show button. **Residual:** a box shadow, an outline
  or a `text-shadow` paints beyond its element's hit area, so a tiny element whose
  shadow spreads over the field is not in the stack at all and is not seen.
- *Scroll events at the page.* Chromium fires `scroll` and `scrollend` at the page
  asynchronously, even when a script scrolls and scrolls back in one task, so a scan
  that scrolls to a field can tell the page that the pop-up opened, before any
  pick. A scan therefore reads every group from the fields that are in view first
  (without scrolling; a field that is not placed, or that a header covers, is set
  aside as "far"), and reads a group again with scrolling only when that can matter:
  the group already has a form in view that the far fields would complete, or what
  its fields could make (by their roles alone) ranks better than every form found
  in view. A far honeypot beside an in-view login never scrolls (a check row counts
  the page's scroll events and calls to `scrollTo`: none), and a newsletter box in
  view does not stop the scan from scrolling to a login below the fold. The scan notes
  where the page was once, at its first scroll, and scrolls back once at its end;
  the fill's own scan does not scroll back at all, because its writes scroll to the
  same fields next. **What remains:** when the only login is below the fold the scan
  must scroll to it, and the page may see the events. It is the one case where a
  page can learn of the pop-up before a pick, and it is accepted: a fill cannot
  tell that a field is a login without asking the browser where it is.
- *The focus gate.* After `focus()` and right before the setter the field must be
  the document's active element, followed down through every shadow root
  (`deepActive`, through the opener for closed ones). An inert or modal-blocked
  element cannot take focus (HTML §6.6.3 and §4.11.4), so this answers the modal
  question for every modal (light DOM, open or closed roots, nested, placed
  offscreen, `display: none`, prefixed `a:dialog`, opened by a focus listener in
  the middle of the fill) with no walk of the page. `findForms` never calls
  `focus()` and has no modal walk either: a blocked field is answered by the hit
  test. **Behaviour change (owner choice):** a page whose focus listener moves
  focus elsewhere, or blurs, gets that field skipped. It fails closed.
- *One check per write.* The check after `focus()` (focus gate, cheap checks, paint,
  hit test) is the only one before a write: a pre-check would only repeat it.
  The cheap checks (connected, enabled, writable, `checkVisibility`, a 4 px box)
  run on every candidate; the scroll, paint and hit test run only on the fields a
  form would pick, once each, and a pick that fails is dropped and the group is read
  again (a hidden honeypot before the real user name makes the real one the pick).
  A scan that finds fields none of which is visible offers nothing and a fill
  refuses every kind. Cost of a hit test: on a 10,000-element page the first one
  after a write is about 9 ms (the browser brings layout and paint up to date),
  later ones about 1 ms; on a 300-element page it is under 1 ms. The code boxes are
  checked one at a time, so a code can be half written when a box fails, where the
  old fill checked all boxes first (six more hit tests).
- *Paint, which a hit test cannot see.* Opacity multiplies down the ancestors,
  `html` and `body` included (floor 0.1), and every `opacity()` in a `filter`
  multiplies in. A `filter` is judged by an allowlist that fails closed: none,
  `opacity()`, `drop-shadow()`, `grayscale()`, `sepia()`, `saturate()`,
  `hue-rotate()`, `brightness()` within 0.5 to 1.5, `contrast()` within 0.5 to
  2 and `blur()` of at most 2 px pass; everything else refuses, `url()` (an SVG
  filter can draw nothing) and `invert()` included, as does anything that is not a
  filter function. The bounds hold for the whole walk, not for each function: every
  `brightness()` amount multiplied together, down the field's own list and every
  ancestor's, must stay in 0.5 to 1.5, every `contrast()` in 0.5 to 2, and the
  `blur()` radii added up at 2 px or less. Each function alone is on the allowlist
  and composed they paint nothing (`contrast(0.5)` eight times with `brightness(1.5)`
  three times, the same split over eight nested ancestors, and `blur(2px)` forty
  times each left 0 of 6400 pixels in Chromium 158). Measured in Chromium 158, `contrast(0) brightness(2)`,
  `brightness(0) invert(1)` and `blur(1000px)` leave no visible pixel while the
  hit test still passes the field. Any `mix-blend-mode` other than `normal`, on
  the field or an ancestor up to the top layer, refuses: `screen`, `lighten` and
  `color-dodge` on white and `multiply` and `darken` on black erase a drawn box
  and no property says what is behind it. The field's own computed `font-size`
  under 1 px refuses. A top-layer element (`:modal`, `:popover-open`) ignores its
  ancestors' opacity, so the walk restarts at it; `zoom` still multiplies through
  it. `inert` on any ancestor refuses, above a top-layer element too (Chromium 158
  keeps a `showModal()` dialog inside an inert box interactive but not a popover;
  both are refused, fail closed). `checkVisibility()` answers box, `visibility`
  and `content-visibility`, with `checkOpacity` off, because it would fail a
  top-layer login inside an `opacity: 0` wrapper that is drawn.
- *Masks fail closed (round 6).* This replaces the round-5 rule that refused only
  masks it could recognise as empty: a denylist cannot cover CSS Masking (twelve
  different masks painted nothing in Chromium 158 and passed it). A box with any
  mask (`mask-image` layers other than `none`, `-webkit-mask-box-image` or its
  `-source`) refuses the field unless the mask is provably opaque over the part
  of the field that is visible, with alpha at least the 0.1 floor, folded into
  the same opacity product. Provable means: every layer is a `linear-gradient()`
  toward a side (0, 90, 180, 270 degrees or `to <side>`) with `rgb()`, `rgba()`,
  hex, `transparent`, `black` or `white` stops in `px`, `%` or `calc(% ± px)`;
  `mask-size: auto` or `100% 100%`, `mask-position: 0% 0%` or `0px 0px` (Chromium
  158 serialises `0 0` that way), `mask-clip` and `mask-origin: border-box`,
  `mask-mode` `match-source` or `alpha`; `mask-repeat` is free. Layers
  combine by `mask-composite` (`add` takes the larger bound, `intersect` the
  product, anything else refuses). Everything else is refused: `url()`,
  `image-set()`, radial, conic, repeating, other colour spaces, other sizes,
  positions, clips or origins, luminance mode, any `-webkit-mask-box-image`, a
  transform on the masked box. Our own fades (`.ui-scroll-fade`, the shell's side
  fade) and a two-gradient 2D fade with `intersect` fill. Round 7 changed two
  parts of this. The bound is taken over the field's central band, its visible
  extent inset by `min(4 px, a quarter)` on the gradient's axis (at least 4 px
  thick, so 8 px or more of field), so a field whose first pixels lie in our 22 px
  fade is filled while a mask that shows only a field's edges is refused (pixel
  counts in the browser check). And the mask's stops are in the masked box's own
  coordinates while the field's rectangle is in the viewport, so a mask is
  refused when the masked box or any box above it, up to the top layer, has a
  `transform`, `rotate`, `scale`, `translate`, an `offset-path`, a `perspective`
  or a `zoom` other than 1 (thirteen such pages painted nothing and were filled).
  Round 8 changed four more parts. `zoom` is the one property that keeps
  scaling through the top layer (a dialog's own computed zoom reads 1), so with a
  mask below a top-layer box every ancestor above it, up to `html`, is asked for
  its zoom. Masks are judged at the end of the walk, against the part of the
  field inside the viewport and inside the masked box (a mask box that holds none
  of the field refuses it), not when the masked box is met. Since round 10 no
  clip is modelled, so nothing smaller than that shrinks the part judged; a clip
  that cuts the field's middle away is the hit test's to refuse. A mask at or under any SVG-namespace element is refused, since a
  `viewBox` scales with no CSS property. And tags are read by local name in the
  HTML namespace, so `a:div`, `a:dialog` and `a:input` are the elements they
  are. The band is 50% of a field 8 to 16 px long and reaches 75% only at 32 px.
  **Owner question (open):** a login behind a radial or image mask on a real site is now refused;
  the owner decides whether to widen the allowlist.
  `checkVisibility` is not asked about opacity: a top-layer element ignores its
  ancestors' opacity, and the walk applies it with that escape.
- *The pop-up flow.* The gate relies on `document.activeElement` updating when
  `focus()` runs while the fill is started from the extension's pop-up.
  `apps/tracer/test/extension-fill-popup.check.ts` proves it in Chromium 158, headed
  under Xvfb: a pop-up window, the same closing at once, a tab whose document has no
  system focus (`document.hasFocus()` false, where `focus()` updates the active
  element but fires no focus events), `action.openPopup()`, and a fifth flow (E) in
  which the same unfocused tab has an open modal dialog over the login: the dialog
  blocks `focus()`, so the gate refuses and nothing is written.

**No bulk export.** There is no request that lists vaults, lists every
item, searches by text or returns any field beyond user name, password
and the current code. Candidates are per origin and capped. The
extension does not keep a copy of anything it is given. Matching runs in
the tab for this reason. Matching in the extension would need the
address of every item, which is a bulk export of metadata.

**Locked.** The tab answers `locked` to both requests. The menu says
"Secrets are locked" and offers **Open infraternal**, which brings that
tab to the front, where the passkey tap unlocks it. The person then
presses fill again. Nothing waits in the background. A pending request
does not resume after an unlock.

**Closed or absent.** If no tab of the chosen server is open, or if none
is signed in, the worker gets no answer and treats it as `absent`. The
menu offers **Open infraternal**. If the tab closes, reloads or locks
between the menu and the press, the release fails (`absent` or
`locked`) and nothing is filled. A request never retries into another
tab or document.

## Transport

The worker reaches the infraternal tab through the content script that
already runs there (`content-bridge.ts`). This is the bridge on the
chosen server's own page. It is never a page bridge on other websites:
the fill script on the website listens to the worker only. Three changes
to the bridge are needed:

- The worker starts the exchange (`tabs.sendMessage` to the infraternal
  tab), where today the page starts every exchange.
- The bridge refuses work from a hidden document today. During a fill
  the infraternal tab is almost always hidden, because the person is on
  the website. Release has to work from a hidden tab (owner question 3).
- The page side is a small handler in the Secrets section over its
  `VaultSource` (`apps/tracer/src/shell/sections/secrets-*.ts` on
  `jsec-source-r2`). It runs `match.ts` and reads one item's fields
  through the existing `reveal` path. It never hands the whole source
  over.

## What this does not protect against

- **A hostile server.** The infraternal tab runs code the server serves.
  Under D491 the server is untrusted, so until that code is pinned, a
  hostile server could serve a tab that releases anything to anyone. That
  tab could equally read the unlocked vault itself, so B3 adds no new
  exposure. The extension's second match does stop such a tab from
  getting **another site's** login filled into the page the person is
  on.
- **A cover that takes no pointer events** (owner choice, 2026-12-11). A page can
  lay an opaque box with `pointer-events: none` over a password or code box, and
  the fill will still write it. On the menu path the line names the kind before
  the press. On direct fill (one exact login, no code) nothing is shown, so a
  script on another page of the same host could receive the password if the
  person presses Fill there. The details are under "What counts as hidden".
- **A compromised website.** A filled password is readable by the page
  that receives it, including by its own compromised scripts. Release
  ends the trust boundary (j1641 plan). Fill is only ever on request,
  never automatic.

## Owner questions

1. **Public suffix list.** Same-site matching needs the list of public
   suffixes. Without one, only exact origins match.
   - (a) Ship a snapshot of the public suffix list (MPL-2.0, which works
     with AGPL) in the extension and the web app, refreshed with each
     release. Measured on the 2026-12-10 list: 10,575 rules, 150 KB as
     text and 45 KB gzipped, with no runtime fetch. `parseSuffixList`
     reads the full text in 19 ms (p50, hd01), because each rule goes
     through the URL parser. So the build would ship the rules already
     in ASCII, and a wake would pay only for building the set. A lookup
     takes 2.3 µs.
   - (b) Ship only its ICANN part. That is smaller, but hosting suffixes
     such as `github.io` would then read as one site for every owner, so
     `alice.github.io` would match `mallory.github.io`.
   - (c) Exact origins only for now.

   *Recommendation: (a). (b) is unsafe, and (c) makes `accounts.example.com`
   fail for an item saved as `example.com`.*
2. **Where the fill menu opens.**
   - (a) A toolbar pop-up and a keyboard shortcut, with temporary access
     to one tab only.
   - (b) A menu next to the field in the page. That needs access to
     every website, and the browser warns at install: "Read and change
     all your data on all websites".

   *Recommendation: (a). It keeps install free of that warning, and
   nothing runs on pages the person did not ask about. (b) can come later
   as a choice the person turns on.*
3. **Release from a hidden infraternal tab.** The person is on the
   website, so the infraternal tab is almost always in the background.
   - (a) Allow `candidates` and `release` from a hidden tab. Keep the
     idle lock (S7) as it is.
   - (b) Make the person bring the infraternal tab to the front for
     every fill.

   *Recommendation: (a). (b) makes every fill a tab switch, which fails
   "it should seem extremely fast".*
4. **User names in the menu.** To tell two accounts apart, the menu
   shows each candidate's user name. For that one origin, the tab sends
   it to the extension before any press.
   - (a) Show user names.
   - (b) Show titles only.

   *Recommendation: (a).*
5. **Same-site matches.**
   - (a) One press fills, with both hosts shown on the row.
   - (b) An extra confirmation for each same-site fill.

   *Recommendation: (a). This is the j1641 "registrable domain with a
   warning" rule.*
