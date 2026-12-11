# How password managers decide a field is safe to fill, and where we can do better

Issue [#830](https://git.kayg.org/kayg/infraternal/issues/830) (Secrets, browser fill). Written 2026-12-11.

## Why this note exists

The fill script in `apps/browser-extension/src/fill/forms.ts` decides whether a field is safe to write. Nine review
rounds showed that re-implementing the browser's clipping and paint logic in JavaScript has an endless tail of CSS edge
cases. The owner chose option (b):

1. After `focus()`, require `deepActive === field`. HTML says an inert field or a field blocked by a modal cannot take
   focus.
2. Hit-test the field's visible centre after scrolling it into view (`elementFromPoint` or `elementsFromPoint`,
   piercing shadow roots).
3. Keep only the paint checks: opacity, `filter: opacity()` and a mask allowlist that fails closed.

The owner also asked what Bitwarden and 1Password do. This note answers that and ends with options. It does not decide
anything.

**Method and limits.** Bitwarden's extension is open source. I read the files at commit
[`c6c04ffcba`](https://github.com/bitwarden/clients/tree/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7) of
`bitwarden/clients` and describe them in my own words. Line numbers are for that commit. 1Password's extension is closed
source. For it I only have public support pages, release notes and third-party research, so every 1Password statement is
a vendor claim or a researcher's observation, not something I read in code. Where I found no source I say so. The
"Universal Autofill" feature of 1Password is a macOS app feature that works through the system accessibility APIs
([support page](https://support.1password.com/mac-universal-autofill-settings/)). It is not a browser-extension
technique, so it has no hit-test to compare. What carries over is its trigger design (one shortcut, then a chooser only
when there is more than one login).

## 1. Deciding a field is visible and safe to fill

### Bitwarden

Bitwarden does the visibility test once, when it collects the page's fields, and stores the answer as a `viewable` flag
on each field. The fill later looks the field up by id and writes the value. I found no visibility check in the write
path. The only use of the CSS-hidden test in the insert service is to decide whether to play the fill animation
([`insert-autofill-content.service.ts` L298](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/insert-autofill-content.service.ts#L298)).
The flag is consulted when choosing fields for a fill
([`autofill.service.ts` L697](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/autofill.service.ts#L697)).
A field is refreshed by an `IntersectionObserver` and a transition-end handler, so the flag follows the page between
fills, but it is not recomputed at write time.

The test itself is
[`dom-element-visibility.service.ts`](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/dom-element-visibility.service.ts):

- **Geometry** (L157): refuses a box smaller than 10 px in either direction, or one that sticks out of the left, right,
  top or bottom of the document (rounded to whole pixels).
- **CSS** (L36): refuses `display: none`, `visibility: hidden` or `collapse`, opacity under 0.1 (L103), and a short list
  of exact `clip-path` strings that collapse a box (L132). It also refuses an ancestor with opacity under 0.1. The walk
  stops before `<html>`. Each ancestor is judged alone, so nested 0.3 opacities (product 0.09) pass.
- **Hit test** (L196): asks `elementFromPoint` at the box centre, on the field's own root (the shadow root when the field
  is in one, otherwise the document). It passes when the answer is the field itself, one of its `<label>`s (or inside
  one), or Bitwarden's own inline menu. Everything else fails.
- **Targeting rules** can mark a field viewable on purpose, so tabbed forms and reveal-on-interaction fields still fill
  ([`collect-autofill-content.service.ts` L803](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/collect-autofill-content.service.ts#L803)).

What this does not do, from reading it: no `focus()` or inert check, no scrolling into view (an off-screen field fails
the geometry test instead), no mask or `filter` test, no per-point test beyond the centre, no re-check at write time,
and the hit test is scoped to the field's own shadow root.

### 1Password

1Password does not publish its checks. Its support page says it uses "a variety of checks to avoid filling hidden
fields", except for Identity items, where it fills hidden fields that meet some criteria and sit next to a visible field
of a similar kind, to support conditional forms
([security page](https://support.1password.com/browser-autofill-security/)). The page gives no more detail. In Tóth's
tests its inline menu could still be clickjacked through the parent-element and overlay methods (see section 6), which
says the menu's own guard has gaps, not that the field check does.

### What this means for (b)

Bitwarden's approach is the same family as (b)'s hit-test step, but weaker in three ways that (b) already avoids: it
tests once at collection time, it tests only the centre point in the field's own root, and it has no focus check. Neither
vendor uses `focus()` plus `activeElement` as a gate, as far as the public sources show.

## 2. iframes and cross-origin frames

**Bitwarden** runs its content script in frames and fills them, with a trust check on the frame:

- A frame is "untrusted" when its own URL does not match the login item under the item's match-detection rule. The page
  URL is compared with the tab URL first; if they are equal there is no frame
  ([`autofill.service.ts` L1583](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/autofill.service.ts#L1583)).
- Autofill on page load is silently refused for untrusted frames (L542). A manual fill (shortcut, context menu, pop-up)
  asks the person to confirm with a `confirm()` that names the frame's host
  ([`insert-autofill-content.service.ts` L108](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/services/insert-autofill-content.service.ts#L108)).
- A sandboxed frame is never filled (L49). The help page states the same policy
  ([help: autofill in iframes](https://bitwarden.com/help/auto-fill-browser/)).
- Sub-frame offsets are computed in the top frame so the inline menu can be placed over a field inside a frame.

**1Password** states two rules: a Login is not filled into a frame unless the item's URL matches the frame's origin
(accepting partial fills as the cost), and credit cards are filled across cross-origin frames, because card forms put the
number and the security code in different frames
([security page](https://support.1password.com/browser-autofill-security/)). Users report the Login rule is confusing
([community thread](https://www.1password.community/1password-at-home-31/confusing-autofill-ux-with-iframes-22461)).

**Matching the top origin.** Neither vendor's public text says "match the top-level origin". Both match the frame's own
URL against the item. The classic risk is a hostile frame inside a trusted page, or the reverse
(Silver et al. 2014, section 6). Our current slice avoids it by filling only the top-level document and refusing frames
(`forms.ts` header comment, `secrets-fill-release.md` step 2).

## 3. Gesture and trigger

| | Bitwarden | 1Password |
|---|---|---|
| Toolbar pop-up | Yes. Click a login in "Autofill suggestions" ([help](https://bitwarden.com/help/auto-fill-browser/)). | Yes. "Open & Fill" from the pop-up ([support](https://support.1password.com/save-fill-passwords/)). |
| Inline menu on field focus | Yes, on by default. The community notes it was made default despite the clickjacking risk ([thread](https://community.bitwarden.com/t/should-i-be-worried-about-clickjacking/87988?page=2)). | Yes. A sign-in prompt appears on the page; Enter fills, Down Arrow shows other logins. |
| Keyboard shortcut | Ctrl+Shift+L fills the best match ([issue showing the shortcut](https://github.com/bitwarden/clients/issues/9369)). | Not confirmed for the browser extension in the sources I read. On Mac, Universal Autofill uses Cmd+Backslash, fills straight away when there is one login and opens Quick Access when there are several ([support](https://support.1password.com/mac-universal-autofill/)). |
| Fill on page load | Off by default; per item or for all ([help](https://bitwarden.com/help/auto-fill-browser/)). Never fills the TOTP code. | Not offered as an automatic fill: "never Autofill without your input, even when there's only one suggested item" ([security page](https://support.1password.com/browser-autofill-security/)). |
| Auto-submit | Not found in what I read. | On by default after a Login fill, per item or global ([security page](https://support.1password.com/browser-autofill-security/)). |

Events the page can fake: Bitwarden rejects events whose `isTrusted` is false before acting on clicks in its own overlay
(`autofill-overlay-content.service.ts` L707, L800, L890, via
[`event-security.ts`](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/utils/event-security.ts)).

## 4. Inline menu or toolbar pop-up, and clickjacking

An inline menu is page DOM that a script can restyle. A pop-up is browser UI that a script cannot reach. That is the
whole security difference, and the reason Tóth ends his research with "the safest solution is to display a new popup
window"
([Tóth](https://marektoth.com/blog/dom-based-extension-clickjacking/#mitigation)). Our design (press the toolbar button
or shortcut, then choose in the extension's own menu, B4) has no injected UI to attack.

**What Bitwarden does to guard its inline menu** (current `main`; the file is
[`autofill-inline-menu-content.service.ts`](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/overlay/inline-menu/content/autofill-inline-menu-content.service.ts)):

- The menu is a closed shadow root holding an iframe, with a stylesheet that resets `::backdrop`, `::before` and
  `::after` ([`autofill-inline-menu-iframe-element.ts`](https://github.com/bitwarden/clients/blob/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7/apps/browser/src/autofill/overlay/inline-menu/iframe-content/autofill-inline-menu-iframe-element.ts)).
- Forced styles: fixed position, `z-index: 2147483647` (L68-L72). A mutation observer watches the menu elements and strips
  any `style` attribute the page adds, then re-applies the defaults (L497).
- Page-level check: it reads the computed opacity of every `html` and `body` and tears the menu down unless all are above
  0.6 (L691). Observers on `html` and `body` watch `style`, `hidden`, `popover`, `width` and `height` (L424). A code
  comment records that the computed-style reads block layout and can freeze the browser.
- Top layer: it lists page elements in the top layer (`:modal`, `:popover-open`, L571) and re-promotes its own popover
  above them. If the page keeps stealing the top layer (more than 5 times in 5 seconds), it turns the menu off for the
  page and shows an alert (L594-L608).
- Last child: if a page element sits after the menu in the container and has the maximum `z-index`, it lowers that
  element's `z-index` and checks what is at the menu's centre (L764).
- Clicks only count when `isTrusted`.

**1Password** says an attacker could at most trick the user into filling one matching item, never the whole vault, and
that its credit-card confirmation alert "cannot be hidden or covered by a malicious or compromised webpage"
([security page](https://support.1password.com/browser-autofill-security/)). An opt-in "Ask before filling" for cards
and identities was added in 8.11.7.2
([autofill confirmation](https://support.1password.com/autofill-confirmation/)). Its Login prompt still relies on page
DOM.

## 5. Multi-step logins and one-time codes

**Bitwarden.** The fill logic has a `skipUsernameOnlyFill` option, so a username-only step can be filled or skipped
(`autofill.service.ts` L1251). Each step is a separate fill: focus the field on the next page and the inline menu offers
the login again. I found no state kept across pages. For one-time codes it fills only on a manual trigger (shortcut,
context menu, pop-up, or the inline menu on the code field) and never on page load. By default it also copies the code to
the clipboard when it fills a login, which is the advertised workflow for page-load fill
([help: TOTP](https://bitwarden.com/help/auto-fill-browser/)). With one box per digit, it writes one character per box
when the count matches the code length (`autofill.service.ts` L847-L856). A field counts as a code field by name keywords
or `autocomplete="one-time-code"` (L1234), and recovery-code names are excluded.

**1Password.** Sign-in prompt on the first step, with Enter to fill. It signs in automatically after a fill unless
turned off. I found no public text on how it carries a username-then-password flow or fills one-time codes in these
sources, so I do not describe it.

## 6. Known bypasses, CVEs and research

| What | Class | Vendor outcome |
|---|---|---|
| [Silver et al., "Password Managers: Attacks and Defenses", USENIX Security 2014](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/silver) | Fill without interaction extracts passwords from sites open to a network attacker; filling in an iframe allows clickjacking; sub-path and subdomain policies are too loose. | Became the baseline: fill needs a gesture, frames need a match. Bitwarden's untrusted-frame rule above is the descendant. |
| [Tóth 2021, "You should disable autofill in your password manager"](https://marektoth.com/blog/password-managers-autofill/) | Automatic fill plus one click anywhere, or XSS on any page of the domain, leaks the saved login. Fill on subdomains makes it worse. | Advice: fill only on request, exact URL match. Bitwarden keeps page-load fill off by default. |
| [Tóth 2025, DOM-based extension clickjacking (DEF CON 33)](https://marektoth.com/blog/dom-based-extension-clickjacking/); [CERT/CC VU#516608](https://www.kb.cert.org/vuls/id/516608) | The page makes the injected menu invisible (opacity on the element, `html`, `body`, or an overlay in the top layer) and puts a fake form under it. A click on a cookie banner fills the hidden form and the script reads it. Tóth tested 11 managers; all were vulnerable in the default configuration. | Bitwarden fixed it in 2025.8.2 (31 Aug 2025) after partial fixes in 2025.8.0; the code above is the result. Others fixed: Dashlane, Enpass, iCloud Passwords 3.1.30, Keeper 17.2.0, NordPass, Proton Pass, RoboForm, KeePassXC-Browser 1.9.11. As of his 14 Jan 2026 update 1Password (up to 8.11.27.2, parent element and overlay) and LastPass were still listed as vulnerable. He says "fixed" means only the described methods are patched. |
| Same research, subdomain row | Filling on `subdomain2` from a login saved for `subdomain` when the match is on the base domain. | 1Password acknowledges the malicious-subdomain risk and points to its "exact host" autofill setting ([security page](https://support.1password.com/browser-autofill-security/)). Tóth recommends exact URL match. |
| [1Password security page](https://support.1password.com/browser-autofill-security/) | 1Password frames the security boundary as the act of filling. It does not call clickjacking a vulnerability that exposes the whole vault. | Opt-in confirmation prompt for cards and identities; advice to lock the extension on risky sites. |
| [Bitwarden issue #21388](https://github.com/bitwarden/clients/issues/21388) | The guard has costs: a native `<dialog>` or two extensions with inline menus trigger the "page is interfering" shutdown. | Tracked by Bitwarden. A maintainer says to pick one inline menu. |

Invisible-field and honeypot fills are the same bug seen from the field side. Tóth's exploit sets the fake form to
`opacity: 0.001`. Bitwarden's 0.1 opacity threshold and centre hit test target exactly that. The 2021 research is why
fill-on-load is off by default.

## 7. Performance

I found no published fill timings from either vendor. What the code shows for Bitwarden:

- It keeps a content script in the page for the whole visit, with a `MutationObserver`, an `IntersectionObserver`,
  debounced updates and `requestIdleCallback` batches, and it collects every field up front
  (`collect-autofill-content.service.ts`, for example L95-L97, L1772, L1910). Idle cost is paid on every page and frame
  that has a form.
- The visibility test runs `getComputedStyle` on each field and each ancestor, then `getBoundingClientRect` and
  `elementFromPoint`. A code comment in the inline-menu service says computed-style reads block layout and can freeze the
  browser, and the page-attribute observer is narrowed for that reason (L412-L424).
- The fill itself writes one action at a time with a fixed 20 ms pause between them
  (`insert-autofill-content.service.ts` L133). A username, password and code fill therefore waits at least 60 ms in timers
  alone.

Our own numbers, from the spec (real `chrome.dom`, 10k-element page): scan 11-17 ms p50; a 6-box code fill 135-187 ms
today; username, password and code 186-257 ms. The expected cost with the focus check is about one scan plus per-field
checks, 12-18 ms. Both are to be re-measured on the branch (3 alternating runs, light page and 50 shadow roots).
Because the extension injects only on a press (`activeTab`), our idle cost on every page is zero, which neither vendor can
claim.

## Where we can do better

"In (b)" means it fits inside the owner's option (b) without a new decision. "Owner question" means it changes a rule
the owner set (D491, the release protocol, the gesture) or adds scope.

### A. Clearly better than what they do, and still within (b)

These are the items the implementer should adopt.

1. **Check at write time, per field, in the same pass.** Bitwarden decides once at collection. We decide after
   `focus()`, scroll and hit-test, immediately before the setter. (In (b).)
2. **Gate on `deepActive === field`.** Neither vendor does it. It covers inert and modal-blocked fields without walking
   the page. (In (b).)
3. **Hit-test at document level and descend.** Bitwarden asks the field's own shadow root. A page element covering the
   host is outside that root, and I did not verify what the root's `elementFromPoint` returns for it. Test from the
   document, follow open (and `openOrClosedShadowRoot`) roots down to the real target, and require the field or its own
   label. (In (b); add a test.)
4. **Use `elementsFromPoint` and require the field to be the first non-transparent hit.** The plural call shows what is
   stacked above the field, not only the top element. Pair it with Tóth's note that `pointer-events: none` elements are
   skipped by hit-testing. A visual-only cover with `pointer-events: none` still passes any hit-test, so keep the paint
   checks. (In (b).)
5. **Test more than the centre.** Bitwarden tests one point. Test the centre plus four points inset a few pixels from
   the corners of the visible rect, and refuse when any one is covered by something that is not the field. This costs
   five calls only for fields we are about to write. Decide whether a sticky header over a field's edge should refuse.
   (In (b); a tuning choice.)
6. **Multiply ancestor opacity.** Bitwarden judges each ancestor alone (0.3 x 0.3 passes). Use the product, include
   `<html>` and `<body>`, and include `filter: opacity()` as we already do. Tóth's attack uses 0.001; use a floor well
   above that. (In (b), already the paint-check scope.)
7. **Only look at fields we may write.** Bitwarden computes `viewable` for every field up front. We can run the cheap
   checks (type, autocomplete token, size) first and the expensive ones (computed style, hit-test) only on the at most
   three to six candidates for the fill. (In (b); this is where the 10-14x comes from.)
8. **Let the browser do the box and visibility test.** `Element.checkVisibility()` (with `visibilityProperty` and
   `contentVisibilityAuto`) answers "has a box, not `display: none`, not `content-visibility: hidden`" for the element and
   all its ancestors in native code
   ([MDN](https://developer.mozilla.org/en-US/docs/Web/API/Element/checkVisibility)). It only treats opacity exactly 0 as
   hidden, so it does not replace our opacity floor. (In (b); confirm support on the browsers we ship before using it.)
9. **Write all fields in one synchronous pass, without a fixed delay.** Bitwarden spaces actions by 20 ms. We write in one
   turn and verify `deepActive` per field. (In (b).)
10. **Keep refusing frames, sandboxed pages and plain HTTP.** This is already stricter than Bitwarden's confirm-box model
    and equal to 1Password's rule without the card exception. (Current slice.)

### B. Safety

| Option | Trade-off | Fit |
|---|---|---|
| Show the person, in the extension's own menu, what will be filled and where ("user name and password into 2 fields on example.com"). | One line of text. It can't be hidden by the page, and it answers 1Password's "ask before filling" without a dialog. | In (b) (the menu is extension UI). |
| Refuse to fill when the scan finds fields and none is visible (honeypot-only form). | May refuse on odd but legitimate pages. Fails closed. | In (b). |
| Fill only the kinds of field that are visible and present (never send the password to the worker on a username-only page). | Needs a "which kinds" request in the release call. Less exposure in the worker. | Owner question (release protocol, D491). |

### C. Fewer clicks

| Option | Trade-off | Fit |
|---|---|---|
| Shortcut fills directly when exactly one candidate matches the exact host, with no menu. Bitwarden's shortcut and 1Password's Universal Autofill work this way. | Removes one click. 1Password states "never fill without your input", but a shortcut press is the input; the page cannot fake it. A wrong single match fills without a chance to look. | Owner question (gesture rule). |
| Keep the menu for two or more candidates, defaulting the focus to the best match so Enter confirms. | One key press. | In (b). |
| Remember the last chosen item per origin and rank it first. | Needs a per-origin record in the tab's vault, which D491 says the server must not read. Keep it in the unlocked tab only. | Owner question (stores a usage record). |

### D. Speed and resource use

| Option | Trade-off | Fit |
|---|---|---|
| Keep injection on press only. No observers, no idle cost. | Each fill pays one scan (11-17 ms p50 measured). | Current design. |
| Candidate-first checks, `checkVisibility()`, no per-write page walks (A.7, A.8, A.2). | See A. | In (b). |
| Cache nothing between presses. | Slightly more work per fill, no stale-element class of bug, and no `MutationObserver` (which does not see `attachShadow` anyway, per the spec). | In (b). |
| Publish a benchmark row for fill latency in the performance harness (light page, 50 shadow roots, 10k elements). | Needed anyway for the rule that a slower change needs a benchmark. | In (b). |

### E. Multi-step flows

| Option | Trade-off | Fit |
|---|---|---|
| Fill whatever step is on screen (username only, then password only), one press per step. | The person presses twice. Each press is a fresh ticket and a fresh match. Simple and safe. | In (b); this is how Bitwarden behaves. |
| After a username-only fill, hold a continuation ticket in the tab: same origin, same item, same tab, short expiry (for example 2 minutes), single use, releasing only the missing kinds. The next press fills the password page without a chooser. | One fewer click. A second release path to review. It must bind the item and the origin as strictly as the first. | Owner question (release protocol). |
| Detect a navigation to the same origin and show a "fill password" hint on the toolbar badge. | The badge is extension UI. Needs a content signal that the next step has a password field. | Owner question (badge, scan on navigation). |

### F. One-time codes

| Option | Trade-off | Fit |
|---|---|---|
| Release the current code only when the scan found a code field. | A code is valid for about 30 s; releasing it with step 1 wastes it. | In (b) if the scan result already gates it; otherwise a small release change (owner question). |
| Write one digit per box when the box count equals the code length and each box has a length limit of 1; otherwise write the whole code into the first box. Bitwarden does the same. | Keep the per-box check cheap: the 6-box fill is the slowest case today (135-187 ms). | In (b). |
| Recognise `autocomplete="one-time-code"` first, names second, and exclude recovery-code names. | Fewer false positives. | In (b). |
| Copy the code to the clipboard as Bitwarden does by default. | Clipboard leaks to other apps. The fill rules say we never touch the clipboard. | Owner question; not recommended. |

### G. Clickjacking resistance

| Option | Trade-off | Fit |
|---|---|---|
| Stay with the toolbar pop-up and the extension's own menu. No injected UI means the whole DOM-based clickjacking class does not apply to the chooser. | No inline convenience. This is the posture Tóth recommends. | Current design. |
| If an inline control is ever added, copy the full set of defences, not a subset: closed shadow root, top layer via `popover`, strip page styles on the element, opacity check on `html`, `body` and all ancestors, last-child check, top-layer inventory, and a back-off that shuts the menu off. Plus a browser-owned confirmation before release. | Every vendor that shipped a partial set was beaten again. Bitwarden's guard produces false alarms with `<dialog>`. | Owner question (new surface, new threat model). |
| Make the second check at fill time (hit-test, `deepActive`) the clickjacking backstop for the pop-up flow: a page that hides or covers the field cannot get a value written. | Does not stop a page that paints a field transparent but leaves it reachable; that residual stays, as the review noted. | In (b). |

## Open points to verify before shipping (not decided here)

- The spec's pre-ship check still stands: confirm in a real Chromium extension that `document.activeElement` updates when
  `focus()` runs while the pop-up closes, and in a background tab. If it does not, the gate would refuse every fill.
- Verify what `ShadowRoot.elementFromPoint` returns when a page element outside the root covers the host (A.3).
- Check `checkVisibility()` support on every browser we ship (A.8) before depending on it.

## Sources

Code: `bitwarden/clients` at
[`c6c04ffcba`](https://github.com/bitwarden/clients/tree/c6c04ffcbad7d1bfb5e60485a7593907ed5cb6a7),
`apps/browser/src/autofill/`: `services/dom-element-visibility.service.ts`, `services/insert-autofill-content.service.ts`,
`services/autofill.service.ts`, `services/collect-autofill-content.service.ts`,
`services/autofill-overlay-content.service.ts`, `utils/event-security.ts`,
`overlay/inline-menu/content/autofill-inline-menu-content.service.ts`,
`overlay/inline-menu/iframe-content/autofill-inline-menu-iframe-element.ts`.

Vendor pages: [Bitwarden autofill help](https://bitwarden.com/help/auto-fill-browser/);
[1Password autofill security](https://support.1password.com/browser-autofill-security/);
[1Password autofill confirmation](https://support.1password.com/autofill-confirmation/);
[1Password save and fill](https://support.1password.com/save-fill-passwords/);
[1Password Universal Autofill](https://support.1password.com/mac-universal-autofill/).

Research: [Tóth, DOM-based extension clickjacking](https://marektoth.com/blog/dom-based-extension-clickjacking/);
[Tóth, autofill](https://marektoth.com/blog/password-managers-autofill/);
[CERT/CC VU#516608](https://www.kb.cert.org/vuls/id/516608);
[Silver et al., USENIX Security 2014](https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/silver);
[MDN `checkVisibility`](https://developer.mozilla.org/en-US/docs/Web/API/Element/checkVisibility).
