# UI copy: say the outcome, not the mechanism (JCOPY, #827)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Date: 2026-12-09. Base: origin/dev e9699215d8. Research and audit job; the rules it
produces live in `docs/design/COPY.md` §2a.

## Why this exists

The owner, 2026-12-09, verbatim: "Please avoid UI copies like Captain Secret sealed with
your passkey. I know what you're trying to say, but it's too explicit for the user. It
doesn't look like very human written. [...] follow those rules that are already set by
people smarter than me online. So, first look for previous research."

("Captain Secret" is a dictation slip for "Keep in Secrets": the string is
`Keep in Secrets, sealed with your passkey` on the screen-sharing mockup branch
`j1967-screen-mockup`, `apps/tracer/src/shell/sections/screen-mockup.on-demand.ts:409`.)

## 1. What we already had

| File | What it covers | Gap for this request |
|---|---|---|
| `docs/design/COPY.md` (#598, 2026-11-27, proposed) | Sources table (Apple, Material, GOV.UK, Mailchimp, Atlassian, Polaris, Yifrah, Podmajersky), an 8-rule checklist, 10 rewrites | No rule against explaining *how* something works. Rule 4 even pushes towards more cause text. Nothing on security words. |
| `docs/design/TASTE.md` §4 "Messages say what happens, in plain words" (row 174) and "Plain, spelled-out wording" (row 242) | Effect over internal object; technical words only in an option's subtitle | Says "no API nouns", but crypto words (seal, sign, encrypt, key) slipped through because they read as "security reassurance", not as API nouns. |
| `research/ux-words/REPORT.md` (J1753) | Twelve UX *concepts* (coyote time, optimistic UI, ...) | Not about wording. Only links COPY.md and asks to adopt it. |

So previous research existed but did not cover this case. The sources below fill that gap.
Each was fetched on 2026-12-09 with Exa or Firecrawl.

## 2. What the guides say (paraphrased, short quotes only)

Licences as recorded in COPY.md §1: Apple, Polaris and Atlassian are proprietary (link and
paraphrase); Material is CC BY 4.0; GOV.UK is OGL v3.0; Mailchimp is CC BY-NC 4.0, which is
incompatible with AGPL, so it is paraphrased only.

### 2.1 Don't explain how it works

- **Material Design, Writing → "Communicate essential details"**
  (https://m2.material.io/design/communication/writing.html). Its Don't example adds
  "Your phone needs to communicate with our servers to sign in" to a sign-in wait. The rule
  is to leave out details "such as how an action or process is performed". Its other Don'ts
  are "Buffering…" (use "Preparing video…") and "only supported on dual-core devices"
  (use "isn't supported on your phone"): no technical terms "unless it's critical to
  understanding the context".
- **Shopify Polaris, Grammar and mechanics → Plain language** (archived:
  https://ss-polaris.vercel.app/content/grammar-and-mechanics). The guide's Don't is a
  security mechanism stated to the user ("SSL certificates were activated"). Its Do states
  the effect on the user's store's security. This is the owner's complaint, exactly.
- **Polaris, Fundamentals** (https://github.com/Shopify/polaris, `content/fundamentals.mdx`):
  weigh every word; find the shortest, clearest way to give only the information needed to
  act; "Does it sound like something a human would say? Ship it."
- **Samsung One UI, "Simple and human"**
  (https://developer.samsung.com/one-ui/writing/simple-and-human.html): talk about what the
  user can do. Skip "the technical stuff that happens behind the scenes, just the real
  impacts the user will see". Remove defensive warnings that are not an immediate concern.
- **NN/g, user-centric vs maker-centric language**
  (https://www.nngroup.com/articles/user-centric-language/): benefits, not features.
  The internal jargon a team uses every day stumps readers.
- **Microsoft, UI content recommendations**
  (https://learn.microsoft.com/en-us/power-platform/well-architected/experience-optimization/user-interface-content):
  put the benefit before the feature. Even engineers prefer non-technical words. Sentences
  have 25 words or fewer.

### 2.2 Security and sign-in copy specifically

- **FIDO Alliance, UX guidelines for passkeys** (research with 26 participants;
  https://fidoalliance.org/wp-content/uploads/2023/05/FIDO-Alliance-UX-Guidelines-for-Passkey-Creation-and-Sign-ins.pdf):
  "technical explanations often led to confusion, increased concerns, and account creation
  abandonment". Brief messages that tie the new thing to familiar things (face, fingerprint)
  worked best. Its tested copy leads with the benefit ("you don't need to remember complex
  passwords") and keeps the "what is it" line short and familiar.
- **Google, Communicating passkeys**
  (https://developers.google.com/identity/passkeys/ux/communicating-passkeys): lead with the
  practical benefit (speed, ease, safety) in clear, short words.
- **Smashing Magazine, microcopy for non-writers (Silyanova, 2024)**
  (https://www.smashingmagazine.com/2024/06/how-improve-microcopy-ux-writing-tips-non-ux-writers/):
  the words you use in meetings and ticket titles ("authorization", "authentication",
  "OTP") are the jargon to remove. Say "6-digit code", not "OTP code". For sensitive topics,
  be clear and honest about limits and consequences. This is the exception that keeps
  warnings and approvals precise.

### 2.3 Voice: short, plain, human

- **Apple HIG, Writing** (https://developer.apple.com/design/human-interface-guidelines/writing,
  updated 2025-12-16): be clear and check that each word needs to be there; use plain
  language without jargon; buttons are verbs; never be "too cute or clever"; avoid "we".
  Errors say what to do ("Choose a password with at least 8 characters"), not robotic labels
  ("Invalid name"). A setting describes what it does when on.
- **GOV.UK, Use clear language and the A to Z style guide**
  (https://guidance.publishing.service.gov.uk/writing-to-gov-uk-standards/writing-guidelines/clear-language/,
  .../style-guides/a-to-z-style-guide/, .../technical-a-to-z/): plain English is mandatory,
  and specialists prefer it too ("the more specialist their knowledge, the greater their
  preference"). Active voice. Split sentences over 25 words. Use technical terms only when
  the user needs them to finish a task, and explain them the first time. Words to avoid
  include "ensure", "enable", "requires", "in order to" and "initiate". Avoid metaphors,
  because they don't say what you mean.
- **Mailchimp, Voice and tone** (https://styleguide.mailchimp.com/voice-and-tone/,
  paraphrased): plainspoken and genuine; the writer is a translator who makes the hard
  thing look easy; skip fluffy metaphors; tone follows the reader's state of mind.
- **Kinneret Yifrah, *Microcopy: The Complete Guide*** (interview and article,
  https://thecopywriterclub.com/writing-microcopy-ux/): "Don't write anything you wouldn't
  say." Picture the person in front of you. Her example: an error that talks about the
  machine is replaced by one that talks to *you* about *your* next step. "Don't try to be
  cool."
- **NN/g, Error-message guidelines** (https://www.nngroup.com/articles/error-message-guidelines/):
  human-readable language, no jargon. Show codes only as diagnostics. Be concise and precise.

## 3. Where the guides agree (the synthesis)

1. **Say what the person gets or what changes for them, not how the product does it.**
   Material, Polaris, One UI, NN/g, Microsoft and FIDO all say this. FIDO measured it
   with passkeys: mechanism words *raise* worry.
2. **Words from the team's own vocabulary are jargon,** even when they sound reassuring
   ("sealed", "signed", "wrapped", "encrypted", "key", "authority", "coordinator").
3. **A technical word earns its place only when the person needs it to choose or act,**
   and then it sits in a subtitle or detail, not in the main line (GOV.UK, Material,
   and already TASTE §4 row 174).
4. **Short, plain, spoken.** One idea per line, about 25 words at most, active voice, no
   metaphors, no "we", nothing cute. Read it aloud.
5. **Exception, sensitive moments:** approvals, warnings about what a server can see,
   and destructive actions must stay exact about *consequences* (Smashing, Polaris
   confirmations). Being exact about consequences is not the same as explaining the
   mechanism. Changing what such a line promises is the owner's call (#827 questions).

## 4. Audit method

Searched `apps/` and `packages/ui` on origin/dev e9699215d8, and every open mockup
branch (`origin/*mock*`, `origin/*preview*`, excluding `archive/`), for user-facing
strings with mechanism words: seal, encrypt/decrypt, sign(ed|ature) (as crypto), wrap,
key (as crypto), authority, coordinator, certificate, token, PRF, WebAuthn, end-to-end,
"with your passkey". Code comments and identifiers were ignored. The before/after table
and the open questions are on issue #827.
