# Secrets for programs, the CLI and vault passwords

Owner grill, part 2 · J1491 · 2026-12-01 ·
[#609](https://git.kayg.org/kayg/infraternal/issues/609)

Three topics: **A** a credential proxy, **B** the secrets command line,
**C** a password per vault. Nothing here is built or mocked up. Sizes
(small, medium, large) compare the options. They are estimates.

Words used here:

- **Program**: an AI agent (Claude Code, Codex) or a script that needs a
  key.
- **Key**: an API key, token, password or private key.
- **Proxy**: a service that uses a key for a program.

## Owner answers · 2026-12-01, 12:05 IST

Passed on by the orchestrator. Words in quotation marks are the owner's.
This file does not change any text in `DECISIONS.md`. The questions below
keep their numbers and options.

| Question | State | Answer |
| --- | --- | --- |
| 1. Programs using stored keys | **Answered** | Credential proxy: "yes, that's the entire point". AI agents use secrets and never read them. |
| 2. OpenBao | **Removed** | OpenBao is no longer used. D320 is obsolete. |
| 3. Where the proxy runs | **Partly answered** | The proxy is a node role, assignable by grant (D410). Not said: whether it may run on the program's own machine. |
| 4. First slice | **Answered** | HTTP only: "simpler, narrower slices that become usable fast". |
| 5. Where program keys live | **Partly answered** | In KeePass vaults "just the same as ever". Not said: how the proxy opens its vault. |
| 6. Who gives proxy access | **Open** | On the owner's form. Recommended there: in the app only. |
| 8. When a terminal may read | **Open** | On the owner's form. Recommended there: a fresh human confirmation for each terminal session; agents only through the proxy; works for friends and family by default. |
| 7, 9, 10, 11 | Not answered | Question 10 depends on question 8. |
| 12–15. Vault password | **Agreed** | Added to the passkey. No reset, with a warning. Argon2id 19 MiB, 2 passes, at least 12 characters. Personal vaults only at first. |
| 16. AutoFill | **Partly answered** | It must work on macOS (auto-type as a separate mode), on iOS, and as a Chromium and Firefox extension. Not said: how often it asks. |

## What is decided and what exists

| Date | Decided |
| --- | --- |
| 2026-10, [D23 and D148](../../DECISIONS.md) | D23: unattended work never uses stored keys. It uses the identity of the infraternal agent. D148: stored SSH secrets are never used by unattended tasks. |
| 2026-10-11, [D235](../../DECISIONS.md) | For mesh SSH, the infraternal agent holds the person's key and signs. The program on that machine does not receive the key. |
| 2026-11-03, [D333](../../DECISIONS.md) | One passkey tap approves a key with its scopes and lifetime. Later actions need no tap. Creating or widening a key needs a tap each time. |
| 2026-11-29, #609 ([access grill](https://git.kayg.org/kayg/infraternal/src/commit/51530ba58ec5057bfdd2adebd5689dd7e91f4a0d/docs/design/secrets-access-grill-v5.md)) | Secrets is a plugin. Vault files live on nodes marked **Secrets**. The server and storage nodes are not trusted with contents. An extra vault password is asked once per app session, and the account still opens with the passkey. Wipe after wrong passwords is off by default (limit 10). First slice includes one CLI job with its own vault. |
| 2026-11-29/30, [D405](../../DECISIONS.md) and [D404](../../DECISIONS.md) (on `dev` since `3b20f9059`) | One encrypted KDBX file and one random key per vault, using our `keepass-rs` fork. |
| 2026-12-01, #609 ([UI answers](https://git.kayg.org/kayg/infraternal/src/commit/51530ba58ec5057bfdd2adebd5689dd7e91f4a0d/docs/design/secrets-ui-grill.md)) | The login passkey unlocks vaults by default. A per-vault password is a later slice. Phone and CLI get separate grills. |

**On `dev` (`8dd4da2ed`).** The [Secrets core](../../crates/plugins/secrets)
creates, opens and saves vault files, keeps item history, seals files for
storage, and unlocks a person's account key from a passkey or recovery
words. No product path creates or opens a vault yet. The plugin is not
loaded by the infraternal agent. The server issues no transfer grants.
The core has no key for a job. The only command is `secrets status`.

## First: conflicts with earlier decisions

**Q1. May a program use a stored key while you are away?**
A proxy lets a script use a key from a vault at night. D23 and D148 say
unattended work never uses stored keys. The 2026-11-29 job vault already
goes past this, but `DECISIONS.md` does not say so.

- A: Amend narrowly. Only keys that you add for programs can be used this
  way. SSH secrets stored under D148 stay owner-present only. Cost: one
  decision entry.
- B: Keep D23 and D148. Cost: no proxy and no job vault.

**Recommendation: A.**

**Answered (2026-12-01):** yes. "That's the entire point." The recorded
change to D23 and D148, and its exact limits, are still to be written.

**Q2. Removed (2026-12-01).** OpenBao is no longer used. D320 is
obsolete.

## A. Credential proxy

**What it is for.** A script must publish a release, or an AI agent must
call a model service. Today you put the key in a variable or a file. The
program can read it, print it or send it anywhere. With a proxy, the
program sends its request to the proxy, and the proxy adds the key.

**What "never read" means.** The program **can still use** the key for
everything the key allows on the path you open. If the key can delete a
repository, the program can too. Limits: a narrow key from the issuer (the
best limit), one allowed host, method and path rules, a rate limit, an
expiry, a passkey approval, an audit log, and revoke.

| | 1. Give it at start (variable or file) | 2. HTTP proxy | 3. Protocol brokers (SSH, database) | 4. Signing service |
| --- | --- | --- | --- | --- |
| Program reads the key? | **Yes** | No, with the conditions in Q3 | No | No |
| Works for | Everything | API keys and tokens over HTTPS, when the tool lets you change its address. Git over HTTPS. | SSH and Git over SSH. Each database protocol needs its own code. | Release files, tokens or request signatures. Each format needs its own code. |
| Where the key is decrypted | In the starter, on the program's machine | In the proxy process, on the proxy machine | In the broker process | In the signer process |
| How the program asks | A variable name | A proxy address and a dummy key | `SSH_AUTH_SOCK`, or a local database address | A sign command with the data |
| Limits we can enforce | Expiry at the issuer only | Host, method, path, rate, expiry | SSH: which server (host key). It cannot limit commands. Database: the database account's rights. | Which data type, rate, expiry |
| Logged | The one read | Time, key name, caller, method, host, path without query, status, bytes | Time, key name, caller, destination | Time, key name, caller, digest of the data |
| How it fails | No value, program stops | Request refused. It never falls back to giving the key. | Signature or login refused | Signature refused |
| Revoke | Change the key at the issuer | Remove access: the next request is refused and open ones are cut | Remove access. Cut open sessions. | Remove access. Old signatures stay valid. |
| Size | Small | Medium | SSH medium. Database large, each. | Medium, each |

A Git credential helper belongs in column 1. It hands Git the password,
and the program can call the helper itself.

**Rules for the HTTP proxy.** These make it hard to use wrongly.

1. The host, the header and the limits are stored **inside the encrypted
   vault entry**, next to the key. A server that could change the host
   could send the key to itself. A shipped flaw of this kind stored the
   approved domain list and never checked it
   ([CVE-2026-136998](https://www.endorlabs.com/learn/cve-2026-136998-docker-sandboxes)).
   Another design seals the host list with the secret
   ([tokenizer](https://github.com/superfly/tokenizer)).
2. The caller cannot choose the host. The proxy checks the TLS
   certificate and does not send the key on to a redirect.
3. The proxy blocks a reply that contains the key. This catches a plain
   echo only. An encoded echo gets through.
4. The dummy key is not a secret. Access is checked from the caller's
   mesh identity.
5. Header values, bodies and query strings are never logged.

Not covered: services that need a signature over each request (for example
cloud APIs with signed requests), and tools with a fixed address. Reading
all HTTPS traffic with our own certificate authority would cover the
second, and adds a certificate that every tool must trust. Not proposed.
Similar placeholder designs:
[OpenAI sandboxes](https://developers.openai.com/api/docs/guides/agents-api/environments/security),
[Claude Code sandbox](https://code.claude.com/docs/en/sandboxing). The
[limits of the pattern](https://safeguard.sh/resources/blog/credential-proxy-pattern-keep-tokens-outside-the-agent-sandbox)
match the ones above.

**SSH today.** The code for D235 already signs mesh SSH without handing
out the key ([`mesh_keys.rs`](../../crates/plugins/ssh/src/mesh_keys.rs)).
The user page still lists mesh SSH certificates as planned, and this job
did not try it. It gives the program the **person's** reach. For less
reach, run the program under a separate account that is not linked to you.
For a stored SSH key (for example a Git deploy key), a new broker must
check the destination. The current socket reads the destination host key
and ignores it. [OpenSSH destination rules](https://www.openssh.org/agent-restrict.html)
show what such a check can enforce.

### Questions

**Q3. Where does the proxy run?**
The key is only safe from a program if it sits where the program cannot
look.

| Choice | Is "never read" true? | Cost |
| --- | --- | --- |
| A: Another machine that you pick (the **proxy machine**), reached over the mesh | Yes, also when the program has `sudo` on its own machine | Needs a second machine that is on. One extra network hop (not measured). |
| B: Same Linux machine, infraternal agent as root, program as another account | Only while that account cannot become root | System install. Easy to get wrong: many agent machines give `sudo`. |
| C: Same account as the program (today's Mac default) | **No.** The program can read the proxy's files, or replace it. | Smallest, and it gives false safety. |

With A, "never read" holds when all of these are true: the program cannot
log in to the proxy machine; the allowed host does not send the key back
and has no call that makes a new key; and the server and the proxy machine
are not taken over. A program that acts as you over mesh SSH (D235) can
log in wherever you can. **Run such a program under an account that is not
linked to you**, or it can reach the proxy machine and read the keys. The
server controls identity and login access (D8), so a taken-over server can
open a way in.

**Recommendation: A only.** Refuse a request from the proxy machine
itself. It covers Macs and agents with `sudo` with one rule.

**Partly answered (2026-12-01):** the proxy is a node role, assignable by
grant (D410). The answer does not say whether a program's own machine may
hold the role. The conditions above still decide whether "never read" is
true.

**Q4. What is in the first slice?**
You guessed: HTTP headers and the SSH signing path, both in the infraternal
agent.

- A: HTTP proxy only. Mesh SSH already signs without handing out the key.
  Size: medium.
- B: HTTP proxy and stored SSH keys. Adds destination checks and signing
  across two machines. D235 refuses forwarded signing requests, so this
  needs its own decision. Size: large.

**Recommendation: A.** I agree with the infraternal agent as the host. I
disagree about SSH in the first slice.

**Answered (2026-12-01):** A, HTTP only. "Simpler, narrower slices that
become usable fast."

**Q5. How does a key get to the proxy machine?**
The app cannot create vaults yet, and the core has no key for a machine.

- A: A small vault **on the proxy machine**, in the same file format. You
  type the key there at a hidden prompt. Its random file key is readable by
  root only. No copy on the server. Cost: you type keys on that machine;
  you add them again if its disk is lost; the machine starts without a
  person, so whoever has its disk or root has these keys.
- B: Wait for vaults in the app, then give the machine its own key and
  share one vault with it. One place to edit. Size: several slices before
  the proxy works.

**Recommendation: A first, B later** with the same format and code.

**Partly answered (2026-12-01):** program keys live in KeePass vaults "just
the same as ever". The answer does not pick A or B. It reads closer to B
(ordinary vaults). B needs vaults in the app and a key for the proxy node
first, so confirm this before slice 1 is planned.

**Q6. Who gives a program access, and how long does it last?**
Access means: this machine may use this key until this time. It covers
every account on that machine.

- A: Only root on the proxy machine, by command, for 24 hours by default.
  No passkey, like the local operator in D400. The server cannot add
  access. Cost: [D410](../../DECISIONS.md) wants actions on every surface,
  so this is a temporary exception.
- B: Also request from the program and approve in the app with a tap
  (D333, D339 pattern). To keep a taken-over server from granting access,
  your device signs the approval (D403 pattern). Size: medium.
- C: Ask a person for every request. Safest, and unusable for agents.

**Recommendation: A in slice 1, B next.** No approval per request.

**Open (2026-12-01).** The owner's form recommends **in the app only**.
That replaces A here: no root command gives access. A taken-over server
must still be unable to give access; the device signature in B is one way.

**Q7. Which limits ship first?**
A limit decides what a program can do with a key it cannot see.

- A: One host, expiry, revoke, audit, plus an optional list of methods and
  path starts. Size: small on top of the proxy.
- B: Host only. Slightly smaller. A read-only job can then also write.
- C: A plus rate limits and spending limits. More settings to get wrong.

**Recommendation: A.** With no list, all methods and paths are allowed,
and the command says so.

### First slice (HTTP only)

Put a key in a vault, assign the proxy role to a node, give one machine
access, run a command through it, read the log, revoke. Questions 5 and 6
still change how the first two steps work.

- **Exists:** create, add, save and open a vault file with size limits and
  history.
- **Build:** load the plugin in the infraternal agent; the proxy node role,
  assigned by grant (D410); the proxy's way to open its vault (Q5); host,
  header and limit fields in an entry; a listener on the mesh address that
  accepts only a mesh member's own address; the access list (Q6); the audit
  log; the commands in B.
- **Prove:** a test program cannot get the key by changing the host,
  following a redirect or asking for an echo; revoke cuts an open stream;
  added time per request (median and 95th percentile) against a direct
  request; streamed replies arrive without buffering; idle memory.

## B. The secrets command line

**Who uses it.** A person who sets up and checks access. A job or program
that needs to use a key.

**One fact decides much of this.** A terminal command does not get the
passkey result that opens your account key. To open personal vaults in a
terminal, the account key would have to be stored on that machine. Any
program running as you could then read all your secrets.

| Command | Who, where | Slice | What it does |
| --- | --- | --- | --- |
| `secrets status` | Anyone, any node | Exists, extend | Role, and whether this machine has access to anything |
| `secrets key add`, `list`, `remove` | Root, proxy machine | 1 | Hidden prompt or standard input. `list` shows names and hosts, never values. |
| `secrets grant add`, `list`, `revoke` | Root, proxy machine | 1 | Machine, key, expiry, optional limits |
| `secrets use <key> -- <command>` | Program, its machine | 1 | Starts the command with the proxy address and a dummy key in its variables |
| `secrets log` | Root, proxy machine | 1 | Who used which key, and refusals |
| `secrets list`, `secrets get <item>` | Job, its machine | 2 | Items in the job's one vault. `get` gives one value. |

`add` and `grant` are registered actions like every other command (D16), so
the app can use the same ones later. `use` hands the proxy address to the
tool; `get` hands over the value. **Give AI agents `use`.**

| A person wants | In the CLI? |
| --- | --- |
| Status | Yes |
| List | Proxy keys and job items only. Personal vault names are inside encrypted files. |
| Reveal, copy with clipboard clear, history | No. Use the app (2026-12-01 answers). |
| Add or edit | Only `key add` and `remove` on the proxy machine. No editor. |
| Lock, unlock | No. The CLI never holds your account key. |

**Not yet updated for open answers.** These two tables follow this
document's first recommendations. Because keys live in KeePass vaults (Q5),
the `key` commands may not be needed. If Q6 is "app only", `grant add`
leaves the CLI. If Q8 follows the form, a person can read in a terminal
after confirming.

**Output.** Colours and symbols follow the
[CLI style guide](https://git.kayg.org/kayg/infraternal/src/commit/cce98a4d6c53d330a74cfa5987f1e38e53e86c33/docs/design/CLI-STYLE.md):
names blue, addresses teal, paths amber, state words green, yellow or red.
Plain text in pipes. A value is never coloured, boxed or logged.

```text
✓ openai is ready for this command.
Proxy machine  vault01
Host           api.openai.com
Access         allowed until 2026-12-02 11:00 IST

✗ This machine has no access to openai.
→ On vault01, run: sudo infraternal secrets grant add openai --machine dev01
```

**Exit codes** ([D303](../../DECISIONS.md)): 0 done, 1 failed, 2 wrong
command line, 3 not allowed (no access, expired), 4 no such key or item,
5 proxy or storage machine off or unreachable, 130 interrupted. After
`use` starts the command, it returns the command's own exit code.

### Questions

**Q8. May the CLI open personal vaults?**

- A: No. Personal reveal and copy stay in the app. Cost: no personal
  passwords in a terminal.
- B: Yes, after a QR approval from your phone (D152). Convenient. Every
  program running as you can then read everything. Size: medium.

**Open (2026-12-01).** The owner's form recommends **C: a fresh human
confirmation for each terminal session**. Agents use only the proxy. It
works for friends and family by default. Before C is built, its design must
show that another program in the same account cannot use the confirmed
session or take the key. This job did not design that.

**Q9. How does a job prove who it is, and what may it read?**
An API key with a scope ([D371](../../DECISIONS.md)) lets a caller ask the
server. It cannot decrypt. The 2026-11-29 design gives each job its own
decryption key and one read-only vault.

- A: One tap enrols the job: an API key with `secrets:read` **limited to
  that one vault**, plus the job's own decryption key made on its machine.
  Expiry as for other keys. Revoke stops new reads. Cost: sign-in must offer
  the scope, and the server must check the vault, not only the scope.
- B: Use the machine's identity (D23) with no API key. One thing less to
  store. Every account on the machine shares it unless we also check the
  account.
- C: A scope alone for all your vaults. Too wide.

**Recommendation: A.** The key files are readable by that job's account
only. A program in the same account can read them, so use a proxy for it.

**Q10. When may `get` print a value?**
Any program that can run `get` can read the value. These rules only stop
accidents: screens, scrollback and logs.

- A: Never to a terminal. Only to a pipe, or with `--out <file>` into a new
  file that only the owner can read. `--json` reports the item and where the
  value went, never the value. MCP never returns a value (as in
  [D370](../../DECISIONS.md)). No `--fd` option: the shell can redirect.
- B: A plus `--show` for a terminal. Easier by hand. Values reach
  scrollback and screen recordings.

**Recommendation: A.** Not answered. The answer to Q8 can change the
"never to a terminal" rule.

**Q11. Which CLI slice comes first?**

- A: `status`, `key`, `grant`, `use`, `log` with the proxy. `get` follows
  with the job vault. It works without vaults in the app. This moves the
  proxy ahead of the CLI job named in the 2026-11-29 first slice.
- B: Job `list` and `get` first, as decided. Needs vaults in the app, job
  keys and file transfer first.

**Recommendation: A.**

## C. A password per vault

**What it is for.** One vault holds something more sensitive. You want a
second secret that your signed-in account does not contain.

**How it opens today (design).** The passkey opens your account key. The
account key opens the vault's random key. The vault key opens the file. The
24 recovery words also open the account key
([key contract](../../contracts/keywrap.md)).

**With a password added.** The file needs the vault key **and** the typed
password. The KeePass format supports this: password plus key file. The
password goes through Argon2id, a function that makes each guess cost time
and memory. A test with our library opened the file with both, and refused
the key file alone, the password alone and a wrong password.

| | 1. Password **replaces** the passkey | 2. Password **and** passkey | 3. Password only before reveal or copy |
| --- | --- | --- | --- |
| Someone has your unlocked device; vault not opened this session | Protected | Protected | A screen check only. The app can already open the file. |
| Vault already opened this session | Not protected until lock | Not protected until lock | Screen check |
| Someone copies the server's or storage node's data | **Worse than today:** they can guess your password offline | No change: the random key still protects it | No change |
| Someone gets your account key or recovery words | Protected by the password | Protected by the password | Not protected |
| Server sends changed web code | Not protected: it can take what you type | Not protected | Not protected |
| Shared vault member | Knows the password. Removing them needs more than a new password. | Knows it. Removal needs a new vault key and a new password. | Not a limit |
| Second device (QR) | QR does not open this vault. Type the password. | QR works as today, then type the password. | QR works |
| Forgotten password | Vault lost | Vault lost | Can be reset |

**Measured cost.** M1 MacBook Air (8 GB), 500 logins, release build, our
pinned library, median of 15. **No iPhone was measured.** Older iPhones
will be slower.

| Argon2id: memory, passes, lanes | Open, ms | Save and check, ms | Peak memory of the test, MiB | Browser engine, one Argon2id run, ms |
| --- | --- | --- | --- | --- |
| 1 MiB, 2, 1 (today, for random keys) | 5.7 | 10.3 | 9.6 | 1.4 |
| **19 MiB, 2, 1** | **24.0** | **47.3** | **26.8** | **26.5** |
| 32 MiB, 2, 1 | 38.7 | 76.5 | 39.8 | 46.2 |
| 46 MiB, 1, 1 | 29.3 | 57.6 | 53.8 | 32.4 |
| 64 MiB, 3, 4 | 37.2 | 73.3 | 72.0 | 146.7 |

The browser column is the same Argon2id code compiled to WebAssembly, run
in the JavaScript engine that Safari uses, on the Mac. It is not the whole
open. The native build computes the four lanes in parallel. The browser
build computes them one after another.

19 MiB with 2 passes is the
[OWASP minimum](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
64 MiB, 3, 4 is the smaller choice in
[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
iPhone AutoFill has little memory: one vendor reports
[about 120 MB](https://support.keepassium.com/kb/autofill-memory/) and
suggests at most 32 MB for Argon2; another says
[32 MB or less](https://strongbox.reamaze.com/kb/autofill/autofill-does-not-work-for-me-strongbox-sometimes-disappears-when-using-it).

**The password setting must differ from today's.** At 1 MiB, one core tries
all 6-digit PINs in about 17 minutes. At 19 MiB it takes about 5 hours.
Many cores are faster. Length matters most.

**In the app.** Vault settings show **Vault password: Off** or **Set**. A
locked vault shows a lock mark. Selecting it asks for the password in the
items window. A wrong password shows its error beside the field. Setting
one asks twice and says what happens if you forget it.

### Questions

**Q12. Is the password added to the passkey?**
On 2026-11-29 you chose: the account opens with the passkey, and an extra
password is asked once per app session. Today's request ("passkey by
default, passwords possible per vault") can also be read as "replace".

- A: Keep **in addition** (column 2). Core change: the typed password
  becomes the file password and the vault key becomes its key file. Size:
  small to medium.
- B: Replace (column 1). Weaker if stored data is copied.
- C: Reveal gate (column 3). Smallest, and it is not encryption.

**Recommendation: A.** **Agreed (2026-12-01).**

**Q13. What if you forget the password?**

- A: No reset. The recovery words do not open this vault. Older copies need
  the password that was set when they were saved. Cost: a forgotten
  password loses the vault.
- B: The recovery words also open it. You cannot lose it by forgetting, but
  stolen recovery words then open it too.

**Recommendation: A**, with that warning before you set it.
**Agreed (2026-12-01).**

**Q14. Which cost setting and shortest length?**

- A: 19 MiB, 2 passes, 1 lane; at least 12 characters, no other rules.
  About 18 ms more to open and 37 ms more to save than today on the M1.
- B: 32 MiB, 2 passes: slower guessing; at the reported AutoFill ceiling.
- C: 64 MiB, 3 passes, 4 lanes: above both vendors' AutoFill advice.

**Recommendation: A.** Open files with stronger settings up to the current
64 MiB limit. Measure on an iPhone, with AutoFill, before release.
**Agreed (2026-12-01):** 19 MiB, 2 passes, at least 12 characters.

**Q15. May shared vaults have a password?**

- A: Personal vaults only at first. Cost: shared vaults have no second
  secret yet.
- B: Also shared vaults. Every member types the same password, sent
  outside infraternal. Removing a member means a new vault key and a new
  password.

**Recommendation: A.** Add B with sharing. Job and proxy vaults have no
password, because no person is there to type it.
**Agreed (2026-12-01):** personal vaults only at first.

**Q16. How often does iPhone AutoFill ask?**
AutoFill runs apart from the app, and you decided "once per app session".

- A: Ask on each AutoFill use of that vault. Simple; one more prompt.
- B: Keep it unlocked for 5 minutes in the device keychain. Fewer prompts;
  more code and a stored key.

**Recommendation: A** until real use shows that it annoys.

**Partly answered (2026-12-01):** AutoFill must work on macOS (auto-type as
a separate mode), on iOS, and as a Chromium and Firefox extension. How often
it asks is still open. Auto-type and the extension need their own grill and
mockup.

## How the numbers were made

A scratch program (not in the repository) used `keepass-rs` at
`1fd574f6` (`rust-argon2` 3.0.0) with the release profile of `Cargo.toml`.
Each setting ran in its own process. "Save and check" writes the file and
opens it again, as the core does (D405). Peak memory is the whole test
process, not the app. Native build: rustc 1.98.1. WebAssembly build: rustc
1.100.1, run with `jsc`. The program and log are attached to #609. No
product code changed, so no gate run applies.
