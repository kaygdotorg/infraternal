# Push notifications (#770, J1857)

The owner decided on 2026-12-05: push notifications on the phone for (1)
approval requests and (2) finished commands. Each kind has its own toggle.
Approvals are on by default. Finished commands are off by default. Sending is
event-driven only.

Related decisions: D38 (paid apps use a content-free APNs relay), D57 (notify
when a long command ends), D75 (notifications come from the server), D339 and
D371 (approval links for AI agents), #587 (web push, ntfy, gotify).

## 1. Web Push for the PWA (built)

### Data flow

```
browser ──push-subscribe──▶ server ── push_subscriptions (one row per login session)
event (approval, phone join, exit notice)
   └─▶ server task ──HTTPS POST, aes128gcm──▶ push service ──▶ service worker ──▶ notification
tap ──▶ /#push=<id> ──push-open (signed in)──▶ approval page, Inbox, or the session's window
```

- **Store.** `push_subscriptions` holds one subscription per login session.
  The row references `sessions(token_hash)` with `ON DELETE CASCADE`. Sign-out,
  device removal, person removal and recovery delete the session row, so they
  delete the subscription in the same transaction. A send also checks that the
  session is live and unlocked.
- **Kinds.** `push_preferences` holds one row per account. A missing row means
  the defaults (approvals on, commands off). A per-device override can be a
  nullable column on `push_subscriptions` later. The send path does not change.
- **Key.** One VAPID P-256 key per server. It only proves to push services
  that our server sent the message. It protects no content. It lives in
  `push-vapid.key`, a 0600 PKCS#8 DER file in the server's data directory,
  beside the database and never in it (owner decision 2026-12-06 on #770,
  J1926). This is the same rule as the server's other secrets that must be
  readable with no admin present, the TLS leaf keys (D168) and the mesh
  private key: the server has no at-rest key that could wrap it (J1914). The
  server creates the file at its first start, writes it through a synced
  temporary and an atomic rename, and loads it once at startup. It refuses a
  file that others can read or a directory that others can write, with a
  startup message that names the path, the problem and the `chmod` or
  `chown` that fixes it. A server
  that ran the first push build moves its `push_vapid` row into the file at
  startup and then drops the table: the file is durable before the row goes,
  so a crash loses nothing, and the public key stays the same, so browsers
  stay subscribed.
- **Payload.** `{"kind","id"}`. `kind` is a notice word: `approval`,
  `device-join` or `finished`. The service worker shows its own
  fixed title for each word ("Approval needed", "A phone wants to join",
  "Command finished") and ignores any other word or field. A command's exit
  status never reaches the push: under D475 the server says only that a
  session ended, so there is no "failed" word.
  So a message signed with a stolen key can only show our words. The
  id is 16 random bytes. A host name, a command, a code or a link secret is
  never sent. The signed-in app resolves the id with `push-open`. Only the
  account that the notification went to gets an answer. The id map is in
  memory, so after a restart a tap only opens the app.
- **Endpoints.** Only the browser push services, over HTTPS on port 443:
  `fcm.googleapis.com`, `jmt<N>.google.com` (Chromium 159 hands these out), `updates.push.services.mozilla.com`,
  `web.push.apple.com`, `*.notify.windows.com`. Other names under
  `push.apple.com` (the native-app API) are refused. Without this list, an
  account could make the server POST to a private address. The sender also
  resolves the name itself and refuses to connect when any answer is not a
  public address.
- **One row per browser.** Subscribing deletes other rows with the same
  endpoint, so a browser shared by two accounts gets only the last one's
  alerts (#770 P2-4).
- **Retries.** At most 3 tries for each subscription. The waits are 1 s, then
  4 s, or the push service's `Retry-After` if it is 30 s or less. A 404 or 410
  deletes the subscription. Other 4xx answers stop at once. Each try is
  encrypted again with a new salt and a new key.
- **What wakes up.** Nothing runs when nothing happens. Each event starts one
  task. The task ends when every send succeeds, fails for good or uses its
  tries. There is no timer, poll or worker.

### Routes (`POST /auth/<action>`, browser session cookie)

| Action | Body | Answer |
|---|---|---|
| `push-status` | `{}` | `{public_key, subscribed, preferences}` |
| `push-subscribe` | `{endpoint, p256dh, auth}` | `{subscribed: true}` |
| `push-unsubscribe` | `{}` | `{subscribed: false}` |
| `push-preferences` | `{approvals?, commands?}` | `{preferences}` |
| `push-open` | `{id}` | `{open: "approval", fragment}`, `{open: "inbox"}` or `{open: "window", session}` |

None of these routes asks for a passkey tap. They change only who gets told
about the caller's own events (owner rule 2026-12-02: no new taps).

### Events today

| Event | Who is told | Source |
|---|---|---|
| An AI agent or the CLI asks for an action that needs a tap | the key's person | `PeopleCommands::issue` |
| A credential proxy grant waits for a tap (D415) | the requesting person | `proxy_grant_start` |
| A phone waits to join | the owner and the administrators, at most one alert while an earlier phone still waits | `insert_approval` for `join_machine` with mode `device` |
| A program ends in an attached window | the session's person | `terminal_exit::record_on_writer` (not for a retired session, once per session) |

**Phone joins (#770 P1-1).** A phone join needs no sign-in, so anyone can start
one. A server-wide gate sends a join alert only when no earlier join alert is
live or no earlier phone still waits. All join alerts share the worker tag
`approval:device-join`, so a repeat replaces the alert. Join tap ids have their
own slot per approver, so a flood cannot push out an approval's tap id. A join
tap id opens the Inbox until the latest deadline of the phones behind that
alert, the held-back ones included, because the alert stays on the lock screen
while they wait.

**Limit (#770 Q2).** The server learns that a program ended only from the exit
notice of an attached window. A window with nobody attached gets its row
closed by the census later, with no status. A per-command signal (OSC 133 D
from the shim, through the infraternal agent, to the server) is follow-up
work. It calls the same `Push::command_finished`.

### Post-quantum rule (#770 Q1)

Web Push has one standard crypto: ECDH P-256, HKDF-SHA-256 and AES-128-GCM
(RFC 8291), and an ES256 token (RFC 8292). Every browser and push service
accepts only this. No post-quantum variant exists, so this is a platform limit.
The exposure is small. A recorded message decrypted later shows a notice word and
a random id. The push service already sees the time and size of
each message.

### Third parties

Web Push sends each message through the browser vendor's push service (Apple,
Google, Mozilla or Microsoft). The service sees the endpoint, the time, the
size and our VAPID public key. It cannot read the payload. The "What this
server knows" inspector (15a) must list this traffic, and it happens only when
a person turned notifications on.

## 2. APNs for the native iPhone and Mac apps (design only)

D38 decides the shape. A self-hosted server cannot hold the developer's APNs
key, so the paid apps use a relay that we operate. The relay sends only a
content-free wake-up.

```
server ──(relay token, kind, id)──▶ infraternal push relay ──(APNs auth key)──▶ APNs ──▶ app
app ──(push-open over our own channel, after sign-in)──▶ server
```

### Seam in the server

- `push::Delivery` already separates "what to send" from "how". An APNs
  delivery is a second implementation: `post(request)` becomes one HTTPS call
  to the relay with `{relay_token, kind, id, ttl, urgency}`.
- A native app registers like a browser: `push-subscribe` with
  `{kind: "apns", relay_token}` instead of `{endpoint, p256dh, auth}`. It is
  bound to the native Console session. Removing the device deletes that
  session (`sessions.host_id`, D427), so the cascade removes the token.
- The relay token is the APNs device token, sealed by the relay for this
  server. The server never sees the raw device token.

### What crosses APNs

```json
{"aps": {"alert": {"title-loc-key": "PUSH_APPROVAL"}, "mutable-content": 1,
         "interruption-level": "time-sensitive"},
 "k": "approval", "id": "<16 random bytes>"}
```

The title comes from a key in the app bundle, so no text crosses APNs. A
Notification Service Extension may fetch a richer title over our channel. That
is a later UI question.

### Apple keys and where they live (owner infrastructure step)

| Item | What it is | Where it lives |
|---|---|---|
| APNs Auth Key (`.p8`), its Key ID, and the Team ID | One token-signing key for the developer account. It works for every app and both APNs environments. | 1Password vault `infraternal`, item "APNs auth key". The relay reads it at start through the service account. Never in the repo, never on a self-hosted server. |
| App IDs with the Push Notifications capability | The iPhone app and the Mac app bundle IDs | Apple Developer portal (owner) |
| `aps-environment` entitlement | `development` for test builds, `production` for release | App entitlements file plus the provisioning profiles (owner signs) |
| Relay host and its TLS certificate | Where the relay runs | Owner's infrastructure decision |

Web Push on Safari needs no Apple key. It uses only our VAPID key.

**Stop point.** This job builds no APNs code that needs these keys. The owner
creates the key and the capability. A follow-up job builds the relay and the
app side.

## 3. Settings rows (mockup through the orchestrator)

The data model and the routes are ready for: Settings > Notifications, with
one switch per kind ("Approvals", "Finished commands") and a "This device"
row that turns this browser on or off. The client module
`apps/tracer/src/push.on-demand.ts` gives `enablePush` (it must run inside a
tap), `disablePush`, `setPushPreferences` and `readPushStatus`. The visible
rows go into the one shell mockup first.

## 4. Measurements

See the J1857 comments on #770 for the measured time from event to
notification, in desktop Chromium and in a Home Screen web app in the iPhone
Simulator.
