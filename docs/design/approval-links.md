# Approval links on every surface

J1615 source audit for [#686](https://git.kayg.org/kayg/infraternal/issues/686).
The action base is J1613 `5b5abf8cc97e85e692932d93731ede11c59666cf`.
The policy comes from D333, D339, D371, D410 and D423–D425 on dev
`d6bebc79a077994e83552d39216f6f3d75f09b4d`. D252 and D421 preserve the
distinction between roles, network access and login access. An approval
never supplies a missing grant or scope.

## Registry and surface audit

Each action in a grouped row has the same outcome for the columns that
follow. The two CLI columns distinguish the private control socket or a
machine-local command from a command acting as a person on a server.
A dash means no shipped entry point found on this base. Feature flags still
control which descriptors ship. Web, Mac and iPhone are UI nodes under
D426. The native column describes the pinned client implementation.
Inventory, CLI skills, and the base MCP
catalogue expose different subsets. The table describes the pinned source,
without an end-to-end run.

**Browser proof:** **Each** means one tap for the exact action. **Window**
means a valid browser admin window, renewed only by a passkey. D423 sets
the default to 60 minutes and makes it configurable. **Live** means there
is no per-action browser tap. **Local** means the action has only a local
or internal boundary. A named dry run, an OS consent prompt, and a
host-access confirmation are separate from passkey proof.

| Action IDs or existing entry point | Browser proof today | Local CLI | Remote CLI | API key | MCP | Native | D425 gap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `server.status` | Live for authenticated action | Local `status` reads runtime | Saved key with `status:read` | `status:read` | — | Local status bridge | No approval link |
| `sessions.list` | Live, own session snapshot | — | `sessions list` | `sessions:read` | — | Active Console stream is separate | No approval link |
| `people.list` | Live, People administrator | — | `people` | `people:read` and live role | — | — | No approval link |
| `people.invite.request`, `people.role.request`, `people.cancel.request`, `people.remove.request` | Each, via D336 action tap | — | Separate People flow opens browser link and waits | Dedicated People start and result routes, `people:write` and live role | — | — | Move the existing requests to shared approval. The first result read consumes the receipt today. |
| `remote.host.list`, `remote.host.facts` | Live, own visible hosts | — | `hosts list` only | `hosts:read` | — | This Mac has separate local facts | No approval link |
| `remote.host.remove`, `remote.host.forget` | Window, D339 for removal | Local uninstall is a separate operation | `hosts remove/forget`, dry run and review token | `hosts:write`, dry run and exact review token | — | Local uninstall only | Keep the admin-window and dry-run policies. |
| `remote.host.join`, `remote.host.run`, `remote.server.serve`, `remote.host.uninstall`, `remote.server.restart` | Local or enrolled control; see machine enrollment below | Node or server operator paths | Enrolled uninstall control is internal | — | — | Local setup and uninstall bridge | Keep target-side identity and privilege checks. |
| `remote.ca.bootstrap` | Each, CA setup or unlock ceremony | — | — | Unscoped; generic action route excludes it | — | — | Use a link to the existing browser ceremony, including client-local key derivation. |
| `remote.ca.administrators` | Each, exact membership ceremony, despite the false descriptor flag | — | — | Unscoped | — | — | Correct the descriptor when wiring its existing proof to the shared request. |
| `ssh.start`, rootless SSH setup | Live bootstrap session | Local `up` is separate | `hosts add` through bootstrap stream | `hosts:write` through that stream; generic action endpoint is separate | — | — | No additional tap for routine rootless setup. |
| `ssh.start`, root install | Explicit root consent at bootstrap. D339 requires one owner tap for a root install through MCP. | Local root `up` has device approval | Hosted flag provides root consent; source has no D339 passkey gate at this admission | Scope and live authority checked; consent is a request field | — | Local setup has device approval | Bind an owner approval before remote root work starts. Reuse the exact host and intent when the stream resumes. |
| `ssh.confirm-host-key`, `ssh.start-fresh`, `ssh.retry`, `ssh.replay`, `ssh.setup-watch`, `ssh.setup-retry` | Session-bound bootstrap controls. D319 separately requires Each for a direct connection with doubtful identity. | Separate OpenSSH client policy | Starts via bootstrap; the key caller cannot use the browser confirm route | No general dispatch; bootstrap key path does not expose browser confirmation | — | — | Audit D319 at the direct-session boundary. A host-key confirmation prompt alone is a different check. |
| `ssh.up`, `ssh.down`, `ssh.status`, `ssh-accounts.get`, `ssh-accounts.set` | Live or feature/control boundary | Component placeholders and local settings | — | — | — | — | No fresh passkey predicate on these descriptors. |
| `release.update.status`, `release.update.history` | Live | `server update`, private socket | `server update --server`, saved key | `settings:read` | Listed | — | No approval link. |
| `release.update.check`, `release.update.apply`, `release.update.rollback`, `release.update.cancel`, `release.update.settings` | Window on governed writes | D400 local operator | `server update --server`, saved key | `settings:write` and live grant | Listed | — | Ordinary admin writes under D410. Keep existing preflight and rollback checks. |
| `release.channel.get`, `release.latest`, `release.latest.cancel` | Live scoped view/control | Local release controls | — | — | — | — | No approval link. |
| `release.channel.set` | Window on browser write | Local `server channel` | — | — | — | — | Preserve the window when exposing the write. |
| `mesh.publish.assignment.list` | Live | `publish node list`, private socket | `publish node list --server` | `mesh:read` and live grant | Listed | — | No approval link. |
| `mesh.publish.assignment.mark`, `mesh.publish.assignment.unmark` | Window | `publish node mark/unmark`, private socket | Same command with saved key and `--server` | `mesh:write` and live grant | Listed | — | Ordinary admin writes under D410. Server checks node eligibility. |
| `mesh.route.list`, `mesh.default.get`, `mesh.default.preview`, `mesh.rotation.get`, `mesh.list` | Live with Mesh role | `server mesh routes` for route list | — | — | — | — | No approval link. |
| `mesh.route.approve`, `mesh.route.revoke`, `mesh.default.set`, `mesh.rotation.interval.set`, `mesh.node.delete`, `mesh.tag.delete`, `mesh.tag.member.remove`, `mesh.grant.move`, `mesh.grant.delete`, `mesh.role.define`, `mesh.role.assign` | Window in Mesh socket code | Route approve and revoke have private socket commands | — | — | — | — | Confirm what Mesh role changes can confer the app-level admin authority in D333 before adding a scope. |
| `mesh.tag.member.add`, `mesh.grant.create`, `mesh.grant.rename` | Window in Mesh socket code | — | — | — | — | — | Preserve the window. D425's additive access rules are separate work. |
| `mesh.route.decline`, `mesh.node.enroll`, `mesh.node.observe`, `mesh.node.rename`, `mesh.tag.create`, `mesh.tag.rename` | Live Mesh authority for these socket writes | — | — | — | — | — | No fresh passkey predicate on these descriptors. |
| `mesh.status`, `mesh.peers`, `mesh.up`, `mesh.routes`, `mesh.routes.advertise`, `mesh.routes.withdraw`, `mesh.down`, `mesh.relays`, `mesh.identity`, `mesh.rotation.prepare`, `mesh.rotation.commit`, `mesh.rotation.finish`, `mesh.configure` | Node CLI or internal control | First seven have node CLI metadata | Internal node control only | — | — | Local mesh status via bridge | Preserve local socket and enrolled node authority. |
| `mesh-ssh.set`, `mesh-ssh.names-match`, `mesh-ssh.login-rule-add`, `mesh-ssh.login-rule-remove`, `mesh-ssh.login-rules` | Window when widening, live when narrowing or reading | — | — | — | — | — | Separate direct-login proof under D319. |
| `mesh-ssh-node.host_key`, `mesh-ssh-node.configure`, `mesh-ssh-node.client`, `mesh-ssh-node.person_key` | Internal control | — | Enrolled control only | — | — | — | Preserve target control authority. |
| `plugins.list`, `plugins.set_enabled` | Read live; feature switch uses Window | `server features` placeholder | — | — | — | — | D333's rule about turning security checks off is separate from the ordinary feature switch. |
| `canvas.layout.apply`, `canvas.layout.initialize` | Live per-person canvas | — | — | — | — | — | No approval link. |
| `host.facts.read`, `host.facts.configure`, `host.memory.configure` | Live host authority | Placeholder skill for enabled builds | Enrolled host dispatch | — | — | Local facts via separate bridge | No fresh passkey predicate on these descriptors. |
| `desktop.windows`, `desktop.icon`, `desktop.session.parameters`, `desktop.session.start`, `desktop.session.stop`, `desktop.session.control`, `desktop.session.status`, `desktop.session.clock` | Live role/login rules; separate host consent where required | — | Enrolled desktop streams | — | — | Native Console work is separate | Keep the distinct host consent and login checks. |
| `desktop.source.start`, `desktop.source.stop`, `desktop.source.windows`, `desktop.source.status`, `desktop.source.clock`, `desktop.source.icon`, `desktop.up`, `desktop.down`, `desktop.status`, `desktop.list`, `desktop.capture`, `desktop.capture.status` | Local or internal source and component controls | Node component metadata | Enrolled desktop control | — | — | OS prompt must stay local | No action tap on these descriptors. |
| `proxy.publish`, `proxy.unpublish` | Node/CLI descriptors. D432 classifies hosted service deletion as Window. | `publish`, `unpublish` | Enrolled node path | No scope on the descriptors | — | — | The local unpublish command keeps its node authority. No exact-tap link is needed. |
| `secrets.role.status`, `secrets.vault.head`, `secrets.vault.get_chunk`, `secrets.vault.put_chunk`, `secrets.vault.open_read_stream`, `secrets.vault.open_write_stream` | Live role on vault operations. Unlock and key change are separate. | Separate component status metadata | — | Scope metadata on vault descriptors; not registered in the shared action handlers | — | — | Do not conflate vault unlock or key rotation with vault reads and writes. |

The local CLI registry also has command-only entries. `status`, `skill`
and `mcp` are inspection or adapter commands. `server`, `server init`,
`server install`, `server setup-token`, `server mesh status`, `agent`,
`uninstall`, and the
private shim, SSH and setup helpers act under local process, OS or control
socket authority. They have no remote CLI, key API, MCP tool or native
action for the same operation. The macOS bridge invokes local installation
and status commands for this Mac. Feature-gated `agent`, `backup`,
`relay` and `ssh` component up/down/status placeholder commands do not
execute hosted actions. Build-specific discovery aliases inherit the
action's row above.

### Proof paths outside the shared hosted catalogue

| Existing entry point | Browser proof today | Local CLI | Remote CLI | API key | MCP | Native | D425 gap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Sign in, request or widen an API key | Each approval, shows exact scopes and lifetime | — | `sign-in` uses shared code, link and QR | Public request with separate poll token; existing key cannot mint authority directly | No issuance tool | Platform sign-in or device link where supported | Keep the existing grant path. Bind a scoped request to its parent actor when one asks. |
| Join a machine, including local root install | Each device-code approval | `up` shows code/QR or opens browser | Local device asks server; SSH bootstrap is separate above | Explicit join-scoped provisioning follows D337/D342/D343 | — | macOS setup opens server approval | Reuse existing enrollment. Keep the explicit join-key provisioning policy. |
| `people-invite-rotate` | Each, exact invite | — | No rotate command in the People request list | — | — | — | Missing request adapter. |
| Add a passkey; rotate recovery key | Each, exact D336 tap. The browser also derives and wraps key material. | — | — | — | — | — | Link to the existing browser flow. Keep derived material in the component that owns it. |
| Security settings, API key inactivity lifetime | Each in `TapAction::SecuritySettings` | — | — | — | — | — | Missing request adapter. |
| Delete own account; turn off security checks | Each by D333 | — | — | — | — | — | No shared action or complete management route found on the pin. Do not add a new operation in this slice. |
| Root promotion for an enrolled user-mode host | Window in the promotion route, followed by target-side authorization | Local privileged setup is separate | — | — | — | — | D339 covers root installs as written. Promotion keeps its window pending an owner decision. |
| Direct login with doubtful identity | Each by D319 | OS-direct login has its own transport | No general approval-link path traced | — | — | — | Carry the exact account, host and identity evidence for the D319 flow. |

### Evidence and adjacent heads

- Shared hosted resolution starts at `shared_action` in
  [api_actions.rs](../../crates/infraternal-server/src/api_actions.rs).
  `ActionDef::key_callable` excludes each-time descriptors before legacy
  dispatch. `remote.ca.bootstrap` is the only each-time descriptor listed
  by the compiled-action test. CA membership runs a separate proof despite
  its false `fresh_passkey` flag. The actual authorizers are the start and
  finish handlers in [ca_http.rs](../../crates/infraternal-server/src/ca_http.rs).
- [The MCP catalogue](../../crates/infraternal/src/mcp.rs) lists seven
  release and three Publish assignment actions. None is an each-time action.
  J1613 later reported `f7f797271db0d377c0ada7ce1425ee26d163238d` with the
  same catalogue and a governed HTTP 428 `approval_needed` refusal for
  each-time calls. That refusal carries no approval URL.
- [Device approvals](../../crates/infraternal-server/src/auth/devices.rs)
  cap pending starts by network and globally. The short code resolves a
  row, and the ceremony binds it to one live approver session. Approval
  writes the audit event with the grant. The separate device poll token
  redeems a key or an exact machine receipt. The
  [shared page](../../apps/tracer/src/device-approval.on-demand.ts) and
  [CLI rendering](../../crates/infraternal/src/sign_in.rs) provide the
  existing code, link and QR path.
- [People requests](../../crates/infraternal-server/src/auth/people_command.rs)
  resolve usernames to fixed IDs before review. The write spends a
  request-bound tap and rechecks key and approver authority. The pending
  map is process-local and expires on access. The result removes the
  finished entry before the requester can confirm delivery. The page
  yields the key's device label, which is a label supplied when the key was
  approved, rather than a verified device identity.
- [SSH setup admission](../../crates/infraternal-server/src/bootstrap_api.rs)
  and [runner](../../crates/plugins/ssh/src/bootstrap.rs) bind a live scoped
  actor to the SSH operation. Their API-key start path has no separate
  passkey approval for selecting root. Root mode also requires explicit user
  consent in the [target model](../../crates/plugins/ssh/src/model.rs).
  The source finding concerns the approval check. Install success, host
  trust and target-side privilege were not exercised.
- J1607 `bc8eb976a62f87b9cc91799eaf70548dcd989a38` adds `keys.list`
  (Live) and `keys.revoke` (Live plus named confirmation and bearer dry
  run). It keeps key issuance on device approval. Both new descriptors
  have `fresh_passkey=false`. Their MCP exposure depends on the combined
  registry. Native has no corresponding action on the audit base.
- J1576 `7d2e72c735ee7e2fa3a7be673dfc896fc5f2a93d` adds the configurable
  admin window. J1576 identifies `Auth.admin_window.seconds()` and
  `SocketHost::admin_window()` as the live readers. Its window settings
  write uses a tap bound to the requested minutes. A scoped bearer update returns HTTP 428
  with `approval_needed`. It needs the shared link. Key revocation follows
  J1607's policy.

## Backend handoff

Use the device approval service for request admission, public-origin link
construction, one-request WebAuthn ceremony, and bounded lifetime. Use
the People flow's exact-target resolution and writer-side authority check
as the pattern for executing an approved action. Move People onto the
shared path as soon as it has equivalent receipts. Retain specialized
finish handlers for CA, recovery and passkeys, which depend on a browser
holding local material or performing another browser operation. The
server owns the proof and its consumption; the requester sees the result.

1. Register which **existing** actions require each-time proof, including
   argument-dependent branches. Declare who may ask and who may approve
   separately. Check the live requester, scope, resolved target and grant
   before storing anything. For an ordinary scoped call keep its current
   dispatch. For a call with no authority return the normal refusal.
2. Store a typed action, stable target and canonical validated arguments
   together. Hash them with a versioned domain and bind the digest and
   request ID to the ceremony. Generate the review facts from the stored
   command. Resolve display names on admission and execute by ID. The
   approver should see the account, key/device label, observed requesting
   source, exact change and expected loss. Label claimed source fields as
   such. Never put credentials or recovery material in a link, audit row
   or requester receipt.
3. One row transitions through asked, approved/refused/expired, and run
   with a terminal result. Apply source/global request caps plus an
   account cap. A short code locates the review and cannot authorize,
   execute, or read a receipt. Recheck the approver and requester before
   the write, and spend the request in the same transaction as a local
   state change. If execution crosses a node or process boundary, use
   that handler's stable operation identity and receipt. A lost result is
   a read of the same receipt. A retry at an uncertain external operation
   must recover its outcome before a second write.
4. Add an authenticated request result read. Bind it to the same session
   or key identity and live scope used at start. Keep the bounded receipt
   until its retention cutoff so a lost response can be retried. Reject
   access when either authority is removed. Record expiry on access or
   the existing activity-driven prune. Non-secret receipts survive restart
   until request expiry plus the retry window. If a restart loses a pending
   request, return “Ask again.” Use the existing audit row as the durable
   receipt where its action writer can finish the row in the same
   transaction. Bind receipt lookup to the same actor and action scope.
   Reuse device change notifications
   where useful. Request creation, approval, removal and caller activity
   wake the path. There is no idle worker scanning requests.
5. Use one response shape for HTTP, CLI, MCP and native. It carries
   `approval_needed`, an absolute configured-origin URL, a short code,
   and a requester-side result ID. CLI and native use the same link/QR/code
   rendering as device approval. MCP returns the fields as structured
   data and leaves the tap to the person. J1522 has the fields for the existing page variant
   in the shell mockup. D426 uses one UI surface for web, Mac and iPhone.
6. Review the proof boundary before release. Exercise one real request
   with MCP, CLI and HTTP, including denial, cancel, expiry, same-key result
   retry, revoked key, changed target grant and two concurrent requests.
   Include a failed or lost result response in the checks. Exercise the
   approval page on test in desktop and Mobile Safari after the mockup
   approval.

### Proposed fix for scoped root SSH admission

Apply the request at the authenticated bootstrap boundary before queueing
remote root work. Start one D339 request for one resolved target and its
root install intent. Keep the original requester's scoped identity. The
owner approves the stored target and intent with the existing passkey
ceremony. A resumed caller can collect the receipt and continue only
under the same live key and current host grant. The bootstrap runner
also verifies the consumed request against the target before privileged
work. Keep explicit root consent and the target's OS privilege checks.

Exercise pending approval without runner admission, changed target,
revoked key and replay after a lost reply. Use the existing runner's
stable attempt identity for completion and retry. Root promotion is a
separate window action on this head. Its tap policy is an owner question.

## Owner questions

- **Forget.** D427 covers managed host deletion, including its cleanup
  option, and Mesh member deletion. Forget stops pending cleanup for a
  host that has already lost access. Keep its D369 rule.
- **Person removal.** It already asks for an exact tap in both People
  paths. Keep that check and include loss of sessions and personal
  machines on the review. Confirm whether destructive admin actions
  against another person should ever allow a different approver's account.
  Recommend same-account approval first, with current admin checks.
- **Data wipe.** The registry has no distinct hosted wipe action. When one
  is exposed, bind the exact data, target and expected loss to its D427 tap.
- **Remote root and login identity.** J1615 binds the exact target for
  a first remote root install under D339. J1576 owns the later promotion
  action under D430 and will use the same request store. Keep D319 as a
  separate identity proof for a direct connection with doubtful identity.
- **Receipt after a server restart.** An external action can finish while
  the server is restarting or returning the result. The orchestrator
  confirmed that non-secret receipts survive until request expiry plus
  a retry window. Recommend 10 minutes for that window, matching the
  root-install request lifetime. Keep specialized secret delivery.
  The shared page can record an immediate refusal beside Approve
  under the provisional decision. Confirm the retry window length.

## D427 event route and conformance

[D427](https://git.kayg.org/kayg/infraternal/issues/686) adds an exact tap
for deleting a host, removing a person and wiping data. The audit above
describes the pinned source, where host removal used the browser admin
window and scoped keys could complete a reviewed removal without a tap.
Person removal already uses an exact tap. Preserve the dry run as the
description of what will be lost. Check the passkey against the frozen
target and wipe options at the write.

### Shared challenge contract

J1613 owns the event type, common gate and adapter conformance suite.
The action route alone decides when it needs proof. It gives an admitted
caller a challenge event with `action_id`, `code: "approval_needed"`
and a typed `challenge`. A passkey challenge has `kind: "passkey"`
and an explicit purpose. OIDC uses `kind: "oidc"`. OIDC sign-in cannot
satisfy an action that requires an exact passkey. Bind any OIDC
continuation to the same action request and the server's login state.

J1615 supplies the request ID, server-origin link and comparison code
after the gate authorizes the caller and requests proof. Approval and
result reads resolve the same request. The request ID and link grant no
authority by themselves. The write spends the verified proof once and
rechecks the live scope, role and target. Keep the code and URL out of
audit logs.

| Adapter | Receives | Presents |
| --- | --- | --- |
| Web | Typed event from the common route | Same-origin sheet with the exact consequence and ceremony |
| Local or remote CLI | Same event. Local exceptions are explicit gate decisions. | URL, QR and comparison code. Pending and final outcomes remain script-readable. |
| Mac and iPhone | Same event as UI nodes | Native approval view with the server-origin URL, QR and comparison code |
| HTTP API | HTTP 428 and the same event | JSON containing the challenge and its continuation |
| MCP | Same event in the tool result | Structured `approval_needed` with the link and result ID |

Scoped root SSH uses `ssh.start` with one validated root target. Legacy
host setup goes straight from a scoped WebSocket request to
`Bootstrap::start_api_key`. The bearer HTTP action filter cannot decide
proof for an argument it never sees. Send this intent through the common
gate before creating any SSH work. Attach the J1615 link to that challenge
and let the stream resume only the exact claimed request. The stream does
the target and OS work once the gate admits it. The connection needs no
poll timer. The exact approval change, revocation, or deadline wakes it.

### Required conformance cases

Run the generated matrix through the real adapter entry points. Build
its action inventory from the registry and fail the suite when an action
has no expected proof case. Use a fixture handler with a write counter
when the real operation would destroy data. Keep the real decoder,
authority gate, request store, and result projection in the path.
Use the real handlers for representative integration checks.

1. Walk every governed action through web, local CLI, remote CLI, API,
   MCP and native. Live reads and ordinary authorized actions retain
   their existing results. A browser window can expire or renew without
   widening the rules for keys. Document existing explicit local
   exceptions such as D400. Inputs with conditional proof cover both
   branches, including rootless and root `ssh.start`.
2. For every exact-tap action, check that an authorized request returns
   the same action and challenge type in all adapters and produces no
   write before proof. Check host deletion, person removal and data wipe
   with a live admin window and a scoped key. Give the actor no grant and
   check that every adapter refuses without issuing a link.
3. Send a proof for another request, change any validated argument, and
   swap the session, requesting key or stable target. Check that the
   original request retains its own proof and that the modified call
   produces no write. Race two claims on the exact request. The writer
   sees one. Revoke a key, remove a passkey and remove a grant between
   approval and the writer to cover live removal.
4. Complete a passkey ceremony and an OIDC continuation through the
   same event contract. Assert that OIDC cannot redeem an exact passkey
   request. Check that every adapter validates the server origin for
   its continuation and excludes secret or proof fields from its output.
5. Lose the result response after a committed write. Read the same safe
   receipt once from the live service and again after restart. Test the
   pending-restart response, explicit refusal if added, expiry, audit
   correlation, and the request cap. For a remote runner, correlate the
   receipt with its operation identity and cover a lost terminal event.

The pinned action registry has no standalone hosted data-wipe action.
D432 keeps the admin window for published service deletion and the D410
rule for release rollback. Keep the rollback plan that explains data loss.
D430 keeps uninstall on the target machine available without a passkey.
J1576 adds the promotion and admin-window duration actions after J1615.
Both actions use the same typed challenge and approval store.

### Host deletion cut-over inventory

| Entry point | Current writer | D427 handling |
| --- | --- | --- |
| Browser `/remote/hosts/remove/start` and `/remote/hosts/remove/finish` | `Removal::publish` after a browser dry run and admin window | Keep the dry run. Route its confirmed intent to the exact-action request. |
| Browser `/remote/revocations` | `EnrollmentStore::revoke_for_session` and its revocation intent | Use the same request with its current revoke-only effect. This route can otherwise revoke with a live cookie alone. |
| Bearer HTTP `/v1/actions/remote.host.remove`, including `hosts remove` | `Removal::remove_with_key` calls `Removal::publish` after the D28 review | Keep the D28 preview. The confirmed ID and effect enter the same exact-action request as the browser. |
| MCP and remote native host management | No independent product writer on the pinned base | Present the typed challenge from the event route. Poll or subscribe with the same actor. |
| Mesh `mesh.node.delete` over the browser control socket | `MeshService::delete_node` previously removed the member, its rules and reconnect authority after the admin window check | The event route asks for the exact approval. The writer checks the current member identity, label, rule count and live Mesh grant inside its transaction. This action has no scoped key entry on the audit base. |
| Private server control socket | No managed-host delete command found. D400 names update and recovery exceptions. | A future remotely managed host delete uses the same request. |
| Local `uninstall` and This Mac | Local artifact cleanup plus signed `/remote/local-retirement` via `EnrollmentStore::retire_from_installation` | D430 keeps no-tap local cleanup available during outage. A reachable server audits retirement of only the signing installation. |
| Failed join rollback | The signed retirement writer with the bounded `unfinished` flag | Keep its existing narrow attempt checks. It cannot serve as a managed delete. |
| Enrolled infraternal agent `remote.host.uninstall` | Executes a server-owned cleanup intent for the exact installation | The authorized outbox delivers the request. It cannot authorize server-side deletion. |
| Forget after denial, durable cleanup receipts, and account retirement | Existing cleanup and account writers | Forget ends delivery for an already denied host. Receipts publish a previously authorized denial. Account retirement spends the exact People proof. |

The production writer test needs to exercise the old browser revoke route,
browser dry-run finish, bearer reviewed remove, and Mesh control action
with a live admin window or an in-scope key. Before proof they have no
removal intent, membership tombstone, cleanup entry, or grant deletion.
After the matching proof they reach only the writer for that target.
The local retirement exception has a separate test. Sign a request for
another enrolled host with the first host's valid key and a matching
transcript. The other host remains admitted and has no removal intent.

## Browser control socket review

J1684 reviewed `3a403a52f` against D427 and D432. The browser sends
calls on stream 0. Server plugins get the call first. Only unhandled calls
fall through to the embedded node's descriptor list.

| Calls | Route at the review pin | Proof |
| --- | --- | --- |
| `release.update.status`, `release.update.history` | Release socket plugin calls the shared gate. | Live owner grant. |
| `release.update.check`, `release.update.apply`, `release.update.rollback`, `release.update.cancel`, `release.update.settings` | Release socket plugin calls the shared gate. | Admin window. Rollback keeps its bound backup and version. |
| `mesh.publish.assignment.list`, `mesh.publish.assignment.mark`, `mesh.publish.assignment.unmark` | Mesh Publish assignment dispatch calls the shared gate. | Live grant to list. Admin window to mark or unmark. |
| `mesh.node.delete` | Mesh server plugin calls the exact member approval writer. | One tap. The approval must also reject a retired Mesh generation. |
| Other Mesh server writes | Mesh plugin checks the action-specific access grant and the window for governed writes. | See the Mesh rows in the registry audit above. |
| `plugins.list`, `plugins.set_enabled` | Core plugin lifecycle route. | Live to list, current role and admin window to switch. |
| `remote.host.remove`, `remote.host.forget` | Real writers live behind the host removal HTTP routes. Those action IDs also occur in a descriptor, but the embedded node has no writer for either. | Exact tap to remove, admin window to forget pending cleanup. |
| `proxy.unpublish` | The generic fallback can reach the embedded Proxy writer. | At the review pin it checks owner authority but misses the D432 admin window. |
| `proxy.publish`, `host.facts.configure`, `host.memory.configure`, `mesh.up`, `mesh.down`, `mesh.routes.advertise`, `mesh.routes.withdraw` | The generic fallback can forward them to the corresponding node plugin. A Proxy publish request without a port lists services. | The fallback checks the owner flag and registered permission. These are separate from the D432 deletion finding. |
| `terminal.open`, `ssh.session.open`, `terminal.startup`, `terminal.end` | Dedicated browser terminal dispatch. | Live session and the existing target and login checks. |

The local `unpublish` command uses node authority. It does not go through
this browser route. The generic socket does not reach the SSH bootstrap
runner or the People, passkey, recovery or CA approval writers.

### Scoped root follow-up

The approval fixes land with the J1613 scoped root stop before the SSH
runner. A scoped root call creates no approval link and has no runnable
claim on this branch. Machine-local recovery and browser SSH setup keep
their existing paths. The scoped root follow-up is `j1615-root-readiness`.
It owns dedicated key readiness, the live owner proof at the runner and
invitation writer, restart recovery using the exact setup attempt, the
MCP tool, and the disposable-guest walk. OIDC continuation still has no
entry point.
