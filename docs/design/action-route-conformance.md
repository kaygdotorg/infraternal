# Action route conformance

D427 uses one event route for authority. An adapter identifies the caller and parses its action input. The route resolves the action and target, checks the live caller, scope and grant, and either admits the action, returns a typed challenge, or refuses it. The handler sees an admission only after the required proof. It checks authority again at the write or execution boundary.

The challenge distinguishes a new browser admin window from a tap for one exact action. A passkey challenge and an OIDC sign-in use the same `ChallengeEvent`. With an issued request, that event carries its request ID, approval URL, short code and deadline. The web app renders a sheet. The command and native app show the URL, QR and code. API sends HTTP 428 with the event. MCP sends `approval_needed` with the URL. Each adapter takes the challenge from the route. The challenge URL and code stay out of audit rows and logs.

A request binds the authenticated requester, action ID, canonical target, exact typed input, proof method and deadline. A resumed request checks those fields, the current caller and grant, and the approved proof before claiming its one execution. An OIDC completion also matches the initiating request and approved account. A lost reply reads the receipt for the same request. It does not start another action.

## Cases

| Intent | Proof case |
| --- | --- |
| Release and Publish reads and writes | A read needs live authority. Ordinary browser changes can need the admin window. Approved scoped keys and the D400 local recovery path keep their ordinary rules. |
| Scoped root SSH setup | The validated root intent for `ssh.start` needs an exact owner approval before the first runner operation. Rootless setup keeps its existing checks. Root consent remains a separate input. |
| Delete a host | A dry run reads the consequences. The mutation needs an exact tap bound to the host and reviewed cleanup options. |
| Remove a person | Bind the exact person and the reviewed consequences to the tap. The People writer checks both parties before changing access. |
| Wipe data | Bind the exact data and target to the tap before any deletion. Add the case before the first adapter exposes the operation. |
| Delete a published service | D432 requires a current admin window for a hosted deletion. The current node-local command keeps its local authority. |
| Release rollback | D410 and D432 keep the admin window for browser rollback, with a plan that names the copy and expected data loss. |
| Uninstall on the machine itself | D430 allows local cleanup without a tap and with the server down. Signed retirement can affect only that installation. |

## Suite

Drive cases through the real web socket or browser route, the command, the public API, the MCP tool call, and each native bridge. Keep the D400 local socket as an extra case. Require one fixture case per registered governed action and one result per adapter. A new action without a case fails the coverage check. Each case checks the typed result at the transport boundary, the adapter output, the action effect and one audit outcome.

For an exact-action challenge, assert zero handler effects before approval. Approve once and assert one effect. Retry the same request and assert the same receipt. Change the target or arguments, revoke the key, remove the grant, or let the request expire, and assert refusal without an effect. Exercise passkey and OIDC results through the same renderer contract. An adapter can claim conformance once its own entry point and rendering are exercised.

The Rust matrix checks every registered Release and Publish action through the local and browser sockets and the API route. It also sends the CLI and MCP labels through that API route. The CLI suite checks how each People command becomes the request for its registered action. The People server suite sends each action through the bearer route with all three surface labels, then approves it in the browser route and checks the effect and receipt. The MCP suite calls every registered tool through both JSON-RPC revisions with a test server.

The scoped root fixture checks API and CLI-labelled WebSocket requests, including the absence of runner work before approval. The managed host deletion fixture checks that the web route and each bearer adapter stop before the writer. The Mesh deletion fixture uses the web route. Current native apps do not expose these managed writes. Add a native bridge case when a native app exposes one. Add a wipe case when the first governed adapter exposes a distinct data wipe.

End-to-end cases exercise the command process and MCP stdio client against the real server. The OIDC event can travel through the same transport as a passkey challenge. Completing OIDC still needs the request-bound sign-in continuation.
