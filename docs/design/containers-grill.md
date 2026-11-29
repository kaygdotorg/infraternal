# Docker and Podman grill

Open for owner answers on [#674](https://git.kayg.org/kayg/infraternal/issues/674).

## Decisions already on record

- D1 and D3 make containers part of infraternal as a plugin. D15 and D16
  set the plugin split and the shared action definition.
- D18 sets socket discovery during SSH setup and describes the system
  infraternal agent taking over engine contexts. The 2026-11-28 amendment
  allows system and per-user installations to coexist on Linux with
  separate identities and state. Only one node owns host Mesh resources.
- D34 names Docker and Podman as S3, then Proxmox LXC as S5, VMs as S6 and
  Kubernetes as S7. The owner amended D261 on 2026-11-29. Docker and
  Podman work runs in parallel with observability. Containers join the
  shared logs, metrics and alerts later.
- D156 puts Docker and Kubernetes context discovery behind **Gather
  extended information**. D178 puts **Containers** after **Console** in
  the sidebar for people with access. The Tracer canvas already has the
  Containers name and icon. D324 defers the machine card grid until
  containers are available.
- D282 sets zero-config discovery of VMs and LXC on Proxmox nodes.
  LXC opens as a terminal window. This grill covers Docker and Podman.
- D406 on the Publish branch gives Publish its own canvas section and
  lists listening TCP ports in the service picker. The owner asked
  for container names and published ports in that picker. Existing
  Publish decisions are recorded in #640.

[Decisions](../../DECISIONS.md) · [Architecture](../ARCHITECTURE.md) ·
[D406 and the Publish picker](https://git.kayg.org/kayg/infraternal/commit/a0adc056ce4dd2bae8c0746333c3c521d07bf6d5) ·
[Tracer canvas](../../apps/tracer/src/canvas/README.md)

## 1. Build containers in parallel with observability

The owner settled the order on 2026-11-29. The container slice provides
a stable identity for each container, a versioned event stream and a
per-container vitals hook. Give logs, metrics and alerts the same source
identity when they connect later. Keep the event stream and vitals hook
in the container plugin so the shared observability system can consume
them without replacing inventory or controls.

## 2. Which actions belong in the first slice?

Should the first slice show inventory only, manage existing containers,
or also create containers and manage images?

**Recommendation.** Manage existing Linux containers. List running and
stopped containers by machine and engine context. Show name, status,
health when known, image name and mapped ports. Offer start, stop,
restart, a bounded log tail and **Open shell** for a running container.
Open the shell as a Console window. Confirm stop and restart and show the
result from the engine. If there is no shell, say so and keep the detail
open. Keep image pulls, builds, removal, pruning and container creation
for a later decision.

## 3. Who owns the engine context when installs coexist?

A system installation can serve rootful Docker. Each rootless Podman
account has its own socket and can have its own infraternal agent under
the amended D18. Which installation should serve a user context when both
can reach it?

**Recommendation.** Give each context one owner. The system installation
serves the approved rootful contexts. Prefer the matching per-user
installation for rootless Podman when it is enrolled. Otherwise let the
system installation serve an explicitly approved user context through
a local worker that connects as that Unix user. Show a context as
unavailable when its socket goes away. Transfer ownership explicitly and
check it again before any write. Keep one control path even during swaps.
Discovery can propose a local socket under D156. Enabling access stays
an explicit choice. Leave socket permissions, user-service activation and
linger under the Unix operator's control.

[Podman service and socket paths](https://docs.podman.io/en/stable/markdown/podman-system-service.1.html) ·
[Multiple installations](multiple-installs.md)

## 4. Who can see and control containers?

#643 introduces Owner, Admin and Member roles. Containers need their own
checks because a shell may reach credentials and host mounts. Should
controls follow the role alone or also require access to the machine
and engine context?

**Recommendation.** Require both. Permit the Owner and scoped Admins to
read inventory and run lifecycle actions on approved contexts. Let
Members see inventory only where they have container read access on
that machine and context. Give logs and shell separate permissions.
Start rootful shell access with the Owner. Keep Member writes and
shell access for a follow-up decision. A Unix account owns a context.
A product account gains access through its own rules. Check the same
rules for UI, CLI and any later MCP use. On revocation, clear the open
view and end its log or shell stream.

[People and Community roles #643](https://git.kayg.org/kayg/infraternal/issues/643)

## 5. How should Compose, pods and Quadlet appear?

Should the first slice manage each container, run group actions, or
hand lifecycle actions to the manager that owns the group?

**Recommendation.** Show Compose project and service labels and Podman
pod membership as read-only groups with container rows. Show Quadlet
ownership when the engine or service manager can prove it. For a row
managed by a pod or a service unit, show the manager and disable actions
whose effect we cannot predict. Keep project up/down, pod actions and
Quadlet edits for a later manager-aware slice. This avoids fighting a
service that restarts a container after a manual stop.

[Compose labels](https://docs.docker.com/reference/compose-file/services/#labels) ·
[Quadlet units](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)

## 6. What live resource data should people see?

Should the list show live usage for every container, should a detail
view fetch it on demand, or should all usage wait for shared vitals?

**Recommendation.** Keep status and health in the list. Show CPU,
memory used and limit, and network and disk I/O when supported in the
open detail. Fetch samples through a per-container vitals hook keyed by
the same identity as inventory and events. Share one sample across
viewers. Stop sampling after the last viewer leaves. Start at one sample a second and verify that cost
under Q9. Show missing or stale values honestly. Add history and alerts
through D260 and D261. If Q9 shows the budget is too high, ship detail
without live usage until shared vitals is ready.

## 7. How should containers appear in Publish and Mesh?

Should the picker list mapped host ports only, or also reach into each
container network? Should Mesh show each container as a node or show
published services under the host?

**Recommendation.** Add a named candidate for each eligible mapped
TCP host port. Show the container name, host, address scope, protocol and
both ports. Join the candidate with the existing host listener entry
when both describe the same endpoint. A container port declared in
an image is not a host port mapping. Confirm that the Publish backend
can reach the exact approved host binding. Keep existing Publish
audiences, access checks and confirmation. In Mesh, show only services
published to that audience, under their host. A mapping alone changes
neither access nor routing. Keep a publication tied to its approved
backend. If a replacement takes the port, pause the route and ask the
publisher to confirm the replacement.

[Docker port mappings](https://docs.docker.com/get-started/docker-concepts/running-containers/publishing-ports/) ·
[Publish design #640](https://git.kayg.org/kayg/infraternal/issues/640)

## 8. What crosses the wire?

Should the server send typed container actions or forward engine requests
over the existing authenticated connection?

**Recommendation.** Use typed actions on the existing route from client
to server to infraternal agent. The infraternal agent uses only the local
approved Unix socket. The server checks access, routes each action and
writes its audit record. The infraternal agent checks the operation,
context and exact container ID. Use host ID, context ID and full engine
ID to identify a container. Keep names for display and use them only to
resolve an unambiguous selection. Send a bounded inventory snapshot and
then a versioned stream of changes keyed by the same identity. Resync
on an event gap or reconnect. Show
unsupported operations from engine capabilities. Stream bounded log and
terminal data on separate lanes with backpressure. Reuse Console terminal
sessions for the shell and show when the container has exited. Keep a
request ID and outcome for each write so a reconnect cannot run a restart
twice. If an outcome is unknown after the infraternal agent restarts,
refresh state and ask the person before trying again.

[Architecture](../ARCHITECTURE.md) ·
[Docker Engine API](https://docs.docker.com/reference/api/engine/) ·
[Podman service APIs](https://docs.podman.io/en/stable/markdown/podman-system-service.1.html)

## 9. What cost should block the slice?

Should inventory poll on a timer, or follow events and reconcile with
a fresh list when needed? A periodic inventory fetch reads all rows
even when nothing changes. An event stream can miss changes during
a disconnect and can keep a socket-activated service awake.

**Recommendation.** Measure both on Docker and rootless Podman.
Compare a five-second list poll with one event stream per active context.
Use a snapshot at start and after any gap. Check the startup race
between list and subscribe. Choose a slower repair list only if the
engine needs one. Include a no-view case and record whether the Podman
service can sleep. Keep the feature-off cost at zero engine calls and
keep the D375 idle infraternal agent budget. Bring a limit for added
memory and CPU at 100 and 1,000 rows to the owner with the results.

| Run | 100 containers | 1,000 containers | Measure |
| --- | --- | --- | --- |
| Feature off and enabled with no viewer | Pending | Pending | Added infraternal agent and engine RSS, CPU time and wakeups |
| Initial list and reconnect | Pending | Pending | p50 and p95 to show current state, peak RSS and bytes per snapshot |
| Quiet view, then a fixed burst of state changes | Pending | Pending | CPU time, RSS, bytes per minute, p95 to show a change and time to recover after a gap |
| One detail view with live stats | Pending | Pending | Added CPU, RSS, engine calls and terminal echo p99 during log and event load |

Use a zero-container baseline, the same engine versions and workload
mix, and five repeated 60-second samples on the pinned perf VM.
Record the context count, engine process cost and per-row memory slope.
A five-second full poll reads 1,200 rows per minute at 100 containers
and 12,000 at 1,000, per context. Those are calculated row counts.
CPU and RSS still need a real engine probe.

## 10. What must the security review prove?

Engine sockets carry the authority of the account that owns the engine.
Should lifecycle controls, logs and shells go through one review or
should the shell have its own ship decision?

**Recommendation.** Make shell access a separate ship decision. Require
review of socket ownership and replacement, correct Unix identity,
typed operation limits, access revocation and context transfer. Keep
remote socket URLs, raw API passthrough, privileged exec overrides,
host mounts and arbitrary engine arguments out of the action schema.
Default shell exec to the workload's configured user. Review rootful
containers with host mounts or broad privileges before they can offer
a shell. Treat logs, labels and terminal bytes as untrusted inputs.
Redact logs before transfer under D260. Audit who acted, target, time
and outcome. Keep log contents, shell input and credentials out of action
audit records. Test cross-host and cross-user ID collisions, stale targets,
failed revocation, cancellation, duplicate requests and stream limits.
Review Publish target substitution and access on their own.

[Docker daemon access](https://docs.docker.com/engine/security/) ·
[Podman service security](https://docs.podman.io/en/stable/markdown/podman-system-service.1.html#security)

## 11. What should the CLI cover?

Should the CLI mirror the container controls or start with read-only
commands? The interactive shell already belongs in Console under D311.

**Recommendation.** Mirror the approved lifecycle actions. Follow the
J1436 style in #672. Use aligned rows, a small shared set of icons,
and arrows for next steps in terminals that support them. Use plain
ASCII in pipes and keep the D299 JSON envelope for every command.
Give each error a specific next step. Use the same action definition and access checks as the UI.
Use explicit `--host` and `--context` when a name would be ambiguous.
Use a stable ID in scripts. Avoid an implicit bulk operation.

- `infraternal containers ls [--host HOST] [--context CONTEXT]`
- `infraternal containers show CONTAINER --host HOST --context CONTEXT`
- `infraternal containers logs CONTAINER --host HOST --context CONTEXT --tail 100`
- `infraternal containers start|stop|restart CONTAINER --host HOST --context CONTEXT`

Return the exact target and the outcome for a write. For a shell, use
the app's **Open shell** action. Any CLI handoff that opens Console
can be reviewed as a separate action.

[J1436 CLI style #672](https://git.kayg.org/kayg/infraternal/issues/672)

## After the owner answers

Mock up the approved flow inside Tracer on the real canvas with the test
double. Include the sidebar, palette and phone dock. Publish one clickable
link per state for desktop and phone in Ink and Paper. Cover inventory,
mixed contexts, restricted access, a shell in Console, action
confirmation and failure, and the named Publish candidate where approved.
Check [TASTE.md](TASTE.md) before review. Run the engine probe and settle
the budget before wiring the product. After approval, test install,
inventory, controls, logs, Console and Publish on the test server with
real Docker and Podman on Linux. Include a lost connection, a wrong target,
cancel and retry, and access removal.
