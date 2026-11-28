# Multiple installations on one machine

The owner approved this model on 2026-11-28 for
[#580](https://git.kayg.org/kayg/infraternal/issues/580). D18 defines install
scope and D395 governs install paths.

| Combination | Behavior |
| --- | --- |
| Two machine-wide infraternal agents | Refuse. They share the system service, enrollment and runtime paths. A root mesh node also owns the host interface, routes, DNS and firewall policy. |
| A machine-wide infraternal agent and per-user infraternal agents | Allow one per account, with separate service names scoped by the service manager, enrollment, runtime state and listeners. A Linux per-user install gets no host mesh interface. |
| Two managed per-user infraternal agents under the same account | Refuse a second install into the same account's service and state. |
| Servers with distinct state and available listeners | Allow. Each server needs private data and any runtime state and listener addresses it uses. A root server's embedded infraternal agent counts as a root mesh node when it owns the host mesh. An embedded infraternal agent using the same system runtime directory is itself a conflict. |
| Two processes claiming the same data or listener | Refuse the conflicting startup. Reusing a data directory can mix identities and database state. The OS arbitrates overlapping address, port and transport binds. For a new mesh node the default UDP port can fall back, per D391. An explicitly configured port must bind exactly. |

On Linux, `infraternal up` installs the machine service. Per-user installs
use their existing enrollment paths. A test server running under a regular
account with private data, such as those on compute01, can run beside the
machine service. A user with their own enrollment can also run the system
installer. The system enrollment key stays in memory until the privileged
installer receives it. If an interactive join offers to retire an existing
per-user installation, keeping it is the default. The system installer
checks its own destinations, the system service and existing root
infraternal agents. When checking a running
process, it uses the kernel's executable identity and effective UID. For the
server's data path, relative paths are interpreted against its working
directory and aliases are resolved before comparing them with the install's
paths. For a stopped systemd server with separate data, the manager must
show that it runs unprivileged or that it has both a private runtime and
its own network namespace. Accepted servers have no ambient capabilities
or systemd-managed directories named `infraternal` or below it. The
installer inspects a synthetic instance of each service template without
starting it. Instance-dependent server data or scope still needs
inspection, as does multiline manager output whose command boundaries
cannot be verified.

`up` checks the loaded unit configuration again after reloading systemd.
It checks running processes and the mesh interface before service
activation, while it still holds its install journal lock. The lock
serializes `up` transactions. A server or SSH-installed infraternal agent
started independently can still race the final check. Common ownership
across startup paths is tracked in
[#637](https://git.kayg.org/kayg/infraternal/issues/637).

A protected Linux shared base can contain the standard `server/` child
(D395). A legacy server using the base itself needs its data moved before
the machine install can use that base. The installer leaves existing data
and permissions in place.

## Host mesh ownership

On Linux, D18 scopes the standalone infraternal agent to one system service
plus one service per Unix account. One node per machine can own the host
mesh. Linux per-user installs use their existing transport. D228 M5 covers
app-only user-mode mesh separately, with private state and listeners and
no changes to host routes or DNS.

macOS user mode uses a helper registered to one UID that installs host
routes and DNS. The host mesh has one owner regardless of which service
requests it.
