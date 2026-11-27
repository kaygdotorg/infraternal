# Multiple installations on one machine

Proposal for [#580](https://git.kayg.org/kayg/infraternal/issues/580), 2026-11-27.
The owner decides whether to amend D18. D395 still governs install paths.

| Combination | Proposed behavior |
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
installer receives it. The system installer checks its own destinations, the system
service and existing root infraternal agents. When checking a running
process, it uses the kernel's executable identity and effective UID. For the
server's data path, relative paths are interpreted against its working
directory and aliases are resolved before comparing them with the install's
paths. Unresolved service definitions that might claim the same resources
still need inspection before installation.

A protected Linux shared base can contain the standard `server/` child
(D395). A legacy server using the base itself needs its data moved before
the machine install can use that base. The installer leaves existing data
and permissions in place.

## Proposed decision for the owner

Amend D18 to scope the standalone infraternal agent to one system service
plus one service per Unix account. Keep one host-integrated mesh node per
machine. Keep Linux per-user installs on their existing transport for this
slice. Consider app-only user-mode mesh separately under D228 M5, with
private state and listeners and no changes to host routes or DNS.

macOS user mode currently uses a helper registered to one UID and installs
host routes and DNS. Keep the existing helper restriction while deciding
how macOS should support additional per-user services. Apply the same
one-owner rule to the host mesh regardless of which service requests it.
