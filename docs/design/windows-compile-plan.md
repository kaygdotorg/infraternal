# Windows compile plan

J1542, [#70](https://git.kayg.org/kayg/infraternal/issues/70).
Baseline `48e34c55665f1c286bb91e5cdc8e83120b2bc28c`.

D156 and #70 cover the Windows host role. D13 keeps terminal state in the
session shim. D163 and D169 call for a userspace mesh and a licence review of
the Windows tunnel driver. D200, D282 and D292 cover native capture and our RFB
client. D416 puts screen permissions in coordinator grants and keeps the
session on the node. J1540 proposes a standard RFB listener for approved mesh
viewers. Its head `afc80b0b9` adds the proposal. The J1542 base contains no VNC
crate.

## Workspace baseline

The table records source findings and the scope of each check. A source blocker
is visible at this commit. The compiler inventory and the compile row still
need a build slot with enough disk space. No crate in the table has a measured
Windows result from this job.

| Workspace crate | Windows source finding at baseline |
| --- | --- |
| `infraternal` | CLI imports Unix file and process APIs. Even the small CLI links the shim and status crate. The default set adds server and Unix host plugins. |
| `infraternal-agent` | The local daemon selects a portable control module on Windows. Shared login and access modules still use Unix account and filesystem APIs. The manifest enables the shim's Unix `async-fd` feature. Mesh dependencies are on Linux and macOS only. |
| `infraternal-canvas-model` | Portable model. Included in the proposed compile row. |
| `infraternal-client-ffi` | Depends on sign-in and mesh-node. It inherits the plugin API and ring prerequisites. |
| `infraternal-code-identity` | Empty on Windows. The library is gated to macOS. |
| `infraternal-db` | SQLite bundles C. The pool has a non-Unix open path. Windows file ownership and access still need review before deployment. |
| `infraternal-fuzz` | Pulls in server, infraternal agent, SSH, mesh and shim. Those blockers precede any target-specific libFuzzer toolchain check. |
| `infraternal-link` | Inherits plugin API blocker. QUIC and join also need ring's C and assembly build. |
| `infraternal-linux-tun` | Linux ioctl implementation is gated out on Windows. There is no Windows tunnel adapter here. |
| `infraternal-mesh` | Coordination and packet models inherit plugin API blocker. |
| `infraternal-mesh-node` | Inherits plugin API blocker and needs ring. Its GotaTun dependency, engine, relay path and socket modules use Unix target gates. |
| `infraternal-plugin-api` | `mesh_ssh_files` builds on all targets and uses Unix UID, mode, device and inode metadata. Public-root HTTPS also needs a Windows trust source. |
| `infraternal-plugin-backup` | Metadata inherits plugin API blocker. |
| `infraternal-plugin-canvas` | Inherits plugin API blocker and enables its bundled SQLite path. |
| `infraternal-plugin-desktop` | Default capture interface and wire types go in the compile row. The source feature adds Unix local sockets and helper lifecycle. The Swift companion is macOS only. |
| `infraternal-plugin-host-facts` | Default collector uses Unix `uname`, effective UID and `statvfs`. It inherits plugin API blocker. |
| `infraternal-plugin-mesh` | Inherits plugin API blocker. Relay state uses Unix owner and no-follow file checks. Default coordinator needs SQLite. The host role has Linux and macOS node bindings and a Unix GotaTun dependency. |
| `infraternal-plugin-proxy` | Supervisor uses `flock`, Unix file metadata, signals and local paths. It inherits plugin API and mesh blockers. |
| `infraternal-plugin-relay` | Default metadata inherits plugin API blocker. Client runtime adds ring. Service runtime adds vendored OpenSSL. |
| `infraternal-plugin-release` | Default server code uses Unix file modes, links, locks and sockets. The descriptor-only build inherits plugin API blocker. |
| `infraternal-plugin-remote` | Default metadata inherits plugin API blocker. Transport adds ring and vendored OpenSSL. Host code also needs a permission and local IPC review. |
| `infraternal-plugin-secrets` | Inherits plugin API blocker and needs ring. Its non-Unix storage path needs a Windows access-control review before storing user secrets. |
| `infraternal-plugin-ssh` | Local session bridge uses shim PTYs, Unix sockets, descriptors and account checks. The transport has native crypto dependencies. |
| `infraternal-protocol` | Portable wire types, including the desktop feature. Included in the compile row. |
| `infraternal-server` | Local account sockets and embedded infraternal agent wiring use Unix APIs. Also depends on shim, OpenSSL and bundled SQLite. The default server adds more Unix plugins. |
| `infraternal-session` | Private executable uses Unix process and file descriptors. It depends on the shim and SSH session bridge. |
| `infraternal-shim` | Ended-session records use Unix permissions and open flags. `async-fd` uses Unix readiness. The PTY, child handling and pinned native VT build support Linux and macOS today. |
| `infraternal-sign-in` | Portable approval messages and checks. Included in the compile row. |
| `infraternal-status` | Uses Unix account lookup, no-follow file opens and monotonic clock calls. |
| `infraternal-test-support` | Fixture helpers use Unix directory modes, metadata and sockets. Production library checks can avoid this dev dependency. |
| `infraternal-tunnel-ffi` | Inherits mesh-node and link prerequisites. Apple packet flow and the Unix mesh engine are already gated. A successful library check would not cover a Windows tunnel. |

## Check procedure

Use x86-64 MSVC. The Nix inputs for dev-02 resolve cargo-xwin 0.23.1 and Clang
21.1.8. Supply the pinned Rust MSVC standard library, `clang-cl`, `lld-link`
and LLVM tools on the build VM. Cache the x64 Microsoft SDK and CRT in
job-owned scratch for the audit. Follow the [cargo-xwin setup and SDK licence
instructions](https://github.com/rust-cross/cargo-xwin/blob/main/README.md).

```sh
XWIN_ARCH=x86_64 cargo xwin check --locked --target x86_64-pc-windows-msvc \
  --workspace --keep-going
```

Repeat with `--package <crate>` in place of `--workspace` for each member.
Workspace feature unification can hide a usable smaller feature set. Record
the first failing dependency separately from each crate's own compiler errors.
Check the infraternal agent with `remote,mesh`, the mesh plugin with
`agent,relay`, and the desktop plugin with `source` and `server` separately.
Record native build-script failures independently from Rust cfg errors. If the
MSVC SDK path is unavailable, try Nix MinGW with `x86_64-pc-windows-gnu` and
label the results with that triple. Keep a fresh target for each revision.

The fast gate checks four portable libraries with the MSVC Rust standard
library and the existing Cargo target cache. It covers Rust type checking.
It takes no Windows SDK and does not link a Windows executable. Record a cold
and warm run, then expand this row as each real feature set compiles.

## Smallest host port

Sizes are estimates of new and changed code lines. They exclude comments and
generated bindings. Start from a single foreground x64 infraternal agent with
the CLI, terminals and mesh. The server stays on its existing platform.

| Slice | Work | Estimated code lines |
| --- | --- | ---: |
| CLI and infraternal agent | Gate Unix-only commands and dependencies at the existing role boundaries. Gate the plugin API's Unix SSH file helpers with their callers. Keep the remote join and host action contracts. Add Windows state and executable paths, protected files, and the public TLS root adapter. Keep unavailable actions out of the command list. | 300–550 |
| Terminal shim | Add a ConPTY backend for the existing shim. Keep the ring, sequence numbers and attach protocol. Replace Unix descriptor readiness and child management with Windows handles. Use account-scoped named pipes with a DACL and verify peer identity. Prove that the pinned VT engine and snapshot bridge build for MSVC. | 500–950 |
| Mesh plugin | Keep coordination, DNS wire types and packet policy. Prove the pinned GotaTun device and UDP path first. Add a Windows node and a narrow Wintun adapter, then Windows address, route and DNS lifecycle with rollback. Test privilege admission and adapter cleanup before enabling the host role. | 650–1,200 |
| VNC plugin | Once the approved common RFB crate lands, check both wire roles on MSVC and add the Windows transport binding. Keep the coordinator grant and capture interface shared. The outbound client can use Tokio TCP. A Windows inbound source also needs an approved native capture and input backend. | 80–180 portable integration. 400–850 more for a first Windows source. |
| Windows service, later | Add Service Control Manager startup and shutdown, per-user startup, install and remove, and signed slot replacement under Windows executable locking. Keep D17 and D135 update and rollback guarantees. This work needs its own design and proof. | 350–750 |

The CLI, foreground infraternal agent, shim, mesh and portable VNC integration
total about 1,500–2,900 lines. This assumes the RFB crate already exists and the
pinned VT engine and GotaTun need only small target fixes. Measure those
dependencies first. A failing engine spike can change the estimate.

Use a real Windows test VM for an MSVC link and foreground run. Join it to the
test server. Open a terminal, resize it, disconnect, restart the infraternal
agent, then reconnect and check output and exit status. Bring up a mesh
interface, reconnect after an endpoint change, then remove the interface.
Check a VNC session through the approved path and test that a viewer without a
grant sees no screen content. Verify Windows state permissions using a second
local account. Measure idle RSS per session and input latency before adding
release support.

## Owner decisions

1. Approve the first Windows slice as an x64 CLI and foreground infraternal
   agent against the existing server, with a Windows VM for testing. This fits
   D156 and #70. Run Windows coordinator, service and installer work as later
   slices.
2. Approve a Wintun and GotaTun measurement spike under D169. Recommend
   measuring the current engine with the [signed Wintun
   package](https://www.wintun.net/) first. Check redistribution terms, idle
   memory at the expected peer count, packet latency, throughput and teardown.
3. Keep the VNC portability gate on the shared RFB crate from its first merge.
   Before a Windows inbound release, approve the Windows capture and input
   scope and resolve J1540's viewer-binding question under D416.

The shim plan follows Microsoft's [ConPTY session
contract](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session).
