# Windows compile plan

J1542, [#70](https://git.kayg.org/kayg/infraternal/issues/70).
Base `48e34c55665f1c286bb91e5cdc8e83120b2bc28c`.
Measured head `c91dbd94df1046a683bcdd475fdb10512826acf8`.

D156 and #70 cover the Windows host role. D13 keeps terminal state in the
session shim. D163 and D169 call for a userspace mesh and a licence review of
the Windows tunnel driver. D200, D282 and D292 cover native capture and our RFB
client. D416 puts screen permissions in coordinator grants and keeps the
session on the node. J1540 proposes a standard RFB listener for approved mesh
viewers. Its head `afc80b0b9` adds the proposal. The J1542 base contains no VNC
crate.

## Workspace baseline

On dev-02, cargo-xwin 0.23.1 and Clang 21.1.8 targeted
`x86_64-pc-windows-msvc` with the pinned Rust 1.99.1 standard library.
The workspace check exited 101. Individual default-feature checks gave
6 passes and 25 failures. The table gives the first measured blocker and
other platform work found in source. Cargo may stop at a dependency before
it reaches the crate's own code.
[Audit logs](https://git.kayg.org/kayg/infraternal/issues/70#issuecomment-113467).

`OpenSSL` below means the vendored build's `VC-WIN64A` Configure step
rejected the path format of Linux Perl. `Plugin API` means the Unix file
metadata errors in `mesh_ssh_files.rs`. The MSVC audit built ring and bundled
SQLite. The workspace check also reached Unix imports in `xattr`.

| Workspace crate | Default MSVC check | Windows source finding |
| --- | --- | --- |
| `infraternal` | Fail, OpenSSL | CLI imports Unix file and process APIs. Even the small CLI links the shim and status crate. The default set adds server and Unix host plugins. |
| `infraternal-agent` | Fail, Plugin API | The local daemon selects a portable control module on Windows. Shared login and access modules still use Unix account and filesystem APIs. The manifest enables the shim's Unix `async-fd` feature. Mesh dependencies are on Linux and macOS only. |
| `infraternal-canvas-model` | Pass | Portable model. Included in the compile row. |
| `infraternal-client-ffi` | Fail, Plugin API | Depends on sign-in and mesh-node. It inherits the plugin API and ring prerequisites. |
| `infraternal-code-identity` | Pass | Empty on Windows. The library is gated to macOS. |
| `infraternal-db` | Pass | SQLite bundles C and passed under the MSVC SDK. The pool has a non-Unix open path. Windows file ownership and access still need review before deployment. |
| `infraternal-fuzz` | Fail, OpenSSL | Pulls in server, infraternal agent, SSH, mesh and shim. Those blockers precede any target-specific libFuzzer toolchain check. |
| `infraternal-link` | Fail, Plugin API | Inherits plugin API blocker. QUIC and join also need ring's C and assembly build. |
| `infraternal-linux-tun` | Fail, Unix fd, Linux libc | Unix file descriptors and Linux ioctl calls still compile into the library. There is no Windows tunnel adapter here. |
| `infraternal-mesh` | Fail, Plugin API | Coordination and packet models inherit plugin API blocker. |
| `infraternal-mesh-node` | Fail, Plugin API | Inherits plugin API blocker and needs ring. Its GotaTun dependency, engine, relay path and socket modules use Unix target gates. |
| `infraternal-plugin-api` | Fail, Plugin API | `mesh_ssh_files` builds on all targets and uses Unix UID, mode, device and inode metadata. Public-root HTTPS also needs a Windows trust source. |
| `infraternal-plugin-backup` | Fail, Plugin API | Metadata inherits plugin API blocker. |
| `infraternal-plugin-canvas` | Fail, Plugin API | Inherits plugin API blocker and enables its bundled SQLite path. |
| `infraternal-plugin-desktop` | Pass | Default capture interface and wire types go in the compile row. The source feature adds Unix local sockets and helper lifecycle. The Swift companion is macOS only. |
| `infraternal-plugin-host-facts` | Fail, Plugin API | Default collector uses Unix `uname`, effective UID and `statvfs`. It inherits plugin API blocker. |
| `infraternal-plugin-mesh` | Fail, Plugin API | Inherits plugin API blocker. Relay state uses Unix owner and no-follow file checks. Default coordinator needs SQLite. The host role has Linux and macOS node bindings and a Unix GotaTun dependency. |
| `infraternal-plugin-proxy` | Fail, Plugin API | Supervisor uses `flock`, Unix file metadata, signals and local paths. It inherits plugin API and mesh blockers. |
| `infraternal-plugin-relay` | Fail, Plugin API | Default metadata inherits plugin API blocker. Client runtime adds ring. Service runtime adds vendored OpenSSL. |
| `infraternal-plugin-release` | Fail, Plugin API | Default server code uses Unix file modes, links, locks and sockets. The descriptor-only build inherits plugin API blocker. |
| `infraternal-plugin-remote` | Fail, Plugin API | Default metadata inherits plugin API blocker. Transport adds ring and vendored OpenSSL. Host code also needs a permission and local IPC review. |
| `infraternal-plugin-secrets` | Fail, Plugin API | Inherits plugin API blocker and needs ring. Its non-Unix storage path needs a Windows access-control review before storing user secrets. |
| `infraternal-plugin-ssh` | Fail, Plugin API | Local session bridge uses shim PTYs, Unix sockets, descriptors and account checks. The transport has native crypto dependencies. |
| `infraternal-protocol` | Pass | Portable wire types, including the desktop feature. Included in the compile row. |
| `infraternal-server` | Fail, OpenSSL | Local account sockets and embedded infraternal agent wiring use Unix APIs. Also depends on shim, OpenSSL and bundled SQLite. The default server adds more Unix plugins. |
| `infraternal-session` | Fail, Plugin API | Private executable uses Unix process and file descriptors. It depends on the shim and SSH session bridge. |
| `infraternal-shim` | Fail, Unix file APIs and nix | Ended-session records use Unix permissions and open flags. `async-fd` uses Unix readiness. The PTY, child handling and pinned native VT build support Linux and macOS today. |
| `infraternal-sign-in` | Pass | Portable approval messages and checks. Included in the compile row. |
| `infraternal-status` | Fail, Plugin API | Uses Unix account lookup, no-follow file opens and monotonic clock calls. |
| `infraternal-test-support` | Fail, Unix file APIs | Fixture helpers use Unix directory modes, metadata and sockets. Production library checks can avoid this dev dependency. |
| `infraternal-tunnel-ffi` | Fail, Plugin API | Inherits mesh-node and link prerequisites. Apple packet flow and the Unix mesh engine are already gated. A successful library check would not cover a Windows tunnel. |

The infraternal agent with `remote,mesh` and the mesh plugin with
`agent,relay` both stopped in vendored OpenSSL. The desktop plugin with
either `source` or `server` stopped at the Plugin API.

## Check procedure

Use x86-64 MSVC. Supply the pinned Rust MSVC standard library, `clang-cl`,
`lld-link` and LLVM tools on the build VM. Cache the x64 Microsoft SDK and CRT in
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

The Windows compile row passed for the protocol with `desktop` enabled,
canvas model, sign-in and the default desktop library. Cargo took 4.15 s on a
fresh target and 0.04 s on the immediate repeat. The row uses the standard
library and the existing Cargo target cache. It needs no Windows SDK and
does not link an executable. Keep the database in the SDK-backed audit and
the macOS-only code identity crate in the macOS gate.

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

Build the existing vendored OpenSSL first on the Windows VM with native MSVC
and Perl. That will show whether the observed error is specific to Linux
cross-compilation. Ring and SQLite can use their existing dependencies.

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

## Port timing

On 2026-12-01 the owner deferred port implementation and Wintun measurements
to a separate job. A Windows VM is due on 2026-12-02. Start the port with an
x64 CLI and foreground infraternal agent against the existing server. Measure
the pinned GotaTun engine with the [signed Wintun package](https://www.wintun.net/)
and review the distribution terms under D169. Resolve J1540's viewer-binding
question and approve Windows capture and input scope before an inbound release.

The shim plan follows Microsoft's [ConPTY session
contract](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session).
