# MicroVM grill (round 2)

[J1439 (round 1) and J1465 (round 2) on #673](https://git.kayg.org/kayg/infraternal/issues/673) · 2026-11-30

## Owner decisions (2026-11-30)

These items are decided and no longer open:

1. **Purpose A leads.** MicroVMs are the user's own sandboxes for running
   services or AI agents on self-hosted machines (keeps [D2](../../DECISIONS.md)).
2. **Simple UI for the full lifecycle.** The UI makes it simple to create a
   machine, start it, open its console, move it to another host, stop it, and
   remove it. The sidebar section is **VMs**, beside Console, Mesh, Publish and
   Settings ([D178](../../DECISIONS.md)).
3. **No fixed count limit.** Replace the round-1 "10 running, 2 booting" cap
   with **resource-based admission**. A host refuses a new start only when it
   lacks the free memory or disk space the VM asks for (above a host safety
   reserve), and shows a plain message stating what is short. Owners may also
   set an optional per-host quota.

Related prior decisions: [D2, D34, D178, D261, D277 and D282](../../DECISIONS.md).
D2 keeps infraternal self-hosted. D34 places Proxmox LXC in S5 and VMs in S6.
D178 puts VMs in the sidebar as the view arrives. D261 connects future engines
into shared logs, metrics and alerts. D282 gives the infraternal agent
zero-setup discovery on Proxmox nodes with VNC consoles.

---

## 1. Are there modern alternatives with better security?

Round 1 measured four engines: **Firecracker**, **Cloud Hypervisor**, **QEMU
`microvm`** and **Apple Virtualization.framework**. Below is a survey of newer
and alternative isolation stacks, followed by measurements of the two most
promising additions on the same performance host.

### Survey of alternatives

| Project | Layer & isolation model | Language & attack surface | Audits & CVE record | Licence vs AGPL-3.0-only | Maturity | Live migration | Snapshot / restore | arm64 / macOS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **crosvm** (Google) | Hardware VM (KVM). Uniquely runs each virtio device in its own Minijail + seccomp process. | Rust. Larger device model than Firecracker (desktop/GPU/USB/audio for ChromeOS/Android), but devices can be disabled (`--no-usb --no-balloon --no-rng`) and each is jailed separately. | Continuous OSS-Fuzz and Google ChromeOS/Android security reviews; CVE fixes track device bounds and snapshot deserialization. [Repo](https://github.com/google/crosvm) | BSD-3-Clause (compatible). | Production (ChromeOS, Android AVF/Cuttlefish). | No built-in cross-host live migration. | Yes (`snapshot take` / `--restore`), requires disabling non-suspendable devices like USB. | Linux arm64: yes. macOS: no. |
| **StratoVirt** (openEuler) | Hardware VM (KVM). Supports both microVM and standard VM modes. | Rust. Small microVM device set; QMP control plane. | openEuler security advisories; smaller Western audit footprint than Firecracker or crosvm. [Repo](https://gitee.com/openeuler/stratovirt) | MulanPSL-2.0 (OSI-approved permissive with patent grant; compatible with AGPLv3 as external process or library, though less standard than Apache-2.0/BSD-3-Clause). | Production in Huawei/openEuler clouds. | Yes (iterative memory copy). | Yes (QMP template snapshot; some arm64 features excluded). | Linux arm64: yes. macOS: no. |
| **Dragonball** (Kata) | Hardware VM (KVM) embedded inside Kata's Rust runtime shim. | Rust (`rust-vmm` crates). Minimal virtio set; runs in the shim process. | Kata security audits flagged virtio-blk length validation bugs in embedded device paths. [Kata](https://github.com/kata-containers/kata-containers) | Apache-2.0 (compatible). | Production inside Kata Containers; not a standalone general VMM. | No standalone live migration. | Limited (container-focused). | Linux arm64: yes. macOS: no. |
| **libkrun** (Containers) | Library VMM (`libkrun.so` / `.dylib`) on Linux KVM and macOS Hypervisor.framework (HVF). | Rust core with C ABI. Minimal devices, heavy use of `virtio-fs` to expose host folders. | Smaller audit history; 2026 advisories hit `virtio-fs` path and symlink handling (CVE-2026-137974, CVE-2026-135102). [Repo](https://github.com/containers/libkrun) | Apache-2.0 (compatible). | Growing (Podman machine, `krunkit` GPU containers). | No. | No full VM snapshot/restore. | Linux arm64: yes. macOS arm64 (HVF): yes. |
| **Kata Containers** | **Micro-VM container runtime** (OCI wrapper over QEMU, Cloud Hypervisor, Firecracker or Dragonball). | Rust (`runtime-rs`) + Go + guest agent + `virtiofsd`. Adds a full OCI control plane and host-guest RPC on top of the VMM. | Multiple 2026 critical CVEs in the control plane and `virtio-fs` layer: CVE-2026-50540 (host config path injection), CVE-2026-47243 (`virtiofs` escape), CVE-2026-24834. [Advisories](https://github.com/kata-containers/kata-containers/security/advisories) | Apache-2.0 (compatible). | Mature for Kubernetes pods; adds unneeded OCI layers for standalone VMs. | Depends on underlying VMM. | Depends on underlying VMM. | Linux arm64: yes. macOS: no. |
| **gVisor (`runsc`)** | **User-space kernel (different isolation model — NOT a hardware VM).** Intercepts Linux syscalls in a Go kernel ("Sentry") plus file helper ("Gofer"). | Go. No guest Linux kernel; exposes a much smaller host syscall set (~60–70 syscalls), but shares the host kernel underneath and lacks hardware VM page isolation unless paired with KVM mode. | Google-maintained with bug bounty; 2025–2026 CVEs include CVE-2026-96812 (`/dev/cuse` escape via Gofer), CVE-2026-95702 (VFS UAF), CVE-2025-2713. [Docs](https://gvisor.dev/docs/) | Apache-2.0 (compatible). | Production (GKE Sandbox, Cloud Run). | No cross-host live migration. | Yes (`runsc checkpoint` / `restore`). | Linux arm64: yes. macOS: no. |

**Key security takeaway.** Rust VMMs (Firecracker, Cloud Hypervisor, crosvm)
eliminate most C memory-corruption bugs in the VMM itself. Recent 2025–2026
escapes mostly hit **control-plane parsing**, **shared-filesystem (`virtio-fs`)
daemons**, and **optional PCI/device registers** (including Firecracker's April
2026 `virtio-pci` out-of-bounds write advisory when non-default PCI transport is
enabled). Keeping the device list minimal, avoiding `virtio-fs` by default, and
running each VMM with its own seccomp filter and unprivileged user matters more
than picking a newer niche project.

### Hardware-isolated confidential VMs (SEV-SNP, TDX, Arm CCA)

Confidential VMs add hardware memory encryption, integrity checks and remote
attestation so the **host OS and hypervisor cannot read or tamper with guest
RAM**.

- **What they add for purpose A:** Almost nothing on your own machine. In
  purpose A, you trust your host and want to stop an untrusted guest (or AI
  agent) from escaping to the host. Standard KVM + a minimal Rust VMM + seccomp
  provides that guest-to-host boundary. Confidential VMs protect the opposite
  direction (guest from a compromised host or cloud provider). They matter later
  if a user runs secrets on a rented host or if a hosted offer is ever approved.
- **Hardware required:**
  - **AMD SEV-SNP:** AMD EPYC 3rd Gen (Milan) or newer + Linux 6.x KVM + guest
    SNP kernel.
  - **Intel TDX:** Intel Xeon 4th Gen (Sapphire Rapids) or newer + TDX module +
    Linux 6.x KVM + guest TDX kernel.
  - **Arm CCA:** Armv9-A CPU with Realm Management Extension (RME) + RMM
    firmware.
- **Do our hosts have it? Checked 2026-11-30: No.**
  - `infraternal-perf-01-backup01`: AMD Ryzen 7 3700X (nested KVM, `svm` and
    `sme` only; no `sev_snp`, no `/dev/sev*`).
  - `infraternal-dev-01-compute01`: Intel Core i9-9900K (nested KVM, `vmx`; no
    `tdx`, no `/dev/tdx*`).
  - `infraternal-dev-02-std`: aarch64 VM with no `/dev/kvm` and no Arm CCA.
- **Engine readiness:** Cloud Hypervisor already supports Intel TDX and AMD
  SEV-SNP upstream. Firecracker does not ship standard upstream SEV-SNP/TDX
  support.

### Round-2 measurements (same host and harness)

We measured the two strongest distinct additions on `infraternal-perf-01-backup01`
using the round-1 fixture (`perf-run --root`, cpus 1–3, 6 GiB cgroup limit, 96
MiB guest memory, 1 vCPU, BusyBox shell marker `J1439_SHELL_READY`, isolated
network namespace with no uplink, zero stolen jiffies):

1. **crosvm (`0-unstable-2026-08-03`)** — strongest alternative Rust VMM
   (per-device sandboxing architecture). Measured with `--disable-sandbox
   --no-usb --no-balloon --no-rng` because the Nix package omits host seccomp
   policy files and crosvm's default `xhci` USB controller panics on suspend.
2. **gVisor (`runsc`, `20260406.0`, `--platform=systrap --network=none`)** —
   user-space kernel comparison (different isolation model; runs the same
   BusyBox rootfs and init script without a guest Linux kernel).

| Engine | Isolation model | First 10 boots, p50 | Full ramp (50), p50 / p95 | 1 idle, host MiB | 10 idle, total MiB | 50 idle, total MiB | Capture / restore, p50 | State size |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Firecracker 1.18.0 *(R1)* | Hardware VM (KVM) | 347.5 ms | 1,250 / 1,280 ms | 96.7 | 944.7 | 4,429.4 | 251 / 113 ms | 96 MiB |
| Cloud Hypervisor 55.0 *(R1)* | Hardware VM (KVM) | 369.0 ms | 372 / 1,130 ms | 99.7 | 952.0 | 4,684.3 | 44 / 32 ms | 96 MiB |
| QEMU 11.1.2 `microvm` *(R1)* | Hardware VM (KVM) | 1,907.0 ms | 1,912 / 2,554 ms (44) | 164.5 | 1,243.5 | Stopped at 44 | 569 / 81 ms | 71 MiB |
| Apple Virtualization.framework *(R1, M1)* | Hardware VM (macOS) | 217.0 ms | 235 / 269 ms | 99.3 | 993.4 | 4,958.7 | 85 / 272 ms | 12 MiB |
| **crosvm 2026-08-03** *(R2)* | Hardware VM (KVM) | **1,381.2 ms** | **1,384.1 / 1,398.6 ms** | **99.2** | **886.5** | **4,382.0** | **35.1 / 1,610.0 ms** | **86.3 MiB** |
| **gVisor `runsc` 20260406.0** *(R2)* | User-space kernel (`systrap`) | **173.6 ms** | **171.2 / 192.2 ms** | **13.4** | **75.2** | **344.6** | **77.6 / 344.2 ms** | **0.11 MiB** |

Notes on round-2 numbers:
- **crosvm** held a flat 1.38 s boot across all 50 guests and matched
  Firecracker's memory footprint (4,382 MiB PSS, 4,439 MiB cgroup delta at 50
  VMs). Snapshot capture was fast (35.1 ms), but restore took 1,610 ms (slower
  than cold boot) and required disabling default USB devices.
- **gVisor** booted in 171 ms and used 6.8 MiB median PSS per idle sandbox at
  50 (345 MiB total, 442 MiB cgroup delta), because it does not run a guest
  Linux kernel. However, it is a container/syscall sandbox, not a full VM: it
  cannot run arbitrary guest kernels, Docker-in-VM, or full systemd Linux
  environments cleanly, and it does not isolate via KVM hardware virtualization
  by default.

Raw log: `~/.cache/codex-scratch/j1465/evidence/full.log` (attached on #673).

---

## 2. Cloud Hypervisor vs Proxmox

They sit at **two different layers**:

- **Virtual machine monitor (VMM)** — runs **one** VM as a single host process.
  It creates vCPUs and RAM via `/dev/kvm` and emulates a small set of virtual
  disks, network cards and a serial port. Examples: **Firecracker**, **Cloud
  Hypervisor**, **crosvm**, **QEMU**.
- **Management platform** — runs **many** VMs and containers across one or more
  hosts, and adds storage pools, cluster quorum, backups, templates, networking
  and a web UI. Examples: **Proxmox VE** (which uses QEMU under the hood for
  VMs and LXC for containers), **Incus**, **Harvester**.

| Capability | Cloud Hypervisor (VMM) | Proxmox VE (management platform) |
| --- | --- | --- |
| Runs one VM on KVM | Yes (small Rust binary) | Uses QEMU underneath |
| General Linux & Windows guests | Yes (UEFI/OVMF, virtio-pci, hotplug) | Yes |
| MicroVM fast boot (~370 ms) | Yes | No (standard QEMU + firmware) |
| Storage pools, ZFS/Ceph, cluster HA | No | Yes |
| Built-in web UI & user management | No | Yes |
| Runs on macOS | No | No |

**How this fits D34 and D282:**
- **D282 (already decided):** When the infraternal agent runs on an existing
  Proxmox node, it discovers Proxmox's VMs and containers automatically and
  opens VM consoles over VNC. We do not replace Proxmox for people who already
  run it.
- **Managed VMs in infraternal (this grill):** For ordinary Linux hosts that do
  not run Proxmox, infraternal itself provides the simple management layer (the
  VMs UI, CLI, admission checks, disk lifecycle and mesh moves) on top of a
  lightweight VMM like Cloud Hypervisor.

---

## 3. Moving and migrating VMs between hosts

### Cold move (stop, copy disk over mesh, start)

Cold move works with **every** VMM, requires **no shared storage**, and works
even between different CPU models of the same architecture (for example AMD to
Intel x86_64).

Transfer times below use infraternal's measured GotaTun mesh goodput from
`research/relay-manager/2026-11-26/perf.md` (34 ms WAN profile):
- **Direct mesh:** 0.720 Gbit/s (1 TCP flow) to 2.725 Gbit/s (8 flows / LAN).
- **Relayed mesh (QUIC relay):** 0.145 Gbit/s (1 flow) to 0.313 Gbit/s (8
  flows), at 5–8× node CPU/Gbit plus ~1.5 s/Gbit on the relay.

| Disk size (full non-sparse) | Direct mesh (1 flow, 0.72 Gbit/s) | Direct mesh (8 flows, 2.73 Gbit/s) | Relayed mesh (1 flow, 0.145 Gbit/s) | Relayed mesh (8 flows, 0.313 Gbit/s) |
| --- | ---: | ---: | ---: | ---: |
| **2 GiB** (17.2 Gbit) | ~24 s | ~6.3 s | ~118 s (2.0 min) | ~55 s |
| **20 GiB** (171.8 Gbit) | ~239 s (4.0 min) | ~63 s (1.1 min) | ~1,185 s (19.7 min) | ~549 s (9.1 min) |

Add ~0.5–2 s for graceful guest shutdown and ~0.35–1.9 s for start on the new
host (Cloud Hypervisor 0.37 s, Firecracker 0.35 s). Sparse block skipping and
zstd streaming cut real times substantially when a 20 GiB disk is only partly
full.

### Live migration support by engine

| Engine | Cross-host live migration | Storage requirement | CPU & version requirements | Measured downtime / wall time |
| --- | --- | --- | --- | --- |
| **Cloud Hypervisor 55.0** | **Yes** (TCP/TLS iterative memory copy). | **Shared storage** mounted at matching path (or external block replication); VMM streams RAM + device state only, not local raw disks. | Same architecture and compatible CPU flags; upstream guarantees `n-2` release compatibility. | **Measured on `backup01` (96 MiB RAM, 1 vCPU, shared raw disk, TCP loopback, 3 runs):** median total migration **39.5 ms** (38.7, 39.5, 54.5 ms); guest continued ticking on destination after stopping source; pause downtime ≤ 39.5 ms. |
| **Firecracker 1.18.0** | **No.** Snapshot/restore only (requires manual pause, file copy, resume). | Disk must be copied or shared while paused. | Same architecture and CPU template. | N/A (cold/paused move only). |
| **crosvm** | **No** built-in live migration. | Disk must be copied or shared while paused. | Same architecture. | N/A (restore alone took 1,610 ms). |
| **QEMU `microvm`** | **No** cross-version live migration. | Shared storage or NBD block mirror. | Same architecture and QEMU version. | N/A. |
| **Apple Virtualization.framework** | **No.** Save/restore is local to macOS and needs the same machine identifier. | Local only. | Apple silicon / Intel match. | N/A. |

### What "move to another machine" needs from our mesh

1. **Direct path first, warn clearly on relay.** Before starting a move, the UI
   and CLI show whether the mesh path to the target host is **Direct** or
   **Relayed**, with an estimated transfer time. A 20 GiB disk over a relay can
   take 9–20 minutes and load the relay heavily.
2. **Sparse, zstd-compressed, resumable stream.** Send only allocated disk
   blocks over a dedicated bulk stream with checkpointing so a brief link drop
   resumes instead of restarting from zero.
3. **Never lose the old VM on failure.** Keep the source VM and disk intact
   until the destination VM boots and passes its health check. If the transfer
   or destination start fails, the VM stays ready on the old host.
4. **Live migration as a fast-path upgrade later.** Start slice 1 with **cold
   move** (works on every host with local disks and across AMD/Intel x86_64
   CPUs). Add Cloud Hypervisor live migration in a later slice when shared
   storage or block mirroring is present.

---

## 4. Recommendation (foundational choice — owner decides)

The hypervisor is a foundational choice. Here is our recommendation based on
both rounds of measurements:

- **Primary Linux VMM (recommended): Cloud Hypervisor.**
  - Matches Firecracker on boot speed (369 ms vs 348 ms) and idle memory
    (99.7 MiB vs 96.7 MiB at 1 VM; 952 vs 945 MiB at 10 VMs).
  - Faster and cleaner at scale and snapshots (44 / 32 ms capture/restore vs
    251 / 113 ms; flat 372 ms p50 across 50 boots).
  - Rust + seccomp + Landlock; Apache-2.0 / BSD-3-Clause; x86_64 and arm64.
  - Supports general Linux guests, hotplug, upstream **TCP/TLS live migration**
    (measured 39.5 ms), and future **SEV-SNP / TDX** confidential VMs without
    switching engines later.
- **Runner-up: Firecracker.** Pick Firecracker only if you want the smallest
  possible static device model and never want live migration, hotplug, or
  general UEFI/Windows guests.
- **Not recommended as primary VM engine:**
  - **crosvm:** slower boot (1,381 ms) and restore (1,610 ms), no cross-host
    live migration, desktop-oriented defaults.
  - **gVisor:** strong low-memory container sandbox (13.4 MiB, 171 ms), but not
    a hardware VM and cannot run full Linux VMs.
  - **QEMU `microvm`:** slowest boot (1,907 ms) and highest memory (164.5 MiB).
  - **libkrun:** no snapshot or live migration; best kept as a future option if
    macOS GPU-container sandboxes are ever needed.
- **macOS hosts:** Use **Apple Virtualization.framework** (217 ms boot, 99.3
  MiB) only if macOS host support is wanted in slice 1; otherwise start on
  Linux hosts first.

---

## 5. CLI preview (`infraternal vm`)

Uses the approved CLI style (`docs/design/CLI-STYLE.md`): `✓`, `✗`, `●`, `…`,
`→` next actions, no bullets, bordered width-aware tables, plain ASCII fallback
when piped or `NO_COLOR` is set.

```text
$ infraternal vm new --image debian-13 --size medium --host build-01
… Creating agent-sandbox on build-01 (4 vCPU, 8 GiB RAM, 40 GiB disk)
✓ Started agent-sandbox on build-01 in 0.4 s

  ID      vm_01j9x4m2k8
  HOST    build-01
  IMAGE   debian-13 (sha256:8f3a…91c2)
  NETWORK outbound-only (100.64.12.4)

→ infraternal vm console agent-sandbox
→ infraternal vm move agent-sandbox --to nix-cache

$ infraternal vm list
┌───────────────┬───────────┬───────────┬────────────┬──────────────┐
│ NAME          │ HOST      │ STATE     │ MEMORY     │ DISK         │
├───────────────┼───────────┼───────────┼────────────┼──────────────┤
│ agent-sandbox │ build-01  │ ● Running │ 1.4 / 8 GiB│ 4.2 / 40 GiB │
│ api-staging   │ nix-cache │ ● Running │ 0.8 / 2 GiB│ 2.1 / 20 GiB │
│ scratch-test  │ build-01  │ ● Stopped │ 0 / 2 GiB  │ 1.6 / 20 GiB │
└───────────────┴───────────┴───────────┴────────────┴──────────────┘

→ infraternal vm console agent-sandbox
→ infraternal vm new

$ infraternal vm move agent-sandbox --to nix-cache
… Moving agent-sandbox from build-01 to nix-cache (direct mesh, ~18 s)
  Stopping guest… done (0.8 s)
  Copying 4.2 GiB allocated blocks… 100% (2.4 Gbit/s)
  Starting on nix-cache… done (0.4 s)
✓ Moved agent-sandbox to nix-cache

→ infraternal vm console agent-sandbox

$ infraternal vm new --image debian-13 --size large --host edge-arm
✗ Could not start vm on edge-arm: needs 16 GiB memory, only 6.2 GiB free (2 GiB reserved for host).

→ infraternal vm new --image debian-13 --size large --host build-01
→ infraternal vm new --image debian-13 --size small --host edge-arm
```

---

## 6. Open questions for the owner

1. **Hypervisor choice (foundational):** Approve **Cloud Hypervisor** as the
   Linux VMM? *(Recommended: Cloud Hypervisor; alternative: Firecracker.)*
2. **macOS hosts in slice 1:** Start with Linux hosts only, or include macOS
   hosts via Apple Virtualization.framework in slice 1? *(Recommended: Linux
   hosts in slice 1, Apple Virtualization.framework in slice 2.)*
3. **Move method in slice 1:** Ship **cold move** (stop, sparse zstd copy over
   mesh, start — works on every host with local disks) in slice 1, and add
   Cloud Hypervisor live migration later when shared storage is present?
   *(Recommended: yes, cold move first.)*
4. **Default guest network:** Keep **outbound-only** (or no network) by default,
   with opt-in mesh enrollment for persistent VMs? *(Recommended: outbound-only
   default for sandboxes, opt-in mesh address.)*
5. **Mockup approval:** Review the clickable VMs mockup states (desktop and
   phone, Ink and Paper) and approve or request changes before any product code
   starts.
