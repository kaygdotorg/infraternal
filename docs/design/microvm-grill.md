# MicroVM grill (round 2)

[J1439 (round 1) and J1465 (round 2) on #673](https://git.kayg.org/kayg/infraternal/issues/673) · 2026-11-30

## Owner decisions (2026-11-30)

These items are decided and no longer open:

1. **Purpose A leads.** MicroVMs are the user's own sandboxes for running
   services or AI agents on self-hosted machines (keeps [D2](../../DECISIONS.md)).
2. **Simple UI for the full lifecycle.** The UI makes it simple to create a
   machine, start it, open its console, move it to another host, stop it, and
   remove it. The app calls the area **Virtual Machines** in the sidebar,
   section pill and palette. This refines the name in [D178](../../DECISIONS.md).
   The CLI stays `infraternal vm`.
3. **No fixed count limit.** Replace the round-1 "10 running, 2 booting" cap
   with **resource-based admission**. A host refuses a new start only when it
   lacks the free memory or disk space the VM asks for (above a host safety
   reserve), and shows a plain message stating what is short. Owners may also
   set an optional per-host quota.
4. **Outbound access by default.** A new VM uses outbound-only networking.
   The user can request mesh enrollment.

### Corrections after checking the sources

- **39.51 ms** is the median time for two API calls to finish on one host.
  The VMMs used TCP loopback and opened the same local disk file. This tells us
  how fast that fixture migrated VM state. A live move between two hosts and
  the length of the guest pause remain unmeasured.
  [Run log](https://git.kayg.org/attachments/98e96060-bdcb-4818-97bc-dcaf75a17870) ·
  [Harness excerpt](https://git.kayg.org/kayg/infraternal/issues/673#issuecomment-111124)
- **Cloud Hypervisor v55.0 removed Intel TDX support** while the project works
  on a new implementation. [Release notes](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0)
- **CVE-2026-137974 applies to TuneD.** The survey had listed it under
  libkrun. [CVE from its assigning authority](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2026-137974)

Related prior decisions: [D2, D34, D178, D261, D277 and D282](../../DECISIONS.md).
D2 keeps infraternal self-hosted. D34 places Proxmox LXC in S5 and VMs in S6.
D178 puts the area in the sidebar as the view arrives. D261 connects future engines
into shared logs, metrics and alerts. D282 gives the infraternal agent
zero-setup discovery on Proxmox nodes with VNC consoles.

---

## 1. Are there modern alternatives with better security?

Round 1 measured four engines: **Firecracker**, **Cloud Hypervisor**, **QEMU
`microvm`** and **Apple Virtualization.framework**. Below is a survey of newer
and alternative isolation stacks, followed by measurements of the two most
promising additions on the same performance host.

### Survey of alternatives

| Project | Isolation and exposed interfaces | Licence | Maturity, supported hosts and VM state |
| --- | --- | --- | --- |
| **crosvm** | Rust VMM. On Linux, it can run virtual devices in separate Minijail processes with seccomp policies. Its device set includes GPU, USB, audio and shared file systems. [Architecture](https://doc.crosvm.dev/book/architecture/overview.html) | BSD-3-Clause. [Licence](https://github.com/google/crosvm/blob/b4a952843aea56f36b1cdccea3cc3b92edc078b8/LICENSE) | Used by ChromeOS and Android. Linux x86_64 and arm64 are relevant here. Upstream also documents Windows. The snapshot format is experimental and covers a limited device set. We found no documented cross-host live migration or macOS host support. [Project](https://github.com/google/crosvm) · [Snapshots](https://www.crosvm.dev/book/architecture/snapshotting.html) |
| **StratoVirt** | Rust KVM VMM with a QMP API. Its lightweight machine has a smaller device set than its standard boards. [openEuler guide](https://docs.openeuler.org/en/docs/26.09/virtualization/virtulization_platform/stratovirt/vm_management.html) | MulanPSL-2.0. OSI-approved, with notice and patent terms. Review any plan to link or bundle it with AGPL code. [Upstream notice](https://github.com/openeuler-mirror/stratovirt/blob/master/COPYRIGHT) · [Licence text](https://opensource.org/license/MulanPSL-2.0) | openEuler ships it for Linux. It documents file snapshots for its lightweight VM and TCP live migration for the standard Q35 (x86_64) and virt (arm64) boards. We found no documented macOS backend. [openEuler guide](https://docs.openeuler.org/en/docs/26.09/virtualization/virtulization_platform/stratovirt/vm_management.html) |
| **Dragonball** | Rust VMM built into Kata’s Rust runtime. It uses rust-vmm components and includes both MMIO and PCI device paths. [Dragonball](https://github.com/kata-containers/kata-containers/blob/main/src/dragonball/README.md) | Apache-2.0. [Dragonball licence](https://github.com/kata-containers/kata-containers/blob/main/src/dragonball/README.md#license) | Ships with Kata on Linux x86_64 and arm64. We found no documented standalone snapshot or live migration flow or macOS host backend. [Kata hypervisors](https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md) |
| **libkrun** | Rust VMM library with Rust and C APIs. It exposes optional devices including virtio-fs and virtio-gpu. [Project](https://github.com/libkrun/libkrun) | Apache-2.0. [Licence](https://github.com/libkrun/libkrun/blob/main/LICENSE) | The stable 1.x line supports Linux KVM and Apple silicon HVF. The project recommends stable branches for production. A macOS snapshot and restore prototype has an open proposal. We found no documented stable snapshot or cross-host live migration API. [Releases](https://github.com/libkrun/libkrun/releases) · [Snapshot proposal](https://github.com/libkrun/libkrun/issues/748) |
| **Kata Containers** | OCI runtime with a Go or Rust host runtime, a guest service and a choice of VMM. Host-side interfaces include the runtime API and, when configured, virtio-fs. [Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md) | Apache-2.0. [Licence](https://github.com/kata-containers/kata-containers/blob/main/LICENSE) | Container-focused. Linux arm64 is supported on selected backends. Any state transfer depends on the backend and what Kata exposes. We found no documented macOS host backend. [Hypervisors](https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md) |
| **gVisor** | The Go Sentry implements a Linux system-call interface. The Gofer handles host file access. The measured systrap mode uses the host Linux kernel without running a guest kernel. [Security architecture](https://gvisor.dev/docs/architecture_guide/intro/) | Apache-2.0. [Licence](https://github.com/gvisor/gvisor/blob/master/LICENSE) | Used by GKE Sandbox. It supports Linux x86_64 and arm64, with container checkpoint and restore. Treat that as a separate option from hardware VM migration. [Install](https://gvisor.dev/docs/user_guide/install/) · [Checkpoint and restore](https://gvisor.dev/docs/user_guide/checkpoint_restore/) · [GKE Sandbox](https://cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods) |

Apache-2.0 and BSD-3-Clause can be combined with AGPLv3 while keeping their
notices. Firecracker uses both. QEMU as a whole ships under GPLv2. If we use
QEMU, run it as a separate program and meet its licence terms if we ship it.
Apple's framework is part of macOS. The infraternal helper would use the
installed framework. [GNU licence guidance](https://www.gnu.org/licenses/license-compatibility.html) ·
[Firecracker licence and notices](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/NOTICE) ·
[QEMU licence](https://github.com/qemu/qemu/blob/v11.1.2/LICENSE) ·
[Apple framework](https://developer.apple.com/documentation/virtualization)

### Verified security record

- **Firecracker.** The April 2026 vendor bulletin confirms CVE-2026-5747
  in the opt-in virtio PCI transport. The affected versions are 1.13.0
  through 1.14.3 and 1.15.0. Fixes shipped in 1.14.4 and 1.15.1.
  [AWS bulletin](https://aws.amazon.com/security/security-bulletins/rss/2026-015-aws/)
- **Dragonball.** Kata's November advisory reports an out-of-bounds write
  in its virtio PCI transport through Kata 4.3.1. The fix shipped in 4.4.0.
  [Kata advisory](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-958x-8rq9-832p)
- **libkrun.** Red Hat assigns CVE-2026-135102 to a file access check in the
  Windows virtio-fs backend. This applies to the Windows backend specifically.
  CVE-2026-137974 belongs to TuneD and was removed from the libkrun record.
  [libkrun CVE from its CNA](https://access.redhat.com/security/cve/cve-2026-135102) ·
  [TuneD CVE from its CNA](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2026-137974)
- **Kata.** CVE-2026-50540 covers host runtime configuration loading and was
  fixed in 4.0.0. CVE-2026-47243 covers a guest-to-host escape in a runtime-rs
  virtio-fs configuration and was fixed in 3.31.0. CVE-2026-24834 affects
  isolation between a container and its guest VM in the Cloud Hypervisor
  configuration and was fixed in 3.27.0.
  [Configuration loading](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-mp2j-xm59-qfgw) ·
  [virtio-fs](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-2gv2-cffp-j227) ·
  [Container-to-guest](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-wwj6-vghv-5p64)
- **gVisor.** Google records CVE-2026-96812 in the Gofer on hosts with CUSE
  enabled, CVE-2026-95702 in the Sentry virtual file system before 20260831.0,
  and CVE-2025-2713 in file access checks in runsc. The 20260406.0 result below
  describes performance of the test build. A security trial needs a patched build.
  [Gofer record](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/96xxx/CVE-2026-96812.json) ·
  [Security record](https://gvisor.dev/security-track-record/) ·
  [runsc record](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/2xxx/CVE-2025-2713.json)

These reports cover different interfaces and configurations. They cannot rank
the projects by security. The first VM trial should keep the device set small,
omit host shares, and test the same process isolation and syscall filters that
would ship.

### Hardware-isolated confidential VMs (SEV-SNP, TDX, Arm CCA)

Confidential VMs use hardware to protect private guest memory from the host
under each platform's threat model. Attestation lets a verifier check the
guest's measured state. Shared I/O memory still needs care.
[AMD SEV](https://www.amd.com/en/developer/sev.html) ·
[Intel TDX](https://www.intel.com/content/www/us/en/support/articles/000091103/processors.html) ·
[Arm Realm memory](https://support.arm.com/documentation/den0127/300/Realm-management/Realm-memory-management)

- **What they add for purpose A:** Almost nothing on your own machine. In
  purpose A, you trust your host and want to stop an untrusted guest (or AI
  agent) from escaping to the host. Standard KVM + a minimal Rust VMM + seccomp
  provides that guest-to-host boundary. Confidential VMs protect the opposite
  direction (guest from a compromised host or cloud provider). They matter later
  if a user runs secrets on a rented host or if a hosted offer is ever approved.
- **Hardware required**
  - **AMD SEV-SNP.** A supported EPYC platform from 3rd Gen (Milan) onward,
    with SNP firmware and host and guest kernel support.
    [AMD platform guide](https://www.amd.com/content/dam/amd/en/documents/epyc-technical-docs/user-guides/58207-using-sev-with-amd-epyc-processors.pdf) ·
    [KVM interface](https://www.kernel.org/doc/html/latest/virt/kvm/x86/amd-memory-encryption.html)
  - **Intel TDX.** A supported Xeon platform, first introduced with 4th Gen
    (Sapphire Rapids), with a TDX module and host and guest kernel support.
    [Intel platforms](https://www.intel.com/content/www/us/en/support/articles/000091103/processors.html)
  - **Arm CCA.** Armv9-A implementation with Realm Management Extension
    and Realm Management Monitor firmware. [Arm CCA](https://www.arm.com/architecture/security-features/arm-confidential-compute-architecture)
- **Host check on 2026-11-30.** The job environments expose no confidential
  guest support.
  - `infraternal-perf-01-backup01` exposes an AMD Ryzen 7 3700X, `svm` and
    `/dev/kvm`. It exposes neither an SNP CPU flag nor an SEV device.
  - `infraternal-dev-01-compute01` exposes an Intel Core i9-9900K, `vmx` and
    `/dev/kvm`. It exposes no TDX CPU flag.
  - `infraternal-dev-02-std` is an arm64 VM without `/dev/kvm`.
- **Engine readiness.** Cloud Hypervisor v55.0 supports SEV-SNP on KVM and
  removed its earlier TDX support pending a new implementation. Treat TDX
  as a separate future decision. [v55.0 release notes](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0)

### Round-2 measurements (same host and harness)

We measured two distinct additions on `infraternal-perf-01-backup01`.
The fixture used `perf-run`, CPUs 1–3, a 6 GiB cgroup limit, a BusyBox
shell marker, an isolated network namespace and zero stolen jiffies.
The crosvm guest had 96 MiB RAM and 1 vCPU.

1. **crosvm (`0-unstable-2026-08-03`)** — strongest alternative Rust VMM
   (per-device sandboxing architecture). The measurement used
   `--disable-sandbox --no-usb --no-balloon --no-rng`. Repeat with the
   production sandbox policy before drawing conclusions about its cost.
   [Nix package and source revision](https://github.com/NixOS/nixpkgs/blob/nixos-unstable/pkgs/by-name/cr/crosvm/package.nix) ·
   [Upstream revision](https://github.com/google/crosvm/commit/b4a952843aea56f36b1cdccea3cc3b92edc078b8)
2. **gVisor (`runsc`, `20260406.0`, `--platform=systrap --network=none`)** —
   user-space kernel comparison (different isolation model; runs the same
   BusyBox rootfs and init script without a guest Linux kernel).
   [Upstream release](https://github.com/gvisor/gvisor/releases/tag/release-20260406.0)

| Engine | Isolation model | First 10 boots, p50 | Full ramp (50), p50 / p95 | 1 idle, host MiB | 10 idle, total MiB | 50 idle, total MiB | Capture / restore, p50 | State size |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Firecracker 1.18.0 *(R1)* | Hardware VM (KVM) | 347.5 ms | 1,250 / 1,280 ms | 96.7 | 944.7 | 4,429.4 | 251 / 113 ms | 96 MiB |
| Cloud Hypervisor 55.0 *(R1)* | Hardware VM (KVM) | 369.0 ms | 372 / 1,130 ms | 99.7 | 952.0 | 4,684.3 | 44 / 32 ms | 96 MiB |
| QEMU 11.1.2 `microvm` *(R1)* | Hardware VM (KVM) | 1,907.0 ms | 1,912 / 2,554 ms (44) | 164.5 | 1,243.5 | Stopped at 44 | 569 / 81 ms | 71 MiB |
| Apple Virtualization.framework *(R1, M1)* | Hardware VM (macOS) | 217.0 ms | 235 / 269 ms | 99.3 | 993.4 | 4,958.7 | 85 / 272 ms | 12 MiB |
| **crosvm 2026-08-03** *(R2)* | Hardware VM (KVM) | **1,381.2 ms** | **1,384.1 / 1,400.9 ms** | **99.2** | **886.5** | **4,382.0** | **35.1 / 1,610.0 ms** | **86.3 MiB** |
| **gVisor `runsc` 20260406.0** *(R2)* | User-space kernel (`systrap`) | **173.6 ms** | **171.2 / 193.8 ms** | **13.4** | **75.2** | **344.6** | **77.6 / 344.2 ms** | **0.11 MiB** |

Round 1 receipts are on [#673](https://git.kayg.org/kayg/infraternal/issues/673#issuecomment-110014).
Upstream sources for those builds are [Firecracker v1.18.0](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0),
[Cloud Hypervisor v55.0](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0),
[QEMU 11.1.2](https://download.qemu.org/) and [Apple Virtualization](https://developer.apple.com/documentation/virtualization).

Round 2 p95 uses the 48th ordered sample out of 50. Round 2 idle memory uses PSS.

- **crosvm** held a flat 1.38 s boot across all 50 guests and matched
  Firecracker's memory footprint (4,382 MiB PSS, 4,439 MiB cgroup delta at 50
  VMs). Snapshot capture was fast (35.1 ms), but restore took 1,610 ms (slower
  than cold boot) and required disabling default USB devices.
- **gVisor** reached the shell in 173.6 ms p50 for the first 10 starts and
  used 6.8 MiB median PSS per idle sandbox at 50 (345 MiB total, 442 MiB cgroup
  delta). The sandbox uses gVisor's own system-call implementation and cannot
  boot a guest kernel. [Security architecture](https://gvisor.dev/docs/architecture_guide/intro/)

[Round 2 raw log on #673](https://git.kayg.org/attachments/98e96060-bdcb-4818-97bc-dcaf75a17870).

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
| Fixture boot | 369 ms median | Proxmox VE was outside the benchmark |
| Storage pools, ZFS/Ceph, cluster HA | No | Yes |
| Built-in web UI & user management | No | Yes |
| Runs on macOS | No | No |

[Cloud Hypervisor v55.0 project guide](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/README.md) ·
[Proxmox VE features](https://proxmox.com/en/products/proxmox-virtual-environment/features)

**How this fits D34 and D282**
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

A cold move can use local disks on both hosts. The destination must support
the guest architecture, boot configuration and any CPU features the guest
needs. For each shortlisted engine, the same disk-copy estimates apply if
that engine can boot the guest from the copied disk.

The table divides disk size by previously measured mesh throughput. Both
direct and QUIC relay numbers come from the same ~30 ms RTT fixture.
[Mesh measurements](../../research/relay-manager/2026-11-26/perf.md)

| Disk size (full non-sparse) | Direct mesh (1 flow, 0.72 Gbit/s) | Direct mesh (8 flows, 2.73 Gbit/s) | Relayed mesh (1 flow, 0.145 Gbit/s) | Relayed mesh (8 flows, 0.313 Gbit/s) |
| --- | ---: | ---: | ---: | ---: |
| **2 GiB** (17.2 Gbit) | ~24 s | ~6.3 s | ~118 s (2.0 min) | ~55 s |
| **20 GiB** (171.8 Gbit) | ~239 s (4.0 min) | ~63 s (1.1 min) | ~1,185 s (19.7 min) | ~549 s (9.1 min) |

The estimates exclude shutdown, disk read and write limits, and destination
start. For the shell fixture the median boot alone was 0.37 s on Cloud
Hypervisor and 0.35 s on Firecracker. Sparse copying and compression can
reduce bytes sent. Measure the full cold move with the chosen disk format.

### Live migration support by engine

| Engine | Cross-host live migration | Storage and compatibility |
| --- | --- | --- |
| **Cloud Hypervisor v55.0** | TCP, with mTLS for use over a network. | Recreate the VM's referenced resources at matching paths. Manage disk availability and data consistency separately from RAM and device state. Match architecture and CPU configuration. The destination accepts the two prior releases under the upstream compatibility rules. [v55.0 migration guide](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/live_migration.md) |
| **Firecracker v1.18.0** | The documented move path uses pause, snapshot, transfer and restore. | Supply the disk and any other backing files at restore. Match the CPU and architecture constraints for the snapshot. [v1.18.0 snapshot support](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md) |
| **crosvm** | We found an experimental snapshot and restore flow. | Keep a matching device setup and preserve the guest disk separately. [Snapshot docs](https://www.crosvm.dev/book/architecture/snapshotting.html) |
| **QEMU 11.1.2 `microvm`** | Upstream excludes migration across QEMU versions for this machine type. Same-version cross-host migration was outside the fixture. | QEMU's general migration support handles guest state. Disk migration has its own setup. [`microvm` limits](https://github.com/qemu/qemu/blob/v11.1.2/docs/system/i386/microvm.rst) · [Migration framework](https://www.qemu.org/docs/master/devel/migration/main.html) |
| **Apple Virtualization.framework** | Apple documents VM save and restore. We found no live cross-host migration API. | Use a compatible VM configuration and backing files. The fixture restored on the same Mac. [Save and restore support](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/validatesaverestoresupport%28%29) |

**What the 39.5 ms measures.** The fixture ran two VMM processes on a single
`backup01` host. The guest had 96 MiB RAM and 1 vCPU. The processes used plain
TCP loopback in the test namespace and opened the same local 64 MiB raw file.
The disk was already present at the destination path. The timer ran from
launching the send API call until both send and receive API clients exited
successfully. It measured 54.51, 39.51 and 38.74 ms. After stopping the source,
the harness saw the guest counter advance from 3 to 6 in the serial file.
The largest observed tick gaps were 101.61–101.84 ms, with median tick
intervals of 49.98–50.73 ms. The harness did not time the guest pause
directly. Disk copying, a second host, mTLS and mesh traffic were outside
the run. [Raw migration rows](https://git.kayg.org/attachments/98e96060-bdcb-4818-97bc-dcaf75a17870)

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
   or destination start fails, restart the VM on the old host and show where it is running.
4. **Live migration as a fast-path upgrade later.** Start slice 1 with **cold
   move** across hosts that can boot the same guest. Add Cloud Hypervisor live migration in a later slice when shared
   storage or block mirroring is present.

---

## 4. Recommendation (foundational choice — owner decides)

The hypervisor is a foundational choice. Here is our recommendation based on
both rounds of measurements:

- **Primary Linux VMM (recommended): Cloud Hypervisor.**
  - Matches Firecracker on boot speed (369 ms vs 348 ms) and idle memory
    (99.7 MiB vs 96.7 MiB at 1 VM; 952 vs 945 MiB at 10 VMs).
  - Lower p50 from the 50-boot ramp (372 vs 1,250 ms) and lower snapshot
    capture and restore medians (44 / 32 ms vs 251 / 113 ms).
  - Rust, seccomp and optional Landlock. Linux x86_64 and arm64. The main
    crate declares Apache-2.0 **and** BSD-3-Clause. [v55.0 manifest](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/cloud-hypervisor/Cargo.toml) ·
    [Landlock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/landlock.md)
  - Supports general Linux and Windows guests, hotplug, TCP/TLS migration
    and SEV-SNP on KVM. The migration timing above applies to the same-host
    fixture. [v55.0 release notes](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0) ·
    [Supported guests](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/README.md)
- **Runner-up: Firecracker.** Keep it in the shortlist if the first slice
  needs only Linux guests, a small device set and a cold move.
- **Not recommended as primary VM engine:**
  - **crosvm:** slower boot (1,381 ms) and restore (1,610 ms), no cross-host
    live migration, desktop-oriented defaults.
  - **gVisor:** strong low-memory container sandbox (13.4 MiB, 171 ms), but not
    a hardware VM and cannot run full Linux VMs.
  - **QEMU `microvm`:** slowest boot (1,907 ms) and highest memory (164.5 MiB).
  - **libkrun:** consider it for macOS GPU-container sandboxes if that use
    case comes up. The snapshot proposal is still open.
- **macOS hosts:** Use **Apple Virtualization.framework** (217 ms boot, 99.3
  MiB) only if macOS host support is wanted in slice 1; otherwise start on
  Linux hosts first.

---

## 5. CLI preview (`infraternal vm`)

The owner approved the `infraternal vm` preview on 2026-11-30. Use the
approved CLI hues in the terminal preview. Green marks running and completed
work, cyan marks stopped machines, yellow marks work in progress and red marks
failures. Use cyan for names and paths and yellow for sizes. The preview
keeps state words visible in both modes. A pipe or nonempty `NO_COLOR` uses
plain ASCII without colour. Review that mode with `vm-state=cli&no-color=1`.
[CLI palette and fallback](https://git.kayg.org/kayg/infraternal/src/commit/eec45f970b2e9d50464ce5c42d5b04ef007cbc7a/docs/design/CLI-STYLE.md)

```text
$ infraternal vm new --image debian-13 --size medium --host build-01
… Creating agent-sandbox on build-01 (4 vCPU, 8 GiB RAM, 40 GiB disk)
✓ Started agent-sandbox on build-01 in 0.4 s

  ID      vm_01j9x4m2k8
  HOST    build-01
  IMAGE   debian-13 (sha256:8f3a…91c2)
  NETWORK outbound-only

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

$ infraternal vm move agent-sandbox --to edge-arm
… Moving agent-sandbox from nix-cache to edge-arm (relayed mesh, ~95 s)
✗ Failed to move agent-sandbox. Still running on nix-cache.

$ infraternal vm new --image debian-13 --size large --host edge-arm
✗ Could not start vm on edge-arm: needs 16 GiB memory, only 8.2 GiB available to VMs (2 GiB reserved for the host).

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
4. **Mockup approval:** Review the clickable Virtual Machines states (desktop and
   phone, Ink and Paper) and approve or request changes before any product code
   starts.
