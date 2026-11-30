# MicroVM grill

[J1439 and owner answers](https://git.kayg.org/kayg/infraternal/issues/673) · 2026-11-29

## 1. What should microVMs do first?

| Purpose | Recommendation | What would justify it |
| --- | --- | --- |
| **A. Users run their own microVMs.** Use a self-hosted Linux host for a dev sandbox, an AI sandbox or a project environment. | **Start here.** Start with an owner-operated Linux sandbox and a serial console. Use it to prove image setup, access, start, stop and removal. | A user can run a real repo with clear disk, memory and network limits. They can resume work after a host restart and remove the VM and its data when they finish. |
| **B. Isolate a part of infraternal.** Put a specific workload behind a VM boundary. | Make this a separate trial if we can name the workload, the data it needs and the risk a VM reduces. | Show the smaller host interface, the cost on that workload and how the service fails during VM startup or loss. Test that the guest cannot access host keys or unrelated files. |
| **C. Prepare for a later hosted offer.** Give each customer a separate deployment. | Defer. Keep D2 and finish the self-hosted case first. | The owner amends D2 and names who runs the service. Prove custody, restore, tenant limits and return to self-hosting before accepting customers. |

**Which purpose should lead?** I recommend A. If B leads, name the first workload.
If C leads, reopen the hosting decision on [#640](https://git.kayg.org/kayg/infraternal/issues/640)
before any implementation.

[D2, D34, D178, D277 and D282](../../DECISIONS.md) set the scope. D2 keeps the
service self-hosted. #640 B2 records a preference for one microVM per customer
with its own port forward if hosting is approved later. D34 puts Proxmox LXC
in S5, VMs in S6 and Kubernetes in S7, with later order changes noted there.
D178 puts Console, Containers and VMs in the sidebar as their views arrive.
D282 gives the infraternal agent zero-setup discovery on a Proxmox node and
opens that VM's console as a VNC window. The serial console proposal below is
for managed microVMs. The owner decides foundational choices.

J1367b already used two disposable Debian guests on compute01 for a test
journey. It used QEMU with KVM, a base qcow2 image with a writable overlay per
guest, and a seed image for boot settings. It tracked each process by PID and
stopped it after the run. This shows how jobs use VMs today. That fixture used
a general QEMU machine and a test-server forward. This study used the QEMU
`microvm` machine with a shared Linux kernel and a minimal local fixture.
[Journey on #580](https://git.kayg.org/kayg/infraternal/issues/580) ·
[Existing update-proof VM](../../scripts/update-proof-vm/run)

## 2. Which hypervisor earns a product trial?

**Recommendation.** For purpose A, shortlist Firecracker and Cloud Hypervisor
for a Linux trial with a real repo and the intended security setup. Keep QEMU
`microvm` as the comparison. Ask for an Apple trial only if macOS host support
belongs in the first slice. The choice is open.

| Option | Host and guest support | Devices and isolation | Licence and upkeep |
| --- | --- | --- | --- |
| Firecracker | Linux KVM on x86_64 and arm64 with a same-architecture Linux guest. | A small virtio device set and a serial console. The production jailer uses namespaces, cgroups, a chroot and a privilege drop. Firecracker applies seccomp. Use a private Unix API socket per VM. | Apache-2.0 upstream, with BSD-3-Clause code identified in the FAQ. The project publishes a support window and patch status per release. v1.18.0 was released 2026-11-09. [Project](https://github.com/firecracker-microvm/firecracker) · [Jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) · [Release policy](https://github.com/firecracker-microvm/firecracker/blob/main/docs/RELEASE_POLICY.md) |
| Cloud Hypervisor | Linux KVM on x86_64 and arm64 with a same-architecture guest. The project also supports MSHV on selected platforms. | Virtio over PCI, serial and console, plus more devices and hotplug options. Keep the device list small. It provides seccomp and optional Landlock. Run each VMM with its own limits, files and local API socket. | Apache-2.0 and BSD-3-Clause upstream. v55.0 shipped on 2026-11-19 with a security fix, with patches on two older series. The project documents a two-release snapshot and migration compatibility window with exceptions. [Project](https://github.com/cloud-hypervisor/cloud-hypervisor) · [Licensing](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/CONTRIBUTING.md) · [v55.0 release](https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v55.0) |
| QEMU `microvm` | The named `microvm` machine is x86. QEMU has an arm64 `virt` machine, which needs a separate trial. | Serial, up to eight virtio-MMIO devices and a reduced machine model. It has no PCI, ACPI, hotplug or cross-version live migration. Make the seccomp sandbox and the small device list explicit. Scope QMP to a private socket. | QEMU distributes the engine under GPLv2 terms. Use an external process and track its redistribution and source duties separately if bundled. QEMU publishes fixes across several series. The project listed 11.1.3 on 2026-10-28. [Machine](https://www.qemu.org/docs/master/system/i386/microvm.html) · [Security](https://www.qemu.org/docs/master/system/security.html) · [Licence files](https://github.com/qemu/qemu/blob/master/COPYING) · [Releases](https://www.qemu.org/) |
| Apple Virtualization.framework | macOS system framework. Linux guests match the Intel or Apple silicon host architecture. Check framework support at runtime. | Apple supplies the VM boundary, virtio devices, serial and host APIs. A signed helper needs the virtualization entitlement. Select only required devices. Treat a writable host share, NAT and bridged networking as separate access choices. | Use the framework installed by macOS. Distribute our own helper under the core licence. Apple ships framework fixes through OS updates. Check the supported macOS builds and validate save and restore support for the chosen VM configuration. [Linux guests](https://developer.apple.com/documentation/virtualization/virtualize-linux-on-a-mac) · [VM API](https://developer.apple.com/documentation/virtualization/vzvirtualmachine) · [Apple security releases](https://support.apple.com/en-us/100100) |

The Apache-2.0 and BSD-3-Clause code can be used with AGPLv3 under their notice
terms. For a first slice, prefer an external Linux engine that the operator
installs, or the macOS system framework, and keep engine APIs out of the wire
protocol. Review distribution terms for the exact binaries, firmware, kernel and
guest images before shipping. D277 keeps the AGPL core able to build and run without Enterprise.
[GNU licence list](https://www.gnu.org/licenses/license-list.html) ·
[AGPL definitions and system libraries](https://www.gnu.org/licenses/agpl-3.0.html#section1)

### Measurements

Each guest had one vCPU, 96 MiB of RAM and a BusyBox initramfs. A serial
marker came from the running shell. Boot time starts at host process launch.
The run starts one guest at a time and keeps the earlier guests idle. It
uses fresh guest processes and a warm host kernel cache. P50 and p95 cover
the full ramp. The first 10 boots show how the ramp starts.

| Engine | First 10 boots, p50 | Full ramp, p50 / p95 | One idle VM, host MiB | 10 idle VMs, total MiB | 50 idle VMs, total MiB | Capture / restore, p50 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Firecracker 1.18.0 | 347.5 ms | 1,250 / 1,280 ms (50) | 96.7 | 944.7 | 4,429.4 | 251 / 113 ms |
| Cloud Hypervisor 55.0 | 369 ms | 372 / 1,130 ms (50) | 99.7 | 952.0 | 4,684.3 | 44 / 32 ms |
| QEMU 11.1.2 `microvm` | 1,907 ms | 1,912 / 2,554 ms (44) | 164.5 | 1,243.5 | Stopped at 44 | 569 / 81 ms |
| Apple Virtualization.framework, macOS 27.2.1 | 217 ms | 235 / 269 ms (50) | 99.3 | 993.4 | 4,958.7 | 85 / 272 ms |

Linux numbers are process PSS. At one VM, the PSS outside the guest-sized
RAM mapping was 6.7 MiB for Firecracker, 9.7 MiB for Cloud Hypervisor and
74.5 MiB for QEMU. The per-VM means at 10 were 4.5, 5.2 and 34.3 MiB. These
figures exclude kernel memory and shared pages are counted proportionally.
The cgroup memory increase at 10 was 950, 957 and 1,215 MiB. At 50 it was
4,469 MiB for Firecracker and 4,722 MiB for Cloud Hypervisor. QEMU reached
the fixture's 5.5 GiB stop threshold after boot 44. A 64 MiB QEMU retry
reached no shell marker within 20 seconds. Firecracker boot time rose from
about 350 ms in the first 15 boots to about 1.25 s later in this run.
Repeat the ramp and capture memory and scheduler events before assigning a
cause. The Apple totals sum the physical footprint of the wrapper and the
Virtualization daemon per VM. The wrapper alone used about 2.4 MiB per VM.
At 50, macOS reported 48% system-wide free memory and normal pressure.

| Path | 256 MiB sequential read, MiB/s | 256 MiB sequential write and flush, MiB/s | 128 MiB TCP goodput, Gbit/s |
| --- | ---: | ---: | ---: |
| Linux host without inner guest | 1,969 | 253 | 0.945 |
| Firecracker guest | 2,844 | 1,829 | 0.101 |
| Cloud Hypervisor guest | 1,969 | 328 | 0.306 |
| QEMU guest | 1,707 | 281 | 0.238 |
| macOS host without guest | 1,177 | 2,201 | 35.226 |
| Apple guest | 753 | 1,969 | 1.053 |

The table shows three-run medians. The Linux baseline ran without an inner VM
on the same performance VM. The host TCP path uses veth. Guest TCP uses
virtio-net and TAP. All of those links stayed in a network namespace with
only fixture links and no uplink. The Mac host ran TCP over loopback. Two
Mac guests ran TCP over virtio-net and a private Unix datagram socket pair.
The Mac result includes both guests and that socket path. The two baselines
use different network paths and cannot rank the engines across platforms.

The I/O fixture writes and reads one raw file on each host. The Linux host
uses direct I/O. Cloud Hypervisor uses direct I/O and QEMU uses
`cache=none` on the host side. Firecracker uses its default sync engine.
Guest direct I/O can still hit a host cache in that path. A higher number
there is insufficient evidence of faster storage. Linux host direct reads
also ranged from 288 to 2,133 MiB/s. Use real project files, cache controls
and a longer run to compare storage.

Capture and restore use a guest counter that continues from memory. The
three-run restore median starts at fresh VMM launch and ends at the first
continued tick. A tick comes about every 100 ms, so it limits timing
precision. The QEMU capture includes a file flush. Firecracker uses its
default synced full snapshot. Cloud Hypervisor and Apple use their native
completion APIs. Storage guarantees differ across these methods. The
fixture had no writable disk or network attached during these runs. Saved
state size was about 96 MiB for each of Firecracker and Cloud Hypervisor,
71 MiB for QEMU and 12 MiB for Apple. The Apple restore needed the original
machine identifier. Restore across hosts, across software versions and with
a live project disk still needs proof.
[Apple platform state](https://developer.apple.com/documentation/virtualization/vzgenericplatformconfiguration) ·
[Firecracker snapshots](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)

Linux ran on `infraternal-perf-01-backup01`, a Debian x86_64 VM on an AMD
Ryzen 7 3700X, with nested KVM. The host kernel and x86 guest kernel were
6.12.113. `perf-run` held cores 1–3 and a 6 GiB memory limit. The density
run recorded zero stolen jiffies. The Mac run used the M1 MacBook Air
(8 GiB) and Alpine Linux 6.12.115 for arm64. The macOS build VM reports
`VZVirtualMachine.isSupported=false`. The arm64 Linux build VM exposes no
`/dev/kvm`. These runs cover neither Linux KVM on arm64 nor Apple
Virtualization.framework on Intel. The fixtures exercised hypervisors
directly. A product test-server journey needs an approved implementation.
Raw logs and harnesses are attached to [#673](https://git.kayg.org/kayg/infraternal/issues/673).

## 3. What images and disks should we support?

- **Recommended.** Start with one verified Linux image per supported CPU
  architecture. Record its digest, source, kernel and image version. Give
  each VM a private writable disk. Keep workspace data on a separate volume
  if it must survive image replacement. Require a clear choice to keep or
  delete that data at removal.
- **Alternative.** Accept user images and kernel parameters from the first
  release. This covers more workloads and needs a broader trust, update and
  support plan. Never pass an arbitrary host path through the launch API.

Do you want both temporary sandboxes and persistent projects in the first
slice? I recommend a temporary guest with an option to keep project data.
Defer live snapshots until we define compatibility, disk consistency and the
storage cost. Treat saved memory as sensitive. It can contain credentials.

## 4. Does each microVM join the mesh?

- **Recommended.** Start with no network by default. Offer an explicit
  outbound-only profile for package installs or remote AI services. Block
  access to host services and private networks unless the owner allows it.
  Start a VM with a new identity when cloning or restoring a copy.
- **Alternative.** Treat every guest as a mesh node. This gives direct access
  rules and inventory. It adds enrollment, key renewal, revocation, DNS and
  address use for each short-lived guest.
- **Alternative.** Expose an explicitly selected port through the parent
  host. This gives the user access to a dev server without a guest identity.
  Show which peers may connect and remove the forward when the VM goes away.

I recommend that mesh enrollment be opt-in for a persistent guest. Should
the first slice offer any service forwards, or only serial and outbound access?

## 5. Where does the console open?

- **Recommended.** List managed guests under VMs. Open a guest's serial
  console as a Console window. Let each viewer see lifecycle state and
  preserve a single writer for serial input. Apply access checks to both
  log reads and input.
- **Alternative.** Require SSH into the guest. This offers a normal shell and
  depends on the guest reaching a working network and starting SSH.
- **Alternative.** Add a graphical console for guests that have a display.
  This adds a device and rendering path. Consider it once there is a
  workload that uses a GUI.

I recommend serial access for installation and recovery. Do you also want
guest SSH in the first slice? For a visible prototype after the purpose
decision, use the real tracer canvas and test double. Show boot, ready,
stopped, delete confirmation and start failure on desktop and phone in Ink
and Paper.

## 6. Who starts, stops and owns a VM?

- **Recommended.** Define create, start, graceful stop, force stop, remove,
  inspect and attach console as typed actions. The server checks authority
  and writes the audit record. The infraternal agent calls a local,
  narrowly privileged runner. Give each operation a stable VM ID and a retry
  key. Persist desired and observed state and reconcile both after a restart.
  Check that the process belongs to the VM before touching it. Audit changes
  with host, actor, VM, action and outcome.
- **Alternative.** Start by discovering VMs that an operator already runs.
  This reduces the scope of lifecycle work. The operator still needs another
  tool to make and remove sandboxes.
- **Alternative.** Give the UI or CLI the native engine API. This exposes
  privileged and engine-specific options and bypasses the common access model.

I recommend managed Linux guests on explicitly enabled hosts first. Use the
same action definitions for UI and CLI. Should core support discovery-only
hosts in this slice as well?

## 7. What limits should the first release enforce?

I recommend an explicit quota on each participating host. Start testing
with a cap of 10 running guests and two boots at once, with a lower cap on
small hosts. Require an agreed CPU, RAM and storage budget per VM and for
the whole host. Count starting guests before launch. Bound queued requests,
log size, disk growth and snapshot space. Reserve resources for the host
and refuse new work once any budget is exhausted. Allow a user to see which
limit blocked the action. Set a stop time for temporary sandboxes and make
project retention explicit.

Should owners be able to raise the cap from the first release? I recommend
yes within a host safety reserve, after a real-workload trial shows what
happens during concurrent startup, disk pressure and host restart. An idle
50-guest count gives a ceiling for this small fixture. A product limit needs
the real workload and a failure test.
