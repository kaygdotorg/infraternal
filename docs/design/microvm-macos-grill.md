# Virtual Machines on Apple silicon

[Owner question on #673](https://git.kayg.org/kayg/infraternal/issues/673) · 2026-11-30

**Owner decision, 2026-11-30 (Q16).** Linux hosts use Cloud Hypervisor in
slice 1. Mac hosts use our own small signed helper on Apple's
Virtualization.framework in slice 2. Use vfkit as a runnable comparison.
Apple's Containerization and Shuru remain comparisons for a separate sandbox
or Linux container feature.

## Are these full VMs, and what can we limit?

Yes. A Mac-hosted machine boots its own arm64 Linux kernel with virtual CPUs,
memory and devices. It has a separate guest operating system and can use a
persistent disk. [Apple Linux VM sample](https://developer.apple.com/documentation/virtualization/running-linux-in-a-virtual-machine)

| Resource | What Apple's public API provides |
| --- | --- |
| vCPUs | `cpuCount` sets how many virtual CPUs the guest can use. Apple validates the count against the allowed range. This does not reserve physical cores or set a scheduling quota. [CPU count](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/cpucount) |
| Memory | `memorySize` sets the guest's physical addressable memory at boot. Apple reserves the corresponding virtual memory on the host and supplies pages as needed. This limits guest RAM. The host also uses memory for the VM process and virtual devices. [Memory size](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/memorysize) |
| Disk capacity | The backing image sets the guest block device's capacity. For a raw image, file offsets map directly to virtual disk offsets. A sparse image can use less space on the Mac than its advertised capacity. [Disk images](https://developer.apple.com/documentation/virtualization/vzdiskimagestoragedeviceattachment) |
| Memory balloon | The virtio balloon can request a lower guest memory target within the boot limit. A guest driver must return the pages. If it does not, the assigned memory stays the same. [Balloon device](https://developer.apple.com/documentation/virtualization/vzvirtiotraditionalmemoryballoondeviceconfiguration) · [Memory target](https://developer.apple.com/documentation/virtualization/vzvirtiotraditionalmemoryballoondevice/targetvirtualmachinememorysize) |
| CPU shares and fractional caps | The published VM configuration has a vCPU count. It exposes no CPU weights, shares or cap below one vCPU's worth of CPU time. [VM configuration](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration) |
| Disk I/O rates | The published block device and local image APIs expose the attachment and its cache and sync modes. They expose no IOPS or bytes-per-second limit. [Virtio block device](https://developer.apple.com/documentation/virtualization/vzvirtioblockdeviceconfiguration) · [Disk image options](https://developer.apple.com/documentation/virtualization/vzdiskimagestoragedeviceattachment) |

Our helper would validate the requested CPU count and RAM, create a
fixed-capacity disk image, and track configured capacity and actual host
use. It would check host memory and disk reserves before each start. It
could enable ballooning for guest images that support it. The helper would
offer whole vCPUs, a guest RAM limit and a virtual disk capacity. Hard
fractional CPU or disk I/O caps need a separate, proven mechanism.

## Which apps run?

On Apple silicon, Virtualization.framework boots an arm64 Linux kernel.
A Linux desktop with a virtual display can run arm64 GUI apps. Apple also
supports Intel binary translation inside an arm64 Linux guest. macOS 27
includes that feature directly. The launcher must enable it. That translates
Linux user programs. It does not boot an x86 kernel or supply missing kernel
drivers, OS frameworks or GPU features. Use a separately supported emulator
when the system itself needs an x86 CPU.
[Apple Linux guest](https://developer.apple.com/documentation/virtualization/running-linux-in-a-virtual-machine) ·
[Linux GUI](https://developer.apple.com/documentation/virtualization/running-gui-linux-in-a-virtual-machine) ·
[Intel binary translation](https://developer.apple.com/documentation/virtualization/running-intel-binaries-in-linux-vms)

A full macOS guest uses a compatible Apple restore image. Kido instead boots
KidoDarwin, a small Darwin system built from XNU and open-source user tools.
Its maintainers document that some arm64 command-line programs still lack
libraries or symbols. They exclude GUI apps, x86-only tools and Apple's
arm64e binaries. Test any important app in the actual guest and graphics
configuration before promising it works.
[Apple macOS guest](https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon) ·
[Kido compatibility](https://github.com/kido-sh/kido#what-runs)

## The three candidates the owner named

| Option | What it runs and how we could use it | State, performance and shipping |
| --- | --- | --- |
| **Kido** | Experimental CLI and OCI-style tooling from the independent Kido project. On Mac it starts its own small XNU-based Darwin guest with Virtualization.framework. The Linux host backend uses KVM or QEMU. Mac minimum 15. Its own networks need 26. A host-side runtime has to be signed with the virtualization entitlement. The documented interface is the CLI. | Supports image commits, filesystem export and OCI transfer. These keep disk data. I found no RAM resume or live move, and no comparable boot or host idle-memory figure. The README quotes a roughly 30 MB image download. It is a possible future Darwin CLI runner, not a Linux engine. Apache-2.0 covers the tool. Check KidoDarwin and any added runtime libraries separately before shipping images. [Project](https://github.com/kido-sh/kido) · [Usage and requirements](https://github.com/kido-sh/kido/blob/main/docs/usage.md) · [Licence](https://github.com/kido-sh/kido/blob/main/LICENSE) |
| **Shuru** | SuperHQ's Rust CLI and TypeScript SDK for Linux sandboxes. It uses Virtualization.framework on Apple silicon, macOS 14+. The default image is Debian arm64. It can use a custom kernel, initrd and root filesystem. The Linux backend has separate experimental KVM builds. The release CLI has an ad-hoc virtualization entitlement. It can launch a headless browser. Release source includes a Linux X11 screen-stream component. I did not verify an arbitrary desktop app, Intel translation or a macOS guest. | A run starts fresh from its image or checkpoint. A checkpoint stores frozen filesystem data. I found no guest RAM continuation or cross-host live move. Upstream describes about a second to boot with reflinks. I found no matching host footprint figure. Apache-2.0 for the tool, subject to guest image notices. Useful for repeatable commands. Long-lived machine management would need extra work. [v0.13.0 README](https://github.com/superhq-ai/shuru/blob/v0.13.0/README.md) · [Screen component](https://github.com/superhq-ai/shuru/blob/v0.13.0/crates/shuru-screen/README.md) · [Release signing](https://github.com/superhq-ai/shuru/blob/v0.13.0/.github/workflows/release.yml) · [Licence](https://github.com/superhq-ai/shuru/blob/v0.13.0/LICENSE) |
| **Apple container / Containerization** | Apple maintains both. `container` is an OCI CLI with system services. `Containerization` is an embeddable Swift package that uses Virtualization.framework on Apple silicon. Each container has an arm64 Linux VM with a small init. The package supports Intel Linux user programs via translation. Its Mac build requires macOS and Xcode 26. The CLI supports macOS 26+ and documents limited older operation. Its signed package needs an administrator for installation. I found no GUI desktop or macOS guest configuration in this OCI runtime. | Apple reports sub-second starts with its kernel and init. I found no comparable idle footprint or public full-state migrate API. OCI image transfer moves images. Treat volumes separately. Both repos are Apache-2.0. A Swift helper can embed the package with required Apple entitlements. Use the public VM API directly for a general guest. [CLI](https://github.com/apple/container) · [Swift package](https://github.com/apple/containerization) · [Memory and networking notes](https://github.com/apple/container/blob/main/docs/technical-overview.md) · [CLI licence](https://github.com/apple/container/blob/main/LICENSE) · [Package licence](https://github.com/apple/containerization/blob/main/LICENSE) |

## General VM engines and launchers

For a permissive tool or library, carry its licence and notices in both
the AGPL and commercial distributions. Check licences for guest kernels,
firmware, bundled images and helper processes separately. Use the Apple
framework supplied by the host OS. Ship only our own helper. The release
helper needs Apple's virtualization entitlement. Optional networking and
other host services can require additional permissions.
[Apple entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.virtualization) ·
[GNU licence compatibility](https://www.gnu.org/licenses/license-compatibility.html)

| Option | Integration, guests and host requirements | State and licence |
| --- | --- | --- |
| **Virtualization.framework / Code-Hex vz** | Apple system library, with Swift or Objective-C APIs. `vz` is an MIT Go binding that tracks the framework. A signed helper can start arm64 Linux headless or with a display, enable Intel Linux user-mode translation, or boot a compatible macOS IPSW. Linux APIs date to macOS 11 and macOS guest APIs to 12. Individual devices and features have newer minimums. | Apple documents pause, stop and configuration-dependent save and restore on 14+. Use matching guest configuration and backing files. I found no public cross-host live migration API. R1 on the M1 measured 217 ms to the marker, 99.3 MiB idle footprint, and about 85/272 ms to save and restore. [Apple API](https://developer.apple.com/documentation/virtualization) · [Save and restore](https://developer.apple.com/videos/play/wwdc2023/10007/) · [Go bindings](https://github.com/Code-Hex/vz) |
| **vfkit** | Go CLI maintained by the CRC project. It uses the `vz` binding on macOS 12+. The signed release helper supports direct kernel/initrd or EFI, virtio devices, Linux display or headless serial, and macOS guests with the supported graphics configuration. The local REST API can use a Unix socket. It is an external launcher with reusable Go configuration code. No foreign-architecture kernel under VZ. | Apache-2.0. Start, pause, resume and stop are documented. Save and restore API is an open request. Keep disk images and VM config for compatible cold moves. No published like-for-like boot or idle-memory measurement found. [v0.6.4 CLI/API](https://github.com/crc-org/vfkit/blob/v0.6.4/doc/usage.md) · [Save/restore tracking](https://github.com/crc-org/vfkit/issues/449) · [Licence](https://github.com/crc-org/vfkit/blob/v0.6.4/LICENSE) |
| **libkrun / krunkit** | Rust library with a C ABI and a separate launcher. It uses Hypervisor.framework on Apple silicon and KVM on Linux. The stable line primarily runs Linux. macOS 14+ for krunkit. It can expose virtio GPU and headless devices. I did not verify a complete desktop display, an Intel kernel or a macOS guest. The host executable needs Hypervisor.framework signing. | Both tools are Apache-2.0. An upstream macOS snapshot prototype is open. I found no stable full-state or live move interface and no comparable boot or memory figures. [Library](https://github.com/libkrun/libkrun) · [Launcher](https://github.com/libkrun/krunkit) · [Snapshot proposal](https://github.com/libkrun/libkrun/issues/748) · [Apple Hypervisor entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.hypervisor) |
| **QEMU** | Mature external CLI with QMP. Use Hypervisor.framework to accelerate arm64 on arm64. Use TCG for a foreign CPU, including whole x86 Linux guests. QEMU has graphical and serial devices. I did not verify a supported current macOS guest path in the CLI. Use the entitlement required by the chosen signed HVF build. The minimum macOS version depends on that build. | GPLv2 for the program as a whole. Use as a separate program and meet its source and notice duties if we ship it. QEMU documents state and disk migration generally. I found no matched proof for migrating HVF state across Macs. R1's QEMU timing was Linux KVM, outside this comparison. [Host accelerators](https://www.qemu.org/docs/master/system/introduction.html) · [Migration](https://www.qemu.org/docs/master/devel/migration/main.html) · [Licence](https://github.com/qemu/qemu/blob/master/LICENSE) |
| **Lima** | CNCF project with a CLI and Go components for guest templates and management. The VZ driver uses Apple virtualization on 13+, offers Intel Linux user-mode translation, and boots native guest kernels. QEMU can emulate x86 guests. The project also documents a hybrid x86 accelerator and optional krunkit. It is mainly a managed Linux developer VM tool. GUI and macOS guest support vary by template and release. | Apache-2.0. Snapshots and hardware support depend on the driver. VZ uses a signed binary and optional networking helpers. I found no matched cross-host or microVM measurement. [VZ](https://lima-vm.io/docs/config/vmtype/vz/) · [Other architectures](https://lima-vm.io/docs/config/multi-arch/) · [Snapshots](https://lima-vm.io/docs/reference/limactl_snapshot/) · [Licence](https://github.com/lima-vm/lima/blob/master/LICENSE) |
| **Tart** | OpenAI-maintained Apple Virtualization.framework CLI for CI and automation. Apple silicon on macOS 13+. It runs arm64 Linux and macOS from images, supports graphical and headless Linux operation, and uses signed entitlements. Image registry workflows, cloning and packaging are more developed than those of a small VM helper. | Compatible configs can save state on macOS 14+. OCI images and VM bundles can be copied. I found no cross-host live move or matching boot/memory figure. Current source uses FSL-1.1-ALv2 with a delayed Apache grant. Its competition restriction rules out adopting the current code as an AGPL dependency. Any external integration needs a terms review. [Project](https://github.com/openai/tart) · [Suspend implementation](https://github.com/openai/tart/blob/main/Sources/tart/Commands/Run.swift) · [Licence](https://github.com/openai/tart/blob/main/LICENSE) |
| **Lume** | TryCua's MIT Swift framework and CLI with an optional local API. It uses Apple Virtualization.framework for native arm64 Linux and macOS VMs and can expose a desktop over VNC. Its documented macOS presets target 15 and later. The exact minimum for the current CLI and optional host services depends on the build. Sign the host component for virtualization. | Sources and guest images carry separate terms. The project documents image packing and cloning. I did not confirm portable RAM state, a live move or matching boot/memory measurements. Keep optional telemetry disabled in any evaluation. [Project and build](https://github.com/trycua/cua/tree/main/libs/lume) · [Licence](https://github.com/trycua/cua/blob/main/LICENSE) |
| **Multipass** | Canonical's Linux VM manager and CLI. On macOS 14+ it defaults to QEMU and offers an Apple VZ driver. It launches Ubuntu instances on Apple silicon. It ships a managed daemon and is oriented around headless Linux machines. I did not confirm x86 emulation support in its Mac product or guest macOS support. | GPL-3.0 source. A separate user-installed CLI is a possible integration, subject to distribution terms. It has snapshots on supported drivers. The normal installer adds services. I found no matching performance or live move data. [Mac install and drivers](https://github.com/canonical/multipass/blob/main/docs/how-to-guides/install-multipass.md) · [Project and licence](https://github.com/canonical/multipass) |

## Other tools and products

Most tools here add another management layer. They are useful to understand
which guest features are possible. None offers a like-for-like measured
boot and idle footprint for the round-1 fixture. Snapshots below mean disk
or local paused state unless the source explicitly says otherwise.

| Option | Fit for Linux on Apple silicon | State and shipping |
| --- | --- | --- |
| **UTM** | Open-source GUI app from the UTM project, with scripting support. It can use Apple VZ for arm64 Linux and macOS, or QEMU/HVF/TCG for acceleration and whole x86 emulation. Boot and graphics features depend on that choice. The current guide identifies v4.7.5 as the last macOS 11 release. Confirm the selected app build's newer minimum. | Supports snapshot or suspend options according to backend and bundle export. Its app code is Apache-2.0 and QEMU retains its licence. Signed app and helpers. I found no live cross-host proof. [Architecture](https://github.com/utmapp/UTM/blob/main/Documentation/Architecture.md) · [Install and feature guide](https://docs.getutm.app/installation/macos/) · [Licence](https://github.com/utmapp/UTM/blob/main/LICENSE) |
| **VirtualBuddy** | Gui Rambo's BSD-2-Clause signed app and `vbctl`. macOS 14+ on Apple silicon. Uses Apple virtualization. Boots Linux desktop arm64 and compatible macOS guests. It ships several signed helpers. I did not confirm Intel translation support. | Documented duplication and save/resume on supported guests. No cross-host live move found. A user-installed app can be driven for desktop testing. [Project, requirements and signing](https://github.com/insidegui/VirtualBuddy) · [Licence](https://github.com/insidegui/VirtualBuddy/blob/main/LICENSE) |
| **EZVM / virt-macos / vzcli** | Smaller independent VZ front ends. EZVM is a notarized macOS 27+ GUI with a local CLI, Linux arm64 and macOS. virt-macos is a signed macOS 13+ Linux arm64 CLI. vzcli is a signed macOS 13-era app and CLI for Linux and macOS arm64. Guest display is documented for each. I found no proof of an x86 guest. | EZVM documents snapshots and import/export. I did not confirm full-state portability or save/restore for the other two. Treat these as independently maintained tools. EZVM and virt-macos use MIT. vzcli lists Apple's sample-code terms and Apache-2.0. Review the selected release and dependencies before shipping. [EZVM](https://github.com/everettjf/ezvm) · [virt-macos](https://github.com/navicore/virt-macos) · [vzcli](https://github.com/jdork0/vzcli) |
| **Colima / Podman machine** | Colima (MIT) manages Linux container runtimes through Lima on macOS 13+. Podman machine (Apache-2.0) manages a Linux VM using a selected provider, including vfkit and libkrun on supported Macs. Native arm64 and x86 user-mode support depend on the driver. These are CLI-managed Linux machines for containers. | No general Mac guest or matched snapshot/live move claim. Keep volumes separate. Entrypoint and signing requirements follow the selected provider. [Colima source](https://github.com/abiosoft/colima) · [Colima requirements](https://github.com/abiosoft/colima/blob/main/docs/FAQ.md) · [Podman machine](https://docs.podman.io/en/latest/markdown/podman-machine.1.html) |
| **Incus-spawn / luhmen** | Independent CLI projects. Incus-spawn runs isolated Linux workstations and uses vfkit on Mac. luhmen runs an arm64 Linux VM through Lima/VZ, then optional nested Firecracker on supported M3+ Macs. Its documented Mac support starts at 14 for its outer VM. Both are Linux workloads. This adds another launch and network layer. | Both projects use Apache-2.0. Check the licences of the bundled components separately. I found no comparable host idle/boot figure, confirmed portable VM snapshot or cross-host live move. [Incus-spawn](https://github.com/Sanne/incus-spawn) · [luhmen](https://github.com/stoopid-computers/luhmen) |
| **OrbStack / Docker Desktop** | Vendor desktop products with CLIs. OrbStack manages Linux distributions and Docker and documents Intel binary translation. Docker Desktop presents Linux containers and supports Apple VZ with translation. New Docker VMM releases use Docker's own monitor. Its earlier versions used libkrun. Neither is an embeddable general VM library. Use each vendor's host OS policy and signed app. | Vendor terms restrict redistribution and set commercial-use terms. Do not bundle them. Their images, volumes and product benchmarks do not prove full-state migration or our host footprint. I did not confirm the low-level OrbStack VMM details for the current release. [OrbStack Linux](https://docs.orbstack.dev/machines/) · [OrbStack licensing](https://docs.orbstack.dev/faq) · [Docker VMMs](https://docs.docker.com/desktop/features/vmm/) · [Docker host requirements and terms](https://docs.docker.com/desktop/setup/install/mac-install/) |
| **Parallels Desktop / Ego VM** | Vendor GUI products. Parallels documents ARM Linux and macOS VM support and a limited x86 emulation path on some editions. Its v27 docs list compatible macOS 26/27 hosts. Ego VM uses its own monitor on Hypervisor.framework, advertises Linux GUI and Windows arm64, and requires macOS 15+. Its vendor material also describes Apple-framework macOS guests. | Separate licensed tools and signed apps. Ego advertises suspend and resume and publishes its own benchmarks. I could not verify redistribution rights, entitlement sets, comparable latency or cross-host live moves for these products. [Parallels requirements](https://kb.parallels.com/en/124223) · [Parallels limits](https://kb.parallels.com/en/128914) · [Ego specs](https://ego.com/specs/) · [Ego guide](https://ego.com/manual/welcome/) |
| **VMware Fusion / VirtualBox** | Established desktop apps with command-line tools. Fusion on Apple silicon runs arm64 guests including Linux desktops. Oracle's macOS arm64 backend calls Hypervisor.framework. VirtualBox 7.2 supports arm64 Linux from macOS 13. The documented ARM guest lists exclude x86 and macOS. I did not verify Fusion's current framework calls or minimum host version. | Snapshots exist. Oracle documents a saved-state incompatibility between 7.1 and 7.2 on arm64. I found no comparable boot or memory numbers or live move evidence here. Both use vendor installers. Fusion allows commercial use under its terms. Review redistribution separately. VirtualBox base uses GPLv3 and its Extension Pack has separate terms. [Fusion guest support](https://knowledge.broadcom.com/external/article/315602/) · [Fusion commercial use](https://blogs.vmware.com/cloud-foundation/2024/11/11/vmware-fusion-and-workstation-are-now-free-for-all-users/) · [VirtualBox host and guest support](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/installation.html) · [VirtualBox source](https://github.com/VirtualBox/virtualbox) · [Saved state](https://docs.oracle.com/en/virtualization/virtualbox/7.2/relnotes/relnotes-rn-features.html) · [VirtualBox terms](https://github.com/virtualbox/virtualbox-website/blob/main/wiki/Licensing_FAQ.md) |
| **Finch / Rancher Desktop** | AWS's Finch is a CLI for containers. SUSE's Rancher Desktop is a desktop app with a CLI for containers and Kubernetes. Both use Lima to run Linux on Apple silicon. Check the selected build and Lima driver for the macOS minimum, translation support and signing requirements. Neither documents a general graphical or macOS guest. | Apache-2.0 project code. Evaluate bundled runtimes separately. The projects document normal install and management paths. I found no comparable boot or footprint data or cross-host VM move. [Finch source](https://github.com/runfinch/finch) · [Rancher Desktop source](https://github.com/rancher-sandbox/rancher-desktop) · [Rancher Desktop install](https://docs.rancherdesktop.io/getting-started/installation/) |

I could not verify a current public release for Dome as a separate tool.

## Measurement

The dedicated Mac VM presented `VirtualMac2,1` on macOS 26.5.2 and
`kern.hv_support=0`. The round-1 probe also recorded
`VZVirtualMachine.isSupported=false` in that environment. Apple documents
nested virtualization on M3 and later. The owner approved a headless offline
run on the measurement M1.
[Apple nested virtualization](https://developer.apple.com/documentation/virtualization/vzgenericplatformconfiguration/isnestedvirtualizationsupported) ·
[Round-1 measurement receipt](https://git.kayg.org/kayg/infraternal/issues/673#issuecomment-110014)

| Launcher | Ready marker | Host footprint | Result |
| --- | --- | --- | --- |
| Apple Virtualization.framework (round 1) | 217 ms | 99.3 MiB | Direct API baseline with the round-1 guest. |
| vfkit 0.6.4 (this round) | 147.85 ms median, 133.69–912.47 ms across 10 starts | 45.80 MiB median total, including 5.79 MiB in vfkit and about 40.03 MiB in Apple's VM process | All 10 reached the Linux console marker. The first start was 912.47 ms. |
| Shuru 0.13.0 (this round) | No sample | No sample | Apple rejected the storage device attachment at both 96 and 256 MiB. |

The M1 ran macOS 27.2.1. Both tools ran as a regular user from a private
temporary directory. The runs used one vCPU and no guest NIC or host share.
vfkit used 96 MiB, the Shuru release's arm64 kernel, and a small BusyBox
initramfs. Time ran from process launch to a serial shell-ready marker.
Footprint sums the launcher and Apple's VM process. The guest fixture
differs from round 1, so the timings do not isolate launcher overhead.
Shuru used its release kernel, initramfs and writable Debian disk. It validated
the VM configuration and failed at Apple's start call. The evidence does not
establish the cause or whether Shuru starts with a different fixture. A repeat
on a dedicated Mac with writable disk and the stock Shuru setup is the next
check if a sandbox comparison is needed.

The pinned releases passed checksum and code signature checks. The vfkit
binary carried a developer-team signature. Shuru carried an ad-hoc signature.
Both carried the Apple virtualization entitlement. The fixture removed its
scratch and lock and reported zero remaining child or newly spawned VM
processes. The quarantine prompt agent showed no change.
[vfkit release](https://github.com/crc-org/vfkit/releases/tag/v0.6.4) ·
[Shuru release](https://github.com/superhq-ai/shuru/releases/tag/v0.13.0)
