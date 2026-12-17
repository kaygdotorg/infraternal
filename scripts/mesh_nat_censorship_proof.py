#!/usr/bin/env python3
"""Run two real mesh nodes through emulated NATs and censoring networks, without root.

What this is for
----------------
The mesh promises direct paths between hosts. Real hosts sit behind home
routers, carrier-grade NAT (CGNAT), double NAT, and networks that block or
inspect UDP. This harness builds each of those networks out of Linux network
namespaces, veth links and nftables NAT rules, starts two real `infraternal
agent` processes inside it, hands them the snapshot the production coordinator
would compute, and measures what happens:

* whether a direct path forms, and the time from snapshot to first packet;
* round-trip p50 at rest and p99 under a saturating TCP transfer;
* TCP throughput through the tunnel;
* how long the path takes to recover after the NAT rebinds mid-flow;
* what `infraternal mesh peers` tells the person when there is no path.

How to run it
-------------
It needs no root and no sudo. The outer process starts one rootless user,
network and mount namespace per profile (`unshare -Urnm`). Inside, it is root
over that private network stack only, so the NAT and conntrack it drives are
the real kernel ones, yet nothing on the host changes. Each profile has a
hard five-minute cap.

    scripts/mesh_nat_censorship_proof.py --binary /abs/infraternal \
        --coordinator /abs/coordinator_fixture --scratch /abs/private-dir \
        --report /abs/report.json [--scenario NAME ...]

`--list` prints the profile catalogue as JSON.

The production coordinator model
--------------------------------
In production a node's published endpoint is the source IP the server sees on
the node's control connection plus the node's *local* UDP listen port. There is
no reflexive (STUN-like) port discovery and no LAN candidate. The harness
publishes exactly that pair: the public address of the node's outermost NAT and
the node's own listen port. Anything that works here works because the product
and the NAT allow it, not because the harness peeked at a mapping.

The product model (#515)
------------------------
`--model product` runs the shipped candidate code instead of publishing anything itself. A
third real node, the server's own node, sits on the public core. Every node answers the real
candidate identity probe (its LAN address comes from its own routing table), and every five
seconds the harness reads the server node's real peer table and hands it to the coordinator
fixture, which runs the server's observation and republication code. The harness applies
whatever snapshot results, as the coordinator's workers would. It first lets the server observe
both nodes while Access still denies the pair (the steady state of a long-lived mesh), then
opens the pair and measures, so its numbers are comparable with the candidates model. A rebind
gets no help: the new mapping reaches the peer only through the server's next observation.

The relay model (D402)
----------------------
`--model relay` is the candidates model plus the relay manager's first slice. A third real node
sits on the public core and serves the relay role, exactly as the server's own node does: it
gets `mesh.relays` with a relay leaf from a disposable CA and answers with its bound UDP port.
Both measured nodes get `mesh.relays` naming that relay, and a host leaf from the same CA
through the test-only `INFRATERNAL_TEST_RELAY_HOST_LEAF` hook (so the binary under test must be
built with `infraternal-plugin-mesh/test-support`). Their relay manager relays a pair that has
no handshake 5.5 s after its configuration was installed. Each row records whether the pair
went direct or through the relay, why, and what the relay counted. `--relay-fixture` names the
`relay_fixture` example that issues the certificates. A host serves the relay role only while
its own verified roster tags it `relay` (D491), so the relay node starts with an identity folder,
is first asked to serve without a roster (and must be refused), and stops.

Every model anchors its nodes (#801 U5): a node with no roster admits no mesh peer. Each node
starts once with an identity folder to make its keys and stops; the test roster helpers
(`--roster-host-fixture` and `--roster-genesis-fixture`, both built with the debug-only
`test-only-roster-genesis` feature) sign a genesis that holds no node and add each node by one
admin-signed `AddMachine` change whose possession proof the node signed over its whole record,
the relay node's record carrying its `relay` tag (#1134). Each node verifies and keeps the
genesis with every change in its folders; the real starts then load it from disk, on the
infraternal agent's normal start path. The relay node's tag comes from that signed change
alone: an `AddMachine` carries no capability report, and nothing here claims one authorized
the tag. To enable TCP 443 too,
build the CLI with `mesh-transport-proof` and pass the server's
`mesh_relay_https_fixture` example as `--relay-https-fixture`. The example serves
the app's HTTPS route on the fixture core with no route to the host network.
`--block-quic-relay` drops only traffic to the QUIC relay's port for a matched
comparison of QUIC and HTTPS on the same NAT profile. `--quic-cuts 20` makes
20 fresh symmetric-NAT pairs, waits for the TCP standby on both nodes, and drops
the only QUIC carrier while the pair is carrying traffic.
`--direct-cuts 20` makes 20 full-cone pairs and cuts direct UDP after each pair
has been idle. Only the sender starts traffic after the cut. Every machine runs
the GotaTun engine (#260).
Use `--direct-case` to exercise traffic from both ends, coordinator unavailability,
or a healthy path with 1% loss and 200 ms jitter. The inherited control fixture can
forward private wakes for the already admitted pair.

Functional mode (the gate)
--------------------------
Without flags, the direct-cut cases also judge time: the first reply after a cut, a
restart or a stall must come within 2 s. That is a measurement and only means something
on a quiet machine. The `mesh carrier recovery` gate row passes `--functional` because it
runs on shared, loaded CI hosts (docs/ENGINEERING.md P3, #798). In that mode every wait
for an event the case expects (a reply through the relay, a candidate link, a saved-list
commit) has one generous overall timeout, `FUNCTIONAL_EVENT_TIMEOUT_SECONDS`, and the
verdict checks what happened, not how fast. The rows still print every latency. On a
quiet host the first reply after a cut takes about 1.5 s. Under load it has taken 4 s,
and the old 2 s window then failed working paths. Windows in which something must *not*
happen (an unproved list must not commit, an idle candidate must stay quiet) and the
waits for product timers to expire stay as they are in both modes.
When a case fails, the outer process prints the tail of each node's log, so the gate
log shows the failure even though the gate deletes its scratch directory.

NAT model
---------
Every router is described by a `Nat`: how it maps (endpoint-independent with an
optional port offset, or symmetric with a fresh random port per destination),
how it filters inbound packets (endpoint-independent, address-dependent or
address-and-port-dependent, after RFC 4787), whether it hairpins, and its UDP
mapping timeout. Endpoint-independent mappings are a fixed nft map from the
inside (address, port) to the outside port, so a "port-preserving" NAT and a
"port-translating" CGNAT differ only by that offset.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import queue
import re
import runpy
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

os.environ["PATH"] = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin"

# Every profile must finish inside this many seconds, set by the owner's brief (#483).
PROFILE_CAP_SECONDS = 300
# The production handshake retries every 5 s; 75 s leaves room for a 30 s conntrack clash to clear.
FIRST_PACKET_TIMEOUT_SECONDS = 75.0
# How long a rebind may take before the harness records "did not recover".
REBIND_TIMEOUT_SECONDS = 90.0
# How long the loaded TCP stream runs.
LOAD_SECONDS = 8.0
# Cover the direct selector's dwell and the two handshake attempts while driving traffic.
DPI_LOAD_SECONDS = 24.0
# Span the existing WireGuard keepalive interval when comparing idle costs.
DIRECT_CUT_IDLE_SECONDS = 30
# In functional mode, the one overall timeout for any event a case expects. It is about
# ten times the quiet-host latency, and well inside the profile cap.
FUNCTIONAL_EVENT_TIMEOUT_SECONDS = 15.0
# Set from `--functional` in main(), in both the outer and the inner process (module docs).
FUNCTIONAL = False
# How many lines of each node's log a failed case prints.
FAILURE_LOG_LINES = 40
# The documentation prefix that plays the public internet.
CORE_PREFIX = "198.51.100"
# Where the server's own node sits on the public core in the product model.
SERVER_ADDRESS = f"{CORE_PREFIX}.10"
# The server's presence poll interval (crates/plugins/mesh/src/presence.rs `POLL`).
PRESENCE_POLL_SECONDS = 5.0
# How long the server watches both nodes before the pair is opened: one 25 s keepalive plus two polls.
WARMUP_SECONDS = 35.0


def event_wait(budget: float) -> float:
    """How long to wait for an event the case expects.

    A measuring run uses the case's own `budget`, so a slow event fails it. Functional
    mode waits up to `FUNCTIONAL_EVENT_TIMEOUT_SECONDS`, because a loaded host must not
    fail a path that works (module docs). Every caller stops as soon as the event comes,
    so the longer timeout costs nothing when the case passes.
    """
    return FUNCTIONAL_EVENT_TIMEOUT_SECONDS if FUNCTIONAL else budget


def within(milliseconds: float | None, budget_ms: float) -> bool:
    """Whether a measured latency happened, and, in a measuring run, came within `budget_ms`."""
    return milliseconds is not None and (FUNCTIONAL or milliseconds <= budget_ms)


@dataclass(frozen=True)
class Nat:
    """One router's NAT behaviour.

    `mapping` is "eim" (endpoint-independent: one outside port per inside
    socket, whatever the destination) or "apdm" (address-and-port-dependent,
    "symmetric": a new random outside port for every destination).
    `port_offset` shifts every EIM outside port; 0 keeps the inside port, which
    is what most home routers do when the port is free, and a non-zero offset
    models a CGNAT that hands out ports from its own block.
    `filtering` is "eif" (anyone may send to a mapping: "full cone"), "adf"
    (only addresses the inside host has sent to) or "apdf" (only the exact
    address and port it has sent to). Symmetric NATs always filter as "apdf".
    """

    mapping: str = "eim"
    filtering: str = "apdf"
    port_offset: int = 0
    hairpin: bool = False
    udp_timeout: int = 60


@dataclass(frozen=True)
class Scenario:
    """One network profile: the NAT tiers on each side plus any censorship.

    `side_a` and `side_b` list routers from the node outwards; an empty list
    puts the node straight on the public network. With `same_nat` both nodes
    share the single router in `side_a`.

    `ipv6` lists the sides ("A", "B") that also get global IPv6 (#1085): no NAT,
    a stable global address on the node, and a stateful firewall on its router
    that drops new inbound IPv6 (`render_ipv6_firewall`), the way home and
    mobile IPv6 is usually set up. Only sides with at most one router.

    `control_ipv6` lists the IPv6 sides whose control connection reaches the
    server over IPv6, so the server sees their /64 and vouches for their global
    address (`candidates::vouched_global`); the others connect over IPv4 and
    publish no global address.
    """

    name: str
    summary: str
    side_a: tuple[Nat, ...] = (Nat(),)
    side_b: tuple[Nat, ...] = (Nat(),)
    cgnat_tiers: tuple[int, ...] = ()
    same_nat: bool = False
    udp_blocked: bool = False
    tcp_ports: tuple[int, ...] = ()
    dpi_handshakes: bool = False
    wan_mtu: int | None = None
    block_icmp: bool = False
    idle_expiry_seconds: int = 0
    delay_ms: int = 15
    jitter_ms: int = 2
    loss_percent: float = 0.0
    ipv6: tuple[str, ...] = ()
    control_ipv6: tuple[str, ...] = ()


HOME = Nat()
FULL_CONE = Nat(filtering="eif")
ADDRESS_RESTRICTED = Nat(filtering="adf")
SYMMETRIC = Nat(mapping="apdm")
# RFC 6888 asks CGNATs for endpoint-independent mapping; most hand out ports from their own block.
CGNAT = Nat(port_offset=20_000, udp_timeout=30)
CGNAT_PRESERVING = Nat(udp_timeout=30)

# The owner's list (#483), plus the variants that separate one cause from another.
SCENARIOS = (
    Scenario("full-cone-both", "both sides endpoint-independent mapping and filtering", (FULL_CONE,), (FULL_CONE,)),
    Scenario("address-restricted-both", "EIM, address-dependent filtering", (ADDRESS_RESTRICTED,), (ADDRESS_RESTRICTED,)),
    Scenario("port-restricted-both", "EIM, address-and-port-dependent filtering (typical Linux home router)", loss_percent=0.2),
    Scenario("symmetric-one-side-vs-port-restricted", "A symmetric, B port-restricted", (SYMMETRIC,), (HOME,)),
    Scenario("symmetric-one-side-vs-full-cone", "A symmetric, B full cone", (SYMMETRIC,), (FULL_CONE,)),
    Scenario("symmetric-both", "both symmetric", (SYMMETRIC,), (SYMMETRIC,)),
    Scenario(
        "cgnat-both",
        "nodes on 100.64/10 behind port-translating CGNAT, 30 s UDP timeout, no hairpin",
        (CGNAT,), (CGNAT,), cgnat_tiers=(0,), delay_ms=30, jitter_ms=5,
    ),
    Scenario(
        "cgnat-both-port-preserving",
        "as cgnat-both, but the CGNAT keeps the inside port",
        (CGNAT_PRESERVING,), (CGNAT_PRESERVING,), cgnat_tiers=(0,), delay_ms=30, jitter_ms=5,
    ),
    Scenario(
        "cgnat-idle-35s",
        "port-preserving CGNAT, 30 s UDP timeout, path idle 35 s before traffic",
        (CGNAT_PRESERVING,), (CGNAT_PRESERVING,), cgnat_tiers=(0,), idle_expiry_seconds=35,
    ),
    Scenario("double-nat-one-side", "A home NAT behind CGNAT; B home NAT", (HOME, CGNAT), (HOME,), cgnat_tiers=(1,)),
    Scenario("double-nat-both", "home NAT behind CGNAT on both sides", (HOME, CGNAT), (HOME, CGNAT), cgnat_tiers=(1,), delay_ms=30),
    Scenario("same-nat-hairpin-on", "both nodes behind one router that hairpins", (Nat(hairpin=True),), (), same_nat=True),
    Scenario("same-nat-hairpin-off", "both nodes behind one router without hairpin", (HOME,), (), same_nat=True),
    Scenario("udp-blocked", "all UDP dropped at both edges", udp_blocked=True),
    Scenario("tcp-80-443-only", "only TCP 80 and 443 leave either network", udp_blocked=True, tcp_ports=(80, 443)),
    Scenario("dpi-wireguard-handshake", "edges drop UDP payloads shaped like handshake types 1 and 2 (148 and 92 bytes)", dpi_handshakes=True),
    Scenario("mtu-576-icmp-blocked", "WAN MTU 576 and all ICMP dropped (PMTU black hole)", wan_mtu=576, block_icmp=True),
    Scenario(
        "ipv6-both-control-over-ipv6",
        "both nodes behind port-translating CGNAT for IPv4, both with global IPv6 behind stateful firewalls, "
        "both reaching the server over IPv6: the pair goes direct over IPv6",
        (CGNAT,), (CGNAT,), cgnat_tiers=(0,), delay_ms=30, jitter_ms=5, ipv6=("A", "B"), control_ipv6=("A", "B"),
    ),
    Scenario(
        "ipv6-both-behind-cgnat",
        "as ipv6-both-control-over-ipv6, but both reach the server over IPv4: nothing vouches for "
        "their IPv6 addresses, so the pair must stay on IPv4",
        (CGNAT,), (CGNAT,), cgnat_tiers=(0,), delay_ms=30, jitter_ms=5, ipv6=("A", "B"),
    ),
    Scenario(
        "ipv6-one-side-behind-cgnat",
        "as ipv6-both-control-over-ipv6, but only A has IPv6: the pair must stay on IPv4",
        (CGNAT,), (CGNAT,), cgnat_tiers=(0,), delay_ms=30, jitter_ms=5, ipv6=("A",), control_ipv6=("A",),
    ),
    Scenario(
        "mapping-expiry-10s",
        "port-restricted, 10 s UDP timeout (below the 25 s keepalive), idle 40 s",
        (Nat(udp_timeout=10),), (Nat(udp_timeout=10),), idle_expiry_seconds=40,
    ),
)


def scenario_named(name: str) -> Scenario:
    """Return a profile by name, or explain which name is unknown."""
    for scenario in SCENARIOS:
        if scenario.name == name:
            return scenario
    raise ValueError(f"unknown scenario {name!r}")


def run(*arguments: str, input_data: str | None = None, check: bool = True, timeout: float = 30) -> str:
    """Run one command, returning stdout and raising with stderr when it fails."""
    result = subprocess.run(arguments, input=input_data, capture_output=True, check=False, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(arguments)} failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


def ns(namespace: str, *arguments: str, input_data: str | None = None, check: bool = True) -> str:
    """Run one command inside a named namespace of this private network world."""
    return run("ip", "netns", "exec", namespace, *arguments, input_data=input_data, check=check)


def apply_nft(namespace: str, program: str) -> None:
    """Parse-check one nft program, then install it."""
    ns(namespace, "nft", "--check", "-f", "-", input_data=program)
    ns(namespace, "nft", "-f", "-", input_data=program)


# ---------------------------------------------------------------------------
# nft rendering. Pure functions, unit-tested in scripts/test_mesh_nat_censorship_proof.py.
# ---------------------------------------------------------------------------


@dataclass
class Router:
    """One NAT box: its namespace, interfaces, addresses and the hosts it serves.

    `inside` maps each served host's inside address to its UDP mesh port as
    seen on the router's LAN side (after any inner NAT). `outside_ports` is the
    EIM mapping this router applies; the harness fills it when it renders.
    """

    namespace: str
    nat: Nat
    lan: str
    wan: str
    lan_subnet: str
    public_address: str
    edge: bool
    inside: dict[str, int] = field(default_factory=dict)
    rebinds: int = 0

    def outside_port(self, inside_address: str) -> int:
        """Return the EIM outside port for one served host, including rebinds and collisions."""
        port = self.inside[inside_address]
        mapped = (port + self.nat.port_offset + 1000 * self.rebinds - 1) % 64_511 + 1025
        mapped = mapped if self.nat.port_offset or self.rebinds else port
        taken = [self.outside_port(other) for other in sorted(self.inside) if other < inside_address]
        while mapped in taken:
            mapped += 1
        return mapped


def render_router(router: Router, scenario: Scenario) -> str:
    """Render one router's complete nft table: NAT, inbound filtering, hairpin and censorship."""
    nat = router.nat
    pre: list[str] = []
    post: list[str] = []
    forward: list[str] = []
    sets: list[str] = []
    if nat.mapping == "eim":
        pairs = ", ".join(
            f"{address} . {port} : {router.public_address} . {router.outside_port(address)}"
            for address, port in sorted(router.inside.items())
        )
        if pairs:
            post.append(f'  oifname "{router.wan}" meta l4proto udp snat ip to ip saddr . udp sport map {{ {pairs} }}')
        # Inbound: EIF forwards any sender to the mapping; ADF only a sender address the host has used.
        if nat.filtering in ("eif", "adf"):
            if nat.filtering == "adf":
                sets.append(f" set contacted {{ type ipv4_addr; flags dynamic,timeout; timeout {nat.udp_timeout}s; }}")
                forward.append(
                    f'  iifname "{router.lan}" oifname "{router.wan}" meta l4proto udp update @contacted {{ ip daddr }}'
                )
            for address, port in sorted(router.inside.items()):
                guard = "ip saddr @contacted " if nat.filtering == "adf" else ""
                pre.append(
                    f'  iifname "{router.wan}" ip daddr {router.public_address} {guard}'
                    f"udp dport {router.outside_port(address)} dnat ip to {address}:{port}"
                )
        if nat.hairpin:
            for address, port in sorted(router.inside.items()):
                pre.append(
                    f'  iifname "{router.lan}" ip daddr {router.public_address} '
                    f"udp dport {router.outside_port(address)} dnat ip to {address}:{port}"
                )
            if pairs:
                post.append(
                    f'  iifname "{router.lan}" oifname "{router.lan}" ct status dnat meta l4proto udp '
                    f"snat ip to ip saddr . udp sport map {{ {pairs} }}"
                )
    elif nat.mapping == "apdm":
        post.append(f'  oifname "{router.wan}" meta l4proto udp masquerade fully-random')
    else:
        raise ValueError(f"unknown mapping {nat.mapping!r}")
    # Everything else (ICMP, TCP) leaves through an ordinary masquerade.
    post.append(f'  oifname "{router.wan}" ip saddr {router.lan_subnet} masquerade')
    if router.edge:
        forward.extend(censorship_rules(scenario, router))
    policy = "drop" if router.edge and scenario.tcp_ports else "accept"
    lines = ["table ip j536 {", *sets]
    if pre:
        lines += [" chain pre { type nat hook prerouting priority dstnat; policy accept;", *pre, " }"]
    lines += [" chain post { type nat hook postrouting priority srcnat; policy accept;", *post, " }"]
    lines += [f" chain forward {{ type filter hook forward priority filter; policy {policy};", *forward, " }"]
    # A router never answers unsolicited UDP itself; real routers stay silent instead of sending port-unreachable.
    lines += [
        " chain input { type filter hook input priority filter; policy accept;",
        f'  iifname "{router.wan}" meta l4proto udp drop',
        " }",
    ]
    if router.edge and scenario.block_icmp:
        lines += [" chain output { type filter hook output priority filter; policy accept;", "  ip protocol icmp drop", " }"]
    lines.append("}")
    return "\n".join(lines) + "\n"


def censorship_rules(scenario: Scenario, router: Router) -> list[str]:
    """Return the forward-chain rules that make this edge router a censor."""
    rules: list[str] = []
    if scenario.block_icmp:
        rules.append("  ip protocol icmp drop")
    if scenario.dpi_handshakes:
        rules.extend(f"  {rule}" for rule in dpi_drop_rules())
    if scenario.tcp_ports:
        ports = ", ".join(str(port) for port in scenario.tcp_ports)
        rules += [
            "  ct state established,related accept",
            f"  iifname \"{router.lan}\" tcp dport {{ {ports} }} accept",
            "  ip protocol icmp accept",
        ]
    if scenario.udp_blocked:
        rules.append("  meta l4proto udp drop")
    return rules


def render_ipv6_firewall(router: Router) -> str:
    """Render the stateful IPv6 firewall of one side's router (#1085).

    IPv6 needs no NAT, so the router only forwards. Like a typical home or carrier router it
    lets out everything from its LAN and lets in only replies (conntrack established or
    related) and ICMPv6; any new inbound packet is dropped. Two nodes behind such firewalls
    connect only when both send at once, which is what the candidate walk does.
    """
    return "\n".join([
        "table ip6 j536v6 {",
        " chain forward { type filter hook forward priority filter; policy accept;",
        "  ct state established,related accept",
        f'  iifname "{router.lan}" accept',
        "  meta l4proto ipv6-icmp accept",
        f'  iifname "{router.wan}" drop',
        " }",
        "}",
    ]) + "\n"


def ipv6_prefix(index: int) -> str:
    """The /64 behind side `index` (1 for A, 2 for B), from the documentation range."""
    return f"2001:db8:{index}::"


# The public IPv6 core: the core namespace routes between the sides' prefixes.
CORE6_PREFIX = "2001:db8:ff::"


def dpi_drop_rules() -> list[str]:
    """Match WireGuard handshake initiation and response by type and size, on any port.

    A censor does not know which port a mesh uses, so it keys on shape only.
    UDP length counts the 8-byte header: 148- and 92-byte messages show as 156
    and 100. The first payload word is the little-endian message type.
    """
    return [
        "udp length 156 @th,64,32 0x01000000 drop",
        "udp length 100 @th,64,32 0x02000000 drop",
    ]


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------


class Topology:
    """Build the namespaces, links and routers one scenario describes, inside the private world."""

    def __init__(self, scenario: Scenario):
        """Remember the scenario; nothing exists until `create`."""
        self.scenario = scenario
        self.nodes = {"A": "node-a", "B": "node-b"}
        self.node_address: dict[str, str] = {}
        self.public_address: dict[str, str] = {}
        self.routers: dict[str, list[Router]] = {"A": [], "B": []}
        self.holders: list[subprocess.Popen] = []
        self.node_pid: dict[str, int] = {}
        self.links = 0
        self.ports: dict[str, int] = {}
        # Each IPv6 side's node address (#1085); empty for sides without IPv6.
        self.ipv6_address: dict[str, str] = {}

    def namespace(self, name: str) -> None:
        """Create one named namespace with loopback up."""
        run("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")

    def hold(self, name: str) -> int:
        """Start a process that keeps namespace `name` alive, and return its PID once it is inside.

        Nodes and fixtures join a namespace with `nsenter -t <pid> -n`, which copies whatever
        namespace the holder is in at that moment. `ip netns exec` enters `name` only after it
        has started, so a node launched right after `Popen` can land in the profile's outer
        namespace instead. That is what happened to the relay node, started at once after its
        holder: its UDP relay port was bound where no packet arrives, while the HTTPS entrance
        still worked through its Unix socket, so about four in ten relay trials ran over TCP
        only (J1367b, #580). Waiting for the holder's namespace to match removes the race.
        """
        holder = subprocess.Popen(["ip", "netns", "exec", name, "sleep", "900"])
        self.holders.append(holder)
        wanted = os.stat(f"/run/netns/{name}").st_ino
        deadline = time.monotonic() + 5
        while os.stat(f"/proc/{holder.pid}/ns/net").st_ino != wanted:
            if holder.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"the holder of namespace {name} never entered it")
            # sleep: poll until `ip netns exec` has joined the namespace (a few milliseconds).
            time.sleep(0.001)
        return holder.pid

    def pair(self, left: str, left_name: str, right: str, right_name: str, mtu: int = 1500) -> None:
        """Connect two namespaces with one veth pair."""
        a, b = f"v{self.links}a", f"v{self.links}b"
        self.links += 1
        run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        for namespace, temporary, name in ((left, a, left_name), (right, b, right_name)):
            run("ip", "link", "set", temporary, "netns", namespace)
            ns(namespace, "ip", "link", "set", temporary, "name", name)
            ns(namespace, "ip", "link", "set", name, "mtu", str(mtu), "up")

    def router_namespace(self, name: str, udp_timeout: int) -> None:
        """Create a forwarding namespace with its own conntrack timeouts."""
        self.namespace(name)
        ns(name, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        # Hairpinned packets leave the interface they arrived on; a redirect would teach the LAN a shortcut.
        ns(name, "sysctl", "-qw", "net.ipv4.conf.all.send_redirects=0")
        ns(name, "sysctl", "-qw", "net.ipv4.conf.default.send_redirects=0")
        ns(name, "sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout={udp_timeout}")
        ns(name, "sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout_stream={max(udp_timeout, 30)}")

    def core_link(self, namespace: str, address: str) -> None:
        """Attach a namespace to the public bridge, with the scenario's WAN MTU."""
        port = f"c{self.links}"
        self.pair("core", port, namespace, "wan", mtu=self.scenario.wan_mtu or 1500)
        ns("core", "ip", "link", "set", port, "master", "br0")
        ns(namespace, "ip", "addr", "add", f"{address}/24", "dev", "wan")
        ns(namespace, "ip", "route", "replace", "default", "via", f"{CORE_PREFIX}.1")

    def create(self) -> "Topology":
        """Build the public core, both sides and the processes that hold the node namespaces."""
        self.namespace("core")
        ns("core", "ip", "link", "add", "br0", "type", "bridge")
        ns("core", "ip", "addr", "add", f"{CORE_PREFIX}.1/24", "dev", "br0")
        ns("core", "ip", "link", "set", "br0", "up")
        if self.scenario.same_nat:
            self.build_shared()
        else:
            for index, side in enumerate(("A", "B")):
                tiers = self.scenario.side_a if side == "A" else self.scenario.side_b
                self.build_side(side, index + 1, tiers)
            self.build_ipv6()
        for side, node in self.nodes.items():
            self.node_pid[side] = self.hold(node)
        return self

    def build_side(self, side: str, index: int, tiers: tuple[Nat, ...]) -> None:
        """Build one side: the node, then each router outwards, then the public link."""
        node = self.nodes[side]
        self.namespace(node)
        public = f"{CORE_PREFIX}.{20 + index}"
        self.public_address[side] = public
        if not tiers:
            self.core_link(node, public)
            self.node_address[side] = public
            return
        def subnet(depth: int) -> str:
            """The /24 behind tier `depth`: carrier space for CGNAT tiers, private space otherwise."""
            return f"100.64.{index}{depth}" if depth in self.scenario.cgnat_tiers else f"10.{index}.{depth}"

        inner_namespace, inner_interface = node, "eth0"
        for depth, nat in enumerate(tiers):
            name = f"r{side.lower()}{depth}"
            self.router_namespace(name, nat.udp_timeout)
            lan = subnet(depth)
            self.pair(name, "lan", inner_namespace, inner_interface)
            ns(name, "ip", "addr", "add", f"{lan}.1/24", "dev", "lan")
            ns(inner_namespace, "ip", "addr", "add", f"{lan}.2/24", "dev", inner_interface)
            ns(inner_namespace, "ip", "route", "replace", "default", "via", f"{lan}.1")
            if depth == 0:
                self.node_address[side] = f"{lan}.2"
            edge = depth == len(tiers) - 1
            outside = public if edge else f"{subnet(depth + 1)}.2"
            router = Router(name, nat, "lan", "wan", f"{lan}.0/24", outside, edge)
            self.routers[side].append(router)
            if edge:
                self.core_link(name, public)
            inner_namespace, inner_interface = name, "wan"

    def build_ipv6(self) -> None:
        """Give the scenario's IPv6 sides global addresses, routes and a stateful firewall (#1085).

        The core namespace routes between the sides' /64s; each side's router forwards without
        NAT. Addresses skip duplicate detection (`nodad`), so none sits tentative, which the
        node would rightly refuse to publish.
        """
        if not self.scenario.ipv6:
            return
        ns("core", "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
        ns("core", "ip", "-6", "addr", "add", f"{CORE6_PREFIX}1/64", "dev", "br0", "nodad")
        for index, side in enumerate(("A", "B"), start=1):
            if side not in self.scenario.ipv6:
                continue
            routers = self.routers[side]
            if len(routers) != 1:
                raise ValueError(f"IPv6 needs exactly one router on side {side}")
            router = routers[0]
            node, prefix, wan = self.nodes[side], ipv6_prefix(index), f"{CORE6_PREFIX}{20 + index}"
            ns(router.namespace, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
            ns(router.namespace, "ip", "-6", "addr", "add", f"{wan}/64", "dev", router.wan, "nodad")
            ns(router.namespace, "ip", "-6", "route", "replace", "default", "via", f"{CORE6_PREFIX}1")
            ns(router.namespace, "ip", "-6", "addr", "add", f"{prefix}1/64", "dev", router.lan, "nodad")
            ns(node, "ip", "-6", "addr", "add", f"{prefix}2/64", "dev", "eth0", "nodad")
            ns(node, "ip", "-6", "route", "replace", "default", "via", f"{prefix}1")
            ns("core", "ip", "-6", "route", "replace", f"{prefix}/64", "via", wan)
            self.ipv6_address[side] = f"{prefix}2"

    def build_shared(self) -> None:
        """Put both nodes on one LAN bridge behind a single router."""
        nat = self.scenario.side_a[0]
        self.router_namespace("rs", nat.udp_timeout)
        ns("rs", "ip", "link", "add", "lan", "type", "bridge")
        ns("rs", "ip", "addr", "add", "10.9.0.1/24", "dev", "lan")
        ns("rs", "ip", "link", "set", "lan", "up")
        public = f"{CORE_PREFIX}.21"
        router = Router("rs", nat, "lan", "wan", "10.9.0.0/24", public, True)
        for number, side in ((2, "A"), (3, "B")):
            node = self.nodes[side]
            self.namespace(node)
            self.pair("rs", f"p{side.lower()}", node, "eth0")
            ns("rs", "ip", "link", "set", f"p{side.lower()}", "master", "lan")
            ns(node, "ip", "addr", "add", f"10.9.0.{number}/24", "dev", "eth0")
            ns(node, "ip", "route", "replace", "default", "via", "10.9.0.1")
            self.node_address[side] = f"10.9.0.{number}"
            self.public_address[side] = public
            self.routers[side] = [router]
        self.core_link("rs", public)

    def unique_routers(self) -> list[Router]:
        """Every router once, even when both sides share it."""
        seen: dict[str, Router] = {}
        for routers in self.routers.values():
            for router in routers:
                seen[router.namespace] = router
        return list(seen.values())

    def propagate(self) -> None:
        """Carry each node's port outwards: every tier's inside port is the tier below's outside port.

        Run again after a rebind, or an outer tier would still map the inner tier's old port.
        """
        for side in ("A", "B"):
            address, port = self.node_address[side], self.ports[side]
            for router in self.routers[side]:
                router.inside[address] = port
                if router.nat.mapping == "eim":
                    address, port = router.public_address, router.outside_port(address)
                else:
                    address = router.public_address

    def configure(self, ports: dict[str, int]) -> None:
        """Install every router's NAT and censorship rules, now that the nodes' ports are known."""
        self.ports = dict(ports)
        self.propagate()
        self.install()
        self.impair_edges(self.scenario.delay_ms, self.scenario.jitter_ms, self.scenario.loss_percent)

    def impair_edges(self, delay: int, jitter: int, loss: float) -> None:
        """Set delay and loss on the isolated uplinks only."""
        for router in self.unique_routers():
            if router.edge:
                command = ["tc", "qdisc", "replace", "dev", router.wan, "root", "netem",
                           "delay", f"{delay}ms", f"{jitter}ms"]
                if loss:
                    command += ["loss", f"{loss}%"]
                ns(router.namespace, *command)

    def install(self) -> None:
        """(Re)write every router's table."""
        for router in self.unique_routers():
            ns(router.namespace, "nft", "delete", "table", "ip", "j536", check=False)
            apply_nft(router.namespace, render_router(router, self.scenario))
        for side in self.ipv6_address:
            router = self.routers[side][0]
            ns(router.namespace, "nft", "delete", "table", "ip6", "j536v6", check=False)
            apply_nft(router.namespace, render_ipv6_firewall(router))

    def reflexive_endpoints(self, ports: dict[str, int]) -> list[str]:
        """What a server-side observer would publish: the mapping its traffic actually got.

        This is the "candidates" model measured as an option for #483, not product behaviour.
        For endpoint-independent NATs the server sees the same outside port the peer would.
        A symmetric NAT gives the server a port of its own, which the peer cannot use, so the
        local port stands in for that useless observation. Two nodes behind one public
        address get each other's LAN address, as a host candidate would provide.
        """
        endpoints = []
        for side in ("A", "B"):
            peer = "B" if side == "A" else "A"
            if self.public_address[side] == self.public_address[peer] and self.routers[side]:
                endpoints.append(f"{self.node_address[side]}:{ports[side]}")
                continue
            port = ports[side]
            usable = True
            for router in self.routers[side]:
                if router.nat.mapping == "eim" and usable:
                    port = router.outside_port(self._inside(side, router))
                else:
                    usable = False
            endpoints.append(f"{self.public_address[side]}:{port}")
        return endpoints

    def _inside(self, side: str, router: Router) -> str:
        """The address one side's traffic carries on this router's LAN."""
        index = self.routers[side].index(router)
        return self.node_address[side] if index == 0 else self.routers[side][index - 1].public_address

    def rebind(self, side: str) -> None:
        """Make one side's NAT forget its mappings and hand out new outside ports mid-flow."""
        for router in self.routers[side]:
            router.rebinds += 1
        self.propagate()
        self.install()
        for router in self.routers[side]:
            ns(router.namespace, "conntrack", "-F", check=False)

    def conntrack(self) -> dict[str, list[str]]:
        """Dump every router's UDP conntrack table as evidence of the mappings it made."""
        return {
            router.namespace: ns(router.namespace, "conntrack", "-L", "-p", "udp", check=False).splitlines()
            for router in self.unique_routers()
        }

    def add_server(self) -> None:
        """Put the server's own node straight on the public core (product model)."""
        self.nodes["S"] = "node-s"
        self.namespace("node-s")
        self.core_link("node-s", SERVER_ADDRESS)
        self.node_address["S"] = SERVER_ADDRESS
        self.public_address["S"] = SERVER_ADDRESS
        self.node_pid["S"] = self.hold("node-s")

    def cleanup(self) -> None:
        """Stop the namespace holders; the private world disappears with the process."""
        for holder in self.holders:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=5)


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------


class Pinger:
    """A continuous ping through the mesh that timestamps every reply as it arrives."""

    def __init__(self, namespace: str, address: str, interval: float = 0.05, size: int = 56):
        """Start pinging `address` from `namespace` every `interval` seconds until stopped."""
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", namespace, "ping", "-n", "-i", str(interval), "-s", str(size), "-W", "1", address],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        self.replies: queue.Queue[tuple[float, float]] = queue.Queue()
        self.thread = threading.Thread(target=self.drain, daemon=True)
        self.thread.start()

    def drain(self) -> None:
        """Read ping output promptly so ping never blocks on a full pipe."""
        assert self.process.stdout is not None
        for line in self.process.stdout:
            match = re.search(r"time[=<]([0-9.]+) ms", line)
            if "bytes from" in line and match:
                self.replies.put((time.monotonic(), float(match.group(1))))

    def first_after(self, start: float, timeout: float, *, sent_after: bool = False) -> float | None:
        """Return seconds to the first reply; optionally require a post-cut request."""
        deadline = start + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            try:
                at, rtt = self.replies.get(timeout=left)
            except queue.Empty:
                return None
            if (at - rtt / 1000 if sent_after else at) >= start:
                return at - start

    def samples(self) -> list[tuple[float, float]]:
        """Drain the monotonic receive time and round trip of every reply."""
        values = []
        while True:
            try:
                values.append(self.replies.get_nowait())
            except queue.Empty:
                return values

    def take(self) -> list[float]:
        """Drain and return every round-trip time collected so far, in milliseconds."""
        return [rtt for _, rtt in self.samples()]

    def stop(self) -> None:
        """Stop ping and its reader."""
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        self.thread.join(timeout=5)


FLOW_RECEIVER = r"""import socket,sys,time
kind = socket.SOCK_DGRAM if sys.argv[2] == "udp" else socket.SOCK_STREAM
with socket.socket(socket.AF_INET, kind) as listener:
    listener.bind((sys.argv[1], int(sys.argv[3])))
    if kind == socket.SOCK_STREAM:
        listener.listen(1)
    print("ready", flush=True)
    if kind == socket.SOCK_DGRAM:
        while True:
            print(listener.recv(64).decode().strip(), time.monotonic(), flush=True)
    connection, _ = listener.accept()
    with connection, connection.makefile() as stream:
        for packet in stream:
            print(packet.strip(), time.monotonic(), flush=True)
"""

FLOW_SENDER = r"""import socket,sys,time
kind = socket.SOCK_DGRAM if sys.argv[2] == "udp" else socket.SOCK_STREAM
with socket.socket(socket.AF_INET, kind) as sender:
    if kind == socket.SOCK_STREAM:
        sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sender.connect((sys.argv[1], int(sys.argv[3])))
    while True:
        sender.sendall(f"{time.monotonic()}\n".encode())
        time.sleep(0.05)  # Pace each fixture flow through the cut.
"""


class FlowProbe(Pinger):
    """Measure receipt inside the namespace on one UDP socket or one TCP connection."""

    def __init__(self, topology: Topology, address: str, protocol: str, port: int = 18231):
        """Start a sink before sending, and record sender and receiver timestamps."""
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", topology.nodes["B"], "python3", "-c",
             FLOW_RECEIVER, address, protocol, str(port)],
            stdout=subprocess.PIPE, text=True,
        )
        self.sender = None
        self.replies = queue.Queue()
        assert self.process.stdout is not None
        try:
            if (not select.select([self.process.stdout], [], [], 5)[0]
                    or self.process.stdout.readline().strip() != "ready"):
                raise RuntimeError("flow receiver did not bind")
            self.thread = threading.Thread(target=self.drain, daemon=True)
            self.thread.start()
            self.sender = subprocess.Popen(
                ["ip", "netns", "exec", topology.nodes["A"], "python3", "-c",
                 FLOW_SENDER, address, protocol, str(port)]
            )
        except BaseException:
            self.stop()
            raise

    def drain(self) -> None:
        """Use the namespace's shared monotonic clock to track packet delivery."""
        assert self.process.stdout is not None
        for line in self.process.stdout:
            sent, received = map(float, line.split())
            self.replies.put((received, (received - sent) * 1000))

    def stop(self) -> None:
        """Stop both fixture processes and discard their private sockets."""
        if self.sender is not None and self.sender.poll() is None:
            self.sender.kill()
            self.sender.wait(timeout=5)
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        if hasattr(self, "thread"):
            self.thread.join(timeout=5)


def percentile(values: list[float], fraction: float) -> float | None:
    """Nearest-rank percentile, or None for no samples."""
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[max(0, math.ceil(fraction * len(ordered)) - 1)], 3)


RECEIVER = r"""import hashlib,json,socket,sys,time
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind((sys.argv[1],5201));s.listen(1);print('ready',flush=True);s.settimeout(30)
c,_=s.accept();c.settimeout(30);h=hashlib.sha256();n=0;last=None;gap=0
try:
 while True:
  b=c.recv(262144)
  if not b:break
  now=time.monotonic()
  if last is not None:gap=max(gap,now-last)
  last=now
  h.update(b);n+=len(b)
except OSError:pass
print(json.dumps({'bytes':n,'sha256':h.hexdigest(),'tcp_receive_gap_ms':round(gap*1000,3)}),flush=True)
"""

SENDER = r"""import hashlib,json,socket,sys,time
c=socket.create_connection((sys.argv[1],5201),timeout=15);c.settimeout(15)
block=bytes(range(256))*512;h=hashlib.sha256();n=0;start=time.monotonic();end=start+float(sys.argv[2]);error=None
try:
 while time.monotonic()<end:
  c.sendall(block);h.update(block);n+=len(block)
 c.shutdown(socket.SHUT_WR)
except OSError as e:error=str(e)
print(json.dumps({'bytes':n,'sha256':h.hexdigest(),'seconds':time.monotonic()-start,'error':error}),flush=True)
"""


def tcp_load(sender: str, receiver: str, address: str, seconds: float) -> dict[str, object]:
    """Push TCP through the tunnel for `seconds`; return Mbit/s and whether both checksums agree."""
    server = subprocess.Popen(["ip", "netns", "exec", receiver, "python3", "-c", RECEIVER, address],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert server.stdout is not None
        ready, _, _ = select.select([server.stdout], [], [], 10)
        if not ready or server.stdout.readline().strip() != "ready":
            return {"error": "receiver did not start"}
        sent = json.loads(run("ip", "netns", "exec", sender, "python3", "-c", SENDER, address, str(seconds),
                              check=False, timeout=seconds + 40) or '{"error":"sender produced no output"}')
        try:
            received = json.loads(server.communicate(timeout=40)[0].strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, IndexError, json.JSONDecodeError):
            received = {"bytes": None}
        result = {
            "sent_bytes": sent.get("bytes"),
            "received_bytes": received.get("bytes"),
            "checksum_equal": received.get("bytes") == sent.get("bytes") and received.get("sha256") == sent.get("sha256"),
            "error": sent.get("error"),
            "tcp_receive_gap_ms": received.get("tcp_receive_gap_ms"),
        }
        if sent.get("seconds") and received.get("bytes"):
            result["mbit_per_s"] = round(received["bytes"] * 8 / sent["seconds"] / 1e6, 1)
        return result
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(timeout=5)


def peer_view(node: object) -> dict[str, object]:
    """Read node A's `mesh.peers` and reproduce the sentence `infraternal mesh peers` prints."""
    try:
        reply = node.call("mesh.peers", {})
    except Exception as error:  # the CLI would show the refusal; record it
        return {"error": f"{type(error).__name__}: {error}"}
    peers = reply.get("peers", [])
    rows = [
        {
            "path": row.get("path"),
            "endpoint": row.get("peer", {}).get("endpoint"),
            "engine_endpoint": row.get("counters", {}).get("endpoint"),
            "handshake_secs": row.get("counters", {}).get("handshake_secs"),
            "sent_bytes": row.get("counters", {}).get("sent_bytes"),
            "received_bytes": row.get("counters", {}).get("received_bytes"),
        }
        for row in peers
    ]
    waiting = [row for row in rows if row["path"] != "Direct"]
    count = len(rows)
    noun = "peer on the mesh" if count == 1 else "peers on the mesh"
    message = f"{count} {noun}, all direct." if not waiting else f"{count} {noun}, {len(waiting)} without a direct path yet."
    if waiting:
        message += " Next: Send traffic to <peer> to set up its direct path, for example: ping <peer address>"
    return {"message": message, "rows": rows}


def path_family(view: dict[str, object], peer_ipv6: str | None) -> str:
    """Whether node A's engine sends to B over "ipv6" (B's global address) or "ipv4" (#1085)."""
    endpoints = [str(row.get("engine_endpoint") or "") for row in view.get("rows", [])]
    return "ipv6" if peer_ipv6 and any(e.startswith(f"[{peer_ipv6}]") for e in endpoints) else "ipv4"


def relay_reflexive_after(members: list, budget: float) -> list:
    """Each measured node's relay-reflexive candidate, waiting up to `budget` seconds (#1085).

    The node asks its relay once when the relay connection comes up and reports the answer in
    its candidate reply, so the reply is read until both nodes have one or time runs out.
    """
    deadline = time.monotonic() + event_wait(budget)
    while True:
        seen = [member.call("mesh.identity", {"candidates": True}).get("relay_reflexive")
                for member in members]
        if all(seen) or time.monotonic() > deadline:
            return seen
        # sleep: poll the candidate reply; the observation lands within two seconds of RelayUp.
        time.sleep(0.2)


def tcp_load_with_paths(
    sender: str, receiver: str, address: str, seconds: float, nodes: list[object],
    relay: object,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Sample both live path selections during the DPI transfer using the same clock as ping."""
    samples = []
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as executor:
        transfer = executor.submit(tcp_load, sender, receiver, address, seconds)
        while not transfer.done():
            elapsed_ms = round((time.monotonic() - start) * 1000, 3)
            a, b = (relay_status(node) for node in nodes)
            forwarded = (relay_status(relay).get("serving") or {}).get("forwarded")
            samples.append({"elapsed_ms": elapsed_ms, "a": a, "b": b,
                            "relay_forwarded": forwarded})
            # Only the benchmark asks for these snapshots. The mesh has no sampling timer.
            time.sleep(0.2)
        return transfer.result(), samples


# ---------------------------------------------------------------------------
# One profile
# ---------------------------------------------------------------------------


class Observer:
    """Stands in for the server's presence poll and the coordinator's workers (product model).

    Every `PRESENCE_POLL_SECONDS` it reads the server node's real `mesh.peers` presence pages,
    hands them to the coordinator fixture (which runs the product's observation and
    republication), and applies any resulting snapshot chunks to every node. It records each
    published candidate list with its time, as evidence of what the product decided.
    """

    def __init__(self, coordinator: object, nodes: list[object], members: list[str]):
        """`nodes` and `members` are in identity order, the server's own node first."""
        self.coordinator = coordinator
        self.nodes = nodes
        self.members = members
        self.next_poll = time.monotonic()
        self.started = time.monotonic()
        self.publications: list[dict[str, object]] = []
        self.readings: list[dict[str, object]] = []

    def pages(self) -> list[object]:
        """Every presence page of the server node's current peer table."""
        pages, cursor = [], None
        for _ in range(64):
            page = self.nodes[0].call("mesh.peers", {"cursor": cursor, "presence": True})
            pages.append(page)
            cursor = page.get("next_cursor")
            if cursor is None:
                return pages
        return pages

    def apply(self, snapshot: dict[str, object]) -> None:
        """Send each node its chunks and note every peer whose candidate list changed."""
        at = round(time.monotonic() - self.started, 3)
        for index, node in enumerate(self.nodes):
            for chunk in snapshot["chunks"][index]:
                node.request(chunk)
                for peer_id, policy in (chunk.get("upserted") or {}).items():
                    peer = policy["peer"]
                    self.publications.append({
                        "t": at, "viewer": self.members[index], "peer": int(peer_id),
                        "try": [peer.get("endpoint")] + list(peer.get("candidates") or []),
                    })

    def request(self, value: dict[str, object]) -> dict[str, object]:
        """Run one coordinator request and apply its result."""
        snapshot = self.coordinator.request(value)
        self.apply(snapshot)
        return snapshot

    def poll(self) -> None:
        """One presence poll, exactly as often as the server's. Its rows are kept as evidence."""
        pages = self.pages()
        self.readings.append({
            "t": round(time.monotonic() - self.started, 3),
            "rows": [row for page in pages for row in page.get("peers", [])],
        })
        self.request({"mode": "keep", "observe": pages})
        self.next_poll = time.monotonic() + PRESENCE_POLL_SECONDS

    def idle(self, seconds: float) -> None:
        """Let `seconds` pass while the polls keep running."""
        end = time.monotonic() + seconds
        while (now := time.monotonic()) < end:
            if now >= self.next_poll:
                self.poll()
                continue
            # sleep: wait for the next presence poll or the end of the idle period, whichever is first.
            time.sleep(max(0.0, min(end, self.next_poll) - now))

    def first_after(self, pinger: "Pinger", start: float, timeout: float) -> float | None:
        """`Pinger.first_after`, with the polls running meanwhile."""
        deadline = start + timeout
        while True:
            now = time.monotonic()
            if now >= deadline:
                return None
            if now >= self.next_poll:
                self.poll()
                continue
            try:
                at, _ = pinger.replies.get(timeout=max(0.0, min(deadline, self.next_poll) - now))
            except queue.Empty:
                continue
            if at >= start:
                return at - start


def anchored_homes(binary, scratch, topology, sides, fixtures) -> dict:
    """Start each side once, put all of them in one fresh roster, and return their homes.

    A node admits only the mesh peers its own roster lists (D491, #801 U5). Each side starts
    once to make its keys and stops (`first_start`); the test roster helpers add every side to
    one roster (an empty genesis, then one signed change per side, #1134) and keep it in each
    side's folders; the caller's real start of each side
    (`BinaryNode(..., state_path=state, identity=identity)`) loads it from disk.
    """
    from mesh_agent_fixture import first_start
    homes = {side: first_start(binary, scratch, topology.node_pid[side]) for side in sides}
    fixtures.anchor(homes)
    return homes


def run_product_profile(scenario: Scenario, binary: str, coordinator_path: str, scratch: str,
                        fixtures) -> dict[str, object]:
    """The product model: the shipped candidate code decides every address (module docs)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from mesh_agent_fixture import BinaryNode, CoordinatorFixture

    topology = Topology(scenario)
    nodes: list[BinaryNode] = []
    pingers: list[Pinger] = []
    coordinator = None
    observer = None
    row: dict[str, object] = {"scenario": scenario.name, "summary": scenario.summary, "coordinator_model": "product"}
    try:
        topology.create()
        topology.add_server()
        members = ["S", "A", "B"]
        # Each node admits only peers its own roster lists (D491, #801 U5): anchor all three.
        homes = anchored_homes(binary, scratch, topology, members, fixtures)
        for side in members:
            (identity, state) = homes[side]
            nodes.append(BinaryNode(binary, scratch, topology.node_pid[side], state_path=state, identity=identity))
        identities = [json.loads(node.stdout.readline()) for node in nodes]
        ports = {side: identity["port"] for side, identity in zip(members, identities)}
        row["engine"] = "gotatun"  # the only mesh engine (#260)
        row["listen_ports"] = ports
        topology.configure({"A": ports["A"], "B": ports["B"]})
        probes = [node.call("mesh.identity", {"candidates": True}) for node in nodes]
        row["candidate_probes"] = probes
        # What the coordinator sees on each control connection: the outermost public address,
        # or the node's own global IPv6 address when it reaches the server over IPv6 (#1085).
        guesses = [
            f"[{topology.ipv6_address[side]}]:{ports[side]}" if side in scenario.control_ipv6
            else f"{topology.public_address[side]}:{ports[side]}"
            for side in members
        ]
        coordinator = CoordinatorFixture(coordinator_path)
        observer = Observer(coordinator, nodes, members)
        warm = observer.request({"mode": "deny", "identities": identities, "endpoints": guesses, "probes": probes})
        observer.poll()
        observer.idle(WARMUP_SECONDS)
        observer.request({"mode": "allow"})
        applied = time.monotonic()
        target = warm["addresses"][2]["ipv4"]
        row["published_at_open"] = [entry for entry in observer.publications if entry["viewer"] in ("A", "B")][-4:]
        pinger = Pinger(topology.nodes["A"], target)
        pingers.append(pinger)
        first = observer.first_after(pinger, applied, FIRST_PACKET_TIMEOUT_SECONDS)
        row["direct"] = first is not None
        row["first_packet_ms"] = round(first * 1000) if first is not None else None
        row["what_the_user_sees"] = peer_view(nodes[1])
        row["path_family"] = path_family(row["what_the_user_sees"], topology.ipv6_address.get("B"))
        if first is None:
            row["conntrack"] = topology.conntrack()
            # Which way A's packets for B would go, for the failure's evidence.
            row["node_a_routes"] = ns(topology.nodes["A"], "ip", "route", "show", "table", "all", check=False).splitlines()
            row["node_a_status"] = nodes[1].call("mesh.status", {})
            return row
        pinger.take()
        observer.idle(1.0)
        rest = pinger.take()
        row["rtt_p50_ms_rest"] = percentile(rest, 0.5)
        pinger.stop()
        loaded = Pinger(topology.nodes["A"], target, interval=0.02)
        pingers.append(loaded)
        load = tcp_load(topology.nodes["A"], topology.nodes["B"], target, LOAD_SECONDS)
        samples = loaded.take()
        loaded.stop()
        row["throughput"] = load
        row["loaded_p99_ms"] = percentile(samples, 0.99)
        row["loaded_ping_replies"] = len(samples)
        if scenario.idle_expiry_seconds:
            observer.idle(scenario.idle_expiry_seconds)
            after_idle = Pinger(topology.nodes["A"], target)
            pingers.append(after_idle)
            recovered = observer.first_after(after_idle, time.monotonic(), REBIND_TIMEOUT_SECONDS)
            row["after_idle_first_packet_ms"] = round(recovered * 1000) if recovered is not None else None
            after_idle.stop()
        # Mid-flow rebind: A's NAT forgets every mapping. Nothing republishes but the product itself.
        flow = Pinger(topology.nodes["A"], target)
        pingers.append(flow)
        if observer.first_after(flow, time.monotonic(), 10) is None:
            row["rebind_recovery_ms"] = "path lost before rebind"
        else:
            started = time.monotonic()
            topology.rebind("A")
            settled = time.monotonic() + 0.1
            recovered = observer.first_after(flow, settled, REBIND_TIMEOUT_SECONDS)
            row["rebind_recovery_ms"] = round((settled - started + recovered) * 1000) if recovered is not None else None
        flow.stop()
        row["after_rebind_user_sees"] = peer_view(nodes[1])
        return row
    finally:
        for pinger in pingers:
            pinger.stop()
        if observer is not None:
            row["publications"] = observer.publications
            row["server_readings"] = observer.readings
        if coordinator is not None:
            coordinator.child.kill()
            coordinator.child.wait(timeout=5)
        for node in nodes:
            try:
                node.close()
            except Exception as error:
                row.setdefault("cleanup_errors", []).append(str(error))
        topology.cleanup()


RELAY_NAME = "relay.mesh.test"
RELAY_PORT = 3478
HOST_UUIDS = {"A": "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a", "B": "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b"}


def private_file(path: Path, text: str) -> Path:
    """Write `text` to a new 0600 file (keys never sit in a readable file)."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
    return path


replacement_relay_name = "replacement.mesh.test"


def relay_certificates(relay_fixture: str) -> dict[str, object]:
    """A disposable CA with a host leaf per side and one relay leaf, from `relay_fixture certs`."""
    request = json.dumps({"hosts": list(HOST_UUIDS.values()), "relays": [RELAY_NAME, replacement_relay_name]})
    return json.loads(run(relay_fixture, "certs", input_data=request + "\n"))


def relay_status(node: object) -> dict[str, object]:
    """The relay part of a node's `mesh.status`, or the refusal text."""
    try:
        return node.call("mesh.status", {}).get("relay") or {}
    except Exception as error:
        return {"error": str(error)}


def cut_quic(topology: Topology, members: list, pinger: Pinger, port: int, phase_ms: int) -> dict:
    """Wait for real standby links, drop both UDP legs, and time post-cut mesh replies."""
    def ready(side: dict) -> bool:
        """Require the carrying QUIC link and a linked TCP standby on this node."""
        return (any(pair.get("warm_standby") for pair in (side.get("relayed") or []))
                and side["relays"][0]["transport"] == "quic")

    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if all(ready(relay_status(node)) for node in members):
            break
        time.sleep(0.02)
    else:
        raise RuntimeError("both nodes must be on QUIC with TCP pre-linked before the cut")
    # Cover different offsets within the active probe cadence across independent trials.
    time.sleep(phase_ms / 1000)
    if not all(ready(relay_status(node)) for node in members):
        raise RuntimeError("the carrying QUIC link or TCP standby changed before the cut")
    pinger.take()
    started = time.monotonic()
    for side in ("A", "B"):
        # Only this namespace's relay egress changes. Its whole topology is discarded afterward.
        ns(topology.nodes[side], "nft", "-f", "-", input_data=f"""table ip relay_cut {{
            chain output {{
                type filter hook output priority filter; policy accept;
                ip daddr {SERVER_ADDRESS} udp dport {port} counter drop
            }}
        }}""")
    installed = time.monotonic()
    recovered = pinger.first_after(installed, 12, sent_after=True)
    selected = [relay_status(node)["relays"][0]["transport"] for node in members]
    return {
        "phase_ms": phase_ms,
        "firewall_install_ms": round((installed - started) * 1000, 3),
        "first_reply_ms": round((installed - started + recovered) * 1000, 3)
        if recovered is not None else None,
        "after": selected,
    }


def cut_direct(
    topology: Topology, members: list, pingers: list[Pinger], targets: list[str],
    phase_ms: int, case: str, measure_idle: bool, listed: dict, replacement: dict | None = None,
    restart=None, candidate_stats=None, stop_saved=None, control_saved=None,
) -> dict:
    """Cut direct UDP after the installed pair has settled, leaving its relay reachable."""
    from mesh_agent_fixture import switch_growth, thread_switches

    pinger = pingers[-1]
    # sleep: wait beyond the 5.5 s install grace before testing an established pair.
    time.sleep(6 + phase_ms / 1000)
    if pinger.first_after(time.monotonic(), event_wait(1)) is None:
        raise RuntimeError("the direct path did not settle before the cut")
    if any(relay_status(node).get("relayed") for node in members):
        raise RuntimeError("the pair used a relay before the cut")
    if case == "loss-jitter":
        topology.impair_edges(delay=200, jitter=200, loss=1)
        return direct_without_flap(members, pinger, case)
    if case == "check-only-loss":
        result = direct_without_flap(members, pinger, case)
        result["blocked_checks"] = packet_count(topology.nodes["A"], "monitor_echo_loss")
        return result
    pinger.stop()
    # Allow the final echo replies and their checks to finish. The passive peer
    # must have no outstanding probe when the cut starts.
    time.sleep(1)
    if case == "warm-first-send":
        return warm_first_send(topology, members, pingers, targets, phase_ms)
    if case == "one-way":
        return one_way_delivery(topology, members, targets[0])
    if case in {"active-udp-cut", "established-tcp-cut", "cut-before-first-check"}:
        return flow_cut(topology, members, pingers, targets[0], case)
    if case == "unanswered-syn":
        return unanswered_syn(topology, members, pingers, targets[0])
    idle_switches = []
    if measure_idle:
        before = [thread_switches(node.pid) for node in members]
        # sleep: measure the settled pair with no test traffic and cover a keepalive.
        time.sleep(DIRECT_CUT_IDLE_SECONDS)
        idle_switches = [switch_growth(sample, thread_switches(node.pid))
                         for sample, node in zip(before, members, strict=True)]
        if any(relay_status(node).get("relayed") for node in members):
            raise RuntimeError("the pair switched paths during the idle window")
    sides = ("A", "B") if case.startswith("two-sided") else ("A",)
    result = direct_cut_round(topology, members, pingers, targets, sides, case)
    if case == "second-cut" and result["first_reply_ms"] is not None:
        result["returned_to_direct"] = wait_for_direct_again(topology, members, sides, pingers[-1])
        if result["returned_to_direct"]:
            result["second_cut"] = direct_cut_round(topology, members, pingers, targets, sides, case)
    if case in {"failed-replacement", "unreachable-replacement", "restart-handoff"} and result["first_reply_ms"] is not None:
        result["replacement"] = replace_relay_list(
            members, pingers[-1], listed, resolves=case != "failed-replacement",
            restart=restart if case == "restart-handoff" else None,
        )
    if case == "successful-handoff" and result["first_reply_ms"] is not None:
        result["handoff"] = handoff(members, pingers[-1], listed, replacement, candidate_stats, stop_saved)
    if case == "unproved-handoff" and result["first_reply_ms"] is not None:
        assert replacement is not None and candidate_stats is not None
        result["handoff"] = unproved_handoff(members, pingers[-1], listed, replacement, candidate_stats)
    if case == "candidate-idle" and result["first_reply_ms"] is not None:
        result["handoff"] = candidate_idle(topology, members, pingers[-1], replacement, candidate_stats)
    if case == "same-name-address" and result["first_reply_ms"] is not None:
        result["handoff"] = same_name_address(members, pingers[-1], replacement, candidate_stats, stop_saved)
    if case == "one-way-dead-address" and result["first_reply_ms"] is not None:
        result["handoff"] = one_way_dead_address(topology, members, pingers, targets, replacement)
    if case == "stalled-relay" and result["first_reply_ms"] is not None:
        result["handoff"] = stalled_relay(
            topology, members, pingers, targets, replacement, candidate_stats, control_saved,
        )
    if case in {"restart-linked-handoff", "restart-dead-saved-relay"} and result["first_reply_ms"] is not None:
        assert replacement is not None and restart is not None and candidate_stats is not None
        result["replacement"] = restart_linked_handoff(
            topology, members, pingers[-1], listed, replacement, restart, candidate_stats,
            stop_saved=stop_saved if case == "restart-dead-saved-relay" else None,
        )
    if case == "handoff-return-on-old" and result["first_reply_ms"] is not None:
        assert replacement is not None
        result["handoff"] = reply_on_old_carrier(topology, members, pingers[-1], listed, replacement)
    return {**result, "case": case, "phase_ms": phase_ms,
            "idle_window_s": DIRECT_CUT_IDLE_SECONDS if measure_idle else 0,
            "idle_context_switches": idle_switches}


def warm_first_send(topology, members, pingers, targets, phase_ms) -> dict:
    """Cut a warm session after its last inbound application sample has expired."""
    # sleep: exceed the monitor's three-second application input window.
    time.sleep(3.2)
    rows = peer_view(members[0]).get("rows", [])
    assert rows and rows[0]["handshake_secs"], "quiet peer must still have a session"
    blocked = packet_count(topology.nodes["A"], "monitor_echo_loss")
    for side in ("A", "B"):
        ns(topology.nodes[side], "nft", "delete", "table", "ip", "monitor_echo_loss")
    result = direct_cut_round(topology, members, pingers, targets, ("A",), "warm-first-send")
    return {**result, "case": "warm-first-send", "phase_ms": phase_ms,
            "blocked_checks_before_cut": blocked}


def one_way_delivery(topology: Topology, members: list, target: str) -> dict:
    """Deliver numbered UDP packets to a receiver that never sends a reply."""
    receiver = """import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 18230))
s.settimeout(1)
print("ready", flush=True)
seen = set()
while True:
    try:
        seen.add(int(s.recv(32)))
    except TimeoutError:
        break
print(len(seen))
"""
    sender = """import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for sequence in range(80):
    s.sendto(str(sequence).encode(), (sys.argv[1], 18230))
    time.sleep(0.05)  # Pace the one-way fixture through several check windows.
"""
    with subprocess.Popen(
        ["ip", "netns", "exec", topology.nodes["B"], "python3", "-c", receiver, target],
        stdout=subprocess.PIPE, text=True,
    ) as sink:
        assert sink.stdout.readline().strip() == "ready"
        ns(topology.nodes["A"], "python3", "-c", sender, target)
        received, _ = sink.communicate(timeout=5)
    notices = 0
    while select.select([members[0].sock], [], [], 0)[0]:
        stream, kind, body = members[0].read()
        notices += (stream, kind) == (0, 0x34) and len(body) == 32
    return {"case": "one-way", "sent": 80, "received": int(received), "control_wakes": notices,
            "relayed": [bool(relay_status(node).get("relayed")) for node in members]}


def saved_relays(member) -> list:
    """Read the node's private restart list, which contains public relay entries."""
    return json.loads((member.state / "mesh-relays.json").read_text())["relays"]


def replace_relay_list(members: list, pinger: Pinger, listed: dict, resolves: bool, restart=None) -> dict:
    """Keep the live relay during a failed start, then apply the working list again."""
    member = members[0]
    # A numeric address passes resolution but the adjacent port has no relay listener.
    # Without an address, resolution fails inside the private topology.
    current = listed["relays"][0]
    failed = (
        {**current, "name": replacement_relay_name, "port": current["port"] + 1}
        if resolves
        else {"name": "unavailable.invalid", "port": RELAY_PORT}
    )
    reply = member.call("mesh.relays", {"relays": [failed]})
    assert reply.get("accepted"), reply
    # sleep: let the relay runtime finish rejecting the replacement before checking delivery.
    time.sleep(1)
    kept = pinger.first_after(time.monotonic(), 2, sent_after=True) is not None
    active = bool(relay_status(member).get("relayed"))
    saved = saved_relays(member)
    if restart is not None:
        started = time.monotonic()
        members[0] = restart(member)
        delivered, _ = wait_for_relay(members, [pinger], started, "restart-handoff")
        active_after_restart = any(
            pair.get("via") == RELAY_NAME for pair in relay_status(members[0]).get("relayed", [])
        )
        return {"kept_working": kept, "kept_relay": active, "kept_startup_list": saved == listed["relays"],
                "restarted_on_previous_relay": active_after_restart,
                "restart_reply_ms": round(delivered[0] * 1000, 3) if delivered[0] is not None else None}
    member.call("mesh.relays", listed)
    replied, _ = wait_for_relay(members, [pinger], time.monotonic(), "coordinator-resumes")
    return {"kept_working": kept, "kept_relay": active, "kept_startup_list": saved == listed["relays"],
            "valid_list_reply_ms": round(replied[0] * 1000, 3) if replied[0] is not None else None}


def handoff(members, pinger, listed, replacement, candidate_stats, stop_saved) -> dict:
    """Require live delivery and persistence after the previous carrier closes."""
    for member in members:
        assert member.call("mesh.relays", replacement).get("accepted")
    until = time.monotonic() + event_wait(2)
    while time.monotonic() < until and not candidate_stats()["links"]:
        # sleep: observe the candidate registration before closing the old carrier.
        time.sleep(0.02)
    kept = all(saved_relays(member) == listed["relays"] for member in members)
    linked = candidate_stats()["links"] > 0
    start = time.monotonic()
    stop_saved()
    reply = pinger.first_after(start, event_wait(2), sent_after=True)
    while time.monotonic() - start < event_wait(2):
        if all(saved_relays(member) == replacement["relays"] for member in members):
            return {"kept_until_linked": kept and linked, "committed": True, "delivered": reply is not None,
                    "elapsed_ms": round((time.monotonic() - start) * 1000, 3)}
        # sleep: give the input observer one turn to save the proved list.
        time.sleep(0.02)
    return {"kept_until_linked": kept and linked, "committed": False, "delivered": reply is not None}


def unproved_handoff(members, pinger, listed, replacement, candidate_stats) -> dict:
    """A linked, healthy replacement cannot commit without proof of the reply's ingress."""
    additive = {"relays": listed["relays"] + replacement["relays"]}
    for member in members:
        reply = member.call("mesh.relays", additive)
        assert reply.get("accepted"), reply
    delivered_on_previous = pinger.first_after(time.monotonic(), event_wait(2), sent_after=True) is not None
    until = time.monotonic() + event_wait(2)
    while time.monotonic() < until and not candidate_stats()["links"]:
        # sleep: let the staged carrier link while payload is still on the saved carrier.
        time.sleep(0.02)
    kept_when_added = all(saved_relays(member) == listed["relays"] for member in members)
    linked_when_added = candidate_stats()["links"] > 0
    for member in members:
        reply = member.call("mesh.relays", replacement)
        assert reply.get("accepted"), reply
    until = time.monotonic() + 4
    linked = 0
    while time.monotonic() < until:
        linked = max(linked, candidate_stats()["links"])
        # sleep: keep traffic flowing across multiple candidate proof opportunities.
        time.sleep(0.05)
    saved = all(saved_relays(member) == listed["relays"] for member in members)
    active = all(any(pair.get("via") == RELAY_NAME for pair in relay_status(member).get("relayed", []))
                 for member in members)
    delivered = pinger.first_after(time.monotonic(), event_wait(2), sent_after=True) is not None
    return {"candidate_links": linked, "kept_startup_list": saved,
            "kept_previous_carrier": active, "delivered": delivered,
            "kept_when_added": kept_when_added, "linked_when_added": linked_when_added,
            "delivered_on_previous": delivered_on_previous}


def candidate_idle(topology, members, pinger, replacement, candidate_stats) -> dict:
    """Measure candidate traffic and thread wakeups after application traffic stops."""
    from mesh_agent_fixture import switch_growth, thread_switches

    target = replacement["relays"][0]
    namespaces = [topology.nodes[side] for side in ("A", "B")]
    for namespace in namespaces:
        apply_nft(namespace, f"""table ip candidate_idle {{
            chain output {{ type filter hook output priority filter; policy accept;
                ip daddr {target["addresses"][0]} udp dport {target["port"]} counter
            }}
        }}""")
    for member in members:
        assert member.call("mesh.relays", replacement).get("accepted")
    deadline = time.monotonic() + event_wait(2)
    linked = False
    while time.monotonic() < deadline:
        if candidate_stats()["links"]:
            linked = True
            break
        # sleep: observe the fresh candidate registration.
        time.sleep(0.02)
    pinger.stop()
    # sleep: allow the one staged attempt to expire and send its close.
    time.sleep(2.2)
    packets = [packet_count(namespace, "candidate_idle") for namespace in namespaces]
    switches = [thread_switches(node.pid) for node in members]
    # sleep: sample long enough to cover recurring QUIC and engine keepalives.
    time.sleep(DIRECT_CUT_IDLE_SECONDS)
    return {"linked": linked,
            "packets": [packet_count(namespace, "candidate_idle") - before
                        for namespace, before in zip(namespaces, packets, strict=True)],
            "context_switches": [switch_growth(before, thread_switches(node.pid))
                                 for node, before in zip(members, switches, strict=True)]}


def same_name_address(members, pinger, replacement, candidate_stats, stop_saved) -> dict:
    """Hold one live registration per peer until the previous relay closes."""
    for member in members:
        assert member.call("mesh.relays", replacement).get("accepted")
    delivered_while_old_live = pinger.first_after(time.monotonic(), event_wait(1), sent_after=True) is not None
    early_hosts = candidate_stats()["hosts"]
    started = time.monotonic()
    stop_saved()
    restored = None
    while time.monotonic() - started < event_wait(2):
        if candidate_stats()["links"]:
            restored = pinger.first_after(time.monotonic(), 0.25, sent_after=True)
            if restored is not None:
                restored = time.monotonic() - started
                break
        # sleep: wait for the old carrier close and the new address to link.
        time.sleep(0.02)
    return {"early_hosts": early_hosts, "delivered_while_old_live": delivered_while_old_live,
            "replacement_reply_ms": round(restored * 1000, 3) if restored is not None else None}


def one_way_dead_address(topology, members, pingers, targets, replacement) -> dict:
    """Keep a healthy relay carrier when one-way traffic meets a dead same-name address.

    One side sends UDP and the other never answers, so the stall check sees outbound data
    with no input. The list then names a new address for the same relay that nothing serves.
    The carrier must stay and deliver every packet (#705 J1825 F2)."""
    for pinger in pingers:
        pinger.stop()
    # sleep: let the last echo replies drain so only the one-way flow remains.
    time.sleep(1.5)
    # The receiver stops at the expected count, or when nothing arrives for argv[3] seconds,
    # counted from the previous packet or from its start. A slow start is therefore not a
    # loss, and a run where every packet arrives ends at the last one. Real loss still
    # fails the case through the count (#798).
    receiver = """import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 18231))
s.settimeout(float(sys.argv[3]))
print("ready", flush=True)
times = []
while len(times) < int(sys.argv[2]):
    try:
        s.recv(64)
        times.append(time.monotonic())
    except TimeoutError:
        break
gaps = [round(b - a, 3) for a, b in zip(times, times[1:]) if b - a > 0.3]
print(json.dumps({"received": len(times), "gaps": gaps, "first_at": times[0] if times else None}))
"""
    sender = """import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print(time.monotonic(), flush=True)
for sequence in range(int(sys.argv[2])):
    s.sendto(str(sequence).encode(), (sys.argv[1], 18231))
    # sleep: pace the one-way flow at 20 packets per second.
    time.sleep(0.05)
"""
    idle = event_wait(3)

    def phase(count: int) -> dict:
        """Send `count` packets from A to B and report what arrived and when."""
        with subprocess.Popen(
            ["ip", "netns", "exec", topology.nodes["B"], "python3", "-c", receiver, targets[0],
             str(count), str(idle)],
            stdout=subprocess.PIPE, text=True,
        ) as sink:
            assert sink.stdout.readline().strip() == "ready"
            launched = time.monotonic()
            sending = float(ns(topology.nodes["A"], "python3", "-c", sender, targets[0], str(count)).split()[0])
            out, _ = sink.communicate(timeout=idle + 10)
        result = json.loads(out)
        first = result.pop("first_at")
        # Both clocks are the host's monotonic clock: the namespaces share it.
        return {"sent": count, **result, "sender_start_ms": round((sending - launched) * 1000, 3),
                "first_delivery_ms": round((first - sending) * 1000, 3) if first is not None else None}

    control = phase(100)
    # Nothing listens on the next port: the replacement fixture holds only its own.
    dead = {"relays": [{"name": RELAY_NAME, "port": replacement["relays"][0]["port"] + 1,
                        "addresses": [SERVER_ADDRESS]}]}
    accepted = [bool(member.call("mesh.relays", dead).get("accepted")) for member in members]
    after = phase(300)
    via = [next((pair.get("via") for pair in relay_status(node).get("relayed", [])), None)
           for node in members]
    return {"accepted": accepted, "control": control, "after_dead_list": after, "via": via}


def stalled_relay(topology, members, pingers, targets, replacement, candidate_stats, control_saved) -> dict:
    """Recover active traffic when the old relay drops payload with its control stream open."""
    for member in members:
        assert member.call("mesh.relays", replacement).get("accepted")
    outgoing = pingers[-1]
    reverse = Pinger(topology.nodes["B"], targets[1])
    pingers.append(reverse)
    assert outgoing.first_after(time.monotonic(), event_wait(1), sent_after=True) is not None
    assert reverse.first_after(time.monotonic(), event_wait(1), sent_after=True) is not None
    before = control_saved("stats")
    assert before["hosts"] == 2 and before["links"] == 1 and candidate_stats()["hosts"] == 0
    assert control_saved("drop-payload")["event"] == "payload-stopped"
    started = time.monotonic()
    replies, _ = wait_for_relay(members, [outgoing, reverse], started, "stalled-relay")
    after = control_saved("stats")
    candidate = candidate_stats()
    recovered = max(replies) if all(reply is not None for reply in replies) else None
    return {"old_alive": after["event"] == "stats", "dropped": after["dropped"] - before["dropped"],
            "old_hosts": after["hosts"], "candidate_hosts": candidate["hosts"],
            "candidate_links": candidate["links"],
            "reply_ms": round(recovered * 1000, 3) if recovered is not None else None}


def restart_linked_handoff(
    topology, members, pinger, listed, replacement, restart, candidate_stats, *, stop_saved=None,
) -> dict:
    """Replay a replacement with the saved relay down and track link, handshake and payload."""
    member = members[0]
    members[1].call("mesh.relays", {"relays": listed["relays"] + replacement["relays"]})
    if stop_saved is None:
        member.call("mesh.relays", replacement)
    deadline = time.monotonic() + (0 if stop_saved is not None else 5)
    linked = dropped = 0
    saved = saved_relays(member)
    while time.monotonic() < deadline:
        stats = candidate_stats()
        linked = max(linked, stats["links"])
        dropped = stats["dropped"]
        saved = saved_relays(member)
        # sleep: leave the linked candidate time to receive any trial traffic.
        time.sleep(0.02)
    namespace = topology.nodes["A"]
    previous = listed["relays"][0]
    apply_nft(namespace, f"""table ip restart_replay {{
        chain output {{
            type filter hook output priority filter; policy accept;
            ip daddr {previous["addresses"][0]} udp dport {previous["port"]} drop
        }}
    }}""")
    if stop_saved is not None:
        stop_saved()
    install_restart_trace(topology)
    started = time.monotonic()
    trace = []
    try:
        members[0] = restart(member)
        ready = time.monotonic()
        replayed = members[0].call("mesh.relays", replacement)
        assert replayed.get("accepted"), replayed
        after_replay = saved_relays(members[0])
        if stop_saved is not None:
            replies, _ = wait_for_relay(
                members, [pinger], started, "restart-race",
                sample=lambda: trace.append(restart_sample(topology, members, started)),
            )
    finally:
        ns(namespace, "nft", "delete", "table", "ip", "restart_replay")
    if stop_saved is None:
        started = time.monotonic()
        members[0] = restart(members[0])
        ready = time.monotonic()
        replies, _ = wait_for_relay(
            members, [pinger], started, "restart-race",
            sample=lambda: trace.append(restart_sample(topology, members, started)),
        )
    trace.append(restart_sample(topology, members, started))
    via = [next((pair.get("via") for pair in relay_status(member).get("relayed", [])), None)
           for member in members]
    if stop_saved is not None and replies[0] is not None:
        while time.monotonic() - started < event_wait(2) and saved_relays(members[0]) != replacement["relays"]:
            # sleep: give the input observer time to commit the authenticated replacement.
            time.sleep(0.02)
    saved_after = saved_relays(members[0])
    return {
        "candidate_links": max(linked, candidate_stats()["links"]),
        "candidate_dropped_data": dropped,
        "kept_startup_list": saved == listed["relays"],
        "kept_list_after_startup_replay": after_replay == listed["relays"],
        "kept_list_after_recovery": saved_after == listed["relays"],
        "committed_replacement": saved_after == replacement["relays"],
        "restarted_on_previous_relay": via[0] == RELAY_NAME,
        "via": via,
        "ready_ms": round((ready - started) * 1000, 3),
        "timeline": trace,
        "restart_reply_ms": round(replies[0] * 1000, 3) if replies[0] is not None else None,
    }


def install_restart_trace(topology: Topology) -> None:
    """Count handshake packets on each engine's shim in the private namespace."""
    for side in ("A", "B"):
        port = topology.ports[side]
        rules = "\n".join(
            f'oifname "lo" udp {field} {port} @th,64,32 {kind:#010x} counter comment "{name}"'
            for name, field, kind in (
                ("engine_init", "sport", 0x01000000), ("engine_response", "sport", 0x02000000),
                ("shim_init", "dport", 0x01000000), ("shim_response", "dport", 0x02000000),
            )
        )
        apply_nft(topology.nodes[side], f"""table ip restart_trace {{
            chain output {{ type filter hook output priority filter; policy accept;
                {rules}
            }}
        }}""")


def restart_sample(topology: Topology, members, started: float) -> dict:
    """Record where the first handshake progress appears without recording packet contents."""
    sample = {"ms": round((time.monotonic() - started) * 1000, 3), "peers": []}
    for side, node in zip(("A", "B"), members, strict=True):
        rows = peer_view(node).get("rows", [])
        relay = relay_status(node)
        rules = json.loads(ns(topology.nodes[side], "nft", "-j", "list", "table", "ip", "restart_trace"))
        packets = {rule["comment"]: expr["counter"]["packets"]
                   for item in rules["nftables"] if (rule := item.get("rule")) and "comment" in rule
                   for expr in rule["expr"] if "counter" in expr}
        sample["peers"].append({"engine": rows[0] if rows else None,
                                "shim": relay.get("paths"), "relayed": relay.get("relayed"),
                                "handshake_packets": packets})
    return sample


def reply_on_old_carrier(topology, members, pinger, listed, replacement) -> dict:
    """Let candidate data reach B while B still sends the echo reply on the old relay."""
    namespace = topology.nodes["B"]
    apply_nft(namespace, """table ip handoff_echo_reply {
        chain output {
            type filter hook output priority filter; policy accept;
            icmp type echo-reply @th,64,32 0x49666470 counter
        }
    }""")
    members[1].call("mesh.relays", {"relays": listed["relays"] + replacement["relays"]})
    members[0].call("mesh.relays", replacement)
    selected = False
    old_return = True
    restored = False
    until = time.monotonic() + 5
    while time.monotonic() < until:
        via = [next((pair.get("via") for pair in relay_status(member).get("relayed", [])), None)
               for member in members]
        selected |= via[0] == replacement_relay_name
        old_return &= via[1] == RELAY_NAME
        if selected and via[0] == RELAY_NAME:
            restored = True
            break
        # sleep: give the candidate trial a chance to receive or time out.
        time.sleep(0.02)
    return {
        "candidate_selected": selected,
        "peer_kept_old_carrier": old_return,
        "echo_replies": packet_count(namespace, "handoff_echo_reply"),
        "kept_startup_list": saved_relays(members[0]) == listed["relays"],
        "restored_previous_carrier": restored,
        "delivered": pinger.first_after(time.monotonic(), 2, sent_after=True) is not None,
    }


def block_direct(topology: Topology, sides: tuple, case: str) -> float:
    """Cut underlay UDP and return the time the namespace rules took effect."""
    hook, address = ("input", "saddr") if case == "ingress" else ("output", "daddr")
    for side in sides:
        other = "B" if side == "A" else "A"
        apply_nft(topology.nodes[side], f"""table ip direct_cut {{
            chain cut {{
                type filter hook {hook} priority filter; policy accept;
                ip {address} {topology.public_address[other]} meta l4proto udp counter drop
            }}
        }}""")
    return time.monotonic()


def direct_cut_round(topology: Topology, members: list, pingers: list[Pinger],
                     targets: list[str], sides: tuple, case: str) -> dict:
    """Time the first post-cut replies through the retained relay path."""
    started = time.monotonic()
    installed = block_direct(topology, sides, case)
    active = [Pinger(topology.nodes[side], target) for side, target in zip(sides, targets)]
    pingers.extend(active)
    replies, notices = wait_for_relay(members, active, installed, case)
    first = max(replies) if all(reply is not None for reply in replies) else None
    via = [next((pair.get("via") for pair in relay_status(node).get("relayed", [])
                 if pair.get("via")), None) for node in members]
    return {
        "blocked_direct_packets": blocked_direct_packets(topology, sides),
        "first_reply_ms": round((installed - started + first) * 1000, 3)
        if first is not None else None,
        "per_direction_ms": [round(reply * 1000, 3) if reply is not None else None for reply in replies],
        "control_wakes": notices,
        "via": via,
    }


def blocked_direct_packets(topology: Topology, sides: tuple) -> list[int]:
    """Confirm the cut intercepted underlay packets on each selected side."""
    blocked = [packet_count(topology.nodes[side], "direct_cut") for side in sides]
    if not all(blocked):
        raise RuntimeError("the fixture did not intercept direct UDP on every cut side")
    return blocked


def packet_count(namespace: str, table: str) -> int:
    """Read the packet counters in one fixture table."""
    rules = json.loads(ns(namespace, "nft", "-j", "list", "table", "ip", table))
    return sum(expr["counter"]["packets"] for item in rules["nftables"]
               for expr in item.get("rule", {}).get("expr", []) if "counter" in expr)


def ungranted_services_blocked(topology: Topology, target: str) -> bool:
    """Bind both listeners before showing that the port-only peer cannot reach them."""
    for protocol in ("tcp", "udp"):
        probe = FlowProbe(topology, target, protocol, 18231)
        try:
            if probe.first_after(time.monotonic(), 0.6) is not None:
                return False
        finally:
            probe.stop()
    return True


def flow_cut(topology: Topology, members: list, pingers: list[Pinger], target: str, case: str) -> dict:
    """Cut a running flow without opening a new socket or sending an echo request."""
    protocol = "udp" if case in {"active-udp-cut", "cut-before-first-check"} else "tcp"
    port_only = case == "port-only-tcp-cut"
    port = 5211 if port_only else 18231
    if port_only:
        apply_nft(topology.nodes["A"], """table ip port_only_echo {
            chain input {
                type filter hook input priority 300; policy accept;
                icmp type echo-reply icmp id 0x4966 icmp sequence 0 ip length 40 @th,64,32 0x49666470 counter
            }
        }""")
    flow = FlowProbe(topology, target, protocol, port)
    pingers.append(flow)
    assert flow.first_after(time.monotonic(), 3) is not None, "flow did not establish before cut"
    assert not any(relay_status(member).get("relayed") for member in members)
    checks = 0
    denied_direct = None
    if port_only:
        until = time.monotonic() + 2
        while time.monotonic() < until:
            checks = packet_count(topology.nodes["A"], "port_only_echo")
            if checks > 0:
                break
            # sleep: wait for the monitor's first reply before testing the denied services.
            time.sleep(0.05)
        denied_direct = ungranted_services_blocked(topology, target)
    started = time.monotonic()
    installed = block_direct(topology, ("A",), case)
    blocked_checks = 0
    if case == "cut-before-first-check":
        blocked_checks = packet_count(topology.nodes["A"], "monitor_echo_loss")
        assert blocked_checks > 0, "the first monitor request was not intercepted"
        for side in ("A", "B"):
            ns(topology.nodes[side], "nft", "delete", "table", "ip", "monitor_echo_loss")
    wake_at = [None, None]
    replies, notices = wait_for_relay(members, [flow], installed, case, wake_at)
    first = replies[0]
    denied_relay = ungranted_services_blocked(topology, target) if port_only and first is not None else None
    via = [next((pair.get("via") for pair in relay_status(member).get("relayed", [])), None)
           for member in members]
    return {"case": case, "via": via, "control_wakes": notices,
            "blocked_checks_before_cut": blocked_checks,
            "port_only_checks": checks, "services_blocked_direct": denied_direct,
            "services_blocked_relay": denied_relay,
            "blocked_direct_packets": blocked_direct_packets(topology, ("A",)),
            "first_wake_ms": round((wake_at[0] - started) * 1000, 3) if wake_at[0] is not None else None,
            "first_reply_ms": round((installed - started + first) * 1000, 3) if first is not None else None}


def unanswered_syn(topology: Topology, members: list, pingers: list[Pinger], target: str) -> dict:
    """Drop one service's SYNs while the WireGuard path remains reachable."""
    apply_nft(topology.nodes["B"], """table inet silent_service {
        chain input {
            type filter hook input priority filter; policy accept;
            tcp dport 18231 counter drop
        }
    }""")
    client = """import socket, sys
with socket.socket() as stream:
    stream.settimeout(3)
    try:
        stream.connect((sys.argv[1], 18231))
    except TimeoutError:
        sys.exit(0)
    sys.exit(1)
"""
    ns(topology.nodes["A"], "python3", "-c", client, target)
    notices = 0
    while select.select([members[0].sock], [], [], 0)[0]:
        stream, kind, body = members[0].read()
        notices += (stream, kind) == (0, 0x34) and len(body) == 32
    proof = Pinger(topology.nodes["A"], target)
    pingers.append(proof)
    direct = proof.first_after(time.monotonic(), 2) is not None
    via = [bool(relay_status(member).get("relayed")) for member in members]
    return {"case": "unanswered-syn", "direct_reply": direct, "control_wakes": notices, "relayed": via}


def wait_for_direct_again(topology: Topology, members: list, sides: tuple, pinger: Pinger) -> bool:
    """Restore UDP and prove the next cut's rule will intercept real direct traffic."""
    for side in sides:
        ns(topology.nodes[side], "nft", "delete", "table", "ip", "direct_cut")
    namespaces = [topology.nodes[side] for side in sides]
    for side, namespace in zip(sides, namespaces, strict=True):
        other = "B" if side == "A" else "A"
        # WireGuard transport data has type 4 and is larger than an empty keepalive.
        apply_nft(namespace, f"""table ip direct_return {{
            chain count {{
                type filter hook output priority filter; policy accept;
                ip daddr {topology.public_address[other]} meta l4proto udp udp length > 40 @th,64,32 0x04000000 counter
            }}
        }}""")
    try:
        deadline = time.monotonic() + 55
        while time.monotonic() < deadline:
            if all(any(row["path"] == "Direct" for row in peer_view(node).get("rows", []))
                   for node in members):
                before = [packet_count(namespace, "direct_return") for namespace in namespaces]
                if pinger.first_after(time.monotonic(), 2, sent_after=True) is not None and all(
                    packet_count(namespace, "direct_return") > count
                    for namespace, count in zip(namespaces, before, strict=True)
                ):
                    pinger.stop()
                    return True
            # sleep: space the fixture's status reads while the direct path settles.
            time.sleep(0.1)
        return False
    finally:
        for namespace in namespaces:
            ns(namespace, "nft", "delete", "table", "ip", "direct_return")


def wait_for_relay(
    members: list, pingers: list[Pinger], installed: float, case: str, wake_at: list | None = None, *, sample=None,
) -> tuple[list[float | None], list[int]]:
    """Carry notices over the trusted fixture links while pings measure both directions."""
    notices = [0, 0]
    with ThreadPoolExecutor(max_workers=len(pingers)) as executor:
        # A TCP sender can wait for its next retransmit after the path is back.
        timeout = {"restart-handoff": 10, "restart-race": 8, "coordinator-resumes": 4,
                   "established-tcp-cut": 5, "port-only-tcp-cut": 5}.get(case, 2)
        # An offline case expects no reply, so its window is an observation, not a wait.
        if not case.endswith("-offline"):
            timeout = event_wait(timeout)
        replies = [executor.submit(pinger.first_after, installed, timeout, sent_after=True)
                   for pinger in pingers]
        next_sample = installed
        while not all(reply.done() for reply in replies):
            readable, _, _ = select.select([node.sock for node in members], [], [], 0.02)
            for index, node in enumerate(members):
                if node.sock not in readable:
                    continue
                stream, kind, body = node.read()
                if (stream, kind) == (0, 0x34) and len(body) == 32:
                    if wake_at is not None and wake_at[index] is None:
                        wake_at[index] = time.monotonic()
                    notices[index] += 1
                    if not case.endswith("-offline") and (case != "coordinator-resumes" or sum(notices) > 1):
                        members[1 - index].send(kind, body)
            if sample is not None and time.monotonic() >= next_sample:
                sample()
                next_sample = time.monotonic() + 0.1
        return [reply.result() for reply in replies], notices


def direct_without_flap(members: list, pinger: Pinger, case: str) -> dict:
    """Keep traffic on the impaired but working direct path for 30 seconds."""
    start = time.monotonic()
    pinger.take()
    observations = []
    for tick in range(30 * 5):
        time.sleep(max(0, start + tick / 5 - time.monotonic()))
        observations.append([bool(relay_status(node).get("relayed")) for node in members])
    return {
        "case": case,
        "relayed_during_trial": any(any(sample) for sample in observations),
        "replies": len(pinger.take()),
        "seconds": round(time.monotonic() - start, 3),
    }


def block_startup_probes(namespace: str) -> None:
    """Drop only direct-probe requests, so the initial kernel handshake and pings still work."""
    apply_nft(namespace, """table ip startup_probe_loss {
        chain output {
            type filter hook output priority filter; policy accept;
            meta l4proto udp udp length 20 @th,64,32 0xf2000000 counter drop
        }
    }""")


def block_monitor_echoes(namespace: str) -> None:
    """Drop the monitor's marked inner echo requests, leaving ordinary pings alone."""
    apply_nft(namespace, """table ip monitor_echo_loss {
        chain output {
            type filter hook output priority filter; policy accept;
            icmp type echo-request @th,64,32 0x49666470 counter drop
        }
    }""")


def startup_without_flap(namespace: str, members: list, pinger: Pinger, applied: float) -> dict:
    """Prove startup traffic works without a probe before the install deadline."""
    reply = pinger.first_after(applied + 2, 2, sent_after=True)
    rules = json.loads(ns(namespace, "nft", "-j", "list", "table", "ip", "startup_probe_loss"))
    dropped = sum(expr["counter"]["packets"] for item in rules["nftables"]
                  for expr in item.get("rule", {}).get("expr", []) if "counter" in expr)
    reasons = [[pair.get("because") for pair in relay_status(node).get("relayed", [])]
               for node in members]
    return {"case": "startup-probe-loss", "direct_reply": reply is not None,
            "blocked_probes": dropped, "reasons": reasons}


def relay_command(process, command: str) -> dict:
    """Send a private test-fixture command and read its response."""
    process.stdin.write(command + "\n")
    process.stdin.flush()
    return json.loads(process.stdout.readline())


def start_relay_fixture(namespace: int, binary: str, leaf: dict, ca: str, *, drop_data=False):
    """Start a fault-controllable relay only inside the fixture's hub namespace."""
    process = subprocess.Popen(
        ["nsenter", "-t", str(namespace), "-n", binary, "relay"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        ready = relay_command(process, json.dumps({
            "listen": f"{SERVER_ADDRESS}:0", "cert": leaf["cert"], "key": leaf["key"],
            "ca": ca, "drop_tunnel_data": drop_data,
        }))
        return process, int(ready["address"].rsplit(":", 1)[1])
    except BaseException:
        stop_relay_fixture(process)
        raise


def stop_relay_fixture(process) -> None:
    """Close and reap one relay subprocess owned by the namespace runner."""
    process.stdin.close()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def run_relay_profile(
    scenario: Scenario, binary: str, coordinator_path: str, scratch: str, relay_fixture: str,
    relay_https_fixture: str | None = None,
    block_quic_relay: bool = False,
    cut_phase_ms: int | None = None,
    direct_cut_phase_ms: int | None = None,
    direct_case: str = "one-sided",
    measure_idle: bool = True,
    genesis_fixture: str | None = None,
    host_fixture: str | None = None,
) -> dict[str, object]:
    """The relay model: candidates plus a relay node on the public core (module docs)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from mesh_agent_fixture import (BinaryNode, CoordinatorFixture, HostFixtures, first_start, switch_growth,
                                    thread_switches)

    topology = Topology(scenario)
    nodes: list[BinaryNode] = []
    pingers: list[Pinger] = []
    coordinator = None
    https = None
    replacement_process = None
    saved_process = None
    row: dict[str, object] = {"scenario": scenario.name, "summary": scenario.summary, "coordinator_model": "relay"}
    try:
        certificates = relay_certificates(relay_fixture)
        ca = private_file(Path(scratch) / "ca.pem", certificates["ca"])
        topology.create()
        topology.add_server()
        replacement = None
        if direct_case in {"successful-handoff", "unproved-handoff", "restart-linked-handoff",
                           "restart-dead-saved-relay", "handoff-return-on-old", "candidate-idle",
                           "same-name-address", "stalled-relay", "one-way-dead-address"}:
            name = RELAY_NAME if direct_case in {"same-name-address", "stalled-relay", "one-way-dead-address"} else replacement_relay_name
            replacement_process, port = start_relay_fixture(
                topology.node_pid["S"], relay_fixture, certificates["relays"][name], certificates["ca"],
                drop_data=direct_case == "restart-linked-handoff",
            )
            replacement = {"relays": [{"name": name, "port": port, "addresses": [SERVER_ADDRESS]}]}
        leaf = certificates["relays"][RELAY_NAME]
        serve = {"serve": {
            "name": RELAY_NAME, "port": RELAY_PORT, "leaf": leaf["cert"] + leaf["key"],
            "roots": [certificates["ca"]], "websocket": bool(relay_https_fixture)}}
        # Every node admits only peers its own roster lists, and S serves only with a relay tag
        # there (D491, #801 U5). Each node starts once to make its keys and stops. The genesis
        # holds no node; one admin-signed `AddMachine` change per node adds all three with their
        # `WireGuard` keys, S's record signed with its `relay` tag (#1134). Each node keeps the
        # genesis and every change, and the real starts below load it from disk.
        unanchored = BinaryNode(binary, scratch, topology.node_pid["S"], identity=True)
        try:
            if direct_case != "stalled-relay":
                # A coordinator's push alone never starts the role: without a roster that tags
                # this host `relay`, the same request is refused and nothing listens.
                refused = unanchored.call("mesh.relays", serve)
                row["relay_refused_without_role"] = refused
                assert refused.get("accepted") is False and not refused.get("serving"), refused
        finally:
            unanchored.crash()
        homes = {"S": ((unanchored.identity, unanchored.installation), unanchored.state)}
        homes.update({side: first_start(binary, scratch, topology.node_pid[side]) for side in ("A", "B")})
        HostFixtures(host_fixture, genesis_fixture).anchor(homes, roles={"S": ["relay"]})
        (relay_identity, relay_state) = homes["S"][0], homes["S"][1]
        relay = BinaryNode(binary, scratch, topology.node_pid["S"], state_path=relay_state, identity=relay_identity)
        nodes.append(relay)
        if relay_https_fixture:
            # The profile's mount namespace gets a private resolver override so even the
            # TCP-only profile can find the fixture before any UDP packet is sent.
            hosts = private_file(Path(scratch) / "hosts", f"127.0.0.1 localhost\n{SERVER_ADDRESS} {RELAY_NAME}\n")
            run("mount", "--bind", str(hosts), "/etc/hosts")
        if direct_case == "stalled-relay":
            saved_process, original_port = start_relay_fixture(
                topology.node_pid["S"], relay_fixture, leaf, certificates["ca"],
            )
            served = {"serving": original_port}
        else:
            served = relay.until_accepted("mesh.relays", serve, FUNCTIONAL_EVENT_TIMEOUT_SECONDS)
        row["relay_served"] = served
        assert served.get("serving"), served
        if relay_https_fixture:
            assert served.get("websocket"), served
            https = subprocess.Popen(
                ["nsenter", "-t", str(topology.node_pid["S"]), "-n", relay_https_fixture,
                 f"{SERVER_ADDRESS}:443", str(relay.state / "relay-stream.sock")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            )
            https.stdin.write(leaf["cert"] + leaf["key"])
            https.stdin.close()
            assert https.stdout.readline().strip() == "ready", "HTTPS relay fixture failed to listen"
        for side in ("A", "B"):
            host = certificates["hosts"][HOST_UUIDS[side]]
            path = private_file(Path(scratch) / f"host-{side}.pem", host["cert"] + host["key"])
            os.environ["INFRATERNAL_TEST_RELAY_HOST_LEAF"] = str(path)
            os.environ["INFRATERNAL_TEST_RELAY_CA"] = str(ca)
            if relay_https_fixture:
                os.environ["INFRATERNAL_TEST_RELAY_HTTPS_ORIGIN"] = f"https://{RELAY_NAME}"
            try:
                (identity, state) = homes[side]
                nodes.append(BinaryNode(binary, scratch, topology.node_pid[side], state_path=state,
                                        identity=identity))
            finally:
                os.environ.pop("INFRATERNAL_TEST_RELAY_HOST_LEAF", None)
                os.environ.pop("INFRATERNAL_TEST_RELAY_CA", None)
                os.environ.pop("INFRATERNAL_TEST_RELAY_HTTPS_ORIGIN", None)
        members = nodes[1:]
        identities = [json.loads(node.stdout.readline()) for node in members]
        ports = {"A": identities[0]["port"], "B": identities[1]["port"]}
        row["engine"] = "gotatun"  # the only mesh engine (#260)
        if direct_cut_phase_ms is not None:
            def candidate_stats():
                """Read the candidate's link and forwarding counters."""
                assert replacement_process is not None
                return relay_command(replacement_process, "stats")

        row["listen_ports"] = ports
        topology.configure(ports)
        listed = {"relays": [{"name": RELAY_NAME, "port": served["serving"], "addresses": [SERVER_ADDRESS]}]}
        if relay_https_fixture:
            listed["relays"][0]["websocket"] = True
        if block_quic_relay:
            for side in ("A", "B"):
                apply_nft(topology.nodes[side], f"""table ip relay_comparison {{
                    chain output {{
                        type filter hook output priority filter; policy accept;
                        ip daddr {SERVER_ADDRESS} udp dport {served["serving"]} drop
                    }}
                }}""")
        row["quic_relay_blocked"] = block_quic_relay
        for node in members:
            node.call("mesh.relays", listed)
        endpoints = topology.reflexive_endpoints(ports)
        row["published_endpoints"] = endpoints
        coordinator = CoordinatorFixture(coordinator_path)
        if direct_case == "port-only-tcp-cut":
            coordinator.configuration("deny", identities, endpoints)
            snapshot = coordinator.request({
                "mode": "port", "endpoints": endpoints, "full_snapshot": True,
            })
        else:
            snapshot = coordinator.configuration("allow", identities, endpoints)
        target = snapshot["addresses"][1]["ipv4"]
        if direct_case == "startup-probe-loss":
            block_startup_probes(topology.nodes["A"])
        if direct_case == "check-only-loss":
            block_monitor_echoes(topology.nodes["A"])
        if direct_case in {"cut-before-first-check", "warm-first-send"}:
            for side in ("A", "B"):
                block_monitor_echoes(topology.nodes[side])
        if direct_case == "port-only-tcp-cut":
            for index, node in enumerate(members):
                for chunk in snapshot["chunks"][index]:
                    node.request(chunk)
            # sleep: leave install grace before testing recovery with a port-only grant.
            time.sleep(6)
            row["direct_cut"] = flow_cut(topology, members, pingers, target, direct_case)
            return row
        pinger = Pinger(topology.nodes["A"], target)
        pingers.append(pinger)
        applied = time.monotonic()
        for index, node in enumerate(members):
            for chunk in snapshot["chunks"][index]:
                node.request(chunk)
        first = pinger.first_after(applied, FIRST_PACKET_TIMEOUT_SECONDS)
        row["connected"] = first is not None
        row["first_packet_ms"] = round(first * 1000) if first is not None else None
        status = relay_status(members[0])
        row["relayed"] = bool(status.get("relayed"))
        row["direct"] = first is not None and not row["relayed"]
        row["relay_a"] = status
        row["relay_b"] = relay_status(members[1])
        row["relay_node"] = relay_status(relay)
        row["what_the_user_sees"] = peer_view(members[0])
        if row["relayed"] and cut_phase_ms is None and direct_case == "one-sided":
            row["relay_reflexive"] = relay_reflexive_after(members[:2], 5.0)
            row["public_addresses"] = [topology.public_address[side] for side in ("A", "B")]
        if first is None:
            row["conntrack"] = topology.conntrack()
            return row
        if cut_phase_ms is not None:
            row["quic_cut"] = cut_quic(topology, members, pinger, served["serving"], cut_phase_ms)
            return row
        if direct_case == "startup-probe-loss":
            row["direct_cut"] = startup_without_flap(topology.nodes["A"], members, pinger, applied)
            return row
        if direct_cut_phase_ms is not None:
            def restart(member):
                """Kill the fixture process and bring up a new one with its own saved mesh state."""
                member.crash()
                os.environ["INFRATERNAL_TEST_RELAY_HOST_LEAF"] = str(Path(scratch) / "host-A.pem")
                os.environ["INFRATERNAL_TEST_RELAY_CA"] = str(ca)
                try:
                    restored = BinaryNode(binary, scratch, topology.node_pid["A"], member.state,
                                          identity=(member.identity, member.installation))
                finally:
                    os.environ.pop("INFRATERNAL_TEST_RELAY_HOST_LEAF", None)
                    os.environ.pop("INFRATERNAL_TEST_RELAY_CA", None)
                nodes.append(restored)
                return restored

            row["direct_cut"] = cut_direct(
                topology, members, pingers, [target, snapshot["addresses"][0]["ipv4"]],
                direct_cut_phase_ms, direct_case, measure_idle, listed, replacement, restart, candidate_stats,
                stop_saved=lambda: relay.call("mesh.relays", {"relays": []}),
                control_saved=lambda command: relay_command(saved_process, command),
            )
            return row
        pinger.take()
        # sleep: one second of unloaded pings gives the at-rest round-trip baseline.
        time.sleep(1.0)
        rest = pinger.take()
        row["rtt_p50_ms_rest"] = percentile(rest, 0.5)
        pinger.stop()
        delivery_start = time.monotonic()
        loaded = Pinger(topology.nodes["A"], target, interval=0.02)
        pingers.append(loaded)
        duration = DPI_LOAD_SECONDS if scenario.dpi_handshakes else LOAD_SECONDS
        if scenario.dpi_handshakes:
            load, row["paths_during_load"] = tcp_load_with_paths(
                topology.nodes["A"], topology.nodes["B"], target, duration, members, relay,
            )
        else:
            load = tcp_load(topology.nodes["A"], topology.nodes["B"], target, duration)
        loaded.stop()
        delivery_end = time.monotonic()
        replies = loaded.samples()
        samples = [rtt for _, rtt in replies]
        if scenario.dpi_handshakes:
            received_at = [at for at, _ in replies]
            gaps = [(after - before) * 1000
                    for before, after in zip(received_at, received_at[1:])]
            row["delivery"] = {
                "replies": len(replies),
                "longest_inter_reply_ms": round(max(gaps), 3) if gaps else None,
                "leading_gap_ms": round(((received_at[0] if replies else delivery_end)
                                         - delivery_start) * 1000, 3),
                "trailing_gap_ms": round((delivery_end - (received_at[-1] if replies else delivery_start))
                                          * 1000, 3),
            }
        row["throughput"] = load
        row["loaded_p99_ms"] = percentile(samples, 0.99)
        row["relay_node_after_load"] = relay_status(relay)
        row["relay_a_after_load"] = relay_status(members[0])
        if relay_https_fixture:
            start_probes = [(relay_status(node).get("paths") or {}).get("probes_sent", 0) for node in members]
            pids = {"a": members[0].pid, "b": members[1].pid, "relay": relay.pid, "https": https.pid}
            before = {name: thread_switches(pid) for name, pid in pids.items()}
            # sleep: measure an idle interval long enough to include a transport keepalive.
            time.sleep(30)
            after = {name: thread_switches(pid) for name, pid in pids.items()}
            row["idle_context_switches_per_s"] = {
                name: round(switch_growth(before[name], after[name]) / 30, 2) for name in pids
            }
            end_probes = [(relay_status(node).get("paths") or {}).get("probes_sent", 0) for node in members]
            row["idle_pair_probe_delta"] = [end - start for start, end in zip(start_probes, end_probes)]
        # The route budget a relayed pair runs on (the relay's DATAGRAM size sets it).
        row["node_a_routes"] = ns(topology.nodes["A"], "ip", "route", "show", "table", "all",
                                  check=False).splitlines()
        return row
    finally:
        for pinger in pingers:
            pinger.stop()
        if coordinator is not None:
            coordinator.child.kill()
            coordinator.child.wait(timeout=5)
        if https is not None:
            https.terminate()
            try:
                https.wait(timeout=5)
            except subprocess.TimeoutExpired:
                https.kill()
                https.wait(timeout=5)
        for process in (replacement_process, saved_process):
            if process is not None:
                stop_relay_fixture(process)
        for node in nodes:
            try:
                node.close()
            except Exception as error:
                row.setdefault("cleanup_errors", []).append(str(error))
        topology.cleanup()


def run_profile(
    scenario: Scenario, binary: str, coordinator_path: str, scratch: str, model: str = "production",
    relay_fixture: str | None = None,
    relay_https_fixture: str | None = None,
    block_quic_relay: bool = False,
    cut_phase_ms: int | None = None,
    direct_cut_phase_ms: int | None = None,
    direct_case: str = "one-sided",
    measure_idle: bool = True,
    genesis_fixture: str | None = None,
    host_fixture: str | None = None,
) -> dict[str, object]:
    """Build the network, start both nodes, connect them as production would, and measure."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from mesh_agent_fixture import BinaryNode, CoordinatorFixture, HostFixtures
    if model == "product":
        return run_product_profile(scenario, binary, coordinator_path, scratch,
                                   HostFixtures(host_fixture, genesis_fixture))
    if model == "relay":
        return run_relay_profile(scenario, binary, coordinator_path, scratch, relay_fixture,
                                 relay_https_fixture, block_quic_relay, cut_phase_ms,
                                 direct_cut_phase_ms, direct_case, measure_idle, genesis_fixture,
                                 host_fixture)

    topology = Topology(scenario)
    nodes: list[BinaryNode] = []
    pingers: list[Pinger] = []
    coordinator = None
    row: dict[str, object] = {"scenario": scenario.name, "summary": scenario.summary}
    try:
        topology.create()
        # Each node admits only peers its own roster lists (D491, #801 U5): anchor both.
        homes = anchored_homes(binary, scratch, topology, ("A", "B"), HostFixtures(host_fixture, genesis_fixture))
        for side in ("A", "B"):
            (identity, state) = homes[side]
            nodes.append(BinaryNode(binary, scratch, topology.node_pid[side], state_path=state, identity=identity))
        identities = [json.loads(node.stdout.readline()) for node in nodes]
        ports = {"A": identities[0]["port"], "B": identities[1]["port"]}
        status = nodes[0].call("mesh.status", {})
        row["engine"] = "gotatun"  # the only mesh engine (#260)
        row["listen_ports"] = ports
        topology.configure(ports)
        # Production: control-connection source address plus the node's own listen port.
        endpoints = [f"{topology.public_address[side]}:{ports[side]}" for side in ("A", "B")]
        if model == "candidates":
            endpoints = topology.reflexive_endpoints(ports)
        row["coordinator_model"] = model
        row["published_endpoints"] = endpoints
        coordinator = CoordinatorFixture(coordinator_path)
        snapshot = coordinator.configuration("allow", identities, endpoints)
        target = snapshot["addresses"][1]["ipv4"]
        pinger = Pinger(topology.nodes["A"], target)
        pingers.append(pinger)
        applied = time.monotonic()
        for index, node in enumerate(nodes):
            for chunk in snapshot["chunks"][index]:
                node.request(chunk)
        first = pinger.first_after(applied, FIRST_PACKET_TIMEOUT_SECONDS)
        row["direct"] = first is not None
        row["first_packet_ms"] = round(first * 1000) if first is not None else None
        row["what_the_user_sees"] = peer_view(nodes[0])
        if first is None:
            row["conntrack"] = topology.conntrack()
            return row
        pinger.take()
        # sleep: one second of unloaded pings gives the at-rest round-trip baseline.
        time.sleep(1.0)
        rest = pinger.take()
        row["rtt_p50_ms_rest"] = percentile(rest, 0.5)
        pinger.stop()
        loaded = Pinger(topology.nodes["A"], target, interval=0.02)
        pingers.append(loaded)
        load = tcp_load(topology.nodes["A"], topology.nodes["B"], target, LOAD_SECONDS)
        samples = loaded.take()
        loaded.stop()
        row["throughput"] = load
        row["loaded_p99_ms"] = percentile(samples, 0.99)
        row["loaded_ping_replies"] = len(samples)
        if scenario.idle_expiry_seconds:
            # sleep: let the NAT mappings age past their UDP timeout with only keepalives flowing.
            time.sleep(scenario.idle_expiry_seconds)
            after_idle = Pinger(topology.nodes["A"], target)
            pingers.append(after_idle)
            recovered = after_idle.first_after(time.monotonic(), REBIND_TIMEOUT_SECONDS)
            row["after_idle_first_packet_ms"] = round(recovered * 1000) if recovered is not None else None
            after_idle.stop()
        # Mid-flow rebind: A's NAT forgets every mapping and hands out new outside ports.
        flow = Pinger(topology.nodes["A"], target)
        pingers.append(flow)
        if flow.first_after(time.monotonic(), 10) is None:
            row["rebind_recovery_ms"] = "path lost before rebind"
        else:
            started = time.monotonic()
            topology.rebind("A")
            if model == "candidates":
                # The observer sees the new mapping and republishes. In production that also waits
                # for the node's next packet to the observer (at most the 25 s keepalive).
                update = coordinator.update_endpoints(topology.reflexive_endpoints(ports))
                for index, node in enumerate(nodes):
                    for chunk in update["chunks"][index]:
                        node.request(chunk)
            applied = time.monotonic()
            # Replies already in flight when the NAT rebinds prove nothing; count only later ones.
            settled = applied + 0.1
            recovered = flow.first_after(settled, REBIND_TIMEOUT_SECONDS)
            row["rebind_apply_ms"] = round((applied - started) * 1000)
            row["rebind_recovery_ms"] = round((settled - started + recovered) * 1000) if recovered is not None else None
        flow.stop()
        row["after_rebind_user_sees"] = peer_view(nodes[0])
        return row
    finally:
        for pinger in pingers:
            pinger.stop()
        if coordinator is not None:
            coordinator.child.kill()
            coordinator.child.wait(timeout=5)
        for node in nodes:
            try:
                node.close()
            except Exception as error:
                row.setdefault("cleanup_errors", []).append(str(error))
        topology.cleanup()


def inner(args: argparse.Namespace) -> int:
    """Inside the private namespaces: run one profile and print its row as one JSON line."""
    run("mount", "-t", "tmpfs", "-o", "mode=0700", "tmpfs", "/run")
    Path("/run/netns").mkdir(parents=True, exist_ok=True)
    scenario = scenario_named(args.scenario[0])
    try:
        row = run_profile(scenario, args.binary, args.coordinator, args.scratch, args.model,
                          args.relay_fixture, args.relay_https_fixture, args.block_quic_relay,
                          args.cut_phase_ms, args.direct_cut_phase_ms, args.direct_case,
                          not args.skip_direct_idle, args.roster_genesis_fixture, args.roster_host_fixture)
    except Exception as error:
        # The traceback names the step that failed, for example which node call hung.
        row = {"scenario": scenario.name, "harness_error": f"{type(error).__name__}: {error}",
               "harness_trace": traceback.format_exc()}
    print("ROW " + json.dumps(row, sort_keys=True), flush=True)
    return 0


def outer(args: argparse.Namespace) -> int:
    """Run each selected profile in its own rootless namespace, capped, and write the report."""
    scratch = Path(args.scratch)
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    selected = [scenario_named(name) for name in args.scenario] if args.scenario else list(SCENARIOS)
    rows = []
    selected *= args.quic_cuts or args.direct_cuts or 1
    kernel_tools = {}
    if args.direct_cuts:
        # Activity samples use nftables. Check tool ownership
        # before unshare remaps the host's root uid.
        verifier = runpy.run_path(str(Path(__file__).with_name("verify-privileged")))
        name = verifier["TEST_ROOT_OWNED_NFT_ENV"]
        checked = verifier["sandbox_test_environment"](Path(__file__).resolve().parents[1])
        if name not in checked:
            raise RuntimeError("the direct-loss fixture needs the host's validated nftables tools")
        kernel_tools[name] = checked[name]
    for trial, scenario in enumerate(selected):
        # Short per-profile directory: node sockets live under it and Unix paths stop at 108 bytes.
        state = scratch / f"{trial:02d}"
        shutil.rmtree(state, ignore_errors=True)
        state.mkdir(mode=0o700)
        command = ["unshare", "-Urnm", "--propagation", "private", sys.executable, os.path.abspath(__file__),
                   "--inner", "--binary", args.binary, "--coordinator", args.coordinator,
                   "--scratch", str(state), "--scenario", scenario.name, "--model", args.model]
        if args.relay_fixture:
            command += ["--relay-fixture", args.relay_fixture]
        command += ["--roster-genesis-fixture", args.roster_genesis_fixture,
                    "--roster-host-fixture", args.roster_host_fixture]
        if args.relay_https_fixture:
            command += ["--relay-https-fixture", args.relay_https_fixture]
        if args.block_quic_relay:
            command.append("--block-quic-relay")
        if args.quic_cuts:
            command += ["--cut-phase-ms", str((trial * 137) % 1000)]
        if args.direct_cuts:
            command += ["--direct-cut-phase-ms", str((trial * 137) % 1000),
                        "--direct-case", args.direct_case]
            if args.skip_direct_idle or trial > 0:
                command.append("--skip-direct-idle")
        if args.functional:
            command.append("--functional")
        started = time.monotonic()
        environment = {**os.environ, **kernel_tools, "TMPDIR": str(state)}
        if args.model == "relay":
            # The relay model needs a test-support build anyway; give its nodes a private host
            # firewall root, so a machine with a real install in /var/lib/infraternal still works.
            (state / "firewall-root").mkdir(mode=0o700)
            environment["INFRATERNAL_TEST_HOST_FIREWALL_ROOT"] = str(state / "firewall-root")
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   start_new_session=True, env=environment)
        try:
            stdout, stderr = process.communicate(timeout=PROFILE_CAP_SECONDS)
            lines = [line[4:] for line in stdout.splitlines() if line.startswith("ROW ")]
            row = json.loads(lines[-1]) if lines else {"scenario": scenario.name, "harness_error": stderr[-2000:]}
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            row = {"scenario": scenario.name, "harness_error": f"hit the {PROFILE_CAP_SECONDS} s cap"}
        row["wall_seconds"] = round(time.monotonic() - started, 1)
        logs = sorted(state.glob("*.stderr"))
        row["node_logs"] = [str(path) for path in logs]
        rows.append(row)
        print(json.dumps({key: row.get(key) for key in (
            "scenario", "engine", "direct", "relayed", "first_packet_ms", "rtt_p50_ms_rest", "loaded_p99_ms",
            "rebind_recovery_ms", "after_idle_first_packet_ms", "quic_cut", "direct_cut", "harness_error",
            "path_family", "relay_reflexive", "wall_seconds")}), flush=True)
        if args.report:
            write_report(args, rows)
    failed = verdict(args, rows)
    if failed:
        print_node_logs(rows)
    return failed


def print_node_logs(rows: list[dict[str, object]]) -> None:
    """Print the end of every node log of a failed run to stderr.

    The gate deletes the scratch directory when the row ends, so without this a failure
    on a CI host leaves nothing to read but the one-line verdict (#798).
    """
    for row in rows:
        for path in row.get("node_logs") or []:
            try:
                lines = Path(path).read_text(errors="replace").splitlines()
            except OSError as error:
                lines = [f"unreadable: {error}"]
            print(f"--- {path} (last {FAILURE_LOG_LINES} of {len(lines)} lines)", file=sys.stderr)
            for line in lines[-FAILURE_LOG_LINES:]:
                print(line, file=sys.stderr)
        if row.get("harness_trace"):
            print(f"--- harness traceback\n{row['harness_trace']}", file=sys.stderr, end="")


# The path family each IPv6 product profile must go direct over (#1085). Only a pair whose nodes
# both reach the server over IPv6 has its global addresses vouched for, so only that one uses IPv6.
IPV6_PATH_FAMILY = {
    "ipv6-both-control-over-ipv6": "ipv6",
    "ipv6-both-behind-cgnat": "ipv4",
    "ipv6-one-side-behind-cgnat": "ipv4",
}


def candidate_failures(rows: list[dict[str, object]]) -> list[str]:
    """The #1085 rows that did not do what they prove, each named with why; printed too.

    - Each IPv6 profile must go direct over the family in `IPV6_PATH_FAMILY`.
    - A relayed pair's nodes must each report a relay-reflexive address on their own public IP.
    """
    failures = []
    for row in rows:
        scenario = row.get("scenario")
        family = IPV6_PATH_FAMILY.get(str(scenario))
        if row.get("coordinator_model") == "product" and family is not None:
            if not row.get("direct") or row.get("path_family") != family:
                failures.append(f"{scenario}: direct={row.get('direct')} family={row.get('path_family')}")
        if "relay_reflexive" in row:
            seen = row["relay_reflexive"]
            public = row.get("public_addresses", [])
            if len(seen) != len(public) or any(
                not address or address.rsplit(":", 1)[0] != ip for address, ip in zip(seen, public)
            ):
                failures.append(f"{scenario}: relay_reflexive={seen} public={public}")
    for failure in failures:
        print(f"FAIL {failure}")
    return failures


def verdict(args: argparse.Namespace, rows: list[dict[str, object]]) -> int:
    """Judge the rows of a cut run and print its one-line summary; 0 means it passed."""
    if args.quic_cuts:
        cuts = [row.get("quic_cut") or {} for row in rows]
        recovered = [cut["first_reply_ms"] for cut in cuts
                     if cut.get("first_reply_ms") is not None
                     and cut.get("after") == ["websocket", "websocket"]]
        p99 = percentile(recovered, 0.99) if len(recovered) == len(rows) else None
        print(json.dumps({"cuts": len(rows), "recovered": len(recovered), "p99_ms": p99}))
        return int(p99 is None or p99 >= 2_000)
    if args.direct_cuts:
        cuts = [row.get("direct_cut") or {} for row in rows]
        if args.direct_case == "startup-probe-loss":
            stable = sum(cut.get("direct_reply") is True and cut.get("blocked_probes") == 0
                         and cut.get("reasons") == [[], []]
                         for cut in cuts)
            print(json.dumps({"trials": len(cuts), "kept_direct_during_startup": stable}))
            return int(stable != len(cuts))
        if args.direct_case == "one-sided-offline":
            # Both ends must ask for the same session token. Until the home-relay
            # wake exists, the isolated sender does not bring its passive peer up.
            waiting = sum(cut.get("control_wakes", [0, 1])[0] >= 1
                          and cut.get("control_wakes", [0, 1])[1] == 0
                          and cut.get("first_reply_ms") is None
                          and cut.get("via") == [None, None] for cut in cuts)
            print(json.dumps({"cuts": len(cuts), "awaiting_home_relay": waiting}))
            return int(waiting != len(cuts))
        if args.direct_case in {"loss-jitter", "check-only-loss"}:
            stable = sum(cut.get("replies", 0) > 0 and cut.get("relayed_during_trial") is False
                         and (args.direct_case != "check-only-loss" or cut.get("blocked_checks", 0) > 0)
                         for cut in cuts)
            print(json.dumps({"trials": len(cuts), "kept_direct": stable}))
            return int(stable != len(cuts))
        if args.direct_case == "one-way":
            stable = sum(cut.get("sent") == cut.get("received") == 80
                         and cut.get("control_wakes") == 0 and cut.get("relayed") == [False, False]
                         for cut in cuts)
            print(json.dumps({"trials": len(cuts), "one_way_direct": stable}))
            return int(stable != len(cuts))
        if args.direct_case == "unanswered-syn":
            stable = sum(cut.get("direct_reply") and cut.get("control_wakes") == 0
                         and cut.get("relayed") == [False, False] for cut in cuts)
            print(json.dumps({"trials": len(cuts), "healthy_path_kept": stable}))
            return int(stable != len(cuts))
        if args.direct_case in {"failed-replacement", "unreachable-replacement"}:
            recovered = sum(replacement.get("kept_working") and replacement.get("kept_relay")
                            and replacement.get("kept_startup_list")
                            and replacement.get("valid_list_reply_ms") is not None
                            for cut in cuts if (replacement := cut.get("replacement")))
            print(json.dumps({"trials": len(cuts), "replacement_recovered": recovered}))
            return int(recovered != len(cuts))
        if args.direct_case in {"restart-handoff", "restart-linked-handoff"}:
            recovered = sum(replacement.get("kept_startup_list")
                            and replacement.get("restarted_on_previous_relay")
                            and replacement.get("restart_reply_ms") is not None
                            and (args.direct_case != "restart-linked-handoff"
                                 or replacement.get("candidate_links", 0) > 0
                                 and replacement.get("kept_list_after_startup_replay")
                                 and replacement.get("kept_list_after_recovery")
                                 and within(replacement["restart_reply_ms"], 2000))
                            for cut in cuts if (replacement := cut.get("replacement")))
            print(json.dumps({"trials": len(cuts), "previous_relay_restored": recovered}))
            return int(recovered != len(cuts))
        if args.direct_case == "restart-dead-saved-relay":
            recovered = sum(replacement.get("kept_list_after_startup_replay")
                            and replacement.get("committed_replacement")
                            and replacement.get("via") == [replacement_relay_name] * 2
                            and within(replacement.get("restart_reply_ms"), 2000)
                            for cut in cuts if (replacement := cut.get("replacement")))
            print(json.dumps({"trials": len(cuts), "replacement_carried": recovered}))
            return int(recovered != len(cuts))
        if args.direct_case == "candidate-idle":
            quiet = sum(handoff.get("linked") and handoff.get("packets") == [0, 0]
                        for cut in cuts if (handoff := cut.get("handoff")))
            print(json.dumps({"trials": len(cuts), "idle_candidates_parked": quiet}))
            return int(quiet != len(cuts))
        if args.direct_case == "same-name-address":
            moved = sum(handoff.get("early_hosts") == 0 and handoff.get("delivered_while_old_live")
                        and within(handoff.get("replacement_reply_ms"), 2000)
                        for cut in cuts if (handoff := cut.get("handoff")))
            print(json.dumps({"trials": len(cuts), "same_name_moved": moved}))
            return int(moved != len(cuts))
        if args.direct_case == "one-way-dead-address":
            # Loopback namespaces drop nothing, so the carrier must deliver every packet and
            # still be the pair's relay at the end.
            kept = sum(handoff.get("accepted") == [True, True]
                       and handoff["control"]["received"] == handoff["control"]["sent"]
                       and handoff["after_dead_list"]["received"] == handoff["after_dead_list"]["sent"]
                       and handoff.get("via") == [RELAY_NAME] * 2
                       for cut in cuts if (handoff := cut.get("handoff")))
            print(json.dumps({"trials": len(cuts), "one_way_carrier_kept": kept,
                              "results": [cut.get("handoff") for cut in cuts]}))
            return int(kept != len(cuts))
        if args.direct_case == "stalled-relay":
            moved = sum(handoff.get("old_alive") and handoff.get("dropped", 0) > 0
                        and handoff.get("candidate_links", 0) > 0
                        and within(handoff.get("reply_ms"), 2000)
                        for cut in cuts if (handoff := cut.get("handoff")))
            print(json.dumps({"trials": len(cuts), "stalled_relay_recovered": moved}))
            return int(moved != len(cuts))
        if args.direct_case == "successful-handoff":
            completed = sum(all(cut.get("handoff", {}).get(key)
                                for key in ("kept_until_linked", "committed", "delivered"))
                            for cut in cuts)
            print(json.dumps({"trials": len(cuts), "handoff_completed": completed}))
            return int(completed != len(cuts))
        if args.direct_case == "unproved-handoff":
            kept = sum(handoff.get("candidate_links", 0) > 0
                       and all(handoff.get(key) for key in
                               ("kept_startup_list", "kept_previous_carrier", "delivered",
                                "kept_when_added", "linked_when_added", "delivered_on_previous"))
                       for cut in cuts if (handoff := cut.get("handoff")))
            print(json.dumps({"trials": len(cuts), "unproved_handoff_kept": kept}))
            return int(kept != len(cuts))
        if args.direct_case == "handoff-return-on-old":
            kept = sum(all(cut.get("handoff", {}).get(key)
                           for key in ("candidate_selected", "peer_kept_old_carrier", "echo_replies",
                                       "kept_startup_list", "restored_previous_carrier", "delivered"))
                       for cut in cuts)
            print(json.dumps({"trials": len(cuts), "previous_relay_kept": kept}))
            return int(kept != len(cuts))
        if args.direct_case == "second-cut":
            recovered = sum(cut.get("via") == [RELAY_NAME] * 2
                            and cut.get("returned_to_direct")
                            and (cut.get("second_cut") or {}).get("first_reply_ms") is not None
                            and cut["second_cut"]["via"] == [RELAY_NAME] * 2 for cut in cuts)
            print(json.dumps({"trials": len(cuts), "recovered_twice": recovered}))
            return int(recovered != len(cuts))
        required_wakes = {"one-sided": [True, False], "two-sided-offline": [True, True]}.get(args.direct_case)
        recovered = [
            cut["first_reply_ms"]
            for cut in cuts
            if cut.get("first_reply_ms") is not None
            and cut.get("via") == [RELAY_NAME] * 2
            and (required_wakes is None or [bool(n) for n in cut.get("control_wakes", [])] == required_wakes)
            and (args.direct_case != "coordinator-resumes" or sum(cut["control_wakes"]) >= 2)
            and (args.direct_case not in {"established-tcp-cut", "port-only-tcp-cut"}
                 or within(cut.get("first_wake_ms"), 2_000))
            and (args.direct_case != "port-only-tcp-cut" or
                 cut.get("port_only_checks", 0) > 0 and cut.get("services_blocked_direct")
                 and cut.get("services_blocked_relay"))
        ]
        spread = {"min_ms": min(recovered, default=None), "p50_ms": percentile(recovered, 0.5),
                  "p95_ms": percentile(recovered, 0.95), "max_ms": max(recovered, default=None)}
        print(json.dumps({"cuts": len(cuts), "recovered": len(recovered), **spread}))
        limit = 4_000 if args.direct_case in {
            "coordinator-resumes", "established-tcp-cut", "port-only-tcp-cut",
        } else 2_000
        return int(len(cuts) != len(recovered) or not FUNCTIONAL and spread["max_ms"] >= limit)
    if candidate_failures(rows):
        return 1
    if args.relay_https_fixture:
        for row in rows:
            if "harness_error" in row:
                return 1
            if row["scenario"] in {"udp-blocked", "tcp-80-443-only"} or args.block_quic_relay:
                transports = [
                    entry.get("transport")
                    for side in ("relay_a", "relay_b")
                    for entry in (row.get(side) or {}).get("relays", [])
                ]
                if not row["connected"] or transports != ["websocket", "websocket"]:
                    return 1
    return 0


def write_report(args: argparse.Namespace, rows: list[dict[str, object]]) -> None:
    """Write the JSON receipt with enough context to reproduce the run."""
    binary = Path(args.binary).read_bytes()
    report = {
        "binary": args.binary,
        "binary_sha256": hashlib.sha256(binary).hexdigest(),
        "machine": os.uname().nodename,
        "architecture": platform.machine(),
        "kernel": os.uname().release,
        "rootless": os.geteuid() != 0,
        "coordinator_model": args.model,
        "scenarios": [asdict(scenario) for scenario in SCENARIOS],
        "rows": rows,
    }
    Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


def main() -> None:
    """Parse arguments and run either the outer driver or one inner profile."""
    parser = argparse.ArgumentParser(description="Rootless mesh NAT and censorship matrix (#483).")
    parser.add_argument("--list", action="store_true", help="print the profile catalogue as JSON")
    parser.add_argument("--binary", help="absolute path of the infraternal executable under test")
    parser.add_argument("--coordinator", help="absolute path of the coordinator_fixture example")
    parser.add_argument("--scratch", help="private directory for node state and logs")
    parser.add_argument("--report", help="absolute path for the JSON report")
    parser.add_argument("--scenario", action="append", default=[], help="run only this profile; repeatable")
    parser.add_argument("--model", choices=("production", "candidates", "product", "relay"), default="production",
                        help="what the coordinator publishes: production's local port, the measured candidates "
                             "model, the shipped candidate code with the server's own node (#515), or "
                             "candidates with a relay node (D402)")
    parser.add_argument("--relay-fixture", help="absolute path of the relay_fixture example (--model relay)")
    parser.add_argument("--roster-genesis-fixture",
                        help="absolute path of the infraternal-roster roster_genesis_fixture example "
                             "(feature test-only-roster-genesis): an empty genesis, then one signed "
                             "change adding each node, the relay node tagged `relay` (--model relay)")
    parser.add_argument("--roster-host-fixture",
                        help="absolute path of the infraternal-agent roster_host_fixture example "
                             "(feature test-only-roster-genesis): signs each stopped node's record and "
                             "anchors it in that roster")
    parser.add_argument("--relay-https-fixture", help="absolute path of mesh_relay_https_fixture (optional TCP 443)")
    parser.add_argument("--block-quic-relay", action="store_true", help="drop UDP to the fixture relay port only")
    parser.add_argument("--quic-cuts", type=int, default=0, help="repeat the live symmetric-NAT QUIC cut")
    parser.add_argument("--cut-phase-ms", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--direct-cuts", type=int, default=0, help="repeat a silent cut of established direct UDP")
    parser.add_argument("--direct-cut-phase-ms", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--direct-case", default="one-sided", choices=(
        "one-sided", "two-sided", "one-sided-offline", "two-sided-offline", "loss-jitter",
        "startup-probe-loss", "ingress", "check-only-loss", "coordinator-resumes", "second-cut",
        "one-way", "failed-replacement",
        "active-udp-cut", "established-tcp-cut", "unanswered-syn", "unreachable-replacement",
        "successful-handoff", "unproved-handoff", "restart-handoff", "restart-linked-handoff", "handoff-return-on-old",
        "port-only-tcp-cut", "cut-before-first-check", "warm-first-send", "restart-dead-saved-relay",
        "candidate-idle", "same-name-address", "stalled-relay", "one-way-dead-address",
    ), help="select the traffic direction and coordinator availability for the direct-path proof")
    parser.add_argument("--skip-direct-idle", action="store_true", help="skip the 30 second idle baseline")
    parser.add_argument("--functional", action="store_true",
                        help="judge what happened, not how fast: wait for expected events up to "
                             f"{FUNCTIONAL_EVENT_TIMEOUT_SECONDS:.0f} s (for loaded gate hosts)")
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    global FUNCTIONAL
    FUNCTIONAL = args.functional
    if args.list:
        print(json.dumps([asdict(scenario) for scenario in SCENARIOS], indent=2))
        return
    for name in ("binary", "coordinator", "scratch"):
        value = getattr(args, name)
        if not value or not Path(value).is_absolute():
            parser.error(f"--{name} must be an absolute path")
    if args.model == "relay" and not (args.relay_fixture and Path(args.relay_fixture).is_absolute()):
        parser.error("--model relay needs --relay-fixture as an absolute path")
    # A node with no roster admits no peer (D491, #801 U5), so every model anchors its nodes.
    for name in ("roster_genesis_fixture", "roster_host_fixture"):
        value = getattr(args, name)
        if not value or not Path(value).is_absolute():
            parser.error(f"--{name.replace('_', '-')} must be an absolute path")
    if args.relay_https_fixture and (args.model != "relay" or not Path(args.relay_https_fixture).is_absolute()):
        parser.error("--relay-https-fixture needs --model relay and an absolute path")
    if args.block_quic_relay and not args.relay_https_fixture:
        parser.error("--block-quic-relay needs --relay-https-fixture")
    if args.quic_cuts:
        if args.quic_cuts < 0 or not args.relay_https_fixture or args.block_quic_relay:
            parser.error("--quic-cuts needs HTTPS and an initially reachable QUIC relay")
        if args.scenario and args.scenario != ["symmetric-both"]:
            parser.error("--quic-cuts uses the symmetric-both profile")
        args.scenario = ["symmetric-both"]
    if args.direct_cuts:
        if args.direct_cuts < 0 or args.quic_cuts or args.model != "relay" or args.block_quic_relay:
            parser.error("--direct-cuts needs an initially reachable QUIC relay")
        if args.scenario and args.scenario != ["full-cone-both"]:
            parser.error("--direct-cuts uses the full-cone-both profile")
        args.scenario = ["full-cone-both"]
    raise SystemExit(inner(args) if args.inner else outer(args))


if __name__ == "__main__":
    main()
