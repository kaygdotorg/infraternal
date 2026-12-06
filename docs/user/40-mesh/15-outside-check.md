<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: explain the one-shot outside reachability check of infraternal's own listeners, what it sends and how to read its result (#705). -->
# Outside reachability check

One of your other machines checks once that infraternal's own ports can be reached from outside.

infraternal opens its own ports on the machine's firewall. It cannot see a firewall in front of the machine, such as a cloud provider's firewall, a security group or a router's NAT. So after its listeners start, infraternal asks another of your mesh machines, outside this machine's network, to reach them once. The server records the result on that node.

## What is checked

Only infraternal's own listeners are checked, never any other port:

| Listener | Where | Protocol | What the outside machine sends |
|---|---|---|---|
| HTTPS | the server, at the address of its public origin | TCP (443 by default) | a TCP connection and a TLS hello; the check passes when the server answers with TLS |
| Mesh port | the server's machine and publish nodes | UDP (10254 by default, or the port the node bound) | one small token, twice, from a new port; the target reports that it arrived and never answers it |

Other machines are not checked: they reach each other by hole punching and need no open port (see [Mesh networking](10-networking.md)).

## Which machine checks

The server picks one machine for each listener, always in the same order: the server's own machine, then publish nodes, then the other machines, each group by its node number. The machine must be connected, and none of its public addresses may share a network with the listener's address. Two machines behind one public IPv4 address, or in one IPv6 /64, count as one network.

infraternal never uses an outside service for this check. It only uses your own enrolled machines.

## When it runs

- once when a listener is ready: when the machine connects to the server and reports the port it bound;
- again when the listener's public address or port changes;
- again when the machine reconnects, for example after its infraternal agent restarts;
- again when another machine connects, if no machine could check the listener before.

Nothing runs on a schedule. While nothing changes, the check sends nothing and wakes nothing.

## Reading the result

The server records each result on the node in its mesh list. The app does not show these results yet. The results are:

- **Blocked from outside**: "Reachable on this machine, blocked before it (cloud firewall or NAT?)". The outside machine got no answer. Open the port and protocol in the provider's firewall or security group, or forward it in the NAT. Then restart the infraternal agent on that machine to check again.
- **Refused from outside**: the address answered but refused the connection. Something in front of the machine, or its own firewall, rejects the port.
- **Not checked**, with the reason:
  - *no outside machine*: no connected machine is outside this machine's network. Connect a machine on another network.
  - *no public address*: the listener has no public address that can be checked, for example a public origin that resolves only to a private address.
  - *kernel engine*: the machine runs the kernel WireGuard engine. It cannot see the token, so its mesh port is not checked.
  - *target unsupported* or *source failed*: a machine did not answer the request. It is checked again when another machine connects.

infraternal never reports a pass it did not see.

## Addresses that are never probed

The outside machine never sends a probe to a private address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, IPv6 unique local), a loopback, link-local, multicast or reserved address, or a documentation or benchmark range. A listener that only has such an address is reported as *not checked: no public address*.

## Limits

- UDP 443 on a publish node is not checked yet, because publish nodes do not bind that listener yet.
- The answer travels on each machine's authenticated control connection to the server.
