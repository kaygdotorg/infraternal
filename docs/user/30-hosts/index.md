<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the overview of the "Devices" section, published at /docs/hosts/ (D317; named Devices by D469 as amended 2026-12-11, #955; the address stays). One screen: what the section is, where its pages are, and a Planned callout for what is not built. The build adds the list of the section's pages under this text. -->
# Devices

A device is a computer that runs the infraternal agent, the program that lets Infraternal open terminals on it.

## What is here

You add a device by running [`infraternal up`](/docs/hosts/joining/) on it. Adding a device over SSH from the app is not available. From then on the device proves who it is with a certificate that renews by itself while it is online. See [Adding and trusting hosts](/docs/reference/keys/#adding-and-trusting-hosts) for each token and certificate and how long it lasts.

> [!WARNING] Planned
> Pages for updates and controlling a device from other devices are planned. Each appears when its feature ships.
