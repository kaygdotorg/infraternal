# Publish lease WAN fixture

This measures four answer deadlines for D406 on one real WAN. It reuses
J1376's verified HTTPS renewal through Traefik, its 5 s cadence, and its
nonce check. It uses the 96 B request and 109 B reply from the cost probe.
[Deadline fixture source](https://git.kayg.org/attachments/6a60addb-f64a-4646-99aa-a1b03f9da06b)
[Cost probe on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-110953)

- The client runs on compute01 and the server runs on dev-02. Each case
  makes its own user, PID, mount and network namespace on each host. The
  namespace has a point-to-point TUN with a 1,200 B MTU and no default route.
- The relay binds to `wt0`, the assigned NetBird address and its UDP port. It
  carries the TUN packets to the other VM. The inner TCP connection
  crosses the WAN through that packet path. The HTTPS proxy binds the
  TUN address. The origin binds loopback.
- Run one 10-minute unshaped ping first from the client namespace to the
  server namespace. Use 601 pings at one-second intervals. Use the same
  TUN link and UDP port as the healthy renewal case.
- Run four independent connections in each of the six steady cases for
  1,860 s. These cases and the outage case use distinct UDP ports. They
  share one physical WAN. The random loss rates apply to packets in
  each direction. The delay cases add
  100 or 300 ms to client egress only. The outage case drops the client's
  traffic in both directions for 10, 20 or 37 s, with three cut phases per
  duration.
- One renewal may be pending per connection. If it crosses a scheduled
  tick by more than 50 ms, the client skips that tick. At a tie it retries
  almost at once. A failed attempt discards its connection. The next
  attempt gets a fresh TCP and TLS connection. A late reply cannot
  refresh the public lease.

## Run on the approved VM pair

1. Copy `case.sh`, `link.py` and `renew.py` to a private job directory on
   both VMs. Confirm the overlay IPs in `case.sh` and reserve the high ports.
   On the server, add the checksum-verified Traefik 3.7.17 binary.
2. Create a short-lived certificate valid for IP `192.0.2.2`. Put
   `cert.pem` on both sides. Keep `key.pem` on the server only. Copy a
   fresh fixture bearer to both sides as a private file named `bearer`.
   Put `routes.yml` on the server. Use a TLS router matching
   `Path("/fixture/renew")`, set its entry point to `https`, and send it
   to `http://127.0.0.1:44080`. Configure the fixture certificate as the
   default certificate for clients that use an IP without SNI. Use absolute
   private paths for the TLS certificate and key.
3. After the ping run exits on both VMs, start each server case with
   `./case.sh server <case> 1860`. Then start the client cases with
   `./case.sh client <case> 1860`. Names are `healthy`, `loss1`, `loss5`,
   `loss10`, `delay100`, `delay300` and `outages`.
4. Wait for each client exit file. Stop each server by the process group
   in its matching PID file. Confirm both groups and UDP listeners are
   gone. Copy the logs and exit files to the evidence directory. Remove
   the private scratch directories. Run `summarize.py <evidence-folder>`
   on a build VM after collecting the logs.

A healthy-path timeout counts as a false alarm for this trial when there
was no injected fault. The fixture closes the socket at the deadline,
so it cannot tell whether that same reply would have arrived later. The
route expiry is computed from accepted policy replies. The fixture does
not serve visitors or exercise the shipped control carrier.
