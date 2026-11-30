# Publish renewal deadline over a WAN

J1469 measured D406 with a compute01 client and a dev-02 server. The
client reached an isolated Traefik 3.7.17 proxy over NetBird P2P. This
link crosses a real WAN. NetBird has a 1,280 B MTU on both VMs. Each
fixture case used a 1,200 B IP tunnel carried in UDP on that overlay.
The proxy terminated TLS and forwarded requests to a loopback HTTP origin. Only a
verified TLS reply matching the request's epoch, revision and nonce
could refresh the fixture lease.
[Fixture](README.md)

The 10-minute path check came first. All 601 pings arrived. The minimum,
average and maximum RTT were 164.917, 170.696 and 257.791 ms. The RTT
jitter was 7.948 ms (standard deviation).
[Baseline log on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-111126)

Each of the six steady cases tested four deadlines for about 31 minutes
with one renewal every 5 s per connection. The cases ran at the same
time on this WAN. Random loss was applied independently in both
directions. Added delay was applied once, on client egress. For each
cut length, the fixture started a cut at three points in the renewal
interval. Recovery means the first accepted reply after traffic was
restored. The 30 s lease starts at the last accepted reply. The fixture
allows one request in flight per connection.
[Raw cut log on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-111138)

## Results

All 8,928 steady renewals succeeded. Each deadline had 0 misses in 372
attempts per steady case. The table gives p99 for accepted replies,
including the first reply on a new TLS connection. Retry counts come
from the 37 s cuts. They count sends after detection and before expiry.

| Answer deadline | Healthy p99 (ms) | Loss p99 at 1%, 5%, 10% (ms) | Delay p99 at +100, +300 ms (ms) | Detect from cut (s) | Recover after 10 s cut (s) | Recover after 20 s cut (s) | Retries before expiry |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 s | 220 | 771 / 930 / 1,203 | 333 / 534 | 2.17–6.75 (9/9) | 0.73–3.02 | 0.69–2.88 | 5 |
| 3 s | 225 | 560 / 810 / 1,550 | 341 / 521 | 3.17–7.75 (9/9) | 0.73–2.97 | 0.68–2.88 | 5 |
| 5 s | 283 | 784 / 934 / 1,542 | 377 / 590 | 5.18–9.75 (9/9) | 0.78–1.26 | 0.69–1.29 | 5 |
| 8 s | 222 | 552 / 805 / 1,160 | 317 / 524 | 8.18–12.76 (8/9) | 0.77–2.98 | 0.73–2.88 | 2 |

All 10 s and 20 s cuts recovered within the lease. The longest gap
between accepted replies was 25.39 s across those cuts. Every 37 s cut
crossed the lease. With the 8 s deadline, one 10 s cut ended before the
first pending attempt timed out. The next accepted reply followed 2.20 s
after traffic returned, with no loss declared.

## Cost per node-hour

The healthy run used 366,760 B out and 255,357 B back at the inner IP
layer, or 622,117 B total. With the extra fixture UDP and IPv4 headers,
that was 726,060 B total. These figures include TLS setup and data,
TCP headers and ACKs. TCP keepalive was enabled. Healthy 5 s renewals
kept the connections active within the client's 30 s idle timer.

The client used 0.921 CPU s, Traefik used 0.451 CPU s and the origin used
0.291 CPU s per node-hour. These are four-connection samples normalized
to one node. They include fixture work such as logging. The extra packet
relays used about 0.97 CPU s on compute01 and 0.34 CPU s on dev-02 per
node-hour, based on a separate 23-minute sample.

## Recommendation

Use a **3 s answer deadline from send**. A valid reply under 10% loss
took 2.323 s, so 3 s covers a delay seen in this run. It detected every
cut within 7.75 s and left five retries before expiry. The 5 s deadline
recovered about 1.6 s sooner in the slowest 20 s cut, with the same
public lease outcome and loss detection two seconds later.

## Limits

This run covered one overlay path and one 31-minute sample per steady
case. Other WAN paths and rarer stalls remain unmeasured. Shared NetBird
packet overhead and CPU could not be attributed to the fixture. The
shipped control carrier, policy validation and visitor streams were not
tried end to end. Repeat the cut checks through Traefik with the real
carrier once the lease implementation is available.
