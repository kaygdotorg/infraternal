#!/usr/bin/env python3
"""Measure what relay padding and timing cover cost in latency, bytes and CPU (#801 Q7, JU7).

What it is for: the server's mesh relay sees the size and timing of every
relayed `WireGuard` packet. On an interactive terminal that is enough to
recover keystroke timing. This bench prices the ways to hide it before anyone
builds one, so the owner can pick by measured cost (latency comes first).

How it works: three processes in one private network namespace, each with its
own UDP socket on loopback.

    typist (A) --shim--> relay (R) --shim--> host (B)
          <---------------------------------- echo

The shims seal every packet with ChaCha20-Poly1305 over a padded plaintext,
the same shape as a `WireGuard` data message (a 16-byte header, the padded
inner packet, a 16-byte tag). The relay forwards each datagram unchanged and
counts only what an operator could count: datagrams and bytes per direction,
and the gaps between datagrams. A policy decides how a shim pads and when it
sends:

* `pad16`: today's rule, pad the inner packet to a multiple of 16.
* `bucket`: pad up to the next size in a short ladder, so one key and one
  short echo look the same.
* `mtu`: pad every packet to the full inner MTU.
* `slot<Q>`: send exactly one full-size datagram every Q ms while the
  session is open (cover when there is nothing to say). Data waits for the
  next slot; a burst larger than one packet goes out at once behind it, so
  bulk output is not throttled.
* `batch<T>`: hold the first queued packet up to T ms and send everything
  queued together. It coarsens timing but does not hide it.

Workloads: `typing` sends keystrokes with lognormal gaps (median ~120 ms) and
the host echoes each one; `screen` sends Enter and the host answers with a
screenful of output (24 KiB), timed to the last byte.

Numbers it prints, per policy: keystroke round trip p50/p99 and the delta
against `pad16`, screenful completion time, bytes on the relay per keystroke
and per second, the relay's view of inter-packet gaps (a hint of whether the
typing rhythm still shows), and the shims' CPU seconds.

Run (no root needed): `python3 scripts/bench/relay_padding.py --out result.json`.
It re-executes itself under `unshare -rn` to get a quiet private loopback.
Python adds its own timer jitter; compare rows with each other, not with the
product's absolute latency.
SPDX-License-Identifier: AGPL-3.0-only
"""
import argparse
import json
import math
import multiprocessing as mp
import os
import random
import resource
import select
import socket
import statistics
import struct
import subprocess
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Inner packet sizes (IP packet inside the tunnel), chosen from a terminal
# session over TCP: one key or one echoed character is a small frame plus
# IPv4 and TCP headers.
KEY_INNER = 92
ECHO_INNER = 96
INNER_MTU = 1420
# A `WireGuard` data message: type, receiver index and counter before the
# ciphertext, and the AEAD tag after it.
WG_HEADER = 16
TAG = 16
# The relay's own link id in front of every forwarded frame (relay wire.rs).
RELAY_HEADER = 4
BUCKETS = (128, 256, 512, 1024, INNER_MTU)
SCREEN_BYTES = 24 * 1024
# Our own bench header inside the plaintext: kind, sequence, real length.
INNER_FMT = '!BIH'
KIND_COVER, KIND_KEY, KIND_ECHO, KIND_ENTER, KIND_SCREEN = range(5)

# A fixed bench-only key. It seals the inner payload only: this bench does
# not run the outer relay-shim length mask (keystream per packet on send and
# receive) that MM3 proposes, so its crypto numbers cover the inner AEAD only.
KEY = bytes(range(32))


def padded_length(policy, length):
    """Return the inner plaintext length a policy puts on the wire for one packet."""
    if policy == 'pad16':
        return length + (-length % 16)
    if policy == 'bucket':
        return next(size for size in BUCKETS if size >= length)
    # `mtu`, every slot policy and every batch policy send full packets only
    # when they also pad; batch keeps today's 16-byte rule.
    if policy.startswith('batch'):
        return length + (-length % 16)
    return INNER_MTU


def slot_ms(policy):
    """Return Q for a `slot<Q>` policy, or None."""
    return float(policy[4:]) if policy.startswith('slot') else None


def batch_ms(policy):
    """Return T for a `batch<T>` policy, or None."""
    return float(policy[5:]) if policy.startswith('batch') else None


class Shim:
    """One end's tunnel shim: seals, pads and paces packets toward the relay.

    The application hands it (kind, seq, length) messages with `queue`; `due`
    says how long the event loop may sleep, and `pump` sends what the policy
    allows now. `open` returns the inner message from a sealed datagram.
    """

    def __init__(self, policy, sock, relay):
        self.policy = policy
        self.sock = sock
        self.relay = relay
        self.aead = ChaCha20Poly1305(KEY)
        self.counter = 0
        self.pending = []
        self.slot = slot_ms(policy)
        self.batch = batch_ms(policy)
        self.next_slot = time.monotonic()
        self.batch_deadline = None

    def seal(self, kind, seq, length):
        """Seal one inner packet of `length` bytes, padded by the policy."""
        body = struct.pack(INNER_FMT, kind, seq, length)
        plain = body.ljust(padded_length(self.policy, length), b'\0')
        self.counter += 1
        nonce = b'\0\0\0\0' + self.counter.to_bytes(8, 'little')
        header = struct.pack('<IIQ', 4, 1, self.counter)
        frame = b'\0' * RELAY_HEADER + header + self.aead.encrypt(nonce, plain, None)
        self.sock.sendto(frame, self.relay)

    def open(self, frame):
        """Open one datagram; return (kind, seq, length) of its inner packet."""
        counter = struct.unpack_from('<Q', frame, RELAY_HEADER + 8)[0]
        nonce = b'\0\0\0\0' + counter.to_bytes(8, 'little')
        plain = self.aead.decrypt(nonce, frame[RELAY_HEADER + WG_HEADER:], None)
        return struct.unpack_from(INNER_FMT, plain)

    def queue(self, kind, seq, length):
        """Hand one inner packet to the shim; unpaced policies send it at once."""
        while length > 0:
            part = min(length, INNER_MTU)
            self.pending.append((kind, seq, part))
            length -= part
        if self.slot is None and self.batch is None:
            self.flush()
        elif self.batch is not None and self.batch_deadline is None:
            self.batch_deadline = time.monotonic() + self.batch / 1000

    def flush(self):
        """Send everything queued."""
        for item in self.pending:
            self.seal(*item)
        self.pending.clear()

    def due(self):
        """Seconds until the shim next needs to run, or None for never."""
        now = time.monotonic()
        if self.slot is not None:
            return max(0.0, self.next_slot - now)
        if self.batch_deadline is not None:
            return max(0.0, self.batch_deadline - now)
        return None

    def pump(self):
        """Send what the policy allows at this moment."""
        now = time.monotonic()
        if self.slot is not None and now >= self.next_slot:
            if self.pending:
                self.flush()
            else:
                self.seal(KIND_COVER, 0, 0)
            # Keep the grid fixed so slot times never depend on data.
            step = self.slot / 1000
            self.next_slot += step * max(1, math.floor((now - self.next_slot) / step) + 1)
        if self.batch_deadline is not None and now >= self.batch_deadline:
            self.flush()
            self.batch_deadline = None


def wait(sock, shim, limit):
    """Wait for a datagram until the shim or `limit` (seconds) needs attention."""
    timeout = shim.due()
    if limit is not None:
        timeout = limit if timeout is None else min(timeout, limit)
    ready, _, _ = select.select([sock], [], [], timeout)
    return bool(ready)


def relay_main(port, peers, result):
    """Forward datagrams unchanged between the two ends and count what it sees."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind(('127.0.0.1', port))
    stats = {'a_to_b': [0, 0], 'b_to_a': [0, 0]}
    gaps = []
    last = None
    typing, typing_gaps = stats, gaps
    sock.settimeout(1.0)
    while True:
        try:
            frame, source = sock.recvfrom(65536)
        except socket.timeout:
            continue
        if frame == b'stop':
            break
        if frame == b'mark':
            # The typing phase ended: keep its counts apart from the screens.
            typing = {key: list(value) for key, value in stats.items()}
            typing_gaps = list(gaps)
            continue
        now = time.monotonic()
        if source[1] == peers[0]:
            direction, target = 'a_to_b', peers[1]
            if last is not None:
                gaps.append(now - last)
            last = now
        else:
            direction, target = 'b_to_a', peers[0]
        stats[direction][0] += 1
        stats[direction][1] += len(frame)
        sock.sendto(frame, ('127.0.0.1', target))
    result.put({'relay': typing, 'a_gap_ms': [gap * 1000 for gap in typing_gaps]})


def host_main(policy, port, relay, ready, result):
    """The host end: echo each key, answer Enter with a screenful."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind(('127.0.0.1', port))
    shim = Shim(policy, sock, ('127.0.0.1', relay))
    ready.set()
    stopped = False
    while not stopped:
        if wait(sock, shim, 0.5):
            frame, _ = sock.recvfrom(65536)
            if frame == b'stop':
                stopped = True
                break
            kind, seq, _length = shim.open(frame)
            if kind == KIND_KEY:
                shim.queue(KIND_ECHO, seq, ECHO_INNER)
            elif kind == KIND_ENTER:
                shim.queue(KIND_SCREEN, seq, SCREEN_BYTES)
        shim.pump()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    result.put({'host_cpu': usage.ru_utime + usage.ru_stime})


def typist_main(policy, port, relay, host, keys, screens, seed, result):
    """The typing end: send keys with human gaps and time every echo."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind(('127.0.0.1', port))
    shim = Shim(policy, sock, ('127.0.0.1', relay))
    rng = random.Random(seed)
    rtts, screen_ms, sent = [], [], {}

    def drive(until):
        """Run the shim and read echoes until `until` (monotonic seconds)."""
        while True:
            now = time.monotonic()
            if now >= until:
                return
            if wait(sock, shim, until - now):
                frame, _ = sock.recvfrom(65536)
                kind, seq, length = shim.open(frame)
                if kind == KIND_ECHO and seq in sent:
                    rtts.append(time.monotonic() - sent.pop(seq))
                elif kind == KIND_SCREEN:
                    screen_state[1] += length
                    if screen_state[1] >= SCREEN_BYTES and screen_state[0] is not None:
                        screen_ms.append((time.monotonic() - screen_state[0]) * 1000)
                        screen_state[0] = None
            shim.pump()

    screen_state = [None, 0]
    started = time.monotonic()
    drive(started + 0.2)
    for seq in range(keys):
        # Lognormal inter-key gaps, median about 120 ms, bounded to 1 s.
        gap = min(1.0, rng.lognormvariate(math.log(0.12), 0.5))
        drive(time.monotonic() + gap)
        sent[seq] = time.monotonic()
        shim.queue(KIND_KEY, seq, KEY_INNER)
        shim.pump()
    drive(time.monotonic() + 0.5)
    typing_seconds = time.monotonic() - started
    sock.sendto(b'mark', ('127.0.0.1', relay))
    for seq in range(screens):
        screen_state[:] = [time.monotonic(), 0]
        shim.queue(KIND_ENTER, 1_000_000 + seq, KEY_INNER)
        shim.pump()
        drive(time.monotonic() + 1.0)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    result.put({
        'rtt_ms': [rtt * 1000 for rtt in rtts],
        'lost_keys': len(sent),
        'screen_ms': screen_ms,
        'typing_seconds': typing_seconds,
        'typist_cpu': usage.ru_utime + usage.ru_stime,
    })


def percentile(values, fraction):
    """Nearest-rank percentile of a list; NaN when empty."""
    if not values:
        return float('nan')
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, math.ceil(fraction * len(ordered)) - 1))]


def run_policy(policy, keys, screens, seed):
    """Run one policy end to end and return its summary row."""
    ports = (41001, 41002, 41003)
    result = mp.Queue()
    ready = mp.Event()
    relay = mp.Process(target=relay_main, args=(ports[1], (ports[0], ports[2]), result))
    host = mp.Process(target=host_main, args=(policy, ports[2], ports[1], ready, result))
    relay.start()
    host.start()
    ready.wait(5)
    typist_main(policy, ports[0], ports[1], ports[2], keys, screens, seed, result)
    poke = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    poke.sendto(b'stop', ('127.0.0.1', ports[2]))
    host.join(5)
    poke.sendto(b'stop', ('127.0.0.1', ports[1]))
    relay.join(5)
    merged = {}
    while not result.empty():
        merged.update(result.get())
    relay_bytes = sum(direction[1] for direction in merged['relay'].values())
    relay_packets = sum(direction[0] for direction in merged['relay'].values())
    gaps = merged['a_gap_ms']
    # How much of the typing rhythm the relay can see: the spread of gaps
    # between datagrams from the typist. Cover at a fixed slot collapses it.
    gap_cv = statistics.pstdev(gaps) / statistics.mean(gaps) if len(gaps) > 1 else float('nan')
    rtts = merged['rtt_ms']
    seconds = merged['typing_seconds']
    return {
        'policy': policy,
        'keys': keys,
        'lost_keys': merged['lost_keys'],
        'rtt_p50_ms': percentile(rtts, 0.5),
        'rtt_p99_ms': percentile(rtts, 0.99),
        'screen_p50_ms': percentile(merged['screen_ms'], 0.5),
        'relay_packets': relay_packets,
        'bytes_note': 'relay bytes and packets cover the typing phase only',
        'relay_bytes': relay_bytes,
        'seconds': seconds,
        'gap_cv': gap_cv,
        'cpu_s': merged['typist_cpu'] + merged['host_cpu'],
    }


def main():
    """Parse arguments, enter a private namespace and run every policy."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--policies', default='pad16,bucket,mtu,batch5,batch10,slot5,slot10,slot20,slot50')
    parser.add_argument('--keys', type=int, default=300)
    parser.add_argument('--screens', type=int, default=20)
    parser.add_argument('--seed', type=int, default=801)
    parser.add_argument('--out')
    parser.add_argument('--in-namespace', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.in_namespace:
        command = ['unshare', '-rn', 'sh', '-c', 'ip link set lo up && exec "$@"', 'sh',
                   sys.executable, *sys.argv, '--in-namespace']
        sys.exit(subprocess.call(command))
    rows = [run_policy(policy, args.keys, args.screens, args.seed)
            for policy in args.policies.split(',')]
    base = rows[0]
    print(f"{'policy':8} {'p50 ms':>7} {'p99 ms':>7} {'Δp50':>6} {'Δp99':>6} {'screen':>7} "
          f"{'B/key':>6} {'kB/s':>6} {'×bytes':>6} {'gapCV':>6} {'cpu s':>6} lost")
    for row in rows:
        per_key = row['relay_bytes'] / max(1, row['keys'])
        print(f"{row['policy']:8} {row['rtt_p50_ms']:7.2f} {row['rtt_p99_ms']:7.2f} "
              f"{row['rtt_p50_ms'] - base['rtt_p50_ms']:+6.2f} "
              f"{row['rtt_p99_ms'] - base['rtt_p99_ms']:+6.2f} {row['screen_p50_ms']:7.2f} "
              f"{per_key:6.0f} {row['relay_bytes'] / row['seconds'] / 1000:6.1f} "
              f"{row['relay_bytes'] / base['relay_bytes']:6.2f} {row['gap_cv']:6.2f} "
              f"{row['cpu_s']:6.2f} {row['lost_keys']}")
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as handle:
            json.dump({'rows': rows, 'args': vars(args)}, handle, indent=1)


if __name__ == '__main__':
    main()
