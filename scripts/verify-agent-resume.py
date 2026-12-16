#!/usr/bin/env python3
"""Retained unwritten input and legal interleaved Ack restart regression [13][41]."""
import argparse
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
sys.dont_write_bytecode = True
from agent_fixture import AckBarrier, Binary, cleanup, exact, fixture_state

# The paste that stays unwritten across the restart. It reaches the device as one Input frame
# inside the browser link, and that frame must fit the device's link queue of 512 datagrams even
# if the device drains none of it while it arrives: 440 KiB is 441 datagrams. The 512 KiB used
# before was 513, one more than the queue, so a busy host dropped the link and the oracle waited
# for output that never came (#1094). The stand-in now refuses any frame that does not fit.
PAYLOAD = 440 * 1024
# Unwritten input the probe must see retained: far above what the kernel's PTY buffers can take
# while the reader is blocked (a 64 KiB flip buffer and a 4 KiB line buffer), so most of the
# paste is still the shim's own retained queue when the agent stops.
RETAINED = 300000


class StateBarrier(AckBarrier):
    """Observe accepted state, then delay restart StateRequest until a real Ack."""
    def __init__(self, *args):
        # What crossed the proxied shim legs, with times, printed when the probe fails (#1094).
        self.started = time.monotonic()
        self.timeline = []
        self.counts = {}
        self.timeline_lock = threading.Lock()
        self.observed = threading.Event()
        self.interleaved = threading.Event()
        self.restart = False
        self.probe = False
        self.state = None
        super().__init__(*args)

    def note(self, text):
        """Record one barrier event with its time since the barrier started."""
        with self.timeline_lock:
            self.timeline.append(f'{(time.monotonic() - self.started) * 1000:9.1f} ms {text}')

    def report(self):
        """The barrier's events and per-kind frame counts, one per line."""
        with self.timeline_lock:
            counts = ', '.join(f'{key}={value}' for key, value in sorted(self.counts.items()))
            return '\n'.join(['state barrier timeline:', *self.timeline, f'frame counts: {counts}'])

    def forward(self, source, destination, direction, connection):
        connection.setdefault('id', id(connection) % 10000)
        self.note(f'leg open conn={connection["id"]} {direction} restart={self.restart}')
        try:
            while not self.stopped:
                prefix = exact(source, 4)
                body = exact(source, struct.unpack('<I', prefix)[0])
                self.classify(connection, direction, body)
                key = f'{"after" if self.restart else "before"}:{direction}:{body[0]:02x}'
                with self.timeline_lock:
                    self.counts[key] = self.counts.get(key, 0) + 1
                if body[0] in (0x02, 0x18, 0x19, 0x1a) and self.counts[key] <= 3:
                    self.note(f'conn={connection["id"]} owner={connection["owner"]} {direction} '
                              f'type={body[0]:02x} bytes={len(body)}')
                if connection['owner']:
                    destination.sendall(prefix + body)
                    continue
                if direction == 'input' and body[0] == 0x17 and len(body) > PAYLOAD and not self.restart:
                    destination.sendall(prefix + body)
                    self.probe = True
                    destination.sendall(struct.pack('<I', 1) + b'\x19')
                    continue
                if direction == 'output' and body[0] == 0x1a and self.probe:
                    self.state = struct.unpack('<QQ', body[1:])
                    self.probe = False
                    self.observed.set()
                    continue
                if direction == 'input' and body[0] == 0x19 and self.restart:
                    self.held.set()
                    assert self.release.wait(20)
                destination.sendall(prefix + body)
                if direction == 'output' and body[0] == 0x18 and self.restart:
                    self.interleaved.set()
        except (EOFError, OSError) as error:
            self.note(f'leg end conn={connection["id"]} {direction}: {type(error).__name__}')
        finally:
            for peer in (source, destination):
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def run(binary):
    state = fixture_state('tr')
    state.mkdir(mode=0o700)
    client = Binary(binary.resolve(), state)
    barrier = None
    try:
        client.open()
        barrier = StateBarrier(state, client.id)
        client.attach()
        client.wait_for_shell()
        fifo = state.resolve() / 'read-gate'
        os.mkfifo(fifo)
        payload = b'z' * PAYLOAD
        # The shell cannot read PTY input until the FIFO is opened by the oracle.
        # Read the whole payload before writing output, so State can be requested
        # while the retained queue drains without output socket backpressure.
        program = (f"import os; print('READY_'+'OK', flush=True); open('{fifo}').read(1); "
                   f"data=b''\nwhile len(data)<{len(payload)}: data+=os.read(0,{len(payload)}-len(data))\n"
                   "os.write(1,data); os.execlp('cat','cat')")
        import shlex
        client.input(("stty raw -echo; python3 -c " + shlex.quote(program) + "\n").encode())
        client.until(b'READY_OK')
        client.wait_ack()
        cursor = client.entered
        client.data.clear()
        client.input(payload)
        assert barrier.observed.wait(20)
        written, accepted = barrier.state
        assert accepted == client.entered and accepted - written > RETAINED, barrier.state
        client.kill()
        barrier.restart = True
        client.start()
        client.send(1, 0x16, client.id.bytes + struct.pack('<QQ', client.out, client.acked))
        client.send(1, 0x14, struct.pack('<I', 1048576))
        assert barrier.held.wait(20)
        barrier.note('oracle: saw the held StateRequest')
        with fifo.open('w') as gate:
            gate.write('x')
        barrier.note('oracle: opened the read gate')
        assert barrier.interleaved.wait(20), 'no retained-input Ack before StateRequest'
        barrier.note('oracle: saw the interleaved Ack; releasing StateRequest')
        barrier.release.set()
        client.send(1, 0x10, struct.pack('<Q', cursor) + payload)
        fence = b'<RESTART_FENCE>'
        client.input(fence)
        while len(client.data) < len(payload) + len(fence) or client.acked < client.entered:
            client.process()
        assert client.data == payload + fence, (len(client.data), client.data[:40], client.data[-40:])
        barrier.note('oracle: replay complete')
        print(f'abrupt stop/restart: accepted={accepted}, written={written}, surviving unwritten={accepted-written}; real Ack before State; {len(payload)} replay bytes exactly once: PASS', flush=True)
    except BaseException:
        # The timeline says which leg went quiet, and when, relative to the held StateRequest.
        if barrier:
            print(barrier.report(), file=sys.stderr, flush=True)
        print(f'client cursors: {client.describe()}', file=sys.stderr, flush=True)
        raise
    finally:
        if barrier:
            barrier.close()
        if client.child.poll() is None:
            client.kill()
        cleanup(state)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, required=True)
    run(parser.parse_args().binary)
