#!/usr/bin/env python3
"""Verify a private readiness probe does not refuse unrelated person cleanup [D18,D240,D247]."""
import json
import os
from pathlib import Path
import pwd
import shutil
import struct
import sys
import time
import uuid

sys.dont_write_bytecode = True
repo = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(repo / 'scripts'))
from agent_fixture import Binary, cleanup, control, fixture_state, varint


def send_call(client, number, action, values):
    """Send one control call without waiting for its result, so two can overlap."""
    name = action.encode()
    client.send(0, 0x30, struct.pack('<I', number) + varint(len(name)) + name + json.dumps(values).encode())


def read_result(client, results, number):
    """Read frames into `results` (call id to (ok, answer)) until call `number` is answered."""
    while number not in results:
        frame = client.read()
        if frame[:2] == (0, 0x31):
            body = frame[2]
            results[struct.unpack('<I', body[:4])[0]] = (body[4] == 1, json.loads(body[5:]))
        else:
            client.process(frame=frame)


def main():
    assert os.geteuid() != 0
    root = fixture_state('ready')
    root.mkdir(mode=0o700, parents=True)
    # The shim ends a readiness probe 10 s after it starts. This oracle overlaps
    # the probe with a revoke, which a loaded build host can stretch past that.
    # Debug shims read this private lifetime override; the outcome is still
    # proven by the revoke reply and the check's own answer.
    (root / 'test-readiness-lifetime-ms').write_text('60000')
    # The infraternal agent bounds the whole check (15 s); the held check spans the revoke too.
    (root / 'test-readiness-bound-ms').write_text('60000')
    os.environ['INFRATERNAL_TEST_RTT'] = '0'
    client = None
    person = uuid.uuid4()
    try:
        client = Binary(Path(sys.argv[1]).resolve(), root)
        values = dict(person=str(person), account=pwd.getpwuid(os.geteuid()).pw_name,
                      uid=os.geteuid(), cols=80, rows=24)
        assert control(client, 1, 'terminal.login.prepare', values)['prepared']
        # The device runs its fixed readiness check itself (D422 as amended, D491, #893).
        # The debug-only hold file keeps a started check from sending its line, so its
        # command is provably running while the person is revoked: a running private check
        # must not count as an unattributed person terminal that blocks the cleanup.
        hold = root / 'test-readiness-hold'
        hold.write_text('')
        sessions = root / 'sessions'
        send_call(client, 2, 'terminal.readiness', dict(uid=os.geteuid()))
        deadline = time.monotonic() + 30
        # The shim writes the `.readiness` marker after binding the socket; cleanup skips a
        # marked socket, so wait for the marker, which also proves it is the readiness probe.
        while not (sessions.is_dir() and any(sessions.glob('*.readiness'))):
            assert time.monotonic() < deadline, 'the readiness command never started'
            time.sleep(.005)  # Poll only until the held check's readiness marker appears.
        probe_present = True
        send_call(client, 3, 'terminal.login.revoke', dict(person=str(person)))
        results = {}
        read_result(client, results, 3)
        if 2 in results:
            assert results[2][1].get('reason') != 'timeout', f'the held readiness check timed out: {results[2]}'
            raise AssertionError(f'the held readiness check answered before the revoke: {results[2]}')
        # Release the check; it must still pass after the revoke.
        hold.unlink()
        read_result(client, results, 2)
        confirmed = results[3][0] and results[3][1].get('revoked') is True
        print(json.dumps(dict(private_probe_present=probe_present, person_terminals=0,
                              cleanup_confirmed=confirmed,
                              readiness=results[2], result=results[3])), flush=True)
        # The check still finishes as a positive control, then cleanup repeats.
        assert results[2] == (True, dict(ok=True)), results[2]
        assert control(client, 4, 'terminal.login.revoke',
                                  dict(person=str(person)))['revoked']
        assert confirmed, 'private readiness was treated as an unattributed person terminal'
    finally:
        if client is not None:
            client.kill()
        cleanup(root)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == '__main__':
    main()
