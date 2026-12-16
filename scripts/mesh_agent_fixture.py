#!/usr/bin/env python3
"""Full infraternal agent adapter for the isolated Mesh proof's inherited authenticated channel [9,169]."""
import base64
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from agent_fixture import HANG, exact, integer, varint

# An answer slower than this is noted in the node's stderr log with its action and time (#1002).
# The note only measures; nothing fails on it. A node's plugin calls run on one worker thread, and
# on a shared build host one fsync on that thread has waited past 60 s for the disk journal.
SLOW_ANSWER = 10.0


def thread_switches(pid: int) -> dict[int, int]:
    """Voluntary plus involuntary context switches of each thread of one process, by thread id."""
    counts = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            counts[int(task.name)] = sum(int(line.split()[1]) for line in (task / "status").read_text().splitlines()
                                         if "ctxt_switches:" in line)
        except (OSError, ValueError):
            pass
    return counts


def switch_growth(before: dict[int, int], after: dict[int, int]) -> int:
    """Switches between two samples: growth of threads alive in both, plus all of new ones."""
    return sum(count - before.get(tid, 0) for tid, count in after.items() if count >= before.get(tid, 0))


class BinaryNode:
    """Own one daemon, its private runtime directory and a trusted inherited leg-B socket."""
    def __init__(self, binary, scratch, namespace_pid=None, state_path=None, identity=False):
        """Start the daemon with isolated state and one trusted inherited leg-B socket.

        With `identity=True`, the daemon also gets a new durable identity folder and installation
        ID, the way the server starts its own host (U5, #801, D436), so it can sign its genesis
        record and keep a verified roster; see `HostFixtures` and `first_start`. Pass an earlier
        node's `(identity, installation)` instead to restart that host with its identity key and
        roster.
        Its mesh folder is its state folder, so the record names the `WireGuard` key the node
        really uses.
        """
        self.state = Path(state_path) if state_path else Path(tempfile.mkdtemp(prefix="node-", dir=scratch))
        self.sock, peer = socket.socketpair()
        # A hang guard, not a speed check (#1002). Each node action can wait on the node's own
        # fsync, and on a busy shared disk that alone took longer than the former 60 s; the
        # stuck report in `read` says where a node that never answers was waiting.
        self.sock.settimeout(HANG)
        env = os.environ.copy()
        prefix = [] if namespace_pid is None else [shutil.which("nsenter"), "-t", str(namespace_pid), "-n"]
        command = prefix + [shutil.which("bash"), "-c", 'leg_b_fd=$1; if [ "$leg_b_fd" != 3 ]; then exec 3<&"$leg_b_fd"; exec {leg_b_fd}<&-; fi; shift; exec "$@"',
                            "leg-b", str(peer.fileno()), str(binary), "agent", "--fd", "3", "--state", str(self.state)]
        self.identity, self.installation = None, None
        if identity is True:
            self.identity, self.installation = Path(tempfile.mkdtemp(prefix="id-", dir=scratch)), uuid.uuid4()
        elif identity:
            self.identity, self.installation = identity
        if self.identity is not None:
            command += ["--identity-data", str(self.identity), "--installation", str(self.installation),
                        "--mesh-state", str(self.state)]
        self.log = (Path(scratch) / (self.state.name + ".stderr")).open("ab")
        self.child = subprocess.Popen(command, pass_fds=(peer.fileno(),), env=env,
                                      stdout=subprocess.DEVNULL, stderr=self.log)
        peer.close()
        self.pid = self.child.pid
        self.call_id = 0
        stream, kind, _ = self.read()
        assert (stream, kind) == (0, 0)
        self.send(0, struct.pack("<HQ", 1, 0) + varint(10) + b"mesh-proof")
        self.send(0x08, struct.pack("<QQ", 0, 0))
        while True:
            stream, kind, _ = self.read()
            if (stream, kind) == (0, 0x09):
                break
        # Mesh is a node component: enable it explicitly before joining.
        self.call("mesh.up", {})
        identity = self.call("mesh.identity", {})
        assert identity is not None
        self.stdout = io.StringIO(json.dumps(identity) + "\n")

    def until_accepted(self, action, value, timeout):
        """Repeat `action` until its reply says `accepted`, for at most `timeout` seconds.

        A role turns on only after the node's own apply pass signs its status, which runs beside
        the admission rather than inside it, so the first ask can still be refused. Returns the
        last reply, accepted or not.
        """
        deadline = time.monotonic() + timeout
        while True:
            reply = self.call(action, value)
            if reply.get("accepted") or time.monotonic() >= deadline:
                return reply
            # sleep: the role's apply pass runs on the node's blocking pool; poll its outcome.
            time.sleep(0.05)

    def send(self, kind, body):
        self.sock.sendall(varint(0) + varint(1 + len(body)) + bytes([kind]) + body)

    def read(self):
        """Read one frame. On a timeout, first write what each daemon thread was waiting on into
        its stderr log (#1002), so a node that never answers leaves more than an empty file."""
        try:
            stream = integer(self.sock)
            body = exact(self.sock, integer(self.sock))
        except TimeoutError:
            self.write_stuck_report()
            raise
        return stream, body[0], body[1:]

    def write_stuck_report(self):
        """Append each daemon thread's name, run state, kernel wait channel and current system
        call to the node's stderr log (#1002). The harness is the daemon's ancestor, so it may
        read these under Yama ptrace scope 1; nothing here stops or signals the daemon. A
        thread that exits while it is read is skipped."""
        lines = [f"--- stuck report (#1002): pid {self.pid}, exit status {self.child.poll()}"]
        try:
            tasks = sorted(Path(f"/proc/{self.pid}/task").iterdir(), key=lambda task: int(task.name))
        except OSError as error:
            tasks = []
            lines.append(f"no task list: {error}")
        for task in tasks:
            try:
                comm = (task / "comm").read_text().strip()
                # The state letter follows the parenthesised name, which may hold spaces.
                state = (task / "stat").read_text().rsplit(")", 1)[1].split()[0]
                wchan = (task / "wchan").read_text().strip() or "-"
                syscall = (task / "syscall").read_text().split()[0]
            except (OSError, IndexError):
                continue
            lines.append(f"{task.name} {comm} state={state} wchan={wchan} syscall={syscall}")
        self.log.write(("\n".join(lines) + "\n").encode())
        self.log.flush()

    def note_if_slow(self, action, seconds):
        """Append one line to the node's stderr log when `action` took longer than SLOW_ANSWER, so
        a run that passes still records how long the node's disk made it wait (#1002)."""
        if seconds > SLOW_ANSWER:
            self.log.write(f"slow answer (#1002): {action} took {seconds * 1000:.0f} ms\n".encode())
            self.log.flush()

    def call(self, action, value):
        """Send one authenticated action and preserve a short refusal reason for the proof log."""
        self.call_id += 1
        started = time.monotonic()
        encoded = action.encode()
        self.send(0x30, struct.pack("<I", self.call_id) + varint(len(encoded)) + encoded + json.dumps(value, separators=(",", ":")).encode())
        while True:
            stream, kind, body = self.read()
            if (stream, kind) == (0, 0x31):
                assert struct.unpack("<I", body[:4])[0] == self.call_id
                self.note_if_slow(action, time.monotonic() - started)
                if body[4] != 1:
                    detail = body[5:].decode("utf-8", "replace")[:256]
                    raise RuntimeError(f"Mesh node action {action!r} refused: {detail}")
                return json.loads(body[5:])

    def request(self, value):
        if value == "quit":
            self.call("mesh.down", {})
            status = self.call("mesh.status", {})
            assert status["state"] == "Off"
            self.terminate()
            return {"off": True}
        import time
        started = time.monotonic_ns()
        result = self.call("mesh.configure", value)
        result["apply_us"] = (time.monotonic_ns() - started) // 1000
        return result

    def poll(self):
        return self.child.poll()

    def terminate(self):
        self.child.terminate()

    def crash(self):
        """Stop the process without deleting the state or its retained kernel interface."""
        if self.poll() is None:
            self.child.kill()
            self.child.wait(timeout=5)
        self.sock.close()
        self.log.close()

    def wait(self, timeout):
        result = self.child.wait(timeout=timeout)
        self.sock.close()
        self.log.close()
        shutil.rmtree(self.state, ignore_errors=True)
        return result

    def close(self):
        self.sock.close()
        if self.poll() is None:
            self.terminate()
            try:
                self.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.wait(timeout=5)
        self.log.close()
        shutil.rmtree(self.state, ignore_errors=True)


class HostFixtures:
    """The two test roster helpers (#801 U5, #1134): `roster_host_fixture` and `roster_genesis_fixture`.

    A host admits a mesh peer only when its own roster lists that peer, and serves a role only
    while that roster tags it (D491). These two debug-only examples (feature
    `test-only-roster-genesis`) give real hosts one shared roster the way every roster grows:
    each stopped host signs its record with the role tags it is to hold, the genesis holds only
    throwaway admin and keeper keys, one admin-signed `AddMachine` change adds each host (its
    own possession proof covers the whole record), and each host verifies and keeps the genesis
    with every change, so its next normal start loads it from disk. Nothing goes over the
    infraternal agent's inherited socket.
    """

    def __init__(self, host_fixture, genesis_fixture):
        """Name both helper binaries by absolute path."""
        self.host_fixture = str(host_fixture)
        self.genesis_fixture = str(genesis_fixture)

    def host_step(self, step, home, stdin):
        """Run one `roster_host_fixture` step for a stopped host; returns its standard output."""
        (identity, installation), mesh = home
        done = subprocess.run([self.host_fixture, step, str(identity), str(installation), str(mesh)],
                              input=stdin, capture_output=True, text=True, timeout=120, check=False)
        if done.returncode:
            raise RuntimeError(f"roster_host_fixture {step} failed: {done.stderr.strip()[:256]}")
        return done.stdout

    def anchor(self, homes, roles=None, stand_ins=()):
        """Put stopped hosts in one fresh roster and keep it in each host's folders.

        `homes` maps a name to `((identity, installation), mesh_state)` of a host whose
        infraternal agent is stopped and has made its `WireGuard` key (`mesh.up` ran once).
        `roles` maps a name to the role names its record carries: the host signs them into its
        own record, and its `AddMachine` change adds it with them. `stand_ins` are 32-byte
        `WireGuard` keys of peers that are not real processes; each gets a throwaway record and
        its own change.
        """
        roles = roles or {}
        deployment = base64.b64encode(os.urandom(32)).decode()
        owner = base64.b64encode(os.urandom(16)).decode()
        lines = [deployment, owner]
        for name, home in homes.items():
            named = ",".join(roles.get(name, ()))
            record, proof = self.host_step("record", home, f"{deployment}\n{owner}\n{named}\n").split()
            lines += [record, proof, named]
        lines += ["wireguard " + base64.b64encode(key).decode() for key in stand_ins]
        signed = subprocess.run([self.genesis_fixture], input="\n".join(lines) + "\n", capture_output=True,
                                text=True, timeout=600, check=False)
        if signed.returncode:
            raise RuntimeError(f"roster_genesis_fixture failed: {signed.stderr.strip()[:256]}")
        for home in homes.values():
            self.host_step("admit", home, signed.stdout)


def first_start(binary, scratch, namespace_pid=None):
    """Start a new host with an identity once so it makes its `WireGuard` key, then stop it.

    Returns its home, `((identity, installation), state)`, for `HostFixtures.anchor` and for
    the real start afterwards (`BinaryNode(..., state_path=state, identity=(identity,
    installation))`), which then loads the roster from disk.
    """
    node = BinaryNode(binary, scratch, namespace_pid, identity=True)
    node.crash()
    return (node.identity, node.installation), node.state


class CoordinatorFixture:
    """Run the production-schema coordinator compiler without writing private material."""
    def __init__(self, executable, extra_members=0):
        self.child = subprocess.Popen([str(executable), str(extra_members)], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)

    def configuration(self, mode, identities=None, endpoints=None):
        """Compile a production-schema snapshot with optional observed UDP endpoints."""
        request = {"mode": mode}
        if identities is not None:
            request["identities"] = identities
        if endpoints is not None:
            request["endpoints"] = endpoints
        return self.request(request)

    def update_endpoints(self, endpoints):
        """Publish a changed coordinator-observed endpoint pair to both nodes."""
        return self.request({"mode": "allow", "endpoints": endpoints})

    def request(self, value):
        self.child.stdin.write(json.dumps(value) + "\n")
        self.child.stdin.flush()
        line = self.child.stdout.readline()
        if not line:
            raise RuntimeError("coordinator fixture process stopped")
        return json.loads(line)

    def rotate_key(self, node, public_key):
        return self.request({"mode": "rotation-start", "node": node, "public_key": public_key})

    def acknowledge(self, node, version):
        return self.request({"mode": "rotation-ack", "node": node, "version": version})

    def finish_rotation(self, now, reachable):
        return self.request({"mode": "rotation-finish", "now": now, "reachable": reachable})

    def compromise_key(self, node, public_key):
        return self.request({"mode": "rotation-compromise", "node": node, "public_key": public_key})

    def close(self):
        self.child.stdin.close()
        if self.child.wait(timeout=5) != 0:
            raise RuntimeError("coordinator fixture was refused")
