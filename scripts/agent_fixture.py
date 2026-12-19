#!/usr/bin/env python3
"""Shared real-binary socket and shim-barrier fixtures for issue #20 [13][41]."""
import collections
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from latency_proxy import LatencyConfig, LatencyDuplex

# Hang guard for the fixture's socket waits (#334 rule). Every wait reads until
# a specific frame or marker arrives; this bound only detects a hang. Under
# gate load a debug infraternal agent can take longer than the former 20 s to
# answer a control action or to start a shell, which failed 8 real-binary
# oracles at once while each passed alone (#355).
HANG = 120

# The test stand-in browser's socket (#893). Since D422 as amended on 2026-12-11 (D491) an
# infraternal agent opens and attaches no terminal for a server link, so `--fd` alone reaches
# no shell. The Rust test that runs an oracle starts `infraternal_test_support::fd_browser_peer`
# and names its socket here; Binary then reaches every terminal over the real browser mesh path
# of a `test-only-fd-browser-peers` debug build, and the oracle's frames stay as they were.
FD_BROWSER_PEER_ENV = 'INFRATERNAL_FD_BROWSER_PEER'

# The bytes every `test-only-fd-browser-peers` build links (FD_BROWSER_PEERS_MARKER in the
# agent's daemon.rs). A build without them serves no browser peers, so each terminal open is
# refused as a plain plugin action; see require_browser_peer_build.
FD_BROWSER_PEER_MARKER = b'infraternal-test-only-fd-browser-peers-v1'

# Binaries already checked for the marker, by (path, size, mtime), so an oracle that restarts
# its agent reads a large debug binary only once.
_marked_builds = set()


def require_browser_peer_build(binary):
    """Refuse an agent binary built without `test-only-fd-browser-peers`, and say how to fix it.

    Without the switch the agent never serves the stand-in browser, and every `terminal.open`
    comes back "plugin action rejected", which reads like an agent bug. That happened when an
    oracle test binary was rerun after `scripts/verify fast` (#974 take 2, #1006): its
    CARGO_BIN_EXE_infraternal path had been rebuilt by a later row without the switch.
    """
    info = binary.stat()
    key = (str(binary), info.st_size, info.st_mtime_ns)
    if key in _marked_builds:
        return
    tail = b''
    with open(binary, 'rb') as file:
        while chunk := file.read(1 << 20):
            if FD_BROWSER_PEER_MARKER in tail + chunk:
                _marked_builds.add(key)
                return
            tail = chunk[-len(FD_BROWSER_PEER_MARKER):]
    raise RuntimeError(
        f'{binary} was built without test-only-fd-browser-peers, so it serves no stand-in '
        'browser. Rebuild it by running the oracle through '
        '`cargo test -p infraternal --features test-only-fd-browser-peers --test <name>`, '
        'not a left-over test binary.')

# Input frames that overload one stream whose shim handshake is held, on the private path.
# The server link's shared dispatch retired a stream once its eight-command queue was full.
# A browser link instead holds back a stalled stream: its relay awaits that same eight-slot
# queue, behind it the link queues up to 64 frames (`TERMINAL_QUEUE` in browser_peers), and only
# a frame beyond those is refused with Close 1011, which retires that stream alone. 128 frames
# are well past both, so the overloaded stream still closes deterministically.
LINK_OVERLOAD_FRAMES = 128
# Control-lane reports a device sends the server (#893, D251, contracts/wire.md): the
# content-free typing flag and the session-ended event. Not censuses, not terminal replies.
DEVICE_NOTICES = ('terminal.activity', 'terminal.session.ended')


def browser_peer_pair(client_id):
    """Open the agent's leg B and this client's plain connection through the stand-in browser.

    Returns (child_end, plain_end). `child_end` goes to the agent as its `--fd`; `plain_end`
    carries the oracle's own frames in clear. Both share a fresh pairing token; `client_id`
    stays the same across restarts, so a reattached stream keeps its writer.
    """
    path = os.environ.get(FD_BROWSER_PEER_ENV)
    if not path:
        raise RuntimeError(f'{FD_BROWSER_PEER_ENV} is not set: run this oracle from its Rust test, '
                           'which starts the test stand-in browser')
    token = os.urandom(16)
    child_end = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    plain_end = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    for end in (child_end, plain_end):
        end.settimeout(HANG)
        end.connect(path)
    child_end.sendall(b'A' + token)
    plain_end.sendall(b'P' + token + client_id)
    # Neither end keeps the connect bound. `child_end` belongs to the agent. `plain_end` becomes
    # one leg of the latency relay, whose reader treats a socket timeout as the end of the
    # stream: with HANG left on it, an agent that was only quiet for HANG seconds reached the
    # oracle as "binary closed connection" while it still ran (#1094). The oracle's own socket
    # keeps HANG, so a real hang still fails, and says it timed out.
    child_end.settimeout(None)
    plain_end.settimeout(None)
    return child_end, plain_end


class StderrTail:
    """Keep the last bytes an agent wrote to stderr, read on a thread so the pipe never fills.

    The agent logs only static protocol and I/O lines (never shell output). They are the one
    record of why it dropped a link or refused a frame, so a failed read reports them. Reading
    continuously also keeps a chatty agent from blocking on a full pipe. Shims inherit the same
    pipe, so the thread ends when the last writer closes it, not when the agent exits.
    """

    LIMIT = 64 * 1024

    def __init__(self, pipe):
        self.pipe = pipe
        self.chunks = collections.deque()
        self.size = 0
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._drain, name='agent-stderr', daemon=True)
        self.thread.start()

    def _drain(self):
        with self.pipe:
            while chunk := self.pipe.read1(4096):
                with self.lock:
                    self.chunks.append(chunk)
                    self.size += len(chunk)
                    while self.size - len(self.chunks[0]) >= self.LIMIT:
                        self.size -= len(self.chunks.popleft())

    def text(self, settle=0.0):
        """The kept tail as text; `settle` seconds let the thread reach the end of the pipe."""
        self.thread.join(settle)
        with self.lock:
            data = b''.join(self.chunks)
        return data.decode(errors='replace')


def event_object(body):
    """Decode a mux Event after checking its reserved event id."""
    assert body[:4] == bytes(4)
    return json.loads(body[4:])


_CSI = re.compile(rb'\x1b\[[0-?]*[ -/]*[@-~]')


def visible_text(data):
    """Return `data` without terminal control sequences, so its text can be searched.

    A viewer's bytes arrive in two shapes: raw shell output, where text is
    contiguous, and an approximate repaint (#521), where the daemon paints every
    cell with its own cursor-position and colour sequences, so `24 80` shows up
    as `2<CSI>4<CSI> <CSI>8<CSI>0`. Which shape a viewer holds depends on
    whether the repaint reached it before or after the output it covers, and
    that order changes under load. Search this text, never the raw bytes, when
    the probe asks what a viewer shows.
    """
    return _CSI.sub(b'', bytes(data))


def replay_complete_cursor(event, session_id):
    """Validate attach metadata without exposing it as a user-visible event."""
    assert event.get('type') == 'terminal.replay_complete', event
    assert event.get('session_id') == str(session_id), event
    cursor = event.get('out_seq')
    assert (
        isinstance(cursor, str)
        and 1 <= len(cursor) <= 20
        and cursor.isascii()
        and cursor.isdecimal()
    ), event
    value = int(cursor)
    assert value < 1 << 64, event
    return value


_private_state_roots = {}


def fixture_state(label):
    """Return a short per-process private state path for real Unix-socket fixtures."""
    root = Path(os.environ.get(
        'INFRATERNAL_AGENT_TEST_STATE_ROOT',
        os.environ.get(
            'INFRATERNAL_TEST_STATE_ROOT',
            Path.home() / '.cache/codex-scratch/infraternal',
        ),
    ))

    def paths_for(candidate):
        state = candidate / f'{label}{os.getpid()}'
        socket_path = state / 'sessions' / ('a' * 32 + '.sock')
        paths = (socket_path, socket_path.with_suffix('.upstream'))
        return state, paths

    # Linux sockaddr_un.sun_path includes the trailing NUL in its 108-byte bound.
    # AckBarrier also connects through a sibling .upstream socket with a longer suffix.
    state, paths = paths_for(root)
    longest = max(len(os.fsencode(path)) for path in paths)
    private = None
    if longest >= 108:
        # Neither HOME nor tempfile's TMPDIR-dependent default is a bounded
        # fallback. Keep an owner until cleanup (or interpreter shutdown).
        private = tempfile.TemporaryDirectory(prefix='if-', dir='/tmp')
        root = Path(private.name)
        state, paths = paths_for(root)
        longest = max(len(os.fsencode(path)) for path in paths)
    if longest >= 108:
        if private is not None:
            private.cleanup()
        raise ValueError(
            f'test state path is too long for an AF_UNIX socket after fallback: {longest} bytes'
        )
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if private is not None:
        _private_state_roots[state] = private
    return state


def shim_socket_count(pid, path):
    """Count a fixture's bound endpoints without ptrace access to protected FDs [217]."""
    # Accepted Unix sockets keep the listener's pathname in the kernel table.
    # A unique private rendezvous excludes every unrelated namespace endpoint;
    # count only that path, never weaken dumpability or replace detach with sleep.
    return sum(len(fields := line.split(maxsplit=7)) == 8 and fields[7] == str(path)
               for line in Path(f'/proc/{pid}/net/unix').read_text().splitlines())


def process_cpu_weight(pid):
    """Read the actual cgroup weight for one fixture-owned process."""
    group = next(line[3:] for line in Path(f'/proc/{pid}/cgroup').read_text().splitlines()
                 if line.startswith('0::'))
    value = (Path('/sys/fs/cgroup') / group.lstrip('/') / 'cpu.weight').read_text().strip()
    assert value.isdecimal() and 1 <= int(value) <= 10000
    return value


def fixture_cpu_weight():
    """Managed test shims inherit their caller's scheduling, including benchmark scopes."""
    weight = os.environ.get('INFRATERNAL_TEST_CPU_WEIGHT')
    if weight is None:
        # A manager creates an independent scope instead of inheriting this
        # cgroup. Copy its weight in the test launcher, never in production.
        try:
            weight = process_cpu_weight(os.getpid())
        except (OSError, StopIteration):
            return None  # Legacy hierarchies retain the ordinary fixture setup.
    assert weight.isdecimal() and 1 <= int(weight) <= 10000
    return weight


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return out


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError('binary closed connection')
        result.extend(part)
    return bytes(result)


def integer(sock):
    value = 0
    for shift in range(0, 35, 7):
        byte = exact(sock, 1)[0]
        value |= (byte & 127) << shift
        if not byte & 128:
            return value
    raise AssertionError('oversized varint')


def rss(pid):
    lines = Path(f'/proc/{pid}/status').read_text().splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith('VmRSS:'))


def weight_fixture_shim(state, session_id, weight, caller_pid=None, diagnose=False):
    """Weight only a fixture-owned shim; optional diagnostics record actual before/after values."""
    if weight is None:
        return None
    assert weight.isdecimal() and 1 <= int(weight) <= 10000
    if caller_pid is None:
        caller_pid = os.getpid()
    path = state / 'sessions' / f'{session_id.hex}.sock'
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(HANG)
        peer.connect(str(path))
        hello = exact(peer, struct.unpack('<I', exact(peer, 4))[0])
    # Authenticate ownership before changing any scope. These are the same
    # content-free Hello identity/PID fields used by fixture cleanup.
    assert hello[0] == 1 and hello[11:27] == session_id.bytes
    pid = struct.unpack('<I', hello[27:31])[0]
    if Path(f'/proc/{pid}/cgroup').read_text() == Path(f'/proc/{caller_pid}/cgroup').read_text():
        return (int(weight), int(weight)) if diagnose else None
    command = ['systemctl']
    if os.geteuid() != 0:
        command.append('--user')
    unit = f'infraternal-session-{session_id.hex}.scope'

    def current_weight():
        # An unset manager property is not a number. The owned process's
        # kernel cgroup value measures actual scheduling, including defaults.
        return int(process_cpu_weight(pid))

    before = current_weight() if diagnose else None
    result = subprocess.run(command + ['set-property', '--runtime', unit, f'CPUWeight={weight}'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=20, check=False)
    assert result.returncode == 0, 'fixture-owned shim benchmark scope could not be weighted'
    if diagnose:
        after = current_weight()
        assert after == int(weight)
        return before, after
    return None


class Binary:
    def __init__(self, binary, state):
        self.state = state
        self.binary = Path(binary).resolve()
        self.out = 0
        self.entered = 0
        self.acked = 0
        self.data = bytearray()
        self.credit_batch = 64 * 1024
        self.credit_pending = 0
        self.credit_available = 0
        self.fence_nonce = 0
        # The terminal stream this client uses, and the streams of terminals
        # it already left (see select_terminal). Frames still arriving on a
        # left stream are dropped by stream id.
        self.stream = 1
        self.retired = set()
        self.cpu_weight = fixture_cpu_weight()
        self.events = []
        # `terminal.echo` states (#569): the host's echo mode, not recovery notices.
        self.echo_states = []
        self.inventory = None
        # Device reports for the server seen on the control lane (#893).
        self.device_notices = []
        self.snapshots = []
        self.link = None
        # The same id for every agent this client starts (see browser_peer_pair).
        self.client_id = os.urandom(16)
        self.start()

    def start(self):
        # Validate the caller's exact build artifact before opening a relay;
        # otherwise exec failure is hidden behind a socket timeout.
        if not self.binary.is_file():
            raise FileNotFoundError(f'fixture binary not found: {self.binary}')
        if not os.access(self.binary, os.X_OK):
            raise PermissionError(f'fixture binary is not executable: {self.binary}')
        require_browser_peer_build(self.binary)
        self.sock, test_peer = socket.socketpair()
        child_peer, agent_peer = browser_peer_pair(self.client_id)
        self.sock.settimeout(HANG)
        config = LatencyConfig.from_environment()
        self.link = LatencyDuplex(test_peer, agent_peer, config)
        self.link.start()
        env = dict(os.environ, ZDOTDIR=str(Path('crates/infraternal/tests/profile').resolve()))
        # A new shell gets nearly the hang guard, not the coordinator's 8 s answer bound: the
        # stand-in browser has no coordinator to beat, and on a loaded build host a cold first
        # shell took longer than 8 s, so the open was refused resource_unavailable before the
        # oracle tested anything (#961, #880). 10 s under HANG, so a shell that never comes is
        # still answered, with the agent's logged stage (#1096), before this socket times out.
        # Read only by test-only-fd-browser-peers builds.
        env.setdefault('INFRATERNAL_TEST_OPEN_BOUND_MS', str((HANG - 10) * 1000))
        weight = self.cpu_weight
        if weight is not None:
            launcher = shutil.which('systemd-run')
            if launcher is not None:
                directory = self.state / 'benchmark-bin'
                directory.mkdir(mode=0o700, exist_ok=True)
                wrapper = directory / 'systemd-run'
                # Include the unchanged two-second readiness bound in the
                # inherited test scheduling. Detached shims inherit directly.
                wrapper.write_text('#!/bin/sh\n# Propagate the fixture caller CPU weight.\n'
                                   f'exec {shlex.quote(launcher)} -p CPUWeight={weight} "$@"\n')
                wrapper.chmod(0o700)
                env['PATH'] = str(directory.resolve()) + os.pathsep + env['PATH']
        # Start the real receiver on the allocated socket rather than moving
        # it to fd 3. Hello and Pong below prove that it accepted the number.
        control = child_peer.fileno()
        assert control > 3
        self.child = subprocess.Popen(
            [str(self.binary), 'agent', '--fd', str(control), '--state', str(self.state)],
            pass_fds=(control,), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.stderr = StderrTail(self.child.stderr)
        child_peer.close()
        stream, kind, _ = self.read()
        assert (stream, kind) == (0, 0)
        self.send(0, 0, struct.pack('<HQ', 1, 0) + varint(6) + b'tracer')
        # Hello is an inbound startup request. Fence it with a real Pong before
        # the scheduler canary starts; otherwise its wakeup is counted as idle.
        self.ping(0, 0)

    def send(self, stream, kind, body=b''):
        self.sock.sendall(varint(stream) + varint(1 + len(body)) + bytes([kind]) + body)
        if stream == self.stream and kind == 0x14:
            self.credit_available += struct.unpack('<I', body)[0]

    def read(self):
        try:
            stream = integer(self.sock)
            body = exact(self.sock, integer(self.sock))
            return stream, body[0], body[1:]
        except (OSError, EOFError) as error:
            try:
                self.child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                # Still running: the error keeps its type (callers match on it), and its
                # traceback carries what the agent logged so far (#1094).
                error.add_note(f'client cursors: {self.describe()}')
                error.add_note(f'infraternal agent still running; its stderr so far:\n{self.stderr.text()}')
                raise error
            # The daemon emits only static protocol/IO errors; shell output
            # travels exclusively over the fixture socket and is never logged.
            raise AssertionError(f'daemon exit {self.child.returncode}: {self.stderr.text(settle=1)}') from error

    def describe(self):
        """This client's cursors in one line, for a failure note: where its stream stood (#1094)."""
        return (f'stream={self.stream} out={self.out} entered={self.entered} acked={self.acked} '
                f'data={len(self.data)} credit_available={self.credit_available} '
                f'credit_pending={self.credit_pending} events={len(self.events)}')

    def read_without_inventory(self):
        """Read the next reply while validating censuses within one socket budget."""
        timeout = self.sock.gettimeout()
        assert timeout is not None, 'reply requires a bounded socket'
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                assert remaining > 0, 'reply exceeded the socket budget'
                self.sock.settimeout(remaining)
                frame = self.read()
                if frame[:2] != (0, 0x33):
                    return frame
                self.process(frame=frame)
        finally:
            self.sock.settimeout(timeout)

    def read_ignoring_replay_complete(self, sessions):
        """Skip only validated attach markers, preserving all other event frames."""
        while True:
            frame = self.read_without_inventory()
            stream, kind, body = frame
            if kind != 0x33:
                return frame

            session_id = sessions.get(stream)
            assert session_id is not None, (stream, kind)
            replay_complete_cursor(event_object(body), session_id)

    def inherit_scope_priority(self, weight=None):
        """Apply this test's CPU weight only to its own transient shim scope."""
        weight = fixture_cpu_weight() if weight is None else weight
        if weight is None:
            return
        assert weight.isdecimal() and 1 <= int(weight) <= 10000
        control = ['systemctl'] + ([] if os.geteuid() == 0 else ['--user'])
        unit = f'infraternal-session-{self.id.hex}.scope'
        loaded = subprocess.run(control + ['show', unit, '-p', 'LoadState', '--value'],
                                capture_output=True, text=True, timeout=20)
        if loaded.returncode or loaded.stdout.strip() != 'loaded':
            return  # Detached launch already inherits the fixture's cgroup.
        subprocess.run(control + ['set-property', '--runtime', unit, f'CPUWeight={weight}'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)

    def open(self, cols=80, rows=24):
        action = b'terminal.open'
        self.send(0, 0x30, struct.pack('<I', 1) + varint(len(action)) + action +
            json.dumps(dict(uid=os.getuid(), cols=cols, rows=rows)).encode())
        # A close can race output already queued on the old mux stream. Drain
        # those frames before reusing the stream; the action Result is the fence.
        while True:
            stream, kind, body = self.read()
            if (stream, kind) == (0, 0x31):
                break
            if stream == 0:
                self.process(frame=(stream, kind, body))
            else:
                assert stream == self.stream or stream in self.retired, (stream, kind)
        if body[4] != 1:
            # A refusal such as resource_unavailable names its cause only on the agent's stderr
            # (#562), so the failure carries it (#1094).
            raise AssertionError(f'terminal.open refused: {bytes(body)!r}; infraternal agent '
                                 f'stderr so far:\n{self.stderr.text()}')
        self.id = uuid.UUID(json.loads(body[5:])['session_id'])
        self.benchmark_scope()
        self.prepare_shell()
        self.out = self.entered = self.acked = 0
        self.credit_pending = 0
        self.credit_available = 0
        self.data.clear()
        return self.id

    def prepare_shell(self):
        """Set a portable prompt through the legacy writer, before test writers attach."""
        # ZDOTDIR isolates zsh only. Configure the real login shell over its
        # PTY so Bash hosts also emit the fixture prompt. Legacy writer zero
        # keeps every daemon test writer's input cursor at its original zero.
        path = self.state / 'sessions' / f'{self.id.hex}.sock'
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(HANG)
            peer.connect(str(path))
            hello = exact(peer, struct.unpack('<I', exact(peer, 4))[0])
            assert hello[0] == 1 and hello[11:27] == self.id.bytes
            command = b"PS1='shim-'test'% '; printf 'FIXTURE_%s\\n' READY\n"
            for body in (b'\x02' + struct.pack('<Q', 0), b'\x10' + command,
                         b'\x13' + struct.pack('<Q', 0)):
                peer.sendall(struct.pack('<I', len(body)) + body)
            output = bytearray()
            while b'FIXTURE_READY\r\n' not in output:
                frame = exact(peer, struct.unpack('<I', exact(peer, 4))[0])
                assert frame[0] == 0x11
                output.extend(frame[9:])

    def benchmark_scope(self):
        """Keep the fixture-owned shim at this caller's scheduling weight."""
        weight_fixture_shim(self.state, self.id, self.cpu_weight, self.child.pid)

    def attach(self):
        self.send(self.stream, 0x16, self.id.bytes + struct.pack('<QQ', self.out, self.acked))
        # Each new attachment owns a fresh explicit credit window. Old batched
        # refunds cannot fund a new connection; no grant is implicit in Attach.
        self.credit_pending = 0
        self.credit_available = 0
        self.send(self.stream, 0x14, struct.pack('<I', 1048576))
        self.process()

    def input(self, data):
        seq = self.entered
        self.send(self.stream, 0x10, struct.pack('<Q', seq) + data)
        self.entered += len(data)
        return seq

    def ping(self, nonce, sent_us):
        """Wait for the correlated control reply within the original socket budget."""
        expected = struct.pack('<QQ', nonce, sent_us)
        self.send(0, 0x08, expected)
        timeout = self.sock.gettimeout()
        assert timeout is not None, 'control probe requires a bounded socket'
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                assert remaining > 0, 'control reply exceeded the socket budget'
                self.sock.settimeout(remaining)
                frame = self.read()
                if frame[:2] == (0, 0x09):
                    assert frame[2] == expected, 'Pong did not match the request'
                    return
                # Retry handshakes can publish Ack or recovery metadata before
                # a later Ping. Preserve their cursor/event validation and reject
                # Close, rather than assuming Pong is the very next mux frame.
                self.process(frame=frame)
        finally:
            self.sock.settimeout(timeout)

    def process(self, credit=True, frame=None):
        """Handle one frame and return its kind: `frame` if given, else the next one read.

        Censuses update `inventory`; device notices (#893) go to `device_notices` and, on a frame
        this call read itself, are passed over for the next frame. Terminal output is checked
        against the cursor and, with `credit`, refunded in batches. Anything else fails.
        """
        stream, kind, body = self.read() if frame is None else frame
        if stream == 0 and kind == 0x33:
            # Full host censuses are unsolicited control frames, independent of
            # the one terminal writer. Retain only the latest bounded snapshot.
            assert body[:4] == bytes(4)
            event = json.loads(body[4:])
            if event.get('type') in DEVICE_NOTICES:
                # A device report for the server (#893, D251), sent on the
                # control lane at attach, keystrokes and session ends. It is
                # neither a census nor a terminal reply, so a read this call
                # made itself moves past it; a caller's own frame is returned.
                self.device_notices.append(event)
                return kind if frame is not None else self.process(credit)
            self.inventory = event
            return kind
        if stream in self.retired:
            # A frame of a terminal this client already left: the writer
            # sends control replies (Pong) before queued terminal output, so
            # output and acknowledgements of the old attachment can still
            # arrive after detach's fence. Its own stream id names it (#347).
            return kind
        assert stream == self.stream, (stream, kind)
        if kind == 0x11:
            seq = struct.unpack('<Q', body[:8])[0]
            assert seq == self.out, (seq, self.out)
            self.out += len(body) - 8
            self.credit_available -= len(body) - 8
            self.data.extend(body[8:])
            if credit:
                # Refund in bounded batches to avoid one scheduling round per
                # tiny PTY read. Initial credit covers the unrefunded suffix.
                self.credit_pending += len(body) - 8
                if self.credit_pending >= self.credit_batch:
                    self.send(self.stream, 0x14, struct.pack('<I', self.credit_pending))
                    self.credit_pending = 0
        elif kind == 0x13:
            ack = struct.unpack('<Q', body)[0]
            assert ack >= self.acked
            self.acked = ack
        elif kind == 0x15:
            seq = struct.unpack('<Q', body[:8])[0]
            assert seq >= self.out
            self.out = seq
            self.snapshots.append((seq, len(body) - 8))
            self.credit_available -= len(body) - 8
        elif kind == 0x33:
            event = event_object(body)
            if event.get('type') == 'terminal.replay_complete':
                cursor = replay_complete_cursor(event, self.id)
                # The writer orders this marker after all replay bytes on the stream.
                assert cursor == self.out, (cursor, self.out)
            elif event.get('type') == 'terminal.echo':
                # Probes that run `stty -echo` see these; they never count as notices.
                assert isinstance(event.get('hidden'), bool), event
                self.echo_states.append(event['hidden'])
            else:
                self.events.append(event)
        else:
            raise AssertionError((kind, body))
        return kind

    def wait_device_notice(self, notice_type, timeout=5):
        """Return the first device notice of `notice_type` (#893), reading frames until one arrives.

        A notice that arrived during earlier reads is already in `device_notices`. Each further
        frame is handled as `process` would, without refunding output. `timeout` seconds bound
        the wait, so a device that never sends the notice fails instead of hanging.
        """
        previous = self.sock.gettimeout()
        deadline = time.monotonic() + timeout
        try:
            while True:
                for notice in self.device_notices:
                    if notice.get('type') == notice_type:
                        return notice
                remaining = deadline - time.monotonic()
                assert remaining > 0, f'no {notice_type} notice within {timeout} s'
                self.sock.settimeout(remaining)
                self.process(credit=False, frame=self.read())
        finally:
            self.sock.settimeout(previous)

    def wait_event(self, event_type):
        """Wait for the named event; replay completion can precede lifecycle events."""
        while True:
            for event in reversed(self.events):
                if event.get('type') == event_type:
                    return event
            self.process()

    def drain_credit(self):
        """Consume the exact funded window; socket silence is not an output fence."""
        while self.credit_available > 0:
            self.process(credit=False)
        assert self.credit_available == 0, 'output exceeded its explicit credit'

    def fence(self):
        """Drain writer messages preceding an ordered control Pong without refunding output."""
        self.fence_nonce += 1
        body = struct.pack('<QQ', self.fence_nonce, 0)
        self.send(0, 0x08, body)
        while True:
            frame = self.read()
            if frame[:2] == (0, 0x09):
                assert frame[2] == body
                return
            # The Pong fences earlier writer traffic; keep it in socket order without refunding credit.
            self.process(credit=False, frame=frame)

    def wait_for_starvation_detach(self, cols=80, rows=24, timeout=5):
        """Prove a zero-credit relay detached by requiring Resize to relink and Ack."""
        self.send(self.stream, 0x14, struct.pack('<I', 1))
        deadline = time.monotonic() + timeout
        while not self.data:
            self.process(credit=False)
            assert time.monotonic() < deadline, 'prompt did not produce funded output'
        assert len(self.data) == 1
        self.fence()
        time.sleep(.35)

        prior_ack = self.acked
        self.send(self.stream, 0x12, struct.pack('<HHHH', cols, rows, 0, 0))
        deadline = time.monotonic() + timeout
        while True:
            frame = self.read()
            if self.process(credit=False, frame=frame) == 0x13:
                assert self.acked == prior_ack
                return
            assert time.monotonic() < deadline, 'detached relay did not acknowledge its resize'

    def until(self, marker, credit=True):
        """Process frames until `marker` appears in recent output; HANG only detects a hang."""
        # Reset the hang guard whenever output bytes advance so slow, steady
        # streaming under heavy CPU load (such as 12 MiB ring-wrap tests) does
        # not trip a fixed wall-clock cap while still failing on a real stall.
        last_out = self.out
        deadline = time.monotonic() + HANG
        while marker not in self.data[max(0, len(self.data) - 32768):]:
            if self.out > last_out:
                last_out = self.out
                deadline = time.monotonic() + HANG
            assert time.monotonic() < deadline, (
                f'timed out after {HANG}s without output progress waiting for {marker!r} '
                f'(out={self.out}, tail={bytes(self.data[-128:])!r})'
            )
            self.process(credit)

    def wait_for_shell(self):
        """Confirm the attached login shell executes input without assuming its prompt."""
        self.input(b"printf 'shell-ready-%s\\n' check\n")
        self.until(b"shell-ready-check")
        self.wait_ack()

    def wait_ack(self):
        while self.acked < self.entered:
            self.process()

    def kill(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()
        # StderrTail closes the pipe once every writer (the agent and its shims) is gone.
        if self.link:
            self.link.close()
            self.link = None
        self.sock.close()

    def restart(self):
        self.kill()
        self.start()
        self.attach()


class AckBarrier:
    """Proxy only the local shim leg, holding a real PTY-write Ack before delivery."""
    def __init__(self, state, session, kind=0x18, caps_mask=None, on_frame=None, on_disconnect=None):
        self.path = state / 'sessions' / (session.hex + '.sock')
        self.real = self.path.with_suffix('.upstream')
        self.path.rename(self.real)
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self.listener.listen()
        self.held = threading.Event()
        self.release = threading.Event()
        self.caps_mask = caps_mask
        self.kind = kind
        self.on_frame = on_frame
        self.on_disconnect = on_disconnect
        self.threshold = None
        self.phase = {}
        self.active = set()
        self.workers = set()
        self.active_lock = threading.Lock()
        self.stopped = False
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    @staticmethod
    def classify(connection, direction, body):
        """Classify before forwarding Attach so its reply cannot race ownership."""
        if direction == 'input' and body[0] == 0x02:
            # Owner State(0,0) confirms ownership, not a data writer's cursor.
            connection['owner'] = struct.unpack('<Q', body[1:9])[0] == 8

    def forward(self, source, destination, direction, connection):
        try:
            while not self.stopped:
                if not connection['owner']:
                    self.phase[direction] = 'read'
                prefix = exact(source, 4)
                length = struct.unpack('<I', prefix)[0]
                assert 0 < length <= 1024 * 1024, 'oversized shim proxy frame'
                body = exact(source, length)
                self.classify(connection, direction, body)
                if not connection['owner'] and self.on_frame is not None:
                    self.on_frame(direction, body)
                if direction == 'output' and body[0] == 1 and self.caps_mask is not None:
                    caps = struct.unpack('<Q', body[3:11])[0] & self.caps_mask
                    body = body[:3] + struct.pack('<Q', caps) + body[11:]
                if not connection['owner'] and body[0] == self.kind and self.threshold is not None and struct.unpack('<Q', body[1:9])[0] >= self.threshold:
                    self.phase[direction] = 'barrier'
                    self.held.set()
                    assert self.release.wait(20)
                    self.threshold = None
                if not connection['owner']:
                    self.phase[direction] = f'forward type={body[0]:02x} bytes={length}'
                destination.sendall(prefix + body)
        except (EOFError, BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            if direction == 'input' and not connection['owner'] and self.on_disconnect is not None:
                self.on_disconnect()
            # Closing either leg interrupts its companion pump, including a
            # partial frame read/write, before the next connection is accepted.
            for sock in (source, destination):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def serve(self, peer):
        upstream = socket.socket(socket.AF_UNIX)
        connection = dict(owner=False)
        try:
            with peer, upstream:
                with self.active_lock:
                    self.active.update((peer, upstream))
                if self.stopped:
                    return
                upstream.connect(str(self.real))
                # Each connection retains the two bounded duplex pumps. Separate
                # owner/data connections must progress concurrently; otherwise
                # the ownership-installation barrier waits behind its data link.
                outbound = threading.Thread(target=self.forward,
                    args=(peer, upstream, 'input', connection), daemon=True)
                outbound.start()
                self.forward(upstream, peer, 'output', connection)
                outbound.join()
        except (EOFError, BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with self.active_lock:
                self.active.difference_update((peer, upstream))
                self.workers.discard(threading.current_thread())

    def run(self):
        while not self.stopped:
            try:
                peer, _ = self.listener.accept()
                worker = threading.Thread(target=self.serve, args=(peer,), daemon=True)
                with self.active_lock:
                    self.workers.add(worker)
                worker.start()
            except (EOFError, BrokenPipeError, ConnectionResetError, OSError):
                continue

    def close(self):
        self.stopped = True
        self.release.set()
        with self.active_lock:
            active = tuple(self.active)
        for sock in (*active, self.listener):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.listener.close()
        self.thread.join(2)
        with self.active_lock:
            workers = tuple(self.workers)
        for worker in workers:
            worker.join(2)


def cleanup(state, sockets=None):
    """Kill only shim PIDs authenticated by this fixture’s rendezvous sockets."""
    # Discover shim pids from Hello after shutting down the daemon; cleanup
    # never depends on process names or kills unrelated user sessions.
    for path in (sockets if sockets is not None else state / 'sessions').glob('*'):
        if path.suffix not in ('.sock', '.upstream'):
            continue
        try:
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(2)
                peer.connect(str(path))
                hello = exact(peer, struct.unpack('<I', exact(peer, 4))[0])
                if hello[0] == 1:
                    os.kill(struct.unpack('<I', hello[27:31])[0], signal.SIGKILL)
        except (OSError, EOFError):
            pass
    shutil.rmtree(state, ignore_errors=True)
    private = _private_state_roots.pop(state, None)
    if private is not None:
        private.cleanup()


def control(client, number, action, values, expected=True):
    """Send one bounded control action and reject a mismatched reply identity."""
    values = with_login_grant(action, values)
    encoded = action.encode()
    client.send(0, 0x30, struct.pack('<I', number) + varint(len(encoded)) + encoded + json.dumps(values).encode())
    while True:
        frame = client.read()
        if frame[:2] == (0, 0x31):
            body = frame[2]
            if struct.unpack('<I', body[:4])[0] != number:
                raise RuntimeError('control reply identity differs')
            result = json.loads(body[5:])
            if (body[4] == 1) != expected:
                raise RuntimeError('control action result differs: ' + str(result.get('reason', 'unspecified')))
            return result
        client.process(frame=frame)


def with_login_grant(action, values):
    """Add the login access grant a real server sends with a person's open (D235 Q14, #221).

    The fixture stands in for the server, so it grants exactly the requested
    account, as the server's evaluator does for the owner's own machine. The
    infraternal agent still applies every other refusal (for example a
    rootless agent asked for another account). A caller that sets `grant`
    itself, for instance to test a refusal, keeps it.
    """
    if action in ('terminal.open', 'terminal.login.prepare') and 'person' in values and 'grant' not in values:
        account = values.get('account')
        return values | dict(grant=dict(accounts=[account] if account else []))
    return values


def select_terminal(client, session):
    """Attach one fixture client to a returned session id, on a fresh stream.

    Output or acknowledgements the previous terminal had already queued may
    still arrive after detach: Pong is not a drain barrier for terminal
    output, and frame order alone cannot tell old from new. So each selected
    terminal gets its own stream id; frames on a left stream are dropped by
    id in process() (#347). Clients that never call this stay on stream 1.
    """
    client.retired.add(client.stream)
    client.stream += 2
    client.id = uuid.UUID(session)
    client.out = client.entered = client.acked = 0
    client.credit_pending = client.credit_available = 0
    client.data.clear()
    client.attach()


def detach(client):
    """Finish a fixture terminal writer through its normal acknowledged close."""
    client.send(client.stream, 0x0f, struct.pack('<H', 0) + varint(4) + b'done')
    client.fence()


def terminal_marker(client, text):
    """Write and observe a fixture-owned shell marker without retaining output."""
    prefix, suffix = text.split('-', 1)
    client.input(f"printf '{prefix}-%s\\n' '{suffix}'\n".encode())
    client.until(text.encode())
    client.wait_ack()
    client.data.clear()


def published_pid(path, what):
    """Wait for a fixture process to publish its PID in `path` and return it.

    A shell `printf ... > path` creates the file empty before printf writes, so a file that exists may still be empty or hold a
    partial line (#1168: `int('')` under load). The PID counts only once the file holds one whole newline-terminated integer.
    HANG is the stall guard, as for every fixture wait: it detects a hang and sets no startup time.
    """
    deadline = time.monotonic() + HANG
    while True:
        try:
            text = path.read_text()
        except FileNotFoundError:
            text = ''
        if re.fullmatch(r'[0-9]+\n', text):
            return int(text)
        assert time.monotonic() < deadline, f'{what} did not publish its PID in {path} within the fixture hang bound (holds {text!r})'
        time.sleep(.01)
