"""Measure the J1376 HTTPS renewal fixture across a private WAN link."""

import argparse
from contextlib import closing
import hmac
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
from threading import Event, Thread
from time import monotonic, sleep, thread_time_ns, time

FRONT, BACK = 44443, 44080
SERVER = "192.0.2.2"
PERIOD, LEASE = 5, 30
DEADLINES = (2, 3, 5, 8)


def emit(event, **data):
    """Write one compact result with a common wall clock for matching CPU samples."""
    print(json.dumps(dict(event=event, wall=time(), **data)), flush=True)


def tc(*args):
    """Change queues only on the job's TUN device inside the fixture namespace."""
    subprocess.run([os.environ.get("J1469_TC", "tc"), *args], check=True)


class Origin(BaseHTTPRequestHandler):
    """Check the private fixture credential and echo epoch, revision and nonce."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        """Return the J1376 acknowledgment for one current lease request."""
        self.connection.settimeout(20)
        authorization = self.headers.get("Authorization", "")
        if self.path != "/fixture/renew" or not hmac.compare_digest(
            authorization, self.server.authorization
        ):
            self.send_error(403)
            return
        if self.headers.get("Content-Length") != "96":
            self.send_error(400)
            return
        body = json.loads(self.rfile.read(96))
        nonce = body.get("nonce")
        if not isinstance(nonce, str) or len(nonce) != 32 or body != renewal(nonce):
            self.send_error(409)
            return
        reply = payload(dict(body, lease_s=LEASE))
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        try:
            self.wfile.write(reply)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *_):
        """Keep request data and fixture credentials out of logs."""


def payload(body):
    """Encode the same compact JSON as the J1376 cost probe."""
    return json.dumps(body, separators=(",", ":")).encode("ascii")


def renewal(nonce):
    """Use the same fixed epoch and revision throughout the fixture."""
    return dict(epoch="0" * 28, revision=1, nonce=nonce)


class TimedConnection(HTTPSConnection):
    """Apply the remaining renewal budget to each part of a fresh connection."""

    def connect_before(self, end):
        """Open TCP and negotiate verified TLS within the same time budget."""
        self.timeout = Client.remaining(end)
        HTTPConnection.connect(self)
        self.sock.settimeout(Client.remaining(end))
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class Client:
    """Reuse a verified HTTPS socket until a deadline or transport error."""

    def __init__(self, deadline, cert, authorization):
        """Create an independent connection and deadline for one sweep row."""
        self.deadline = deadline
        self.tls = ssl.create_default_context(cafile=cert)
        self.authorization = authorization
        self.connection = None
        self.connects = 0

    def close(self):
        """Discard a failed or finished connection and its stale replies."""
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def renew(self):
        """Require a valid reply within the deadline, including TCP and TLS setup."""
        sent = monotonic()
        end = sent + self.deadline
        nonce = secrets.token_hex(16)
        body = renewal(nonce)
        try:
            if self.connection is None:
                self.connection = TimedConnection(
                    SERVER, FRONT, context=self.tls, timeout=self.remaining(end)
                )
            conn = self.connection
            if conn.sock is None:
                conn.connect_before(end)
                self.connects += 1
                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
            sock = conn.sock
            sock.settimeout(self.remaining(end))
            conn.request("POST", "/fixture/renew", body=payload(body), headers={
                "Authorization": self.authorization,
                "Content-Type": "application/json",
            })
            sock.settimeout(self.remaining(end))
            with conn.getresponse() as response:
                sock.settimeout(self.remaining(end))
                if response.status != 200 or response.read(110) != payload(
                    dict(body, lease_s=LEASE)
                ):
                    raise HTTPException(f"unaccepted HTTP response {response.status}")
            self.remaining(end)
            kind = "accepted"
        except TimeoutError:
            self.close()
            kind = "deadline"
        except (OSError, HTTPException) as error:
            self.close()
            kind = type(error).__name__
        return sent, monotonic(), kind

    @staticmethod
    def remaining(end):
        """Get the socket timeout from the original send time."""
        remaining = end - monotonic()
        if remaining <= 0:
            raise TimeoutError
        return remaining


def read_bytes():
    """Read the fixture IP byte counters, including TCP headers and ACKs."""
    output = subprocess.check_output(["ip", "-j", "-s", "link", "show", "dev", "lease0"])
    stats = json.loads(output)[0]["stats64"]
    return {direction: {unit: stats[direction][unit] for unit in ("bytes", "packets")}
            for direction in ("rx", "tx")}


def process_ticks(pid):
    """Read user and system CPU ticks for this fixture process only."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def run_server(args):
    """Serve the authenticated fixture through standalone Traefik and log CPU."""
    root = Path(args.files).resolve()
    authorization = "Bearer " + (root / "bearer").read_text().strip()
    if args.loss:
        tc("qdisc", "replace", "dev", "lease0", "root", "netem", "loss", args.loss)
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    banner = dict(host=os.uname().nodename, ticks_per_second=os.sysconf("SC_CLK_TCK"))
    with ThreadingHTTPServer(("127.0.0.1", BACK), Origin) as server:
        server.authorization = authorization
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with subprocess.Popen([
                str(root / "traefik"), f"--entryPoints.https.address={SERVER}:{FRONT}",
                f"--providers.file.filename={root / 'routes.yml'}", "--log.level=ERROR",
                "--global.checknewversion=false", "--global.sendanonymoususage=false",
            ]) as traefik:
                emit("server_start", **banner)
                try:
                    while not stop.is_set():
                        if traefik.poll() is not None:
                            raise RuntimeError(f"fixture proxy exited {traefik.returncode}")
                        emit("server_cpu", proxy_ticks=process_ticks(traefik.pid),
                             origin_ticks=process_ticks(os.getpid()))
                        # Sample every 5 s so the client window can be matched by wall time.
                        stop.wait(5)
                finally:
                    if traefik.poll() is None:
                        traefik.terminate()
                        traefik.wait(timeout=10)
        finally:
            server.shutdown()
            worker.join()


def run_series(args, start, end, trial, series):
    """Run one request at a time and record ticks skipped while it is pending."""
    root = Path(args.files)
    authorization = "Bearer " + (root / "bearer").read_text().strip()
    threads = []

    def sample(deadline, first):
        """Record each attempt on an independent clock and connection."""
        with closing(Client(deadline, root / "cert.pem", authorization)) as client:
            result = []
            cpu_before = thread_time_ns()
            due = first
            while due < end:
                # The experiment needs 5 s wall-clock spacing between scheduled sends.
                sleep(max(0, due - monotonic()))
                if monotonic() >= end:
                    break
                sent, done, kind = client.renew()
                result.append((sent, done, kind))
                emit("renew", case=args.case, trial=trial, deadline=deadline,
                     due=due, sent=sent, done=done, kind=kind)
                due += PERIOD
                # A tied deadline and cadence can retry at this tick. A tiny
                # scheduling overrun at that boundary does not drop a full tick.
                while due + 0.05 < done:
                    emit("skipped_tick", case=args.case, trial=trial,
                         deadline=deadline, due=due)
                    due += PERIOD
            emit("client_cpu", case=args.case, trial=trial, deadline=deadline,
                 cpu_ns=thread_time_ns() - cpu_before, connects=client.connects,
                 attempts=len(result))
            series[deadline] = result

    for index, deadline in enumerate(DEADLINES):
        offset = index * 0.7 if trial is None else 0
        threads.append(Thread(target=sample, args=(deadline, start + offset)))
    for thread in threads:
        thread.start()
    return threads


def collect(threads, series):
    """Wait for all four workers and reject a partial case."""
    for thread in threads:
        thread.join()
    if set(series) != set(DEADLINES) or any(not attempts for attempts in series.values()):
        raise RuntimeError("missing deadline worker results")


def wait_until(instant):
    """Sleep to a measured fault boundary on the client clock."""
    sleep(max(0, instant - monotonic()))


def cut(duration, due):
    """Drop inbound and outbound fixture packets without changing host rules."""
    wait_until(due)
    tc("qdisc", "replace", "dev", "lease0", "root", "netem", "loss", "100%")
    try:
        tc("filter", "add", "dev", "lease0", "ingress", "protocol", "ip",
           "matchall", "action", "drop")
        try:
            start = monotonic()
            wait_until(start + duration)
        finally:
            tc("filter", "del", "dev", "lease0", "ingress")
    finally:
        tc("qdisc", "del", "dev", "lease0", "root")
    return start, monotonic()


def summarize_cut(trial, start, restored, series):
    """Compute lease expiry and retries from accepted replies and fault boundaries."""
    for deadline, attempts in sorted(series.items()):
        accepted = [done for _, done, kind in attempts if kind == "accepted"]
        before = max(done for done in accepted if done < start)
        after = min((done for done in accepted if done >= restored), default=None)
        assert not any(start <= done < restored for done in accepted)
        lost = [
            (sent, done, kind) for sent, done, kind in attempts
            if sent < restored and done >= start and kind != "accepted"
        ]
        detected = lost[0][1] if lost else None
        expires = before + LEASE
        retries = sum(
            detected is not None and detected <= sent < expires
            and (after is None or sent < after) for sent, _, _ in attempts
        )
        emit("cut", trial=trial, deadline=deadline, duration=restored - start,
             detection=None if detected is None else detected - start,
             recovery=None if after is None else after - restored,
             accepted_gap=None if after is None else after - before,
             expired=after is None or after >= expires, retries=retries,
             loss_kind=lost[0][2] if lost else None)


def run_client(args):
    """Collect steady renewals or sample three cut phases for each outage length."""
    if args.loss:
        tc("qdisc", "replace", "dev", "lease0", "root", "netem", "loss", args.loss)
    if args.delay:
        tc("qdisc", "replace", "dev", "lease0", "root", "netem", "delay", args.delay)
    if args.case == "outages":
        tc("qdisc", "add", "dev", "lease0", "clsact")
        for duration in (10, 20, 37):
            for phase in (0.25, 2.5, 4.75):
                trial = f"{duration}s/{phase}s"
                start = monotonic() + 0.5
                series = {}
                threads = run_series(args, start, start + duration + 22, trial, series)
                cut_at, restored = cut(duration, start + 5 + phase)
                collect(threads, series)
                summarize_cut(trial, cut_at, restored, series)
        return
    start = monotonic() + 0.5
    series = {}
    emit("window_start", case=args.case, counters=read_bytes(), seconds=args.seconds)
    collect(run_series(args, start, start + args.seconds, None, series), series)
    emit("window_end", case=args.case, counters=read_bytes())


def main():
    """Run a server or one named sweep case within the isolated link."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("server", "client"))
    parser.add_argument("--files", required=True)
    parser.add_argument("--case", default="healthy")
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--loss")
    parser.add_argument("--delay")
    args = parser.parse_args()
    if args.role == "server":
        run_server(args)
    else:
        run_client(args)


if __name__ == "__main__":
    main()
