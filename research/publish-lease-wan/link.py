"""Carry a private point-to-point fixture link over two approved NetBird peers."""

import argparse
import fcntl
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def outer(args):
    """Bind the UDP carrier to the local overlay IP before entering the namespace."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        # Never fall back to the physical uplink if the overlay route goes away.
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wt0\0")
        udp.bind((args.local, args.port))
        udp.connect((args.peer, args.port))
        command = [
            "unshare", "--user", "--map-root-user", "--net", "--pid", "--fork",
            "--kill-child", "--mount-proc", sys.executable, __file__, "--fd", str(udp.fileno()),
            "--side", args.side, "--ready", args.ready, "--", *args.command,
        ]
        # Become the namespace supervisor so the watchdog can stop it directly.
        os.set_inheritable(udp.fileno(), True)
        os.execvp(command[0], command)


def configure_tun(side):
    """Create a TUN with only a route to its fixture peer and room for UDP overhead."""
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", b"lease0", IFF_TUN | IFF_NO_PI))
        local, peer = ("192.0.2.1", "192.0.2.2") if side == "client" else (
            "192.0.2.2", "192.0.2.1"
        )
        for command in (
            ["ip", "link", "set", "lo", "up"],
            ["ip", "address", "add", local, "peer", peer, "dev", "lease0"],
            ["ip", "link", "set", "lease0", "mtu", "1200", "up"],
        ):
            subprocess.run(command, check=True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def inner(args):
    """Relay IP packets while the job command runs inside the isolated network."""
    tun = configure_tun(args.side)
    with socket.socket(fileno=args.fd) as udp, selectors.DefaultSelector() as ready:
        ready.register(tun, selectors.EVENT_READ)
        ready.register(udp, selectors.EVENT_READ)
        child = subprocess.Popen(args.command)
        try:
            Path(args.ready).touch(exist_ok=False)
            while child.poll() is None:
                for key, _ in ready.select(timeout=0.2):
                    if key.fileobj == tun:
                        packet = os.read(tun, 1200)
                        try:
                            udp.send(packet)
                        except ConnectionRefusedError:
                            # The other endpoint may be starting or stopping.
                            pass
                    else:
                        try:
                            packet = udp.recv(1201)
                        except ConnectionRefusedError:
                            continue
                        if 20 <= len(packet) <= 1200 and packet[0] >> 4 == 4:
                            os.write(tun, packet)
            return child.returncode
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait()
            os.close(tun)
            Path(args.ready).unlink(missing_ok=True)


def main():
    """Launch the namespace or relay packets from the inherited overlay socket."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--side", choices=("client", "server"), required=True)
    parser.add_argument("--local")
    parser.add_argument("--peer")
    parser.add_argument("--port", type=int, default=41469)
    parser.add_argument("--fd", type=int)
    parser.add_argument("--ready", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command or args.command[0] != "--" or len(args.command) < 2:
        parser.error("provide -- followed by the fixture command")
    args.command = args.command[1:]
    if args.fd is not None:
        return inner(args)
    if not args.local or not args.peer:
        parser.error("provide both overlay IPs")
    outer(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
