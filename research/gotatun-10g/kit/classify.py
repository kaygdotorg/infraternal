# SPDX-License-Identifier: AGPL-3.0-only
"""Buckets `perf script` samples of one engine by pipeline stage (J1970, #787).

Reads `perf script -F comm,tid,ip,sym` text on stdin. For each sample it walks the stack from
the leaf toward the root and assigns the first frame that matches a stage pattern, so kernel
work done inside a syscall is charged to that syscall's stage (a copy inside `tun_do_read` is
"TUN read", not "copy"). Prints the share of samples per stage, and per thread name.
"""
import re, sys, collections

STAGES = [
    ("crypto (AEAD)", r"chacha20_poly1305|poly1305|chacha20"),
    ("page fault / zeroing", r"asm_exc_page_fault|clear_page"),
    ("munmap/madvise (TLB)", r"__x64_sys_munmap|__x64_sys_madvise|__x64_sys_mprotect"),
    ("TUN read (syscall)", r"tun_chr_read_iter|tun_do_read"),
    ("TUN write (syscall, incl. inner stack)", r"tun_chr_write_iter|tun_get_user"),
    ("UDP send (syscall, incl. veth)", r"__sys_sendmmsg|__x64_sys_sendmmsg|udp_sendmsg|udpv6_sendmsg|__sys_sendmsg"),
    ("UDP receive (syscall)", r"do_recvmmsg|__x64_sys_recvmmsg|udpv6_recvmsg|udp_recvmsg|__sys_recvmsg"),
    ("futex (wake/park)", r"__x64_sys_futex|futex_"),
    ("epoll/poll", r"ep_poll|epoll_wait|do_epoll|__x64_sys_poll|io_uring"),
    ("scheduler/switch", r"__schedule|schedule\b|finish_task_switch|pick_next"),
    ("softirq/irq (other)", r"__do_softirq|handle_softirqs|net_rx_action|irq_exit"),
    ("other syscall", r"do_syscall_64|entry_SYSCALL"),
    ("GSO split / GRO coalesce (user)", r"tun_async_device::gso|tun_async_device::tso|::gso::|::tso::"),
    ("checksum (user)", r"checksum"),
    ("crypto dispatch/ordering (user)", r"parallel_crypto|OrderedCompletions|complete_outgoing_batch|lock_peer_state"),
    ("memcpy/memmove (user)", r"__memmove|__memcpy|memcpy|memmove|memset"),
    ("allocator (user)", r"malloc|free|cfree|_int_|realloc|alloc::alloc"),
    ("device/packet logic (user)", r"gotatun"),
    ("async runtime (user)", r"tokio::|parking_lot|concurrent_queue|crossbeam"),
]
PAT = [(n, re.compile(p)) for n, p in STAGES]

def flush(frames, comm, by, byc):
    if not frames:
        return
    stage = "unattributed"
    for f in frames:  # leaf first
        for n, p in PAT:
            if p.search(f):
                stage = n
                break
        else:
            continue
        break
    by[stage] += 1
    byc[(comm, stage)] += 1

by, byc = collections.Counter(), collections.Counter()
frames, comm = [], None
for line in sys.stdin:
    if not line.strip():
        flush(frames, comm, by, byc); frames, comm = [], None
        continue
    if not line.startswith((" ", "\t")):
        flush(frames, comm, by, byc); frames = []
        comm = line.split()[0]
        continue
    parts = line.strip().split(None, 1)
    frames.append(parts[1] if len(parts) > 1 else parts[0])
flush(frames, comm, by, byc)
tot = sum(by.values()) or 1
print("samples", tot)
for n, c in by.most_common():
    print("%6.1f%%  %s" % (100 * c / tot, n))
print("-- by thread name --")
for (cm, n), c in sorted(byc.items(), key=lambda x: -x[1])[:25]:
    print("%6.1f%%  %-16s %s" % (100 * c / tot, cm, n))
