#!/bin/sh
# Run every node mode against the same client inside a private network namespace (unshare -Urn),
# so the TUN mode gets CAP_NET_ADMIN without root and all modes share an idle loopback.
# Usage: run.sh <bench command> [echo count] [node cpus] [client cpu]
# <bench command> may be a wrapper, for example a loader for a binary built on another host.
set -eu
BIN=$1; N=${2:-20000}; NODE_CPU=${3:-}; CLIENT_CPU=${4:-}
for mode in ${MODES:-tun device tunn}; do
  unshare -Urn sh -c '
    ip link set lo up
    BIN=$1 MODE=$2 N=$3 NC=$4 CC=$5
    if [ -n "$NC" ]; then taskset -c "$NC" $BIN node "$MODE" & else $BIN node "$MODE" & fi
    NODE=$!
    sleep 1
    if [ -n "$CC" ]; then taskset -c "$CC" $BIN client "$MODE" "$N"; else $BIN client "$MODE" "$N"; fi
    echo "mode=$MODE node_rss_end_kb=$(awk "/VmRSS/{print \$2}" /proc/$NODE/status) node_threads=$(awk "/Threads/{print \$2}" /proc/$NODE/status)"
    kill $NODE
  ' sh "$BIN" "$mode" "$N" "$NODE_CPU" "$CLIENT_CPU"
done
[ -n "${SKIP_MEM:-}" ] || for m in tunn device; do for n in 1 1000 10000; do $BIN mem $m $n; done; done
