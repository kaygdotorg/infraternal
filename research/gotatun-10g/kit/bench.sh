#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# J1970 (#787, #260): one-host rig for "what takes GotaTun past 10 Gbit/s".
#
# Two network namespaces joined by a veth pair. Everything (underlay 10.79.0.0/24, tunnels
# 10.80.0.0/24 and 10.81.0.0/24) exists only inside the namespaces; they have no default route, and the script
# refuses to run if a veth end shows up in the host namespace (network hygiene rule). The
# namespaces, engines and iperf3 processes are removed by a trap on exit. Nothing else on the
# machine changes: no sysctl, no offload, no qdisc outside the namespaces.
#
# Usage (root, normally through `perf-run --root` and a scope that allows CPUs 0-5):
#   bench.sh OUT PLAN
# PLAN has one row per line, `#` for comments:
#   id | arm | bin | cpusA | cpusB | cpuS | cpuC | flows | cc | secs | env | prof
#   arm  plain  : iperf3 straight over the veth underlay (the rig's own ceiling), no tunnel
#        kernel : kernel WireGuard (a reference only, D456; it cannot be pinned)
#        engine : a userspace engine binary that serves the WireGuard UAPI (`bin -f IFACE`)
#        engine2: two independent tunnels of that engine side by side; cpusA/cpusB are
#                 "tunnel1/tunnel2" CPU lists and the flows are split evenly between them
#   env  space-separated VAR=value pairs given to the engines, or `-`. BENCH_MTU=<n> (tunnel
#        MTU, default 1420) and BENCH_ULMTU=<n> (veth MTU, default 1500) are read by this
#        script instead and not passed on.
#   prof `perf` records both engines with frame-pointer call graphs, `-` does not
# Each row starts fresh engines, runs iperf3, and appends one CSV line to OUT/rows.csv with
# receiver Gbit/s, retransmits, engine CPU, and a per-CPU busy split (user/system/softirq) of
# the whole machine over the load window. OUT/raw keeps the iperf3 JSON, per-thread CPU of each
# engine, and the perf data.
set -euo pipefail

OUT=${1:?OUT}
PLAN=${2:?PLAN}
NS_A=j70a NS_B=j70b VA=j70va VB=j70vb IF_A=j70ta IF_B=j70tb  # tunnel i is j70ta<i> / j70tb<i>
UL_A=10.79.0.1 UL_B=10.79.0.2 PORT=51870 MTU=1420  # tunnel i: 10.(79+i).0.0/24, port PORT+i
CLK_TCK=$(getconf CLK_TCK)
export WG_SUDO=1 WG_LOG_LEVEL=error LOG_LEVEL=error
umask 077
mkdir -p "$OUT/raw"
CREATED=()

die() { echo "bench: $*" >&2; exit 1; }

# Stop every child this shell still owns and delete the namespaces. `jobs -p` lists only live
# children of this shell, so no recycled PID of another process is ever signalled.
cleanup() {
  local p ns
  for p in $(jobs -p); do kill "$p" 2>/dev/null || true; done
  for p in $(jobs -p); do wait "$p" 2>/dev/null || true; done
  for ns in "${CREATED[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -f /var/run/wireguard/$IF_A?.sock /var/run/wireguard/$IF_B?.sock
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for ns in $NS_A $NS_B; do
  ip netns list | grep -qw "$ns" && die "namespace $ns exists"
done
ip netns add $NS_A; CREATED+=("$NS_A")
ip netns add $NS_B; CREATED+=("$NS_B")
ip link add $VA netns $NS_A type veth peer name $VB netns $NS_B
if ip link show $VA >/dev/null 2>&1 || ip link show $VB >/dev/null 2>&1; then
  die "a veth end is in the host namespace"
fi
ip -n $NS_A addr add $UL_A/24 dev $VA
ip -n $NS_B addr add $UL_B/24 dev $VB
for x in $NS_A:$VA $NS_B:$VB; do
  ip -n "${x%%:*}" link set lo up
  ip -n "${x%%:*}" link set "${x##*:}" up
done

{
  echo "date: $(date -u +%FT%TZ) host: $(hostname) kernel: $(uname -r)"
  grep -m1 'model name' /proc/cpuinfo
  echo "online cpus: $(nproc)  allowed here: $(taskset -pc $$ | cut -d: -f2)"
  echo "loadavg: $(cat /proc/loadavg)"
  echo "rmem_max: $(cat /proc/sys/net/core/rmem_max) wmem_max: $(cat /proc/sys/net/core/wmem_max)"
  echo "veth offloads: $(ip netns exec $NS_A ethtool -k $VA 2>/dev/null | grep -E '^(tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|rx-udp-gro-forwarding|tx-udp-segmentation):' | tr '\n' ' ')"
  echo "iperf3: $(iperf3 --version | head -1)"
} >"$OUT/machine.txt"

ticks() { local s f; s=$(<"/proc/$1/stat"); read -ra f <<<"${s##*) }"; echo $((f[11] + f[12])); }

# Per-thread utime+stime of a process, as "comm ticks" lines.
thread_ticks() {
  local t s f
  for t in /proc/"$1"/task/*; do
    s=$(<"$t/stat") || continue
    read -ra f <<<"${s##*) }"
    echo "$(<"$t/comm") $((f[11] + f[12]))"
  done
}

# Whole-machine per-CPU counters: "cpuN user nice system idle iowait irq softirq steal".
cpu_snap() { grep -E '^cpu[0-9]+ ' /proc/stat | awk '{print $1, $2, $3, $4, $5, $6, $7, $8, $9}'; }

start_engine() { # NS IFACE BIN CPUS ENV -> ENGINE_PID
  local ns=$1 ifc=$2 bin=$3 cpus=$4 envs=$5 n=0
  ENGINE_PID=
  if [[ $bin == kernel ]]; then ip -n "$ns" link add "$ifc" type wireguard; return; fi
  local -a e=()
  [[ $envs == - ]] || read -ra e <<<"$envs"
  ip netns exec "$ns" env "${e[@]}" taskset -c "$cpus" "$bin" -f "$ifc" >"$OUT/raw/engine-$ifc.log" 2>&1 &
  ENGINE_PID=$!
  until [[ -S /var/run/wireguard/$ifc.sock ]]; do
    sleep 0.1; ((++n < 80)) || die "$bin did not create its control socket"
  done
}

configure() { # NS IFACE OWN PEER PEER_UL PRIV PUB PORT MTU
  ip netns exec "$1" wg set "$2" private-key "$6" listen-port "$8" \
    peer "$7" allowed-ips "$4/32" endpoint "$5:$8"
  ip -n "$1" addr add "$3/24" dev "$2"
  ip -n "$1" link set "$2" mtu "$9" up
}

stop_engines() {
  local p i
  for p in "${PIDS_A[@]}" "${PIDS_B[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${PIDS_A[@]}" "${PIDS_B[@]}"; do wait "$p" 2>/dev/null || true; done
  for i in 1 2; do
    ip -n $NS_A link del "$IF_A$i" 2>/dev/null || true
    ip -n $NS_B link del "$IF_B$i" 2>/dev/null || true
    rm -f "/var/run/wireguard/$IF_A$i.sock" "/var/run/wireguard/$IF_B$i.sock"
  done
  PIDS_A=() PIDS_B=()
  sleep 1
}
PIDS_A=() PIDS_B=()

echo "id,arm,bin,cpus_a,cpus_b,cpu_s,cpu_c,flows,cc,secs,env,gbps,retrans,cpu_ms_a,cpu_ms_b,load" >"$OUT/rows.csv"

# The plan is read on fd 3 so that ip, wg and iperf3 cannot swallow its lines from stdin.
while IFS='|' read -r -u 3 id arm bin ca cb cs cc_ flows cc secs envs prof; do
  id=$(echo "$id" | xargs); [[ -z $id || $id == \#* ]] && continue
  arm=$(echo "$arm" | xargs) bin=$(echo "$bin" | xargs) ca=$(echo "$ca" | xargs) cb=$(echo "$cb" | xargs)
  cs=$(echo "$cs" | xargs) cc_=$(echo "$cc_" | xargs) flows=$(echo "$flows" | xargs) cc=$(echo "$cc" | xargs)
  secs=$(echo "$secs" | xargs) envs=$(echo "$envs" | xargs) prof=$(echo "$prof" | xargs)
  echo "== $id" >&2
  # Bench-local settings ride in the env field as BENCH_*; everything else goes to the engines.
  mtu=$MTU ulmtu=1500 eenv=()
  if [[ $envs != - ]]; then
    for kv in $envs; do
      case $kv in
        BENCH_MTU=*) mtu=${kv#*=} ;;
        BENCH_ULMTU=*) ulmtu=${kv#*=} ;;
        *) eenv+=("$kv") ;;
      esac
    done
  fi
  ee=-; ((${#eenv[@]})) && ee="${eenv[*]}"
  ip -n $NS_A link set $VA mtu "$ulmtu"; ip -n $NS_B link set $VB mtu "$ulmtu"
  # engine2 = two independent tunnels side by side; cpus are "t1/t2", flows split evenly.
  ntun=1; [[ $arm == engine2 ]] && ntun=2
  IFS=/ read -ra CA <<<"$ca"; IFS=/ read -ra CB <<<"$cb"
  dsts=() srcs=()
  if [[ $arm == plain ]]; then
    dsts=($UL_B) srcs=($UL_A)
  else
    for ((i = 1; i <= ntun; i++)); do
      k=$(mktemp -d "$OUT/k.XXXX")
      wg genkey >"$k/a"; wg genkey >"$k/b"
      b=$bin; [[ $arm == kernel ]] && b=kernel
      start_engine $NS_A "$IF_A$i" "$b" "${CA[i-1]}" "$ee"; [[ -n $ENGINE_PID ]] && PIDS_A+=("$ENGINE_PID")
      start_engine $NS_B "$IF_B$i" "$b" "${CB[i-1]}" "$ee"; [[ -n $ENGINE_PID ]] && PIDS_B+=("$ENGINE_PID")
      ta=10.$((79 + i)).0.1 tb=10.$((79 + i)).0.2 port=$((PORT + i))
      configure $NS_A "$IF_A$i" $ta $tb $UL_B "$k/a" "$(wg pubkey <"$k/b")" $port "$mtu"
      configure $NS_B "$IF_B$i" $tb $ta $UL_A "$k/b" "$(wg pubkey <"$k/a")" $port "$mtu"
      rm -rf "$k"
      n=0; until ip netns exec $NS_A ping -c1 -W1 -q $tb >/dev/null 2>&1; do
        ((++n < 15)) || die "no handshake in $id tunnel $i"
      done
      dsts+=($tb) srcs+=($ta)
    done
  fi
  sps=() ips=() fl=$((flows / ${#dsts[@]})); ((fl > 0)) || fl=1
  for ((i = 0; i < ${#dsts[@]}; i++)); do
    ip netns exec $NS_B taskset -c "$cs" iperf3 -s -1 -p $((5201 + i)) -B "${dsts[i]}" >/dev/null 2>&1 & sps+=($!)
    n=0; until ip netns exec $NS_B ss -ltn | grep -q ":$((5201 + i)) "; do sleep 0.1; ((++n < 50)) || die "iperf3 server"; done
  done
  for ((i = 0; i < ${#dsts[@]}; i++)); do
    ip netns exec $NS_A taskset -c "$cc_" iperf3 -c "${dsts[i]}" -p $((5201 + i)) -B "${srcs[i]}" -t "$secs" -O 2 -P "$fl" -C "$cc" -J \
      >"$OUT/raw/$id.iperf$i.json" 2>"$OUT/raw/$id.iperf$i.err" & ips+=($!)
  done
  # Measure the steady window: skip the 2 s omit period, stop 1 s before the end.
  sleep 2
  sumticks() { local t=0 p; for p in "$@"; do t=$((t + $(ticks "$p"))); done; echo $t; }
  t0a=0 t0b=0
  if ((${#PIDS_A[@]})); then t0a=$(sumticks "${PIDS_A[@]}"); t0b=$(sumticks "${PIDS_B[@]}")
    thread_ticks "${PIDS_A[0]}" >"$OUT/raw/$id.thr-a.0"; thread_ticks "${PIDS_B[0]}" >"$OUT/raw/$id.thr-b.0"; fi
  cpu_snap >"$OUT/raw/$id.cpu.0"
  win=$((secs - 3))
  if [[ $prof == perf ]] && ((${#PIDS_A[@]})); then
    perf record -F 999 --call-graph fp -o "$OUT/raw/$id.a.perf" -p "${PIDS_A[0]}" -- sleep "$win" >/dev/null 2>&1 & pa=$!
    perf record -F 999 --call-graph fp -o "$OUT/raw/$id.b.perf" -p "${PIDS_B[0]}" -- sleep "$win" >/dev/null 2>&1 & pb=$!
    wait "$pa" "$pb" || true
  else
    sleep "$win"
  fi
  cpu_snap >"$OUT/raw/$id.cpu.1"
  ma=NA mb=NA
  if ((${#PIDS_A[@]})); then
    ma=$((($(sumticks "${PIDS_A[@]}") - t0a) * 1000 / CLK_TCK)); mb=$((($(sumticks "${PIDS_B[@]}") - t0b) * 1000 / CLK_TCK))
    thread_ticks "${PIDS_A[0]}" >"$OUT/raw/$id.thr-a.1"; thread_ticks "${PIDS_B[0]}" >"$OUT/raw/$id.thr-b.1"
  fi
  for p in "${ips[@]}"; do wait "$p" || echo "iperf3 failed in $id" >&2; done
  for p in "${sps[@]}"; do wait "$p" 2>/dev/null || true; done
  read -r gbps rtx < <(python3 -I -c '
import json,sys
g=r=0
for f in sys.argv[1:]:
    d=json.load(open(f))["end"]
    g+=d["sum_received"]["bits_per_second"]/1e9; r+=d["sum_sent"].get("retransmits",0)
print("%.3f %d" % (g, r))
' "$OUT"/raw/"$id".iperf?.json 2>/dev/null || echo "NA NA")
  echo "$id,$arm,$(basename "$bin"),\"$ca\",\"$cb\",$cs,$cc_,$flows,$cc,$secs,\"$envs\",$gbps,$rtx,$ma,$mb,$(cut -d' ' -f1 /proc/loadavg)" >>"$OUT/rows.csv"
  echo "   $gbps Gbit/s  cpu_ms a=$ma b=$mb (window ${win}s)" >&2
  [[ $arm == plain ]] || stop_engines
done 3<"$PLAN"
echo "bench: done" >&2
