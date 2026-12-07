#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# J1970 (#787): which vCPUs of the perf VM share a physical core? The guest reports one thread
# per core, so this measures it: two AEAD threads pinned to a vCPU pair scale near 2x on two
# physical cores and near 1.2-1.3x on two SMT siblings of one core.
set -euo pipefail
B=/home/claude/j1970/bin/aead-bench
systemd-run --quiet --scope --slice=j1970.slice -p AllowedCPUs=0-5 bash -c "
  for c in 0 1 2 3 4 5; do echo \"single \$c \$(taskset -c \$c $B ring seal 1420 1 2)\"; done
  for p in 0,1 0,2 0,3 0,4 0,5 1,2 1,3 1,4 1,5 2,3 2,4 2,5 3,4 3,5 4,5; do
    echo \"pair \$p \$(taskset -c \$p $B ring seal 1420 2 2)\"
  done
" > /home/claude/j1970/topo.txt
chown claude:claude /home/claude/j1970/topo.txt
echo TOPO_EXIT=0
