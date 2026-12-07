#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# J1970 (#787): everything that runs under the perf-VM lock, in one hold.
# Runs as root inside `perf-run --root`; widens to CPUs 0-5 in a transient scope of its own
# (a child of perf.slice cannot exceed perf.slice's 1-3), as J1860 did. The scope is transient
# and goes away when the command exits.
set -euo pipefail
K=$(cd "$(dirname "$0")" && pwd)
O=${1:?out dir}
mkdir -p "$O"
systemd-run --quiet --scope --slice=j1970.slice -p AllowedCPUs=0-5 \
  bash -c "
    set -euo pipefail
    '$K/aead.sh' /home/claude/j1970/bin/aead-bench '$O/aead.csv' > '$O/aead.txt' 2>&1
    '$K/bench.sh' '$O/main' '$K/plan-main.txt' 2> '$O/main.log'
    '$K/bench.sh' '$O/prof' '$K/plan-prof.txt' 2> '$O/prof.log'
  "
echo RUN_EXIT=0
