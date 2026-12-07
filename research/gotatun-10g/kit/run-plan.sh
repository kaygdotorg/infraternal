#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# J1970 (#787): run one bench plan under the perf-VM lock, widened to CPUs 0-5 in a transient
# scope of its own (as run-all.sh does), then hand the results back to the claude user.
# Usage (inside perf-run --root): run-plan.sh PLAN OUT
set -euo pipefail
K=$(cd "$(dirname "$0")" && pwd)
PLAN=${1:?plan} O=${2:?out}
systemd-run --quiet --scope --slice=j1970.slice -p AllowedCPUs=0-5 \
  "$K/bench.sh" "$O" "$PLAN" 2> "$O.log" || echo "bench exit $?" >> "$O.log"
chown -R claude:claude "$O" "$O.log"
echo RUN_EXIT=0
