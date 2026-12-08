#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# J1970 (#787): bucket the profile rows by pipeline stage. Runs as root inside perf-run --root
# (kernel symbols); -f because the perf data files belong to claude.
set -u
P=/nix/store/zb9nh6cpjsjbhagci1nmff09fbv4rkaq-perf-linux-7.3.5/bin/perf
cd /home/claude/j1970/out1/prof/raw
for f in prof-ring-fp-p8.a prof-ring-fp-p8.b prof-ring-fp-p1.a prof-ring-fp-p1.b prof-awslc-p8.a prof-awslc-p8.b; do
  $P script -f -i $f.perf -F comm,tid,ip,sym 2>/dev/null | python3 -I /home/claude/j1970/kit/classify.py > $f.stages.txt
done
chown claude:claude *.stages.txt
echo POST2_EXIT=0
