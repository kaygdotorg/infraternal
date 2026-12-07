#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# J1970 (#787): AEAD per-core sweep. Each thread is pinned to its own CPU (1..n), so the
# multi-thread rows show how packet crypto scales across cores with nothing shared.
# Usage: aead.sh BIN OUT.csv
set -euo pipefail
BIN=${1:?bin} OUT=${2:?out}
echo "backend,op,bytes,threads,pps,gbps" >"$OUT"
for be in ring awslc rustcrypto ring-aes awslc-aes; do
  for op in seal open; do
    for sz in 64 512 1420; do
      taskset -c 1 "$BIN" "$be" "$op" "$sz" 1 3 | tr ' ' ',' >>"$OUT"
    done
  done
done
for be in ring awslc; do
  for t in 2 4; do
    taskset -c "1-$t" "$BIN" "$be" seal 1420 "$t" 3 | tr ' ' ',' >>"$OUT"
  done
done
column -s, -t "$OUT"
