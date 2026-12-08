#!/bin/sh
# Run the bench binary through the glibc it was built against, shipped beside it in the kit.
D=$(dirname "$(readlink -f "$0")")
exec "$D/ld-linux-x86-64.so.2" --library-path "$D" "$D/agent-tunnel-bench" "$@"
