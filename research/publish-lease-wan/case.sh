#!/usr/bin/env bash
# Start one bounded fixture case in a separate process group on its assigned VM.
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
root=$PWD

# Keep the PID, probe output, and exit status in the job directory for polling.
run_case() {
    local side=$1 name=$2 seconds=$3 suffix=$4
    local local_ip peer_ip port budget run
    local -a mirror=() client=()
    case "$name" in
        healthy) port=41469 ;;
        loss1) port=41470; mirror=(--loss 1%) ;;
        loss5) port=41471; mirror=(--loss 5%) ;;
        loss10) port=41472; mirror=(--loss 10%) ;;
        delay100) port=41473; client=(--delay 100ms) ;;
        delay300) port=41474; client=(--delay 300ms) ;;
        outages) port=41475 ;;
        *) return 2 ;;
    esac
    # Smoke tests get their own sockets and never mix with a recorded run.
    if [[ "$suffix" == smoke ]]; then port=$((port + 10)); fi
    case "$side" in
        server) local_ip=10.69.69.117; peer_ip=10.69.69.218; budget=45m ;;
        client) local_ip=10.69.69.218; peer_ip=10.69.69.117; budget=36m ;;
        *) return 2 ;;
    esac
    if [[ "$side" == server ]]; then client=(); fi
    run="${side}-${name}${suffix:+-$suffix}"
    result_file="$run.exit"
    printf '%s\n' "$$" > "$run.pgid"
    trap 'exit 143' TERM INT
    trap 'printf "%s\n" "$?" > "$result_file"' EXIT
    if [[ "$side" == client ]]; then
        export J1469_TC
        J1469_TC=$(command -v tc || find /nix/store/*-iproute2-*/bin -name tc -print -quit)
    fi
    timeout --foreground --kill-after=5s "$budget" python3 -B "$root/link.py" \
        --side "$side" --local "$local_ip" --peer "$peer_ip" --port "$port" \
        --ready "$root/$run.ready" -- python3 -B "$root/renew.py" "$side" \
        --files "$root" --case "$name" --seconds "$seconds" "${mirror[@]}" "${client[@]}"
}

if [[ ${1:-} == --inside ]]; then
    run_case "$2" "$3" "$4" "${5:-}"
else
    test "$#" -ge 3
    run="${1}-${2}${4:+-$4}"
    test ! -e "$run.pgid"
    nohup setsid -w bash "$root/case.sh" --inside "$@" > "$run.log" 2>&1 </dev/null &
fi
