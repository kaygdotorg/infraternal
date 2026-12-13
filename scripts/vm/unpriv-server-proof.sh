#!/usr/bin/env bash
# The real-root proof of the unprivileged system server on a fresh install (D436, #892).
#
#   scripts/vm/unpriv-server-proof.sh <inputs folder> <evidence folder>
#
# Run it as root inside a fresh, disposable VM with systemd as init (the Debian 13 cloud image
# that scripts/move-to-system-vm uses is the reference). It changes the whole VM: accounts,
# /var/lib/infraternal, /etc/systemd/system, /usr/local, a dummy network link. Never run it on a
# device that matters.
#
# <inputs folder> holds:
# - `releases/<version>/` and `versions`, as `PROOF=adopt scripts/update-proof-vm/build-inputs`
#   writes them: staging-trust release builds of this branch, signed by a throwaway key that only
#   those builds trust, oldest first (older, installed, newer, ...). Each web build's page names
#   its version ("proof-web <version>"), which is how the proof tells which release serves.
# - `tests/infraternal` and `tests/infraternal-plugin-api`: the two crates' test executables,
#   runnable inside the VM: `cargo test -p infraternal --no-run` (default features; its
#   session-payload feature does not build, #914) and
#   `cargo test -p infraternal-plugin-api --all-features --no-run`. An `--all-features` build
#   that turns on staging-trust needs INFRATERNAL_STAGING_PUBLIC_KEY naming a trust line;
#   the real-root tests do not use it, so a throwaway one is enough.
#
# The VM also needs nftables: `server init --host-firewall-off` clears the host firewall
# through nft (#917).
#
# There is no server that ran as root to move: the system server is installed fresh only
# (owner, 2026-12-12). What it proves, in order, each step's raw output in its own .txt file
# under <evidence folder> and one PASS or FAIL line per check in summary.txt:
# 1. The `#[ignore = "needs real root ..."]` tests and the systemd-analyze unit check, first,
#    while nothing runs as the server's account (the account test refuses a shared identity).
# 2. The root-server guard: `infraternal server` started as root on the system data folder,
#    with the machine-wide infraternal agent's folder present, exits 3.
# 3. `server init --system` from a signed release folder only root can change: root's release
#    folder is seeded, then the units, accounts, owners, modes and the releases/ layout; the
#    server's effective uid is infraternal-server with an empty CapEff; /healthz; the web build
#    served through the forward by infraternal-web; per-source rate limits see each client's own
#    address; the relay holds UDP 443 through its socket; a TLS renewal is picked up warm; a
#    warm restart keeps the listening sockets' inodes.
# 4. `server init --system` again changes nothing: it succeeds and the same process serves.
# 5. The server's own device on the mesh fails closed: no restore error, no tunnel.
# 6. An update through root's helper (a cross-account request for an older release is refused;
#    check, apply, commit), then `server update rollback` as root.
#
# Exit status: 0 when every check passed, 1 otherwise. The VM is meant to be thrown away after.
set -uo pipefail

if [[ $# != 2 ]]; then
    printf 'usage: %s <inputs folder> <evidence folder>\n' "$0" >&2
    exit 2
fi
inputs=$(cd -- "$1" && pwd) || exit 2
mkdir -p -- "$2"
evidence=$(cd -- "$2" && pwd) || exit 2
summary=$evidence/summary.txt
: > "$summary"
failures=0

# --- fixed names -----------------------------------------------------------------------------
BASE=/var/lib/infraternal
DATA=$BASE/server
SERVER=infraternal-server.service
SERVER_ACCOUNT=infraternal-server
WEB_ACCOUNT=infraternal-web
OPT=/opt/infraternal-proof
TLS_SOURCE=/etc/infraternal-proof/tls
HOST=proof.test
LISTEN=0.0.0.0:443
# The server refuses an unspecified remote address (remote_startup.rs, cold_start).
REMOTE=127.0.0.1:7443
BUCKET_PORT=8099
# Every unit `server init --system` may write (install_units.rs UNITS).
D436_UNITS=(
    infraternal-server-https.socket
    infraternal-server-remote-tcp.socket infraternal-server-remote-udp.socket
    infraternal-server-relay-udp.socket infraternal-web.socket infraternal-web-reload.socket
    infraternal-web.service infraternal-release-install.path
    infraternal-release-install.service infraternal-server-tls.path
    infraternal-server-tls.service
)

# --- small helpers ---------------------------------------------------------------------------
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$evidence/runner.txt" >&2; }
pass() { printf 'PASS %s\n' "$*" >> "$summary"; log "PASS $*"; }
fail() { printf 'FAIL %s\n' "$*" >> "$summary"; log "FAIL $*"; failures=$((failures + 1)); }
# check <name> <command...>: run it, keep its output in checks.txt, record PASS or FAIL.
check() {
    local name=$1
    shift
    printf '\n## %s\n$ %s\n' "$name" "$*" >> "$evidence/checks.txt"
    if "$@" >> "$evidence/checks.txt" 2>&1; then pass "$name"; else fail "$name"; fi
}
die() {
    log "FATAL $*"
    printf 'FATAL %s\n' "$*" >> "$summary"
    collect
    exit 1
}
# wait_until <seconds> <command...>: poll until the command succeeds or the deadline passes.
# The things waited on (an HTTP answer, a file's content, a unit's state) have no event a shell
# can block on, so it polls every 0.2 s; the deadline bounds every wait.
wait_until() {
    local deadline=$(($(date +%s) + $1))
    shift
    until "$@" > /dev/null 2>&1; do
        (($(date +%s) < deadline)) || return 1
        sleep 0.2
    done
}
# A JSON field of a file, read with Python so no extra tool is needed.
json_field() {
    python3 -I -c 'import json,sys
try:
    value = json.load(open(sys.argv[1]))
    for key in sys.argv[2:]:
        value = value[key]
except Exception:
    sys.exit(1)
print("null" if value is None else value)' "$@"
}
main_pid() { systemctl show -p MainPID --value "$1"; }
# The effective uid of a process (the second number on the Uid: line).
euid_of() { awk '/^Uid:/{print $3}' "/proc/$1/status"; }
uid_of() { id -u "$1"; }
# curl to the server through its real listener, with the name its certificate carries.
curl_server() { curl -sk --max-time 10 --resolve "$HOST:443:127.0.0.1" "$@"; }
healthy() { [[ "$(curl_server -o /dev/null -w '%{http_code}' "https://$HOST/healthz")" == 200 ]]; }
serves_web_of() { curl_server "https://$HOST/" | grep -q "proof-web $1"; }
cli() { "$CLI" "$@"; }
# Predicates for wait_until: each reads its state again on every call (a `test "$(...)"`
# argument would be expanded once, before the wait starts).
result_id_is() { [[ "$(json_field "$BASE/releases/result.json" id 2> /dev/null)" == "$1" ]]; }

collect() {
    log "collecting logs"
    for unit in "$SERVER" "${D436_UNITS[@]}"; do
        journalctl -u "$unit" --no-pager -o short-iso > "$evidence/journal-${unit%.*}-${unit##*.}.txt" 2>&1
        systemctl cat "$unit" > "$evidence/unit-${unit%.*}-${unit##*.}.txt" 2>&1
    done
    ls -laR "$BASE" > "$evidence/tree.txt" 2>&1
    getent passwd "$SERVER_ACCOUNT" "$WEB_ACCOUNT" > "$evidence/accounts.txt" 2>&1
    ss -tulpne > "$evidence/sockets.txt" 2>&1
}

# --- preflight -------------------------------------------------------------------------------
[[ $(id -u) == 0 ]] || { printf 'run as root inside the disposable VM\n' >&2; exit 2; }
[[ -d /run/systemd/system ]] || { printf 'systemd must be init\n' >&2; exit 2; }
for tool in curl openssl python3 ss ip runuser systemctl journalctl tar stat getent pgrep find nft timeout; do
    command -v "$tool" > /dev/null || { printf 'missing tool: %s\n' "$tool" >&2; exit 2; }
done
# build-inputs writes the versions on one line, separated by spaces; one per line works too.
read -rd '' -a versions < "$inputs/versions" || true
((${#versions[@]} >= 3)) || { printf 'versions needs older, installed and newer\n' >&2; exit 2; }
older=${versions[0]}
installed=${versions[1]}
newer=${versions[2]}
for version in "$older" "$installed" "$newer"; do
    [[ -x "$inputs/releases/$version/infraternal" ]] || { printf 'release %s missing\n' "$version" >&2; exit 2; }
done
log "proof start older=$older installed=$installed newer=$newer kernel=$(uname -r)"

# --- fixtures --------------------------------------------------------------------------------
# Releases in a root-only tree, as an operator unpacks them; `server init` seeds root's release
# folder from the one it runs from.
install -d -m 0755 "$OPT" "$OPT/releases"
cp -a "$inputs/releases/." "$OPT/releases/"
chown -R root:root "$OPT"
chmod -R go-w "$OPT"
CLI=$OPT/releases/$installed/infraternal

# A certificate and key for $HOST, in a folder only root can change.
make_tls() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
        -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST,IP:127.0.0.1" \
        -keyout "$TLS_SOURCE/key.pem.new" -out "$TLS_SOURCE/cert.pem.new" 2> /dev/null || return 1
    chmod 0600 "$TLS_SOURCE/key.pem.new" "$TLS_SOURCE/cert.pem.new"
    # The certificate first, then the key: the copy waits until the two match again.
    mv -f "$TLS_SOURCE/cert.pem.new" "$TLS_SOURCE/cert.pem"
    mv -f "$TLS_SOURCE/key.pem.new" "$TLS_SOURCE/key.pem"
}
install -d -m 0700 /etc/infraternal-proof "$TLS_SOURCE"
make_tls || die "could not make the TLS pair"

# Two client addresses in different /24 networks, so per-source and per-network budgets differ.
ip link add proofsrc type dummy 2> /dev/null || true
ip addr replace 10.77.1.2/32 dev proofsrc
ip addr replace 10.77.2.2/32 dev proofsrc
ip link set proofsrc up

server_init() {
    cli server init --system --listen "$LISTEN" --public-origin "https://$HOST" \
        --remote-listen "$REMOTE" --tls-cert "$TLS_SOURCE/cert.pem" --tls-key "$TLS_SOURCE/key.pem" \
        --host-firewall-off --yes
}

unpriv_server_running() {
    local pid
    pid=$(main_pid "$SERVER")
    [[ "$pid" != 0 && "$(euid_of "$pid")" == "$(uid_of "$SERVER_ACCOUNT")" ]] && healthy
}

# --- 1. the real-root tests, before anything runs as the accounts ----------------------------
log "step 1: real-root tests"
# run_tests <name> <executable> <exact test names...>: every named test must run and pass.
run_tests() {
    local name=$1 executable=$2 out=$evidence/01-tests-$1.txt
    shift 2
    # Under /root, not /tmp: the folder checks refuse an ancestor others can write.
    TMPDIR=$(mktemp -d -p /root) "$executable" --ignored --exact --test-threads=1 "$@" > "$out" 2>&1
    local rc=$?
    grep -E '^test result:' "$out"
    ((rc == 0)) && grep -qE "^test result: ok\. $# passed" "$out"
}
check "infraternal-plugin-api real-root account test" run_tests plugin-api \
    "$inputs/tests/infraternal-plugin-api" \
    system_account::tests::server_web_ids_real_root_creates_distinct_accounts
check "infraternal real-root TLS copy test and the systemd-analyze unit check" run_tests infraternal \
    "$inputs/tests/infraternal" \
    install::units::tests::hardened_unit_systemd_analyze_verify \
    tls_sync::tests::real_root_hands_the_copies_to_the_server_account

# --- 2. the root-server guard ----------------------------------------------------------------
# A server started by hand as root on the system data folder, beside the machine-wide
# infraternal agent's folder, must refuse with exit 3, the status units never restart. The
# `timeout` only bounds a guard that failed to refuse: a server that starts is stopped, and
# its status (124) fails the check.
log "step 2: root-server guard"
install -d -m 0711 "$BASE"
install -d -m 0700 "$BASE/agent"
# The flags a real server takes, so the start reaches the guard instead of an earlier refusal.
timeout 30 "$CLI" server --listen 127.0.0.1:9443 --data "$DATA" --public-origin "https://$HOST" \
    --tls-cert "$TLS_SOURCE/cert.pem" --tls-key "$TLS_SOURCE/key.pem" > "$evidence/02-guard.txt" 2>&1
guard_status=$?
printf 'exit status: %s\n' "$guard_status" >> "$evidence/02-guard.txt"
check "root-server guard: a root server beside the infraternal agent exits 3" test "$guard_status" == 3
check "root-server guard: the refusal names the infraternal agent" \
    grep -q 'infraternal agent is set up on this device' "$evidence/02-guard.txt"
# Back to a clean base: nothing the refused start may have made is left for the install.
rm -rf "$BASE"

# --- 3. a fresh install ----------------------------------------------------------------------
log "step 3: fresh install"
server_init > "$evidence/03-install.txt" 2>&1
install_status=$?
printf 'exit status: %s\n' "$install_status" >> "$evidence/03-install.txt"
check "server init --system succeeds on a fresh VM" test "$install_status" == 0
check "root's release folder is seeded with $installed" \
    test "$(json_field "$BASE/releases/installed.json" current)" == "$installed"
wait_until 60 unpriv_server_running
check "the fresh server runs as $SERVER_ACCOUNT and answers /healthz" unpriv_server_running

stat_is() { [[ "$(stat -c '%U:%G %a' "$1")" == "$2" ]] || { stat -c '%n %U:%G %a' "$1"; return 1; }; }
layout_ok() {
    local current
    stat_is "$BASE" "root:root 711" || return 1
    stat_is "$DATA" "$SERVER_ACCOUNT:$SERVER_ACCOUNT 700" || return 1
    stat_is "$BASE/releases" "root:root 755" || return 1
    stat_is "$BASE/releases/installed.json" "root:root 644" || return 1
    stat_is "$BASE/releases/.lock" "root:root 600" || return 1
    stat_is "$BASE/tls" "root:$SERVER_ACCOUNT 750" || return 1
    # The two copies: owned by the server account, read-only to it, nothing else in there.
    ls -la "$BASE/tls"
    [[ "$(find "$BASE/tls" -mindepth 1 -type f -user "$SERVER_ACCOUNT" -perm 0400 | wc -l)" == 2 ]] \
        || return 1
    [[ -z "$(find "$BASE/tls" -mindepth 1 ! \( -type f -user "$SERVER_ACCOUNT" -perm 0400 \) -print -quit)" ]] \
        || return 1
    current=$(readlink "$BASE/releases/current")
    [[ "$current" == "$installed" || "$current" == "$BASE/releases/$installed" ]] || return 1
    stat_is "$BASE/releases/$installed" "root:root 755" || return 1
    [[ "$(json_field "$BASE/releases/installed.json" current)" == "$installed" ]] || return 1
    [[ "$(json_field "$BASE/releases/installed.json" trial)" == null ]] || return 1
    # Nothing under releases/ may be writable by group or others, or owned by anyone but root.
    [[ -z "$(find "$BASE/releases" \( ! -user root -o -perm /022 \) ! -type l -print -quit)" ]]
}
accounts_ok() {
    local account uid
    for account in "$SERVER_ACCOUNT" "$WEB_ACCOUNT"; do
        uid=$(uid_of "$account") || return 1
        ((uid >= 60514 && uid <= 60999)) || return 1
    done
    [[ "$(uid_of "$SERVER_ACCOUNT")" != "$(uid_of "$WEB_ACCOUNT")" ]]
}
units_ok() {
    local unit
    for unit in "$SERVER" infraternal-server-https.socket infraternal-server-remote-tcp.socket \
        infraternal-server-remote-udp.socket infraternal-server-relay-udp.socket \
        infraternal-web.socket infraternal-web-reload.socket infraternal-release-install.path \
        infraternal-server-tls.path; do
        systemctl is-active --quiet "$unit" || { echo "not active: $unit"; return 1; }
    done
    systemctl show -p User --value "$SERVER" | grep -qx "$SERVER_ACCOUNT"
}
no_capabilities() {
    local pid
    pid=$(main_pid "$SERVER")
    grep -E '^(Uid|CapEff|CapPrm|CapAmb):' "/proc/$pid/status"
    [[ "$(euid_of "$pid")" == "$(uid_of "$SERVER_ACCOUNT")" ]] || return 1
    grep -qE '^CapEff:\s+0+$' "/proc/$pid/status"
}
web_ok() {
    local pid
    serves_web_of "$installed" || return 1
    pid=$(main_pid infraternal-web.service)
    [[ "$pid" != 0 && "$(euid_of "$pid")" == "$(uid_of "$WEB_ACCOUNT")" ]]
}
# The device sign-in poll allows 10 tries per source address. A source that used them all gets
# 429; another source still gets its own answer. Through a forward that hid the address, the
# second source would share the first one's budget.
source_addresses_ok() {
    local i code
    for i in $(seq 1 11); do
        code=$(curl -sk --max-time 10 --interface 10.77.1.2 --resolve "$HOST:443:10.77.1.2" \
            -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
            --data "{\"token\":\"$(printf 'A%.0s' $(seq 1 43))\"}" "https://$HOST/auth/device-redeem")
        echo "source 10.77.1.2 try $i: $code"
    done
    [[ "$code" == 429 ]] || return 1
    code=$(curl -sk --max-time 10 --interface 10.77.2.2 --resolve "$HOST:443:10.77.2.2" \
        -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
        --data "{\"token\":\"$(printf 'A%.0s' $(seq 1 43))\"}" "https://$HOST/auth/device-redeem")
    echo "source 10.77.2.2: $code"
    [[ "$code" != 429 && "$code" != 000 ]]
}
relay_ok() {
    ss -Hulnp 'sport = :443'
    [[ -n "$(ss -Huln 'sport = :443')" ]] || return 1
    # The server's own infraternal agent got the socket as --relay-fd.
    pgrep -u "$SERVER_ACCOUNT" -af -- '--relay-fd'
}
served_fingerprint() {
    openssl s_client -connect 127.0.0.1:443 -servername "$HOST" < /dev/null 2> /dev/null \
        | openssl x509 -noout -fingerprint -sha256
}
source_fingerprint() { openssl x509 -noout -fingerprint -sha256 -in "$TLS_SOURCE/cert.pem"; }
serves_source_cert() { [[ "$(served_fingerprint)" == "$(source_fingerprint)" ]]; }
tls_renewal_ok() {
    local pid before
    pid=$(main_pid "$SERVER")
    before=$(served_fingerprint)
    make_tls || return 1
    echo "before: $before"
    echo "renewed: $(source_fingerprint)"
    wait_until 60 serves_source_cert || return 1
    echo "served: $(served_fingerprint)"
    [[ "$(main_pid "$SERVER")" == "$pid" ]]
}
listener_inodes() { ss -Htlne 'sport = :443' | grep -o 'ino:[0-9]*' | sort; }
warm_restart_ok() {
    local pid before after
    pid=$(main_pid "$SERVER")
    before=$(listener_inodes)
    # `server restart` answers once the running server has agreed to the warm handoff and says
    # whether it is warm; the new image then serves on the same sockets.
    cli server restart --data "$DATA" --json || return 1
    wait_until 60 healthy || return 1
    after=$(listener_inodes)
    echo "before: $before"
    echo "after: $after"
    [[ -n "$before" && "$before" == "$after" && "$(main_pid "$SERVER")" == "$pid" ]]
}
check "units active, server unit runs as $SERVER_ACCOUNT" units_ok
check "accounts in 60514..60999, distinct" accounts_ok
check "owners, modes and the releases/ layout" layout_ok
check "server euid $SERVER_ACCOUNT, empty CapEff" no_capabilities
check "/healthz answers" healthy
check "web build served through the forward by $WEB_ACCOUNT" web_ok
check "rate limits see each client's own source address" source_addresses_ok
check "the relay holds UDP 443 through its socket" relay_ok
check "a TLS renewal is picked up without a restart" tls_renewal_ok
check "a warm restart keeps the listener inodes" warm_restart_ok

# --- 4. server init again --------------------------------------------------------------------
# The same command on an installed server writes nothing that changed and keeps the server
# running: the same main process, still unprivileged (VM proof run 6 found the rerun refused).
log "step 4: server init again"
before_pid=$(main_pid "$SERVER")
server_init > "$evidence/04-rerun.txt" 2>&1
rerun_status=$?
printf 'exit status: %s\n' "$rerun_status" >> "$evidence/04-rerun.txt"
check "server init --system again succeeds" test "$rerun_status" == 0
check "server init again keeps the same server process" test "$(main_pid "$SERVER")" == "$before_pid"
check "the server still runs unprivileged after server init again" unpriv_server_running

# --- 5. the server's own device on the mesh --------------------------------------------------
# A fresh install has no mesh state, and the server's account has no capabilities: its own
# infraternal agent must stay off the mesh quietly and never half-restore a tunnel it cannot
# own (#920, superseded). Every mesh line in the journal is kept for a reader.
log "step 5: mesh fails closed"
# The journal is read whole and filtered here: `journalctl -g` needs a pcre2 build, and an
# empty answer from a journalctl that failed must not count as "no error".
{
    journalctl --no-pager -o short-iso | grep -i 'mesh'
    ip -d link show
} > "$evidence/05-mesh.txt" 2>&1
no_restore_error() {
    local journal
    journal=$(journalctl --no-pager -q -o cat) || return 1
    ! grep -qF 'Mesh node failed phase=restore' <<< "$journal"
}
no_tunnel() { ! ip link show infraternal0 > /dev/null 2>&1; }
check "the server's own device logs no mesh restore error" no_restore_error
check "the server's own device made no mesh tunnel" no_tunnel

# --- 6. updates through root's helper, then root's rollback ----------------------------------
log "step 6: update and rollback"
bucket=$(mktemp -d)
install -d "$bucket/releases/channels"
cp -a "$OPT/releases/$newer" "$bucket/releases/$newer"
printf '{"version":"%s","channel":"edge"}\n' "$newer" > "$bucket/releases/channels/edge.json"
python3 -I -m http.server --bind 127.0.0.1 --directory "$bucket" "$BUCKET_PORT" \
    > "$evidence/06-bucket.txt" 2>&1 &
bucket_pid=$!
install -d "/etc/systemd/system/$SERVER.d"
printf '[Service]\nEnvironment=INFRATERNAL_STAGING_BUILDS_ORIGIN=http://127.0.0.1:%s\n' "$BUCKET_PORT" \
    > "/etc/systemd/system/$SERVER.d/proof-builds.conf"
systemctl daemon-reload
systemctl restart "$SERVER"
wait_until 60 healthy || fail "server did not come back with the proof's builds origin"
# A fresh server follows the stable channel; the proof's bucket only publishes edge, as the
# builds it carries are edge builds. Without this the check finds nothing (VM proof run 8).
follows_edge() { cli server channel edge --yes --data "$DATA"; }
check "the server follows the edge channel the proof publishes" follows_edge

# A request the server account writes for an older release is refused by root's helper.
helper_refuses_older() {
    local updates=$DATA/updates
    runuser -u "$SERVER_ACCOUNT" -- sh -c "printf '%s' '{\"id\":\"proof-older\",\"op\":\"stage\",\"version\":\"$older\"}' > '$updates/request.tmp' && mv '$updates/request.tmp' '$updates/request'" || return 1
    wait_until 60 result_id_is proof-older || return 1
    cat "$BASE/releases/result.json"
    [[ "$(json_field "$BASE/releases/result.json" outcome)" == refused ]]
}
# Prints each part it checks, so a failure in checks.txt names the part that was wrong.
updated_to_newer() {
    local current previous trial
    current=$(json_field "$BASE/releases/installed.json" current)
    previous=$(json_field "$BASE/releases/installed.json" previous)
    trial=$(json_field "$BASE/releases/installed.json" trial)
    printf 'installed.json: current=%s previous=%s trial=%s (want %s, %s, null)\n' \
        "$current" "$previous" "$trial" "$newer" "$installed"
    printf 'web root answers: %s\n' "$(curl_server -w '[HTTP %{http_code}]' "https://$HOST/" 2>&1 | tail -c 240)"
    serves_web_of "$newer" || return 1
    [[ "$current" == "$newer" && "$previous" == "$installed" && "$trial" == null ]]
}
rolled_back_to_installed() {
    serves_web_of "$installed" || return 1
    [[ "$(json_field "$BASE/releases/installed.json" current)" == "$installed" ]] || return 1
    [[ "$(json_field "$BASE/releases/installed.json" previous)" == null ]] || return 1
    [[ ! -e "$BASE/releases/$newer" ]]
}
check "root's helper refuses an older release asked for by the server account" helper_refuses_older
{
    cli server update check --data "$DATA"
    cli server update apply --data "$DATA"
} > "$evidence/06-update.txt" 2>&1
wait_until 300 updated_to_newer
check "update staged by root's helper, tried and committed" updated_to_newer
cli server update rollback --data "$DATA" > "$evidence/06-rollback.txt" 2>&1
wait_until 120 rolled_back_to_installed
check "root's rollback through the helper" rolled_back_to_installed
check "the server still runs unprivileged after the rollback" unpriv_server_running
kill "$bucket_pid" 2> /dev/null

collect
log "proof done failures=$failures"
printf 'PROOF_DONE failures=%s\n' "$failures" >> "$summary"
