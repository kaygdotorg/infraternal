# Bun checks for the protocol and production tracer, including its compressed transfer budget.

# Run every tracer source test in one process so cross-file mock and global leaks fail the gate (#503).
ts_verify_units() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun test src)
}

# Picks a loopback port whose neighbour (the test double's) is free too, so gates that share a host never collide.
ts_free_port_pair() {
    python3 - <<'PY'
import socket
while True:
    first = socket.socket()
    first.bind(("127.0.0.1", 0))
    port = first.getsockname()[1]
    second = socket.socket()
    try:
        second.bind(("127.0.0.1", port + 1))
    except OSError:
        first.close()
        continue
    print(port)
    break
PY
}

# Runs the Settings browser specs (apps/tracer/test/settings-*.spec.ts) against a production build in desktop Chromium and the
# phone-sized contexts those specs open. They are part of both gates so a Settings design change cannot leave them stale again
# (#691: 18 of 44 cases had rotted outside the gate).
#
# The suite needs one worker per test double (they share its owner state, #377), and one worker ran its 34 cases in 9.3 min,
# the scripts lane's longest row (#798). So it runs as VERIFY_SETTINGS_SHARDS Playwright shards side by side (default 3,
# 1 gives the old single run). Each shard is a separate Playwright process with its own test double, ports, web build
# (TRACER_DIST) and evidence folder, so shards share nothing. Each shard's output is printed whole when all have ended.
ts_verify_settings_browser() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local shards="${VERIFY_SETTINGS_SHARDS:-3}" shard port scratch status=0 pids=() ports=()
    scratch="$(mktemp -d)" || return 1
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun x playwright install --only-shell chromium) || {
        rm -rf -- "$scratch"
        return 1
    }
    for ((shard = 1; shard <= shards; shard++)); do
        # A fresh pair that overlaps no earlier shard's pair (the servers bind them only after their build).
        while :; do
            port="$(ts_free_port_pair)" || return 1
            [[ " ${ports[*]} " != *" $port "* && " ${ports[*]} " != *" $((port + 1)) "* && " ${ports[*]} " != *" $((port - 1)) "* ]] && break
        done
        ports+=("$port" "$((port + 1))")
        mkdir -p "$scratch/$shard/evidence"
        (
            cd -- "$repo_dir/apps/tracer" &&
                TRACER_TEST_PORT="$port" INFRATERNAL_EVIDENCE_DIR="$scratch/$shard/evidence" TRACER_DIST="$scratch/$shard/dist" \
                    bun x playwright test --fully-parallel --shard="$shard/$shards" test/settings-
        ) >"$scratch/$shard/log" 2>&1 &
        pids+=("$!")
    done
    for ((shard = 1; shard <= shards; shard++)); do
        wait "${pids[shard - 1]}" || status=1
        printf -- '--- Settings browser shard %s/%s ---\n' "$shard" "$shards"
        cat -- "$scratch/$shard/log"
    done
    # Keep the evidence of a failed run (traces, screenshots) and say where it is; delete it after a pass.
    if [[ "$status" -eq 0 ]]; then rm -rf -- "$scratch"; else printf 'Settings browser evidence kept in %s\n' "$scratch" >&2; fi
    return "$status"
}

# Run the shared UI unit suite as its own row in both the iterate and fast gates.
ui_verify_units() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    (cd -- "$repo_dir/packages/ui" && bun test src)
}

# Build the pinned signer once, then run both extension packages and the worker tests.
extension_verify_units() (
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local assets
    assets="$(mktemp -d)" || return $?
    trap 'rm -rf -- "$assets"' EXIT
    cd -- "$repo_dir" &&
        scripts/build-extension-signature-wasm "$assets" &&
        cd -- apps/browser-extension &&
        INFRATERNAL_EXTENSION_SIGNATURE_ASSETS="$assets" bun test
)

ts_verify_fast() {
    local protocol_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../packages/protocol" && pwd)"
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

    if ! command -v bun >/dev/null 2>&1; then
        printf 'required TypeScript test tool is missing: bun\n' >&2
        return 1
    fi

    printf '\n==> Shared UI unit tests\n'
    ui_verify_units || return $?

    printf '\n==> Compiler metadata generator checks\n'
    (cd -- "$repo_dir" && bun test scripts/release/build-metadata.test.ts) || return $?

    printf '\n==> Private server fixture startup cleanup\n'
    (cd -- "$repo_dir" && bun test apps/tracer/real/server-startup.test.ts) || return $?

    printf '\n==> Vendored Ghostty artifact checksums\n'
    (cd -- "$repo_dir/apps/tracer/vendor/ghostty-web" && sha256sum --check SHA256SUMS) || return $?

    printf '\n==> TypeScript protocol compiler\n'
    (cd -- "$protocol_dir" && bun x --package typescript@7.0.2 tsc --project tsconfig.json) || return $?

    # The tracer's `src` tests all run in one process in the tracer unit suite row
    # (ts_verify_units, #503), and the shared UI row runs packages/ui/src, so this row
    # runs only the files outside those folders. It used to rerun ~40 src files, every
    # connection and terminal-query file and two UI files a second time (#798); the
    # separate connection run (#244) predates the single-process src run that now
    # catches the same filter and global-leak mistakes.
    # The production bundle must not carry the test double's private terminal path (#893): mock-path-gate.ts reads the
    # build just made and fails on any sign of src/mock-private-path.preview.ts; its test proves it fails on a leak.
    printf '\n==> Tracer compiler, bundle transfer budget and mock private path gate\n'
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun run check && bun test ./app-icons.test.ts ./browser-build.test.ts ./chunk-classes.test.ts ./docs-anchors.test.ts ./docs-build.test.ts ./docs-dataset.test.ts ./docs-extras.test.ts ./docs-figure.test.ts ./docs-site.test.ts ./entity-palette.test.ts ./entry-preload.test.ts ./favicon-ico.test.ts ./fingerprint.test.ts ./install-release.test.ts ./install-script.test.ts ./precache.test.ts ./wasm-budget.test.ts ./mock-path-gate.test.ts test/layout-coalescing-review.test.ts test/layout-identity-review.test.ts real/attachment-bookkeeping.test.ts real/restart-namespace.test.ts test/no-overshoot.test.ts test/motion-speed.test.ts test/recovery-ui.test.ts test/recovery-crypto.test.ts test/recovery-rotation.test.ts test/add-passkey.test.ts test/recovery-wait.test.ts test/link-doubt.test.ts test/close-reasons.test.ts test/tls-front.test.ts && bun run build && bun run transfer-budget.ts && bun run mock-path-gate.ts) || return $?

    # Unit files that sit in no other row (#798): the browser peer's #580 hardening
    # tests, the roster signer loader's (#801 U5), the first-anchor sealed vector checked
    # with WebCrypto (#897 FA2) and the scripts' own tests. Each takes well under a second.
    # INFRATERNAL_REQUIRE_PAIR_CODEC=1: pair-open.test.ts runs the extension's pairing
    # open through the real codec in the vendored peer WASM, and without this flag it
    # would skip quietly if a rebuild dropped or renamed an export (#897 FA2). The row
    # is red until the vendor files carrying pairAad/checkSealedLength/checkPairPlaintext
    # land with FA2; that land rebuilds them anyway.
    printf '\n==> Browser peer, roster signer and script unit tests\n'
    (cd -- "$repo_dir" && INFRATERNAL_REQUIRE_PAIR_CODEC=1 bun test packages/browser-peer/src packages/browser-signer/src \
        contracts/vectors/first-anchor/sealed.test.ts scripts/release/review.test.ts \
        scripts/owner-journeys.d/fixtures.test.ts scripts/mesh-contract-review.test.ts) || return $?

    printf '\n==> Settings browser specs (production build, Chromium)\n'
    ts_verify_settings_browser || return $?

    # The Rust/TS differential test runs the Rust stream oracle. Build it first, so
    # the test measures decoding and never times out on a cold compile.
    printf '\n==> Rust stream oracle (for the differential test)\n'
    (cd -- "$protocol_dir/../.." && cargo build --quiet -p infraternal-protocol --features desktop --example stream_oracle) || return $?

    printf '\n==> TypeScript protocol tests\n'
    (cd -- "$protocol_dir" && bun test --timeout 30000)
}
