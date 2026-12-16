# Bun checks for the protocol and production tracer, including its compressed transfer budget.

# Run every tracer source test in one process so cross-file mock and global leaks fail the gate (#503), then every
# tracer test file outside src that no other verify row names (#959).
ts_verify_units() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local leftovers
    leftovers="$(ts_tracer_unrowed_tests "$repo_dir")" || return $?
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun test src) || return $?
    [[ -z "$leftovers" ]] && return 0
    printf '\n==> Tracer tests outside src that no other row names (#959)\n%s\n' "$leftovers"
    # Word splitting is intended: git paths here never hold spaces (checked in ts_tracer_unrowed_tests).
    # shellcheck disable=SC2086
    ts_tracer_run_unrowed "$repo_dir/apps/tracer" $leftovers
}

# Runs the given tracer test files in one `bun test` from `<tracer dir>`: ts_tracer_run_unrowed <tracer dir> <file>...
# Refuses, before running anything, any file that mentions cargo: the build host that runs bun checks has no Rust
# toolchain, and a test that spawns cargo there must be named in a Rust-lane row on purpose, not picked up by this
# catch-all. It fails loudly rather than skipping the file, so a file is never left ungated without anyone seeing it.
ts_tracer_run_unrowed() {
    local tracer_dir="$1" cargo_files
    shift
    cargo_files="$(cd -- "$tracer_dir" && grep -l -w cargo -- "$@")"
    if [[ -n "$cargo_files" ]]; then
        printf 'refusing tracer tests that mention cargo (name them in a Rust-lane row instead, #959):\n%s\n' "$cargo_files" >&2
        return 1
    fi
    (cd -- "$tracer_dir" && bun test "$@")
}

# Proves the catch-all run above can fail (#959). It runs two files that must not pass, each from a temporary folder
# outside the checkout: the terminal exit test as it stood on dev at ec4a4ad38f, whose probe predates the shared probe
# factory and fails 3 of its 6 tests, must turn the run red; and a file that mentions cargo must be refused without
# running. The exit test's path is put together from parts because a literal path in scripts/verify.d counts as a
# row naming it (ts_tracer_unrowed_tests), and the current file would then drop out of the catch-all run.
ts_verify_unrowed_selfcheck() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local tracer_dir="$repo_dir/apps/tracer" stale_name="terminal-exit" dir status
    dir="$(mktemp -d)" || return 1
    if ! git -C "$repo_dir" show "ec4a4ad38f:apps/tracer/test/${stale_name}.test.ts" >"$dir/stale-exit.test.ts"; then
        printf 'self-check: cannot read the stale exit test at ec4a4ad38f\n' >&2
        rm -r -- "$dir"; return 1
    fi
    sed -i -e "s|\"\.\./src/|\"$tracer_dir/src/|" -e "s|\"\.\./\.\./\.\./packages/|\"$repo_dir/packages/|" "$dir/stale-exit.test.ts"
    ts_tracer_run_unrowed "$tracer_dir" "$dir/stale-exit.test.ts" >"$dir/stale.log" 2>&1
    status=$?
    if [[ $status -eq 0 ]] || ! grep -q '^ 3 fail$' "$dir/stale.log"; then
        printf 'self-check: the stale exit test did not turn the run red (exit %s):\n' "$status" >&2
        cat -- "$dir/stale.log" >&2
        rm -r -- "$dir"; return 1
    fi
    printf 'import { test } from "bun:test";\nimport { writeFileSync } from "node:fs";\n// spawns cargo\ntest("ran", () => writeFileSync("%s/ran", ""));\n' "$dir" >"$dir/spawns-cargo.test.ts"
    if ts_tracer_run_unrowed "$tracer_dir" "$dir/spawns-cargo.test.ts" >"$dir/cargo.log" 2>&1 || [[ -e "$dir/ran" ]] \
        || ! grep -q '^refusing tracer tests that mention cargo' "$dir/cargo.log"; then
        printf 'self-check: a file that mentions cargo was not refused before it ran:\n' >&2
        cat -- "$dir/cargo.log" >&2
        rm -r -- "$dir"; return 1
    fi
    rm -r -- "$dir"
    printf 'stale exit test turns the run red (3 fail); a cargo file is refused unrun\n'
}

# Prints, one per line and relative to apps/tracer, each tracked tracer *.test.ts outside src/ whose path no file in
# scripts/verify.d names. `bun test src` runs src/; a file anywhere else ran only if someone added it to a row by hand,
# and the terminal exit test sat red for two months because nobody did (#959). Listing them here means a new test
# file is gated the day it lands, with no list to update. Fails on a path with whitespace, which the split above
# could not pass whole.
ts_tracer_unrowed_tests() {
    local repo_dir="$1" all named
    all="$(git -C "$repo_dir" ls-files -- 'apps/tracer/*.test.ts' ':!apps/tracer/src/' | sed 's|^apps/tracer/||' | sort -u)" || return 1
    [[ -z "$all" ]] && return 0
    if grep -q '[[:space:]]' <<<"$all"; then
        printf 'tracer test path holds whitespace:\n%s\n' "$(grep '[[:space:]]' <<<"$all")" >&2
        return 1
    fi
    # One pass over the rows: which of these paths does any of them name? (grep exits 1 when none does.)
    named="$(git -C "$repo_dir" grep -h -o -F -f <(printf '%s\n' "$all") -- scripts/verify.d | sort -u)"
    comm -23 <(printf '%s\n' "$all") <(printf '%s\n' "$named") | sed 's|^|./|'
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

# Runs tracer browser specs as Playwright shards side by side against a production build: `ts_verify_browser_shards NAME
# SHARDS SPEC...`. The suites need one worker per test double (they share its owner state, #377), so a long suite is split
# into SHARDS Playwright processes instead of more workers. Each shard has its own test double, ports, web build
# (TRACER_DIST) and evidence folder, so shards share nothing. Each shard's output is printed whole, under NAME, when all have
# ended. The evidence of a failed run (traces, screenshots) is kept and named; it is deleted after a pass.
ts_verify_browser_shards() {
    local name="$1" shards="$2"
    shift 2
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local shard port scratch status=0 pids=() ports=()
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
                    bun x playwright test --fully-parallel --shard="$shard/$shards" "$@"
        ) >"$scratch/$shard/log" 2>&1 &
        pids+=("$!")
    done
    for ((shard = 1; shard <= shards; shard++)); do
        wait "${pids[shard - 1]}" || status=1
        printf -- '--- %s shard %s/%s ---\n' "$name" "$shard" "$shards"
        cat -- "$scratch/$shard/log"
    done
    if [[ "$status" -eq 0 ]]; then rm -rf -- "$scratch"; else printf '%s evidence kept in %s\n' "$name" "$scratch" >&2; fi
    return "$status"
}

# Runs the core screen spec (apps/tracer/test/core-screen.spec.ts) against a production build: the single-terminal screen's
# tree, palette and fonts, and the app shell's materials, sidebar, palette and phone dock at 1440 x 900 and 390 x 844, with
# twelve screenshots. No gate ran it before #1089, so three reds sat on dev for weeks behind the nightly's roll-up issue.
#
# One Playwright process with its own free port pair, web build (TRACER_DIST) and evidence folder, so it shares nothing with the
# Settings shards that run before it. Its evidence is kept and named after a failure, deleted after a pass.
ts_verify_core_screen_browser() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local port scratch status=0
    scratch="$(mktemp -d)" || return 1
    port="$(ts_free_port_pair)" || { rm -rf -- "$scratch"; return 1; }
    mkdir -p "$scratch/evidence"
    (
        cd -- "$repo_dir/apps/tracer" &&
            bun install --frozen-lockfile &&
            bun x playwright install --only-shell chromium &&
            TRACER_TEST_PORT="$port" INFRATERNAL_EVIDENCE_DIR="$scratch/evidence" TRACER_DIST="$scratch/dist" \
                bun x playwright test test/core-screen.spec.ts
    ) || status=1
    if [[ "$status" -eq 0 ]]; then rm -rf -- "$scratch"; else printf 'Core screen browser evidence kept in %s\n' "$scratch" >&2; fi
    return "$status"
}

# Runs the Settings browser specs (apps/tracer/test/settings-*.spec.ts) against a production build in desktop Chromium and the
# phone-sized contexts those specs open. They are part of both gates so a Settings design change cannot leave them stale again
# (#691: 18 of 44 cases had rotted outside the gate). One worker ran its 34 cases in 9.3 min, the scripts lane's longest row
# (#798), so it runs as VERIFY_SETTINGS_SHARDS shards (default 3, 1 gives the old single run).
ts_verify_settings_browser() {
    ts_verify_browser_shards "Settings browser" "${VERIFY_SETTINGS_SHARDS:-3}" test/settings-
}

# Runs the shell parity spec (apps/tracer/test/shell-parity.spec.ts): the app shell against the approved mockup's measures, the
# fit and reach audit at every width from 320 to 2560, the D432 heading hand-off, the window keys, and the phone palette's rows
# (#1092). Only the nightly whole suite ran it before #1092, so 8 cases sat red on dev unseen. Its 72 cases take about 22 min on
# one worker, so it runs as VERIFY_SHELL_PARITY_SHARDS shards (default 4). It sits beside the core screen spec's row (#1089).
ts_verify_shell_parity_browser() {
    ts_verify_browser_shards "Shell parity browser" "${VERIFY_SHELL_PARITY_SHARDS:-4}" test/shell-parity.spec.ts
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
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun run check && bun test ./app-icons.test.ts ./browser-build.test.ts ./chunk-classes.test.ts ./docs-anchors.test.ts ./docs-build.test.ts ./docs-dataset.test.ts ./docs-extras.test.ts ./docs-figure.test.ts ./docs-site.test.ts ./entity-palette.test.ts ./entry-preload.test.ts ./favicon-ico.test.ts ./fingerprint.test.ts ./install-release.test.ts ./install-curl.test.ts ./install-script.test.ts ./install-server.test.ts ./precache.test.ts ./wasm-budget.test.ts ./mock-path-gate.test.ts test/layout-coalescing-review.test.ts test/layout-identity-review.test.ts real/attachment-bookkeeping.test.ts real/restart-namespace.test.ts test/no-overshoot.test.ts test/motion-speed.test.ts test/recovery-ui.test.ts test/recovery-crypto.test.ts test/recovery-rotation.test.ts test/add-passkey.test.ts test/recovery-wait.test.ts test/link-doubt.test.ts test/close-reasons.test.ts test/tls-front.test.ts && bun run build && bun run transfer-budget.ts && bun run mock-path-gate.ts) || return $?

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

    printf '\n==> Core screen browser spec (production build, Chromium)\n'
    ts_verify_core_screen_browser || return $?

    printf '\n==> Shell parity browser spec (production build, Chromium)\n'
    ts_verify_shell_parity_browser || return $?

    # The Rust/TS differential test runs the Rust stream oracle. Build it first, so
    # the test measures decoding and never times out on a cold compile.
    printf '\n==> Rust stream oracle (for the differential test)\n'
    (cd -- "$protocol_dir/../.." && cargo build --quiet -p infraternal-protocol --features desktop --example stream_oracle) || return $?

    printf '\n==> TypeScript protocol tests\n'
    (cd -- "$protocol_dir" && bun test --timeout 30000)
}
