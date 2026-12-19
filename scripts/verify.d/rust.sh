# Rust checks used by the shared scripts/verify dispatcher.

RUST_GATE_ROWS=()
RUST_GATE_FAILED=0
# Set by rust_run_gate_skippable for exactly one rust_run_gate call. A plain
# shell variable, never exported: a `VAR=yes func` prefix would export it into
# the row's command, and the gate's own self-tests (run inside the privileged
# row) would then see every 77 as SKIP (J276, #378 81610).
RUST_GATE_SKIP_NEXT=no
export -n RUST_GATE_SKIP_NEXT
# Set by rust_run_gate_info for exactly one rust_run_gate call; plain and never
# exported, for the same reason as RUST_GATE_SKIP_NEXT.
RUST_GATE_INFO_NEXT=no
export -n RUST_GATE_INFO_NEXT

rust_run_gate() {
    local name="$1"
    shift
    local result
    local started=$SECONDS
    local skippable=$RUST_GATE_SKIP_NEXT
    local info=$RUST_GATE_INFO_NEXT
    RUST_GATE_SKIP_NEXT=no
    RUST_GATE_INFO_NEXT=no

    printf '\n==> %s\n' "$name"
    if "$@"; then
        result="PASS"
    else
        local exit_code=$?
        # Exit 77 is SKIP only for rows started with rust_run_gate_skippable.
        if [[ $skippable == yes ]] && ((exit_code == 77)); then
            result="SKIP"
        elif [[ $info == yes ]]; then
            # Reported in the table, but the gate still passes (rust_run_gate_info).
            result="INFO FAIL (${exit_code})"
        else
            result="FAIL (${exit_code})"
            RUST_GATE_FAILED=1
        fi
    fi
    RUST_GATE_ROWS+=("${name}|${result}")
    printf '(%s: %ss)\n' "$name" "$((SECONDS - started))"
    # A background lane (rust_lane_start) also reports each row on the gate's own output.
    if [[ -n "${RUST_GATE_LANE:-}" ]]; then
        { printf '[%s lane] %s: %s (%ss)\n' "$RUST_GATE_LANE" "$name" "$result" "$((SECONDS - started))" >&3; } 2>/dev/null || :
    fi
}

# Like rust_run_gate, but exit 77 records SKIP instead of a failure: for rows
# whose command means "nothing to check here" by 77 (the privileged row exits
# 77 when no area is selected). Every other row keeps 77 as FAIL (77), so a
# tool that happens to exit 77 can never read as skipped (J270, #344 81345).
# It goes through rust_run_gate, so anything that stubs that stubs this too.
rust_run_gate_skippable() {
    RUST_GATE_SKIP_NEXT=yes
    rust_run_gate "$@"
}

# Like rust_run_gate, but a failure is recorded as INFO FAIL (n) and does not fail the
# gate. Only for a new row whose red is already known and whose fix is on its way: the
# row shows its number on every run from day one, and becomes a plain rust_run_gate in
# the same commit that lands the fix (or right after it). It goes through rust_run_gate,
# so anything that stubs that stubs this too.
rust_run_gate_info() {
    RUST_GATE_INFO_NEXT=yes
    rust_run_gate "$@"
}

# Doc-comment coverage may never go down (D345): scripts/doc-coverage compares every unit with
# scripts/doc-coverage-baseline.json. The fixture test comes first so a broken scanner cannot
# pass the ratchet by miscounting. Pure python, a few seconds, shared by `quick` and `fast`.
verify_doc_coverage() {
    python3 scripts/test-doc-coverage.py && python3 scripts/doc-coverage --check
}

# Enforce D345 only on changed items; fixtures protect the shared lexer integration.
verify_diff_docs() {
    python3 scripts/test-diff-practices.py &&
        python3 scripts/verify.d/diff-practices.py docs "${VERIFY_QUICK_BASE:-origin/dev}"
}

# The release and deployment scripts' own tests, plus the compression check of staged
# release assets. They used to run before the lanes, outside the summary table; as a
# row they are counted like every other check (#798). secrets_module_test.py proves a
# release web build refuses to ship without the Secrets vault module feature-sets
# expects (#830).
verify_release_deployment() {
    python3 scripts/test-gate.py &&
        python3 scripts/test-merge-train.py &&
        python3 scripts/release/deploy_test.py &&
        python3 scripts/release/secrets_module_test.py &&
        python3 scripts/release/staging_artifacts_test.py &&
        bun test scripts/release/deploy-review.test.ts &&
        (cd -- apps/tracer && bun test ./precompress.test.ts) &&
        python3 scripts/latency_proxy.py self-test --samples 3 --forwarding-only
}

# The web app exactly as a release builds it, with the Secrets vault module, and its
# offline shell budget (#1025). The TypeScript gate's `bun run build` sets no
# TRACER_SECRETS_WASM_DIR, so it measures a shell about 1.25 MB smaller than the one a
# release ships, and the release dry run was the first to see the shell over its 8 MiB
# budget. scripts/release/web-build is the release's own web step: it builds the module
# with scripts/build-secrets-wasm, builds the app with it (the build refuses a shell over
# apps/tracer/precache.ts SHELL_BUDGET_BYTES), and checks the module is in the result.
# The last line reports the shell's size against the budget, so the margin is in every log.
verify_release_web_budget() (
    local scratch
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/w.XXXX")" || return
    trap 'rm -rf -- "$scratch"' EXIT
    scripts/release/web-build "$scratch/web" || return
    # The budget comes from precache.ts itself, so the report can never quote a stale one.
    (cd -- apps/tracer && bun -e '
        import { SHELL_BUDGET_BYTES } from "./precache";
        const { totalBytes } = await Bun.file(process.argv[1]).json();
        console.log(`release offline shell: ${totalBytes} B of ${SHELL_BUDGET_BYTES} B (${SHELL_BUDGET_BYTES - totalBytes} B to spare)`);
    ' "$scratch/web/precache.json")
)

# The standalone mesh harnesses have their own workspaces and lockfiles (#748).
verify_nightly_fuzz() {
    cargo check --locked --manifest-path crates/plugins/mesh/fuzz/Cargo.toml &&
        cargo check --locked --manifest-path crates/infraternal-mesh/fuzz/Cargo.toml &&
        python3 scripts/test-nightly-fuzz.py
}

# Root-only paths complement browser/passkey coverage on the test server (D351).
verify_privileged() {
    python3 scripts/test-verify-privileged.py || return
    # Exit 77 (nothing selected) passes through to rust_run_gate as SKIP.
    scripts/verify-privileged
}

# Run the real carrier fault proof for both engines in every full gate.
# `--functional`: this row proves recovery happens, not how fast. Gate hosts are shared
# and loaded, and the 2 s latency checks failed working paths there (#798, docs/ENGINEERING.md P3).
verify_mesh_carriers() (
    local scratch case
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/m.XXXX")" || return
    trap 'rm -rf -- "$scratch"' EXIT
    cargo build --locked -p infraternal --no-default-features --features mesh-transport-proof || return
    cargo build --locked -p infraternal-plugin-mesh --features relay,test-support \
        --example coordinator_fixture --example relay_fixture || return
    # Every node admits only peers its own roster lists, and the relay node serves only with a
    # signed relay tag there (D491, #801 U5): the test genesis helpers anchor all three nodes
    # in one roster before they start. Examples with unmet required features are skipped by
    # the workspace clippy row, so these two are linted here.
    cargo clippy --locked -p infraternal-roster --features test-only-roster-genesis \
        --example roster_genesis_fixture -- -D warnings || return
    cargo clippy --locked -p infraternal-agent --features test-only-roster-genesis \
        --example roster_host_fixture -- -D warnings || return
    cargo build --locked -p infraternal-roster --features test-only-roster-genesis \
        --example roster_genesis_fixture || return
    cargo build --locked -p infraternal-agent --features test-only-roster-genesis \
        --example roster_host_fixture || return
    # Both helpers carry the marker the static release gate refuses: proof that it survives
    # linking, so a shipped image holding either would be caught.
    local helper
    for helper in roster_genesis_fixture roster_host_fixture; do
        if ! grep -Fqa 'infraternal-test-only-roster-genesis-v1' "$CARGO_TARGET_DIR/debug/examples/$helper"; then
            printf 'the test-only-roster-genesis marker is missing from %s\n' "$helper" >&2
            return 1
        fi
    done
    # GotaTun is the only mesh engine (#260).
    for case in restart-linked-handoff restart-dead-saved-relay candidate-idle \
        successful-handoff unproved-handoff stalled-relay one-way-dead-address; do
        python3 scripts/mesh_nat_censorship_proof.py \
            --model relay --scenario full-cone-both --direct-cuts 1 --direct-case "$case" \
            --skip-direct-idle --functional --scratch "$scratch/gotatun" \
            --binary "$CARGO_TARGET_DIR/debug/infraternal" \
            --coordinator "$CARGO_TARGET_DIR/debug/examples/coordinator_fixture" \
            --relay-fixture "$CARGO_TARGET_DIR/debug/examples/relay_fixture" \
            --roster-genesis-fixture "$CARGO_TARGET_DIR/debug/examples/roster_genesis_fixture" \
            --roster-host-fixture "$CARGO_TARGET_DIR/debug/examples/roster_host_fixture" || return
    done
)

rust_print_summary() {
    local row
    local name
    local result

    printf '\n+---------------------------+--------------+\n'
    printf '| %-25s | %-12s |\n' "Rust gate" "Result"
    printf '+---------------------------+--------------+\n'
    for row in "${RUST_GATE_ROWS[@]}"; do
        IFS='|' read -r name result <<< "$row"
        printf '| %-25s | %-12s |\n' "$name" "$result"
    done
    printf '+---------------------------+--------------+\n'
}

rust_check_static_binary() {
    local target="$1"
    local target_dir="${CARGO_TARGET_DIR:-target}"
    local binary="${target_dir}/${target}/release/infraternal"
    local description
    local size_bytes
    local delta_bytes
    local baseline_bytes
    local expected_machine
    local elf_header
    local program_headers

    if [[ ! -x "$binary" ]]; then
        printf 'expected executable not found: %s\n' "$binary" >&2
        return 1
    fi

    python3 scripts/release/check-production-trust.py "$binary" || return $?

    description="$(file -b "$binary")"
    printf '%s: %s\n' "$binary" "$description"
    if ! grep -Eqi 'statically linked|static-pie linked' <<< "$description"; then
        printf 'file did not identify a static executable: %s\n' "$binary" >&2
        return 1
    fi
    program_headers="$(readelf -l "$binary")" || return $?
    if grep -q 'INTERP' <<< "$program_headers"; then
        printf 'unexpected PT_INTERP in %s\n' "$binary" >&2
        return 1
    fi

    # Keep the last merged measurements for per-slice attribution, not approval.
    case "$target" in
        x86_64-unknown-linux-musl)
            baseline_bytes=28268440
            expected_machine='Advanced Micro Devices X86-64'
            ;;
        aarch64-unknown-linux-musl)
            baseline_bytes=25378504
            expected_machine='AArch64'
            ;;
        *)
            printf 'no static binary size baseline configured for target: %s\n' "$target" >&2
            return 1
            ;;
    esac

    elf_header="$(LC_ALL=C readelf -h "$binary")" || return $?
    if ! grep -Eq "Class:[[:space:]]+ELF64$" <<< "$elf_header" ||
        ! grep -Eq "Machine:[[:space:]]+${expected_machine}$" <<< "$elf_header"; then
        printf 'wrong ELF target: expected %s in %s\n' "$target" "$binary" >&2
        return 1
    fi

    size_bytes="$(stat -c '%s' "$binary")" || return $?
    delta_bytes=$((size_bytes - baseline_bytes))
    printf 'PT_INTERP: absent; size: %s bytes; baseline %s; delta %+d bytes (report only, D243 amended 2026-11-01)\n' \
        "$size_bytes" "$baseline_bytes" "$delta_bytes"
}

rust_check_cli_stub() {
    local binary="$1"
    local mode="$2"
    local output
    local exit_code=0

    output="$("$binary" "$mode" --json 2>&1)" || exit_code=$?
    # The envelope is one compact line per result (D299).
    if [[ "$exit_code" -ne 2 || "$output" != *'"schema_version":1'* || "$output" != *'"state":"unavailable"'* ]]; then
        printf 'unexpected %s stub: exit=%s output=%s\n' "$mode" "$exit_code" "$output" >&2
        return 1
    fi

    printf '%s subcommand: exit 2, versioned JSON unavailable result\n' "$mode"
}

# A group typed alone lists its commands in one envelope and exits 0 (#239): `agent` does too.
rust_check_cli_group() {
    local binary="$1"
    local group="$2"
    local output
    local stderr_file
    local stderr_present=no
    local exit_code=0

    stderr_file="$(mktemp)" || return 1
    output="$("$binary" "$group" --json 2>"$stderr_file")" || exit_code=$?
    [[ ! -s "$stderr_file" ]] || stderr_present=yes
    rm -f "$stderr_file"
    if [[ "$exit_code" -ne 0 || "$stderr_present" != no ]] || ! python3 -c '
import json
import sys

lines = sys.stdin.read().splitlines()
if len(lines) != 1:
    raise SystemExit(1)
result = json.loads(lines[0])
if result.get("schema_version") != 1:
    raise SystemExit(1)
expected = f"{sys.argv[1]} join"
commands = result.get("data", {}).get("commands", [])
if not any(isinstance(command, dict) and command.get("command") == expected for command in commands):
    raise SystemExit(1)
' "$group" <<<"$output" 2>/dev/null; then
        printf 'unexpected %s group: exit=%s, expected one versioned JSON envelope; stderr_present=%s\n' \
            "$group" "$exit_code" "$stderr_present" >&2
        return 1
    fi

    printf '%s group: exit 0, one parsed versioned JSON listing of its commands\n' "$group"
}

# Disabled CLI plugins must leave both their actions and role crates out of the binary.
rust_check_cli_plugin_compile_out() {
    local dependency_tree
    local plugin
    local failed=0
    local plugins=(
        infraternal-agent
        infraternal-mesh
        infraternal-mesh-node
        infraternal-plugin-backup
        infraternal-canvas-model
        infraternal-plugin-canvas
        infraternal-plugin-host-facts
        infraternal-plugin-mesh
        infraternal-plugin-relay
        infraternal-plugin-secrets
        infraternal-plugin-ssh
        infraternal-server
        sqlx
        tokio
    )

    dependency_tree="$(cargo tree --locked --package infraternal --no-default-features --edges normal --prefix none)" || return $?
    for plugin in "${plugins[@]}"; do
        if grep -Fq "${plugin} v" <<<"$dependency_tree"; then
            printf 'disabled CLI plugin dependency remains in the build graph: %s\n' "$plugin" >&2
            failed=1
        fi
    done
    if ((failed)); then
        return 1
    fi

    printf 'disabled CLI plugin dependencies: absent from normal dependency graph\n'
    # Every run counts: a failure in an early run must fail the row, not be hidden by
    # a later run that passes. All three still run, so one log shows every failure.
    cargo test --locked --package infraternal --bin infraternal --no-default-features || failed=1
    # The hidden commands of unbuilt components are compiled out of default builds (D243);
    # the one-source tests for them (D16) run in the build that keeps them (D299 C5).
    cargo test --locked --package infraternal --bin infraternal --features placeholders || failed=1
    cargo test --locked --package infraternal-agent --package infraternal-mesh \
        --package infraternal-plugin-backup --package infraternal-plugin-relay \
        --package infraternal-plugin-ssh --lib --features infraternal-plugin-api/placeholders cli || failed=1
    return "$failed"
}

# The "release feature sets" row (#530) checks each shipping feature graph.
# The workspace Clippy row unifies features and missed a Linux host compile
# failure on dev 6fe482d1e. Keep warnings fatal for the Linux release sets.
# The macOS checks catch missing optional dependencies on the build host.
# The native recipe builds and checks both Mach-O images before signing.
# Run every set even after a failure so one log shows them all.
rust_check_release_feature_sets() {
    local failed=0
    local release_server_cargo_args release_host_cargo_args release_session_cargo_args
    local release_macos_host_cargo_args release_macos_helper_cargo_args
    source scripts/release/feature-sets || return 1
    cargo clippy --locked "${release_server_cargo_args[@]}" -- -D warnings || failed=1
    cargo clippy --locked "${release_host_cargo_args[@]}" -- -D warnings || failed=1
    cargo clippy --locked "${release_session_cargo_args[@]}" -- -D warnings || failed=1
    cargo check --locked "${release_macos_host_cargo_args[@]}" || failed=1
    cargo check --locked "${release_macos_helper_cargo_args[@]}" || failed=1
    return "$failed"
}

# The "test-only features absent" row (#893, D422 as amended, D491). The real-binary
# oracles reach terminals through a stand-in browser that only a debug build with the
# `test-only-fd-browser-peers` feature serves, and proofs anchor their hosts with the
# test genesis helpers that only `test-only-roster-genesis` builds (#801 U5). Both
# refuse to compile when built without debug assertions; this row proves no shipped
# feature graph turns either on and that the
# stand-in (infraternal-test-support) stays out of every shipped dependency graph. The
# roster's `test-support` fixtures (#1134 S0-a) sign rosters with throwaway keys too. They
# cannot refuse optimized builds, because the roster bench runs them in release, so this
# graph check is their guard. Every set is checked even after a failure, so one log shows
# them all. A negative control then builds a graph that does enable `test-support` and
# requires the same check to refuse it, so a format change in `cargo tree` can never turn the
# guard into a silent pass.

# rust_test_only_in_tree NAME FEATURE_TREE PACKAGE_FEATURES prints every test-only switch a
# selection enables, as "<set name>: <reason>" lines on stderr, and returns 1 when it found any.
# FEATURE_TREE is `cargo tree --edges normal,build,features --prefix none`; PACKAGE_FEATURES is
# the same selection printed as one `{p}|{f}` line per package (its enabled features, comma
# separated).
rust_test_only_in_tree() {
    local name=$1 tree=$2 packages=$3 found=0
    if grep -Fq 'test-only-fd-browser-peers' <<<"$tree"; then
        printf '%s: a shipped feature graph enables test-only-fd-browser-peers\n' "$name" >&2
        found=1
    fi
    # The test genesis helpers (#801 U5): throwaway roster signers for proofs only.
    if grep -Fq 'test-only-roster-genesis' <<<"$tree"; then
        printf '%s: a shipped feature graph enables test-only-roster-genesis\n' "$name" >&2
        found=1
    fi
    # The roster fixtures (#1134 S0-a). Read from the roster's own package line, which lists every
    # feature it has enabled whether a dependent or the selection itself turned it on: the feature
    # graph prints a feature node only for a dependency edge, so a selected package's own
    # features never appear there (S0-a r2's negative control passed for that reason). Other
    # crates have unrelated features with the same name, so only the roster's line counts.
    if grep -Eq '^infraternal-roster v[^|]*\|(.*,)?test-support(,|$)' <<<"$packages"; then
        printf '%s: a shipped feature graph enables the roster test-support fixtures\n' "$name" >&2
        found=1
    fi
    if grep -Fq 'infraternal-test-support v' <<<"$tree"; then
        printf '%s: infraternal-test-support is in a shipped dependency graph\n' "$name" >&2
        found=1
    fi
    return "$found"
}

rust_check_test_only_features_absent() {
    local failed=0 name tree packages i
    local -a args
    local release_server_cargo_args release_host_cargo_args release_session_cargo_args
    local release_macos_host_cargo_args release_macos_helper_cargo_args
    source scripts/release/feature-sets || return 1
    for name in release_server_cargo_args release_host_cargo_args release_session_cargo_args \
        release_macos_host_cargo_args release_macos_helper_cargo_args; do
        local -n set="$name"
        args=()
        # `cargo tree` selects packages, not targets: drop any `--bin <name>` pair.
        for ((i = 0; i < ${#set[@]}; i++)); do
            if [[ "${set[i]}" == --bin ]]; then
                i=$((i + 1))
                continue
            fi
            args+=("${set[i]}")
        done
        unset -n set
        tree="$(cargo tree --locked --target all --edges normal,build,features --prefix none "${args[@]}")" || return 1
        packages="$(cargo tree --locked --target all --edges normal,build --prefix none --format '{p}|{f}' "${args[@]}")" || return 1
        rust_test_only_in_tree "$name" "$tree" "$packages" || failed=1
    done
    # Negative control: the same check on a graph that enables the roster fixtures must refuse.
    tree="$(cargo tree --locked --target all --edges normal,build,features --prefix none \
        -p infraternal-roster --no-default-features --features test-support)" || return 1
    packages="$(cargo tree --locked --target all --edges normal,build --prefix none --format '{p}|{f}' \
        -p infraternal-roster --no-default-features --features test-support)" || return 1
    if rust_test_only_in_tree "negative control" "$tree" "$packages" 2>/dev/null; then
        printf 'negative control: a graph enabling the roster test-support fixtures passed the check\n' >&2
        failed=1
    fi
    if ((failed)); then
        return 1
    fi
    printf 'test-only features (browser peer switch, roster genesis helpers, roster test-support fixtures): absent from every shipped feature and dependency graph; the negative control was refused\n'
}

# The real-binary oracles over the stand-in browser (#893). They need the debug-only
# `test-only-fd-browser-peers` feature, which the workspace `test` row leaves off, so
# that row still proves the default build refuses browser peers on an embedded link
# (only_an_authenticated_link_claims_browser_peers). Here the same oracle files build
# with the feature, under the workspace lints, and run.
rust_test_fd_browser_peer_oracles() {
    local -a tests=(agent_daemon agent_queues agent_review agent_sessions cli_sessions
        replay_size replay_size_review session_bounds_review session_exit_events
        session_retention vt_credit vt_reconnect)
    local -a selection=(--locked --package infraternal --features test-only-fd-browser-peers)
    local test
    for test in "${tests[@]}"; do
        selection+=(--test "$test")
    done
    cargo clippy "${selection[@]}" -- -D warnings || return $?
    rust_bounded_cargo_test 3600 "${selection[@]}" || return $?
    # The switch serves browser peers on the embedded link and changes nothing else: the
    # whole no-private-path module (4409 closes, open and screen refusals, and the browser
    # peer claim) runs in the switched build. A filter matching nothing must not pass.
    local summary
    summary="$(rust_bounded_cargo_test 600 --locked --package infraternal-agent \
        --features test-only-fd-browser-peers --lib daemon::no_private_path_tests:: 2>&1)" || {
        printf '%s\n' "$summary" >&2
        return 1
    }
    printf '%s\n' "$summary"
    if ! grep -Eq 'test result: ok\. [1-9][0-9]* passed' <<<"$summary" ||
        ! grep -q 'only_an_authenticated_link_claims_browser_peers \.\.\. ok' <<<"$summary"; then
        printf 'the switched no-private-path tests ran no test or skipped the browser peer claim\n' >&2
        return 1
    fi
    # The binary those oracles ran carries the switch's own marker, which the static gate
    # (check-production-trust.py) refuses: proof that the marker survives linking. The
    # bytes are matched exactly, so another refused marker cannot stand in for this one.
    local binary="${CARGO_TARGET_DIR:-target}/debug/infraternal"
    if [[ ! -x "$binary" ]]; then
        printf 'expected executable not found: %s\n' "$binary" >&2
        return 1
    fi
    if ! grep -Fqa 'infraternal-test-only-fd-browser-peers-v1' "$binary"; then
        printf 'the test-only-fd-browser-peers marker is missing from %s\n' "$binary" >&2
        return 1
    fi
    printf 'test-only-fd-browser-peers marker: present in the debug oracle binary\n'
}

# Fills APPLE_CHECK_ENV with what a Linux `cargo check` for the given Apple
# target triples needs: the Zig-driven C toolchain (see apple-check-cc) as the
# compiler for each triple, Zig caches inside the target, and an SDKROOT that
# stops cc-rs asking xcrun for an SDK (the wrapper drops the -isysroot it then
# adds). The process environment outranks the [env] table in .cargo/config.toml,
# which points these at the Mac-only .cargo/apple-cc.sh. Deleting the target
# cleans up the caches. Shared by the macOS and iOS compile rows.
rust_apple_check_env() {
    local tools zig tool triple var
    scripts/auth-toolchain >/dev/null || return 1
    zig="$CARGO_TARGET_DIR/auth-tools/zig/zig"
    tools="$CARGO_TARGET_DIR/apple-check-tools"
    mkdir -p "$tools" || return 1
    for tool in cc c++ ar ranlib; do
        ln -sfn "$(pwd -P)/scripts/verify.d/apple-check-cc" "$tools/$tool" || return 1
    done
    APPLE_CHECK_ENV=(
        INFRATERNAL_APPLE_CHECK_ZIG="$zig"
        ZIG_GLOBAL_CACHE_DIR="$CARGO_TARGET_DIR/apple-check-zig-cache"
        ZIG_LOCAL_CACHE_DIR="$CARGO_TARGET_DIR/apple-check-zig-cache"
        SDKROOT="$tools"
        DOCS_RS=1
    )
    for triple in "$@"; do
        var="${triple//-/_}"
        APPLE_CHECK_ENV+=("CC_$var=$tools/cc" "CXX_$var=$tools/c++" "AR_$var=$tools/ar" "RANLIB_$var=$tools/ranlib")
    done
}

# The "macOS compile" row (#260, #221, #514). The "release feature sets" row
# checks the macOS feature sets for Linux, so code under cfg(target_os = "macos")
# was never compiled by any gate, and dev's macOS Mesh node stopped building
# unnoticed (an unqualified `PublicKey` in macos_node.rs, J1028). This row runs
# `cargo clippy -- -D warnings` for aarch64-apple-darwin, the only Mac target we
# ship (scripts/macos-release), from the Linux build machines, so it needs no Mac:
# - the two shipping macOS feature sets from scripts/release/feature-sets;
# - the library and test targets of the Mesh, desktop and infraternal agent
#   crates, with the features that switch their macOS modules on, so macOS-only
#   tests are linted too.
# `cargo clippy` still runs build scripts. The C ones get the pinned Zig as their
# macOS compiler (scripts/verify.d/apple-check-cc), and the terminal engine is
# already built by Zig. DOCS_RS makes the Swift bridges of the capture crates and
# of our desktop companion skip their build, as they do on docs.rs: there is no
# Swift on Linux, and Rust code compiles without them. Linking, signing and the
# Swift sources stay with scripts/macos-build-check and scripts/macos-release on
# the Mac. On a Mac the row reports SKIP, because macos-build-check is the
# native check there. It runs every check after a failure, so one log shows all.
rust_check_macos_compile() {
    local failed=0
    local default_check_started default_check_log
    local release_macos_host_cargo_args release_macos_helper_cargo_args
    if [[ "$(uname -s)" != Linux ]]; then
        printf 'SKIP macOS compile: Linux cross-check only; use scripts/macos-build-check on a Mac\n'
        return 77
    fi
    source scripts/release/feature-sets || return 1
    rust_apple_check_env aarch64-apple-darwin || return 1
    local -a env=("${APPLE_CHECK_ENV[@]}")
    local -a clippy=(env "${env[@]}" cargo clippy --locked --target aarch64-apple-darwin)
    "${clippy[@]}" "${release_macos_host_cargo_args[@]}" -- -D warnings || failed=1
    "${clippy[@]}" "${release_macos_helper_cargo_args[@]}" -- -D warnings || failed=1
    "${clippy[@]}" --package infraternal-mesh-node --package infraternal-plugin-mesh \
        --features infraternal-plugin-mesh/agent --lib --tests -- -D warnings || failed=1
    "${clippy[@]}" --package infraternal-agent --features mesh,desktop --lib --tests -- -D warnings || failed=1
    "${clippy[@]}" --package infraternal-plugin-desktop --features desktop --lib --bins --tests -- -D warnings || failed=1
    "${clippy[@]}" --package infraternal-plugin-vnc --lib --tests -- -D warnings || failed=1
    # Cargo defaults are a supported Mac build too. Keep this arm64 check here
    # because the shipping feature sets above do not compile that combination.
    # Warnings in our own crates fail it like the clippy steps above (#1166):
    # before this, four dead items in that combination printed warnings on
    # every run and nobody saw them. Short messages put each diagnostic's
    # file first, relative to the workspace for our crates and for the
    # vendored path crates under vendor/. The vendored crates' upstream
    # warnings (vendor/russh, vendor/russh-sftp) are not ours to fix here, so
    # a warning counts when its file is relative and outside vendor/.
    # -D warnings in RUSTFLAGS and Cargo's build.warnings both apply to every
    # path crate, so they would fail on those vendored warnings.
    default_check_started=$SECONDS
    default_check_log="$(mktemp)" || return 1
    env "${env[@]}" cargo check --locked --message-format short --target aarch64-apple-darwin \
        --package infraternal --bin infraternal 2>&1 | tee "$default_check_log"
    [[ "${PIPESTATUS[0]}" == 0 ]] || failed=1
    if grep -E '^[^ /][^ :]*:[0-9]+:[0-9]+: warning: ' "$default_check_log" |
        grep -v '^vendor/' >/dev/null; then
        printf 'default-feature macOS arm64 check: warnings in workspace crates (above)\n' >&2
        failed=1
    fi
    rm -f -- "$default_check_log"
    printf '(default-feature macOS arm64 check: %ss)\n' "$((SECONDS - default_check_started))"
    return "$failed"
}

# The iOS client crates (#580). The two FFI crates arrive with step F1 of
# docs/design/client-core-split.md; until they exist, the crates that already
# build for iOS stand in, so both rows below have something to check.
# The iPhone's link client (infraternal-link) is checked on its own with the
# features the packet tunnel extension uses: the QUIC link and the join (#580,
# L3). Once the FFI crates exist they pull it in, and this stays as a direct check.
IOS_LINK_FEATURES=quic,join
# Check the features used by the packet path, beyond the default wire models.
IOS_MESH_NODE_FEATURES=engine,mesh-dns,relay
rust_ios_client_crates() {
    local crate
    IOS_CLIENT_CRATES=()
    for crate in infraternal-tunnel-ffi infraternal-client-ffi; do
        [[ -d "crates/$crate" ]] && IOS_CLIENT_CRATES+=("$crate")
    done
    if ((${#IOS_CLIENT_CRATES[@]} == 0)); then
        printf 'NOTE: the iOS FFI crates (infraternal-tunnel-ffi, infraternal-client-ffi) do not exist yet (plan step F1); checking infraternal-protocol and infraternal-mesh, the crates that already build for iOS\n'
        IOS_CLIENT_CRATES=(infraternal-protocol infraternal-mesh)
    fi
}

# The "iOS compile" row (#580, T4). Type-checks the iOS client crates for the
# device and the Simulator from Linux, with the same Zig C toolchain as the
# macOS row, so a break in the Rust or C build shows up without kayg@std.
# The check needs no Apple SDK or link step. We build the shipped static libraries on
# std (scripts/ios, plan step F2). SKIP off Linux.
rust_check_ios_compile() {
    local failed=0 target
    if [[ "$(uname -s)" != Linux ]]; then
        printf 'SKIP iOS compile: Linux cross-check only\n'
        return 77
    fi
    rust_ios_client_crates
    local -a packages=()
    local crate
    for crate in "${IOS_CLIENT_CRATES[@]}"; do packages+=(--package "$crate"); done
    rust_apple_check_env aarch64-apple-ios aarch64-apple-ios-sim || return 1
    for target in aarch64-apple-ios aarch64-apple-ios-sim; do
        env "${APPLE_CHECK_ENV[@]}" cargo check --locked --target "$target" "${packages[@]}" || failed=1
        # The iPhone's link client with the features the extension uses (L3).
        env "${APPLE_CHECK_ENV[@]}" cargo check --locked --target "$target" --package infraternal-link --features "$IOS_LINK_FEATURES" || failed=1
        env "${APPLE_CHECK_ENV[@]}" cargo check --locked --target "$target" --package infraternal-mesh-node --features "$IOS_MESH_NODE_FEATURES" || failed=1
    done
    return "$failed"
}

# Check the shared Windows libraries (#70) with the pinned Rust standard
# library. Cargo reuses the gate's target directory. This set needs no Windows
# SDK or linker, so Linux can check it on every run. The host runtime and its
# native dependencies need a separate toolchain until the port lands.
rust_check_windows_compile() {
    if [[ "$(uname -s)" != Linux ]]; then
        printf 'SKIP Windows compile: Linux cross-check only\n'
        return 77
    fi
    cargo check --locked --target x86_64-pc-windows-msvc --lib \
        --package infraternal-protocol --features infraternal-protocol/desktop \
        --package infraternal-canvas-model \
        --package infraternal-sign-in \
        --package infraternal-plugin-desktop || return
    cargo check --locked --target x86_64-pc-windows-msvc \
        --package infraternal-plugin-vnc --lib --tests
}

# The "iOS dependency guard" row (#580, T3). `cargo tree` for aarch64-apple-ios
# resolves the iOS dependency graph without building anything, so it needs no
# SDK and no linker. scripts/verify.d/ios-dependency-guard.py fails the row when
# openssl, sqlx, libsqlite3-sys, ring or tokio's rt-multi-thread are in it.
# Its own tests run first, so a broken checker cannot pass the row.
rust_check_ios_dependency_guard() {
    local failed=0 crate tree
    python3 scripts/test-ios-dependency-guard.py || return 1
    rust_ios_client_crates
    for crate in "${IOS_CLIENT_CRATES[@]}"; do
        tree="$(cargo tree --locked --target aarch64-apple-ios -e normal,features --prefix none --package "$crate")" || return 1
        printf '%s\n' "$tree" | python3 scripts/verify.d/ios-dependency-guard.py || failed=1
    done
    tree="$(cargo tree --locked --target aarch64-apple-ios -e normal,features --prefix none --package infraternal-link --features "$IOS_LINK_FEATURES")" || return 1
    printf '%s\n' "$tree" | python3 scripts/verify.d/ios-dependency-guard.py || failed=1
    tree="$(cargo tree --locked --target aarch64-apple-ios -e normal,features --prefix none --package infraternal-mesh-node --features "$IOS_MESH_NODE_FEATURES")" || return 1
    printf '%s\n' "$tree" | python3 scripts/verify.d/ios-dependency-guard.py || failed=1
    return "$failed"
}

# Require AWS-LC on native builds (D434) and keep ring out of the browser
# builds too (#755): AWS-LC does not build for wasm32-unknown-unknown, so the
# browser packages use pure-Rust crypto, and ring must not come back through a
# dependency. Resolve the actual Cargo graph: Cargo.lock also lists optional
# dependencies used only by other targets.
rust_check_ring_dependency_guard() {
    local target manifest package failed=0
    for target in \
        x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu \
        x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
        aarch64-apple-darwin x86_64-apple-darwin \
        aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios \
        aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android \
        x86_64-pc-windows-msvc aarch64-pc-windows-msvc x86_64-pc-windows-gnu; do
        rust_require_no_ring "$target" --target "$target" --workspace || failed=1
    done
    # Every package we ship as WebAssembly: the web app's Secrets core, mesh browser peer and
    # roster signer (scripts/build-browser-signer-wasm), and the browser extension's signer
    # (scripts/build-extension-signature-wasm).
    for package in infraternal-secrets-wasm infraternal-browser-peer infraternal-browser-signer infraternal-sig-wasm; do
        rust_require_no_ring "$package (wasm32)" --target wasm32-unknown-unknown --package "$package" || failed=1
    done
    for manifest in fuzz/Cargo.toml crates/infraternal-mesh/fuzz/Cargo.toml crates/plugins/mesh/fuzz/Cargo.toml; do
        rust_require_no_ring "$manifest" --manifest-path "$manifest" || failed=1
    done
    return "$failed"
}

# Check packages with build and dev edges too. Cargo tree must resolve
# successfully even when its inverse lookup would have nothing to print.
rust_require_no_ring() {
    local graph="$1" tree
    shift
    tree="$(cargo tree --locked --all-features --prefix none --format '{p}' "$@")" || return 1
    if grep -q '^ring v' <<<"$tree"; then
        printf 'ring is forbidden in %s (D434)\n' "$graph" >&2
        cargo tree --locked --all-features -i ring "$@" >&2
        return 1
    fi
    printf 'ring absent: %s\n' "$graph"
}

# The "browser wasm32 clippy" row (#801 U5, review P3). The browser mesh peer and the
# roster signer ship only as WebAssembly, and their `wasm` binding modules compile only
# for wasm32, so the workspace clippy row (native) never lints them. Both are linted for
# wasm32 here with their build scripts' settings (no C compiler, the Web Crypto random
# backend). Both packages are checked even after a failure, so one log shows both.
rust_check_browser_wasm_clippy() {
    local package failed=0
    for package in infraternal-browser-peer infraternal-browser-signer; do
        CC_wasm32_unknown_unknown=false AR_wasm32_unknown_unknown=false \
            CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
            cargo clippy --locked --target wasm32-unknown-unknown --package "$package" --lib \
            -- -D warnings || failed=1
    done
    return "$failed"
}

# The "browser core" row (#609). Lints and builds the Secrets unlock core for
# WebAssembly and runs one unlock through the built module in Node, so a change
# that breaks the build, the loader or the module fails here.
rust_check_browser_core() {
    scripts/build-secrets-wasm --check
}

# The "server feature-gated tests compile" row (#798). Type-checks every server
# target with the features no other row enables: mesh-transport-proof,
# staging-trust and parser-checks. The server's native-streams and desktop
# features are gone (#921, D422, D491): no server path reads a screen, so their
# tests went with them. This row only compiles the remaining feature-gated tests.
#
# staging-trust bakes a staging signer into the build and refuses to build without
# INFRATERNAL_STAGING_PUBLIC_KEY, one composite release trust line (#823). The row
# makes one composite key per target directory with the offline `release_key` tool
# and deletes its secret half at once, so the key cannot sign anything and the path
# and contents stay the same between runs (a new key per run would recompile the
# server every time). Nothing built here ships.
rust_check_server_features() {
    local keys key target
    target="$(realpath -m -- "${CARGO_TARGET_DIR:-${VERIFY_TARGET_DIR:-target}}")" || return
    # The build script wants an absolute path.
    keys="$target/staging-check"
    key="$keys/staging.trust"
    if [[ ! -s "$key" ]]; then
        mkdir -p -m 0700 "$keys" || return
        rm -f -- "$keys/staging" "$key"
        cargo build --quiet --locked -p infraternal-sig --example release_key || return
        "$target/debug/examples/release_key" generate "$keys/staging" "$key" staging-check || return
        rm -f -- "$keys/staging"
    fi
    INFRATERNAL_STAGING_PUBLIC_KEY="$key" cargo check --locked -p infraternal-server --all-targets \
        --features mesh-transport-proof,staging-trust,parser-checks
}

# The "server no-mesh clippy" row (#801, #784). The server's shipped feature set and
# the workspace build both turn `mesh` on, so a server built without it was never
# linted: code that only the mesh paths use (the browser mesh lease and relay, the
# coordinator's terminal permit, the relay role) went dead there unseen, and 31 lib
# errors piled up before anyone ran this set (JU5F land run, #801). The row keeps
# every target of the server warning-free with remote, secrets, proxy, cli-plugin,
# ssh, release and canvas on and `mesh` off; credential-proxy and
# mesh-transport-proof turn `mesh` on, so they stay out by definition. Left unlinted
# without mesh: desktop and native-streams (neither turns mesh on), staging-trust and
# parser-checks. The row above lints those four only next to mesh-transport-proof,
# so with mesh on. Widening this row to them waits on its own cost (#801). It only
# lints. Running the server's lib tests under this set too would compile and run the
# whole server suite a second time in this lane's own target, so that waits on a
# measured cost (#801).
rust_check_server_no_mesh() {
    cargo clippy --locked -p infraternal-server --all-targets --no-default-features \
        --features remote,secrets,proxy,cli-plugin,ssh,release,canvas -- -D warnings
}

# The shim's library tests under each shim feature set the product ships (#555).
# Feature-only tests are compiled out of other builds, so a feature set that no
# row runs can ship broken tests, and its `cfg(not(...))` tests never run at all.
# The sets are the shim features each shipped crate enables (scripts/release/feature-sets):
#   ""                                      plain shim, the `cfg(not(host-login))` login tests
#   session-image                           infraternal-session, the early executable
#   session-image,cli,ca-handoff,async-fd   the macOS host, which has no host-login workers
# The host-login set is run by the workspace "test" row, which unifies it, and
# process-per-user has its own "shim process-per-user" row.
# The three run as one pool (rust_test_pooled), side by side: each is ~330 s of the same
# heavy differential tests under another feature set, so one after another they were the host
# lane's longest row (#798). Every set still runs every test once, and a failure in one set
# never hides another's.
rust_shim_feature_sets() {
    local base="--locked --package infraternal-shim --lib --no-fail-fast"
    rust_test_pooled "$base" "$base --features session-image" "$base --features session-image,cli,ca-handoff,async-fd"
}

# D244/#154 checks the shipping provider, never a GNU test executable or C probe.
rust_check_static_key_memory() {
    local target="$1"
    local binary="$2"
    local host="$(uname -m)"

    case "$host:$target" in
        x86_64:x86_64-unknown-linux-musl|aarch64:aarch64-unknown-linux-musl) ;;
        *)
            # Kernel page protection must be checked on the native architecture;
            # an emulator's successful syscall result is not kernel evidence.
            printf 'SKIP key memory: %s (host %s; native execution required)\n' "$target" "$host"
            return 0
            ;;
    esac

    printf 'key memory: %s; memlock=8388608 bytes\n' "$target"
    # The hidden diagnostic succeeds only for initialization=1 (locking and
    # dump exclusion), regardless of the invoking user's development policy.
    prlimit --memlock=8388608 -- "$binary" __key-memory-check
}

# Keep the current Cargo invocation's messages private until the vector consumes them.
rust_static_build_check() (
    local target
    local targets=("x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl")
    local target_dir="${CARGO_TARGET_DIR:-target}"
    local native_binary
    case "$(uname -m)" in
        x86_64) native_binary="${target_dir}/x86_64-unknown-linux-musl/release/infraternal" ;;
        aarch64) native_binary="${target_dir}/aarch64-unknown-linux-musl/release/infraternal" ;;
        *) printf 'unsupported static build host: %s\n' "$(uname -m)" >&2; return 1 ;;
    esac
    local failed=0

    for tool in cargo file readelf stat prlimit python3 bun; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            printf 'required static-build tool is missing: %s\n' "$tool" >&2
            return 1
        fi
    done

    scripts/auth-toolchain || return $?
    scripts/test-auth-toolchain-pin || return $?
    python3 scripts/test-musl-cc.py || return $?
    python3 scripts/test-native-metadata.py || return $?
    python3 scripts/test-rustc-path-layouts.py || return $?
    python3 scripts/test-path-remap-flags.py || return $?
    python3 scripts/release/production_trust_test.py || return $?

    # One Cargo job pool can run work for either target while the other links.
    # Both images must build successfully before the artifact probes below.
    local cargo_messages
    cargo_messages="$(mktemp)" || return 1
    trap 'rm -f -- "$cargo_messages"' EXIT
    scripts/static-cargo build --locked --release --package infraternal \
        --target "${targets[0]}" --target "${targets[1]}" \
        --message-format=json-render-diagnostics >"$cargo_messages" || return $?
    for target in "${targets[@]}"; do
        if [[ "$target" == x86_64-unknown-linux-musl ]]; then
            if [[ "$(uname -m)" == x86_64 ]]; then
                CARGO_TARGET_DIR="$target_dir" python3 scripts/test-openssl-avx512-gcm.py "$cargo_messages" || return $?
            else
                printf 'SKIP x86 AES-GCM runtime vector: host %s; native x86_64 execution required\n' "$(uname -m)"
            fi
        fi
        # Keep every artifact defect, but still exercise both shipping providers.
        rust_check_static_binary "$target" || failed=1
        rust_check_static_key_memory "$target" "${target_dir}/${target}/release/infraternal" || failed=1
    done

    CARGO_TARGET_DIR="$target_dir" python3 scripts/test-static-size.py || failed=1
    # Inspect both freshly built images; iterate never qualifies stale artifacts.
    CARGO_TARGET_DIR="$target_dir" bun test scripts/release/static-metadata-review.test.ts || failed=1
    rust_check_cli_stub "$native_binary" "server" || failed=1
    rust_check_cli_group "$native_binary" "agent" || failed=1
    return "$failed"
)

# Exit status of a gate that refused to start for lack of disk space: EX_TEMPFAIL, "try again
# later". It is never a test result, so callers and people can tell it from a red gate.
RUST_NO_SPACE_EXIT=75

# Refuses to start a heavy gate (a lane, `fast` or `iterate`) when the filesystem that holds
# <directory> (the Cargo target) has less than VERIFY_MIN_FREE_GIB GiB free (default 40;
# 0 turns the check off). Usage: rust_require_free_space <what> <directory>.
#
# Why (#798): one lane writes tens of GiB into its target. Lanes that started on an almost
# full build-std filled `/` to 0 bytes several times on 2026-12-09, and every build and test
# on the host then failed with ENOSPC errors that looked like real failures (spec timeouts,
# failed saves). Refusing up front gives one clear message instead, and leaves the space to
# the lanes already running. The default is one lane's target as measured on build-std that
# day (28-37 GiB per live lane, #798) plus a little headroom.
# `df -P` is the portable form: it also works on the Macs, where GNU `--output` is missing.
rust_require_free_space() {
    local what="$1" directory="$2" minimum="${VERIFY_MIN_FREE_GIB:-40}" available_kib free_gib mount
    [[ "$minimum" =~ ^[0-9]+$ ]] || {
        printf 'VERIFY_MIN_FREE_GIB must be a whole number of GiB, not %q\n' "$minimum" >&2
        return 2
    }
    ((minimum > 0)) || return 0
    # The target may not exist yet: measure the nearest directory that does.
    while [[ ! -d "$directory" && "$directory" != / ]]; do directory="$(dirname -- "$directory")"; done
    read -r available_kib mount < <(df -Pk -- "$directory" | awk 'NR == 2 { print $4, $6 }') || :
    if [[ ! "$available_kib" =~ ^[0-9]+$ ]]; then
        # An unreadable answer must not block every gate; say so and go on.
        printf 'WARNING: could not read free space for %s; starting %s without the disk check\n' \
            "$directory" "$what" >&2
        return 0
    fi
    free_gib=$((available_kib / 1024 / 1024))
    if ((free_gib < minimum)); then
        printf 'NOT STARTING %s: %s GiB free on %s (holds %s); it needs at least %s GiB (VERIFY_MIN_FREE_GIB). Free space or wait for running builds, then retry (#798).\n' \
            "$what" "$free_gib" "$mount" "$directory" "$minimum" >&2
        return "$RUST_NO_SPACE_EXIT"
    fi
}

# Runs a command with a hang bound of <seconds> when `timeout` exists (it is missing on
# some Macs). Usage: rust_within <seconds> <command>... The exit is 124 or 137 at the bound.
rust_within() {
    local limit="$1"
    shift
    if command -v timeout >/dev/null; then
        timeout --kill-after=30 "$limit" "$@"
    else
        "$@"
    fi
}

# Runs `cargo test <args>` with a hang bound around the TEST RUN only (#509, #596).
# Usage: rust_bounded_cargo_test <seconds> <cargo test args>...
# The build comes first, untimed (`--no-run`): a cold compile on a loaded host can
# take most of the budget, and a timeout that covers it reports a slow build as a
# hung test (exit 124, seen once on a busy compute01). The timeout then starts on
# an up-to-date build, so it measures only what it is meant to catch: a test
# binary that never ends. Failure of the build keeps cargo's own exit code.
rust_bounded_cargo_test() {
    local limit="$1"
    shift
    cargo test "$@" --no-run || return $?
    if command -v timeout >/dev/null; then
        timeout --kill-after=30 "$limit" cargo test "$@"
    else
        cargo test "$@"
    fi
}

# The `test` row (#509, #596, #789). Runs every workspace test binary, even after one
# fails, and lists the failing tests and binaries at the end because the log is huge.
#
# Cargo runs test binaries strictly one after another, and ours mostly wait (servers,
# PTYs, timers): on dev-02 that serial run was 19 of the row's 23 minutes (#789). So
# the row runs in three steps, all on one unified `--workspace` build:
#   1. build every test binary (`--no-run`), untimed, so a slow compile on a busy host
#      is never reported as a hung test;
#   2. a recording pass: the same `cargo test --workspace --no-fail-fast`, with Cargo's
#      test runner set to scripts/verify.d/test-pool.py. Cargo starts it once per binary
#      with that binary's exact command, cwd and environment, and it only writes them
#      down. Doc tests (built by rustdoc outside the target) run at once, as before;
#   3. test-pool.py starts the recorded binaries VERIFY_TEST_JOBS at a time (default:
#      half the cores, 2 to 8; 1 gives the old one-after-another order).
# Steps 2 and 3 share the hang bound (VERIFY_TEST_TIMEOUT, 5400 s, three times a
# measured 30-minute serial run). If it is reached the exit is 124 or 137 and the tests
# that never reported a result are listed (#596). Otherwise the row fails with Cargo's
# code (101) when the recording pass or any binary failed.
rust_test_workspace() {
    rust_test_pooled "--workspace --locked --no-fail-fast"
}

# Runs one or more `cargo test` selections as ONE pool, the way the `test` row does (see
# above): each argument is one selection's Cargo arguments, space-separated (no argument may
# contain a space). Every selection is built first, then recorded, then all their binaries run
# side by side, so selections that build the same crate with different features overlap
# instead of waiting on each other (#798). The hang bound, failure list and exit codes are the
# test row's. Usage: rust_test_pooled "<cargo test args>"...
rust_test_pooled() {
    local log records status=0 limit="${VERIFY_TEST_TIMEOUT:-5400}" started host runner_variable remaining
    local selection selections=("$@")
    log="$(mktemp)" || return 1
    records="$(mktemp -d)" || return 1
    host="$(cargo -vV | sed -n 's/^host: //p')"
    runner_variable="CARGO_TARGET_$(tr 'a-z.-' 'A-Z__' <<<"$host")_RUNNER"
    # The recording runner takes the place of any runner configured for the host, which the
    # pool would then skip. None is configured today; refuse rather than drop one silently.
    if grep -sqE '^[[:space:]]*runner[[:space:]]*=' .cargo/config.toml "${CARGO_HOME:-$HOME/.cargo}/config.toml" \
        "${CARGO_HOME:-$HOME/.cargo}/config"; then
        printf 'a Cargo runner is configured; the test pool cannot keep it (#789). Set it as %s instead.\n' \
            "$runner_variable" >&2
        rm -rf -- "$log" "$records"
        return 1
    fi
    {
        local arguments
        for selection in "${selections[@]}"; do
            read -ra arguments <<<"$selection"
            cargo test "${arguments[@]}" --no-run || exit $?
        done
        started=$SECONDS
        local record_status=0 pool_status=0
        for selection in "${selections[@]}"; do
            read -ra arguments <<<"$selection"
            (
                export VERIFY_TEST_RECORD_DIR="$records" VERIFY_TEST_RUNNER_VARIABLE="$runner_variable"
                export VERIFY_TEST_PRIOR_RUNNER="${!runner_variable:-}"
                export "$runner_variable=$(pwd -P)/scripts/verify.d/test-pool.py"
                remaining=$((limit - (SECONDS - started)))
                ((remaining > 0)) || remaining=1
                rust_within "$remaining" cargo test "${arguments[@]}"
            ) || {
                local code=$?
                ((code == 124 || code == 137)) && exit "$code"
                record_status=$code
            }
        done
        if ((record_status == 124 || record_status == 137)); then
            exit "$record_status"
        fi
        remaining=$((limit - (SECONDS - started)))
        ((remaining > 0)) || remaining=1
        rust_within "$remaining" python3 scripts/verify.d/test-pool.py run "$records" || pool_status=$?
        ((pool_status == 0)) || exit "$pool_status"
        exit "$record_status"
    } 2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    if ((status != 0)); then
        printf '\n--- failing tests (#509) ---\n'
        { grep -E '^test .+ \.\.\. FAILED$|^error: test failed' "$log" | sort -u; } || :
        printf -- '--- end of failing tests ---\n'
    fi
    if ((status == 124 || status == 137)); then
        printf '\nTEST RUN STOPPED (exit %s; hang bound %s s, VERIFY_TEST_TIMEOUT). Slow tests with no result:\n' \
            "$status" "$limit"
        awk '/^test .* has been running for over/ { slow[$2] = 1 }
             /^test .* \.\.\. / { delete slow[$2] }
             END { for (name in slow) print "  " name }' "$log"
    fi
    rm -rf -- "$log" "$records"
    return "$status"
}

# Run one exact test and fail unless it really ran and passed. A filter that matches nothing
# still ends "test result: ok. 0 passed", so a test compiled out by a missing feature would pass
# the row silently (#801: the desktop umask test needs `--features desktop`, and ran 0 tests
# without it). Usage: rust_test_exact_one <cargo test args...> -- <test path>.
rust_test_exact_one() {
    local log status=0
    log="$(mktemp)" || return 1
    cargo test --locked "$@" --exact 2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    if [[ "$status" == 0 ]] && ! grep -q '^test result: ok\. 1 passed;' "$log"; then
        printf 'the exact test filter matched no test: %s\n' "$*" >&2
        status=1
    fi
    rm -f -- "$log"
    return "$status"
}

# Start separate test processes so the strict mask never affects other gate rows (#612).
rust_test_strict_umask() (
    umask 0077
    rust_test_exact_one -p infraternal-plugin-desktop --features desktop --lib \
        -- cross_user::tests::base_folder_is_private_and_never_repaired &&
        rust_test_exact_one -p infraternal-plugin-release --lib \
            -- latest::tests::startup_reclaims_only_owned_inactive_private_metadata
)

# The reporter's fixtures must also work for a runner with a private default mask (#612).
test_nightly_browser_reporter() (
    umask 0077
    python3 scripts/test-nightly-browser-suite.py
)

# Lane rows: each lane function runs its rows with rust_run_gate, in this order.
# rust_verify_fast runs the lanes side by side on one host (D481, #789); CI runs each
# lane as its own job, on its own runner slot (`scripts/verify lane <name>`, #798).
# The split follows what a row builds, so lanes rarely wait for each other's Cargo lock:
#   tests   the workspace debug build: clippy and the `test` row, the gate's longest
#           chain, alone so nothing queues behind it;
#   host    the other host-target rows with their own feature sets (shim, VNC,
#           privileged, mesh, fixtures). On one host it runs after `tests` in the same
#           target and reuses that build;
#   cross   other targets and feature graphs, in a nested target of their own
#           ($target/lanes/cross, deleted with the gate's target): compile-outs, macOS,
#           iOS, Windows, WebAssembly and the two static release builds;
#   scripts Python, Bun and Nix checks, then the TypeScript gate. They build little.
# RUST_LANES lists them; a lane added here must be added there and to the gate
# workflow callers (.forgejo/workflows/gate.yml and gate-branch.yml);
# scripts/test-verify-architecture.py checks all three.
# Mode "final" (scripts/verify fast) is the full gate. Mode "iterate" (scripts/verify
# iterate) runs every check except the static release builds and what only they can
# check (linkage, D244 key heap, D243 size) and the other final-only rows below.
RUST_LANES=(tests host cross scripts)

# Builds the SSH plugin's recovery helper the way its tests would, and hands them its path.
#
# The ssh tests (common::runtime_helper) otherwise run `cargo build --profile test --example
# recovery-helper` themselves, in the middle of the test run: that waits on the target's
# Cargo lock behind any other build, and recompiled the ssh crate with its default features
# (150 s cold in recovery_support, #798 T798-plugins). This row used to build the `dev`
# profile, so the tests still rebuilt it. Now it builds the same profile and features and
# exports INFRATERNAL_TEST_RUNTIME_HELPER, which runtime_helper() uses as is, for the rows
# that follow in this shell.
rust_build_ssh_runtime_helper() {
    local messages helper
    messages="$(cargo build --locked --profile test --message-format=json-render-diagnostics \
        -p infraternal-plugin-ssh --example recovery-helper)" || return
    helper="$(python3 -c '
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message["target"]["name"] == "recovery-helper" and message.get("executable"):
        print(message["executable"])
' <<<"$messages")"
    if [[ ! -x "$helper" ]]; then
        printf 'no recovery-helper executable in the Cargo output\n' >&2
        return 1
    fi
    export INFRATERNAL_TEST_RUNTIME_HELPER="$helper"
    printf 'INFRATERNAL_TEST_RUNTIME_HELPER=%s\n' "$helper"
}

# The tests lane; see above.
rust_lane_tests() {
    rust_run_gate "clippy" cargo clippy --workspace --all-targets --locked -- -D warnings
    rust_run_gate "SSH runtime test helper" rust_build_ssh_runtime_helper
    rust_run_gate "test" rust_test_workspace
}

# The host lane; see above.
rust_lane_host() {
    # Three groups side by side (#798): their builds share the target's Cargo lock, but the
    # shim test runs (minutes each, mostly one thread) overlap with everything else.
    rust_run_groups "$1" host_shim_ppu host_shim_sets host_rest
}

# Host lane, group 1. The shared host (#205) patches the native engine and its allocator;
# the workspace run builds neither. Its shim lib tests are the gate.
rust_lane_host_shim_ppu() {
    rust_run_gate "shim process-per-user" cargo test --locked --package infraternal-shim --features process-per-user --lib
    # The workspace clippy row never builds this feature set, so its lints went unchecked
    # and 10 errors reached dev (T798-rust-rest, #798).
    rust_run_gate "shim process-per-user clippy" cargo clippy --locked --package infraternal-shim \
        --features process-per-user --lib --tests -- -D warnings
}

# Host lane, group 2.
rust_lane_host_shim_sets() {
    rust_run_gate "shim feature sets" rust_shim_feature_sets
}

# Host lane, group 3.
rust_lane_host_rest() {
    local mode="$1"
    # Workspace feature unification enables remote and hides unused local-server code (#912).
    rust_run_gate "server default clippy" cargo clippy --locked --package infraternal-server --lib --tests -- -D warnings
    # This probe is opt-in and stays outside the release feature sets.
    rust_run_gate "VNC Apple account probe" cargo test --locked --package infraternal-plugin-vnc --features apple-login
    rust_run_gate "SSH inode reuse fixture" scripts/test-ssh-inode-reuse
    if [[ "$mode" == final ]]; then
        rust_run_gate_skippable "privileged integration" verify_privileged
        rust_run_gate "mesh carrier recovery" verify_mesh_carriers
        rust_run_gate "nightly fuzz reporter" verify_nightly_fuzz
        rust_run_gate "strict umask fixtures" rust_test_strict_umask
    fi
    # Last, after every row that rebuilds $CARGO_TARGET_DIR/debug/infraternal without the
    # stand-in browser switch (privileged integration and mesh carrier recovery build package
    # infraternal there too). The oracle test binaries a gate leaves behind run that path, so
    # it must still be the switched build when the gate ends: an oracle rerun against the
    # mesh-proof build had every terminal.open refused (#974 take 2, #1006).
    rust_run_gate "stand-in browser oracles" rust_test_fd_browser_peer_oracles
}

# The cross lane; see rust_lane_host. Its caller points CARGO_TARGET_DIR at the nested target.
rust_lane_cross() {
    local mode="$1"
    rust_run_gate "CLI plugin compile-out" rust_check_cli_plugin_compile_out
    # The Linux shim entry point is absent from the workspace build (#914).
    rust_run_gate "session payload" cargo check --locked --package infraternal --features session-payload --all-targets
    rust_run_gate "release feature sets" rust_check_release_feature_sets
    # The server without `mesh`, which no shipped graph builds (#801).
    rust_run_gate "server no-mesh clippy" rust_check_server_no_mesh
    rust_run_gate "test-only features absent" rust_check_test_only_features_absent
    # cfg(target_os = "macos") code, type-checked from Linux; SKIP on a Mac (#260).
    rust_run_gate_skippable "macOS compile" rust_check_macos_compile
    # iPhone targets, type-checked from Linux (#580).
    rust_run_gate_skippable "iOS compile" rust_check_ios_compile
    rust_run_gate_skippable "Windows compile" rust_check_windows_compile
    # The Secrets core as the web app runs it (#609).
    rust_run_gate "browser core" rust_check_browser_core
    # The browser peer and roster signer, linted as the WebAssembly they ship as.
    rust_run_gate "browser wasm32 clippy" rust_check_browser_wasm_clippy
    if [[ "$mode" == final ]]; then
        rust_run_gate "probe release exclusion" python3 scripts/test-runtime-probe-gating.py
        rust_run_gate "static builds" rust_static_build_check
    fi
}

# The scripts lane; see rust_lane_host.
rust_lane_scripts() {
    local mode="$1"
    # Nothing here is cached by a warm target: the time is serial Python and Bun work
    # (release publication ~3 min, Mac signing ~2 min, extension ~2 min). So the lane
    # runs three groups side by side, balanced by measured time (#798).
    rust_run_groups "$mode" scripts_release scripts_checks scripts_web
}

# Scripts lane, group 1: Nix inputs, migrations, release and latency tooling.
rust_lane_scripts_release() {
    rust_run_gate "artifact size gate" python3 scripts/verify.d/evidence-size.py
    rust_run_gate "release deployment checks" verify_release_deployment
    rust_run_gate "Nix Cargo vendoring" scripts/check-nix-vendor
    # Pinned inputs of the shipped Nix package; cached unless a pin moved (#476).
    rust_run_gate "Nix release inputs" scripts/check-nix-release-inputs
    rust_run_gate "migration names" python3 scripts/verify.d/migration-names.py
    rust_run_gate "migration tooling tests" python3 scripts/test-migration-names.py
    rust_run_gate "migration fixture" python3 scripts/build-migration-fixture.py --check
    rust_run_gate "real-binary fixture paths" python3 scripts/test-agent-fixture.py
    rust_run_gate "latency report (D375)" python3 scripts/test-latency-report.py
    rust_run_gate "latency fixture (D375)" python3 scripts/test-verify-latency.py
    rust_run_gate "nightly latency run" python3 scripts/test-nightly-latency.py
    rust_run_gate "Traefik component manifest" python3 -m unittest discover -s scripts/release -p traefik_component_test.py
    rust_run_gate "release component publication" python3 scripts/release/test.py
    # The Worker signs with the shared composite signer as wasm (#823); build it first.
    rust_run_gate "release signer" bash -c 'scripts/build-release-signer-wasm >/dev/null && bun test scripts/release/worker.test.ts'
    # Blocking: the release shell must fit its budget before anything lands (#1025, #1005).
    rust_run_gate "release web build and offline shell budget" verify_release_web_budget
}

# Scripts lane, group 2: formatting, lints, policy ratchets and the kits' own tests.
rust_lane_scripts_checks() {
    local mode="$1"
    rust_run_gate "fmt" cargo fmt --all --check
    rust_run_gate "VT native fmt" zig fmt --check crates/infraternal-shim/native/*.zig
    # What must stay out of the iPhone dependency graph (#580).
    rust_run_gate "iOS dependency guard" rust_check_ios_dependency_guard
    # Native and fuzz builds use AWS-LC only, never ring (D434, #755). A cargo tree check like the one above.
    rust_run_gate "native and fuzz crypto providers" rust_check_ring_dependency_guard
    # No server terminal open, attach or relay entry may become reachable again while the
    # dead relay is deleted (#893, D422 as amended, D491). Source-only; the tests prove the
    # guard fails on each regression it names.
    rust_run_gate "terminal relay guard" python3 scripts/verify.d/terminal-relay-guard.py
    rust_run_gate "terminal relay guard tests" python3 scripts/test-terminal-relay-guard.py
    # The head-to-head kit is versioned here, so its own tests gate every change (#260).
    rust_run_gate "head-to-head kit tests" python3 -m unittest discover -s research/head-to-head/kit -p "test_*.py"
    # The Mac signing script runs here against stand-ins for Apple's tools (D321, #580).
    rust_run_gate "staged Mac signing" python3 scripts/release/sign_staged_test.py
    rust_run_gate "cargo-deny" cargo deny check
    # A Rust check, but arch-neutral and short when warm, so it sits in the lane with slack.
    rust_run_gate "server feature-gated tests compile" rust_check_server_features
    rust_run_gate "gate architecture" python3 scripts/test-verify-architecture.py
    rust_run_gate "doc coverage ratchet" verify_doc_coverage
    rust_run_gate "shape lints off (D351)" python3 scripts/test-shape-lints.py
    rust_run_gate "doc comments on diff" verify_diff_docs
    rust_run_gate "fixed test waits" python3 scripts/verify.d/diff-practices.py sleeps "${VERIFY_QUICK_BASE:-origin/dev}"
    # The owner's standing rule "no middle dots anywhere" (TASTE, 2026-12-09, #691): whole-repo, about a second.
    rust_run_gate "no middle dots" python3 scripts/verify.d/no-middle-dot.py
    # The first-anchor contract's vectors are the generator's exact output (#897 FA1); stdlib only, under a second.
    rust_run_gate "first-anchor vectors" python3 contracts/vectors/first-anchor/test_generate.py
    # The Secrets write-proof signature vector, checked again with the stdlib composite reference (#830, D434).
    rust_run_gate "write-proof signature vector" python3 contracts/vectors/secrets/test_signature_vector.py
    if [[ "$mode" == final ]]; then
        rust_run_gate "nightly browser suite reporter" test_nightly_browser_reporter
        # The nightly `up` join proof on compute01 (#580): its decisions and root-script invariants, no host.
        rust_run_gate "nightly up-approval run" python3 scripts/test-nightly-up-approval.py
    fi
}

# Scripts lane, group 3: the web rows. They stay in one group, in order, because the tracer
# unit suite and the TypeScript gate both run `bun install` in apps/tracer.
rust_lane_scripts_web() {
    rust_run_gate "tracer unit suite" ts_verify_units
    # Proves the unit suite's catch-all run of unrowed tracer tests can go red and refuses cargo files (#959).
    rust_run_gate "tracer unrowed-test self-check" ts_verify_unrowed_selfcheck
    rust_run_gate "browser extension tests" extension_verify_units
    # Shared UI, protocol and tracer checks, the production web build and its Settings specs (ts.sh).
    rust_run_gate "TypeScript gate" ts_verify_fast
}

# Runs lane functions ("groups") side by side in the current target and adds their rows
# to this shell's summary; each group's log follows once all have ended. For lanes whose
# rows build little and wait on single-threaded tools. Usage: rust_run_groups <mode> <group>...
rust_run_groups() {
    local mode="$1" dir group pids=() pid
    shift
    dir="$(mktemp -d)" || return 1
    for group in "$@"; do
        rust_lane_start "$group" "$mode" "$dir" "${CARGO_TARGET_DIR:-${VERIFY_TARGET_DIR:-target}}" "$group"
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do wait "$pid" || :; done
    for group in "$@"; do
        printf '\n==> %s group log\n' "$group"
        cat -- "$dir/$group.log"
        rust_lane_collect "$group" "$dir"
    done
    rm -rf -- "$dir"
}

# Runs one lane function, or several in order, in the background: output goes to
# <dir>/<label>.log, a one-line result per row goes to the gate's own output as it ends
# (fd 3), and its rows and wall time to <dir>/<label>.rows for rust_verify_fast.
# RUST_GATE_LANE is a plain shell variable, never exported, so row commands never see it.
# Usage: rust_lane_start <label> <mode> <dir> <target> <lane>...
rust_lane_start() {
    local label="$1" mode="$2" dir="$3" target="$4"
    shift 4
    {
        RUST_GATE_LANE="$label"
        rust_lane_run "$label" "$mode" "$dir" "$target" "$@"
    } 3>&1 >"$dir/$label.log" 2>&1 &
}

# Runs lane functions in order in this shell with a fresh row list, then saves the rows.
# Usage: rust_lane_run <label> <mode> <dir> <target> <lane>...
rust_lane_run() {
    local label="$1" mode="$2" dir="$3" target="$4" lane started=$SECONDS
    shift 4
    RUST_GATE_ROWS=()
    RUST_GATE_FAILED=0
    for lane in "$@"; do
        CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$target" "rust_lane_$lane" "$mode"
    done
    rust_lane_save "$label" "$dir" $((SECONDS - started))
}

# Writes the current lane's rows (name|result per line) and its wall time for the summary.
rust_lane_save() {
    local lane="$1" dir="$2" seconds="$3" row
    {
        printf 'lane|%s|%s|%s\n' "$lane" "$seconds" "$RUST_GATE_FAILED"
        for row in "${RUST_GATE_ROWS[@]}"; do printf '%s\n' "$row"; done
    } >"$dir/$lane.rows"
}

# Adds one saved lane's rows to this shell's summary; a lane that saved nothing failed.
rust_lane_collect() {
    local lane="$1" dir="$2" line kind name seconds failed
    if [[ ! -s "$dir/$lane.rows" ]]; then
        RUST_GATE_ROWS+=("${lane} lane|FAIL (no result)")
        RUST_GATE_FAILED=1
        return
    fi
    while IFS= read -r line; do
        if [[ "$line" == lane\|* ]]; then
            IFS='|' read -r kind name seconds failed <<<"$line"
            RUST_GATE_LANE_TIMES+=("${name} ${seconds}s")
            ((failed == 0)) || RUST_GATE_FAILED=1
        else
            RUST_GATE_ROWS+=("$line")
        fi
    done <"$dir/$lane.rows"
}

# Runs the whole gate on one host: three groups side by side (tests then host in the
# gate's target, cross in its nested target, scripts), then the row that needs two
# groups' output, then one summary of every row. VERIFY_LANES=0 runs the same groups one
# after another (same rows, same targets), for a host short of memory or for reading a
# log. The tests+host group prints live; the other two logs follow it in full, and each
# of their rows prints one "[lane] row: result" line as it ends.
rust_verify_fast() {
    local mode="${1:-final}"
    local target="${CARGO_TARGET_DIR:-${VERIFY_TARGET_DIR:-target}}"
    local cross_target="$target/lanes/cross"
    local dir label
    dir="$(mktemp -d)" || return 1

    RUST_GATE_ROWS=()
    RUST_GATE_FAILED=0
    RUST_GATE_LANE_TIMES=()
    if [[ "${VERIFY_LANES:-1}" == 0 ]]; then
        rust_lane_start tests+host "$mode" "$dir" "$target" tests host
        wait "$!" || :
        rust_lane_start cross "$mode" "$dir" "$cross_target" cross
        wait "$!" || :
        rust_lane_start scripts "$mode" "$dir" "$target" scripts
        wait "$!" || :
        for label in tests+host cross scripts; do
            printf '\n==> %s lane log\n' "$label"
            cat -- "$dir/$label.log"
        done
    else
        rust_lane_start cross "$mode" "$dir" "$cross_target" cross
        local cross_pid=$!
        rust_lane_start scripts "$mode" "$dir" "$target" scripts
        local scripts_pid=$!
        (rust_lane_run tests+host "$mode" "$dir" "$target" tests host) || :
        wait "$cross_pid" || :
        wait "$scripts_pid" || :
        for label in cross scripts; do
            printf '\n==> %s lane log\n' "$label"
            cat -- "$dir/$label.log"
        done
    fi
    for label in tests+host cross scripts; do
        rust_lane_collect "$label" "$dir"
    done
    # Needs the cross lane's static binary and the scripts lane's production web build.
    # The browser extension row needs the same two, so it runs here too (#580).
    if [[ "$mode" == final ]]; then
        CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$cross_target" \
            rust_run_gate "hidden browser app work" verify_hidden_work
        CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$cross_target" \
            rust_run_gate "browser extension end to end" verify_extension_e2e
    fi
    rm -rf -- "$dir"
    rust_print_summary
    printf 'lane wall times: %s\n' "${RUST_GATE_LANE_TIMES[*]}"

    return "$RUST_GATE_FAILED"
}

# Runs ONE lane of the full gate, in the foreground, with its own summary: how CI spreads
# the gate over several runner slots (`scripts/verify lane <name>`, #798). Each lane gets
# the whole target directory to itself, so nothing is nested. The cross lane also runs
# the hidden browser row, building the production web app itself first, because no other
# lane's output is on its host, and then the browser extension row on that same build.
# Every lane together runs exactly the rows of rust_verify_fast "final" (scripts/test-verify-architecture.py checks it).
rust_verify_lane() {
    local lane="$1"
    local target="${CARGO_TARGET_DIR:-${VERIFY_TARGET_DIR:-target}}"
    local known
    for known in "${RUST_LANES[@]}"; do
        [[ "$known" != "$lane" ]] || break
    done
    if [[ "$known" != "$lane" ]]; then
        printf 'unknown gate lane: %s (lanes: %s)\n' "$lane" "${RUST_LANES[*]}" >&2
        return 2
    fi
    RUST_GATE_ROWS=()
    RUST_GATE_FAILED=0
    local started=$SECONDS
    CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$target" "rust_lane_$lane" final
    if [[ "$lane" == cross ]]; then
        CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$target" \
            rust_run_gate "hidden browser app work" verify_hidden_work_standalone
        # Reuses the web build the row above just made and the lane's static binary (#580).
        CARGO_TARGET_DIR="$target" VERIFY_TARGET_DIR="$target" \
            rust_run_gate "browser extension end to end" verify_extension_e2e
    fi
    rust_print_summary
    printf 'lane %s wall time: %ss\n' "$lane" "$((SECONDS - started))"
    return "$RUST_GATE_FAILED"
}

# The hidden browser row when the scripts lane's web build is not on this host: build the
# production web app the same way the TypeScript gate does, then run the row.
verify_hidden_work_standalone() {
    (cd -- apps/tracer && bun install --frozen-lockfile && bun run build) && verify_hidden_work
}
