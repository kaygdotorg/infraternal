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
# (#691: 18 of 44 cases had rotted outside the gate). Each run gets its own ports and evidence folder.
ts_verify_settings_browser() {
    local repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
    local port evidence status=0
    port="$(ts_free_port_pair)" || return 1
    evidence="$(mktemp -d)" || return 1
    (
        cd -- "$repo_dir/apps/tracer" &&
            bun install --frozen-lockfile &&
            bun x playwright install --only-shell chromium &&
            TRACER_TEST_PORT="$port" INFRATERNAL_EVIDENCE_DIR="$evidence" bun x playwright test test/settings-
    ) || status=$?
    # Keep the evidence of a failed run (traces, screenshots) and say where it is; delete it after a pass.
    if [[ "$status" -eq 0 ]]; then rm -rf -- "$evidence"; else printf 'Settings browser evidence kept in %s\n' "$evidence" >&2; fi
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

    # Resolve connection suite filenames in the shell: Bun's combined substring
    # filters omitted them despite a green frontend row (#244). A separate run
    # also isolates their browser globals from the canvas fixture globals.
    # The shared UI row already runs the exhaustive theme audit.
    printf '\n==> Tracer compiler and bundle transfer budget\n'
    (cd -- "$repo_dir/apps/tracer" && bun install --frozen-lockfile && bun run check && bun test browser-build.test.ts docs-build.test.ts docs-dataset.test.ts docs-site.test.ts install-release.test.ts install-script.test.ts src/stale-screen.test.ts src/synchronized-output.test.ts src/terminal-fit-lifecycle.test.ts src/account-storage.test.ts src/hints.test.ts test/layout-coalescing-review.test.ts test/layout-identity-review.test.ts real/attachment-bookkeeping.test.ts real/restart-namespace.test.ts src/offline-drawing.test.ts precache.test.ts src/offline-shell-routes.test.ts ../../packages/ui/src/offline-reason.test.ts src/session-notifications.test.ts src/sign-out.test.ts src/canvas ../../packages/ui/src/spring.test.ts test/no-overshoot.test.ts test/motion-speed.test.ts chunk-classes.test.ts test/recovery-ui.test.ts test/recovery-crypto.test.ts test/recovery-rotation.test.ts test/add-passkey.test.ts test/recovery-wait.test.ts test/link-doubt.test.ts test/close-reasons.test.ts src/close-reasons.test.ts src/review-close-log.test.ts src/onboarding-load.test.ts src/approval-link.test.ts src/join-review.test.ts src/key-lifetime.test.ts && bun test ./src/connection*.test.ts && bun test ./src/terminal-queries.test.ts ./src/terminal-query*.test.ts ./src/terminal-write-slices.test.ts && bun run build && bun run transfer-budget.ts) || return $?

    printf '\n==> Settings browser specs (production build, Chromium)\n'
    ts_verify_settings_browser || return $?

    # The Rust/TS differential test runs the Rust stream oracle. Build it first, so
    # the test measures decoding and never times out on a cold compile.
    printf '\n==> Rust stream oracle (for the differential test)\n'
    (cd -- "$protocol_dir/../.." && cargo build --quiet -p infraternal-protocol --features desktop --example stream_oracle) || return $?

    printf '\n==> TypeScript protocol tests\n'
    (cd -- "$protocol_dir" && bun test --timeout 30000)
}
