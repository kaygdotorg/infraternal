#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the Nix release package's web app from prebuilt browser modules (#830).
#
#   bash nix/build-web.sh <search module dir> <vault module dir or "">
#
# Run from the source root, with apps/tracer/node_modules already in place. The output is
# apps/tracer/dist. nix/package.nix builds both modules in their own derivations (they need
# cargo; the web build must not) and passes their store paths here.
#
# The checks are the release path's own (scripts/release/secrets_module.py): when
# scripts/release/feature-sets expects the Secrets vault module, a missing or incomplete
# module folder is refused before the build, and a built app without both content-hashed
# files is refused after it. So a Nix-built server can no more ship without Secrets than a
# release built by scripts/release/web-build can.
set -euo pipefail
[[ $# == 2 ]] || { printf 'usage: nix/build-web.sh <search dir> <vault module dir or "">\n' >&2; exit 2; }
search="$1" secrets="$2"
staging="$(mktemp -d)"
trap 'rm -rf -- "$staging"' EXIT
check=(python3 scripts/release/secrets_module.py)
# The web build copies these folders with their modes, then writes compression sidecars
# into the copies: stage writable copies of the read-only store paths first.
bash nix/stage-search-assets.sh "$search" "$staging/search"
export TRACER_SEARCH_ASSETS="$staging/search"
if [[ -n "$secrets" ]]; then
    bash nix/stage-search-assets.sh "$secrets" "$staging/secrets"
    export TRACER_SECRETS_WASM_DIR="$staging/secrets"
else
    unset TRACER_SECRETS_WASM_DIR
fi
"${check[@]}" check-source
(cd apps/tracer && TRACER_DIST=dist bun run build)
"${check[@]}" check-web apps/tracer/dist || { rm -rf apps/tracer/dist; exit 1; }
