#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copy search assets from the read-only Nix store into a new writable staging tree.
set -euo pipefail
cp -R -- "$1" "$2"
chmod -R u+w -- "$2"
