#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

require_tool() {
  local tool_name="$1"
  if ! command -v "${tool_name}" >/dev/null 2>&1; then
    printf 'required tool is missing: %s\n' "${tool_name}" >&2
    exit 127
  fi
}

require_tool cargo
require_tool buf
require_tool node
require_tool npm
require_tool python3

python3 -B scripts/check_repository_privacy.py --worktree --history HEAD
python3 -B -m unittest discover -s scripts -p 'test_repository_privacy*.py'

if ! cargo audit --version >/dev/null 2>&1; then
  printf 'required cargo subcommand is missing: cargo-audit\n' >&2
  exit 127
fi

if ! cargo deny --version >/dev/null 2>&1; then
  printf 'required cargo subcommand is missing: cargo-deny\n' >&2
  exit 127
fi

buf lint
node scripts/check-proto-first-boundaries.mjs
node --test scripts/read_rust_production_source.test.mjs scripts/check-proto-first-boundaries.test.mjs
cargo fmt --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
node scripts/check_rust_release_policy.mjs --check-wasm
cargo deny check
scripts/audit_committed_lockfiles.sh
node scripts/check_rust_package_surfaces.mjs
# Load the managed CI lane plan when the runner has no GitHub event context.
RELEASE_READINESS_PUBLIC_REPO=true \
  npm exec --yes --ignore-scripts --package=github:reallyme/release-readiness#edded9c6625f9fca72dd523fa900989e261f8a5d -- \
    reallyme-release-readiness

if ! cargo fuzz --version >/dev/null 2>&1; then
  printf 'required cargo subcommand is missing: cargo-fuzz\n' >&2
  exit 127
fi
cargo +nightly-2026-11-16 fuzz build
