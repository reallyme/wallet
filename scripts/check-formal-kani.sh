#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
cargo metadata --locked --format-version 1 > /dev/null
filters=()
harness_count=0
while IFS= read -r harness; do
  filters+=(--harness "${harness}")
  harness_count=$((harness_count + 1))
done <<< "${WALLET_HARNESSES}"
# Compile once per package. Budget each solver run separately so a
# timeout is reported against its harness before the runner cancels.
output="${RUNNER_TEMP}/kani-${WALLET_PACKAGE}.log"
cargo kani --lib --package "${WALLET_PACKAGE}" --exact \
  -Z unstable-options --harness-timeout 6m "${filters[@]}" 2>&1 | tee "${output}"
# A typo or renamed harness must fail the job even if all matches pass.
grep -Fq "Complete - ${harness_count} successfully verified harnesses, 0 failures, ${harness_count} total." "${output}"
git diff --exit-code -- Cargo.lock
