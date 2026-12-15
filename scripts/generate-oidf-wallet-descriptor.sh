#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

schema=crates/proto/proto/reallyme/wallet/v1/wallet_conformance.proto
output=crates/proto/descriptors/oidf_wallet_control.pb.hex
descriptor=$(mktemp)
trap 'rm -f -- "$descriptor"' EXIT

# The OpenID4VP conformance client consumes this descriptor. Buf owns all
# fields, presence rules and enum members used by both implementations.
buf build --as-file-descriptor-set --exclude-source-info --path "$schema" -o "$descriptor"
hex_descriptor=$(node --input-type=module -e '
  import { readFileSync } from "node:fs";
  const rows = readFileSync(process.argv[1]).toString("hex").match(/.{1,80}/g) ?? [];
  process.stdout.write(rows.join("\n"));
' "$descriptor")

if [[ "${1:-}" == --check ]]; then
  printf '%s\n' "$hex_descriptor" | diff -u "$output" -
else
  printf '%s\n' "$hex_descriptor" > "$output"
fi
