#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

check_only=false
if [[ "$#" -ne 0 ]]; then
  if [[ "$#" -ne 1 || "$1" != --check ]]; then
    printf 'Usage: regenerate_wallet_proto.sh [--check]\n' >&2
    exit 2
  fi
  check_only=true
fi

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly repository_root
cd "${repository_root}"
for executable in protoc-gen-reallyme-buffa protoc-gen-reallyme-buffa-packaging; do
  if [[ "$("${executable}" --version)" != "${executable} 0.1.3" ]]; then
    printf 'The published ReallyMe Buffa 0.1.3 generators are required.\n' >&2
    exit 1
  fi
done
generation_root="$(mktemp -d /tmp/reallyme-wallet-proto.XXXXXX)"

cleanup_generation_root() {
  case "${generation_root}" in
    /tmp/reallyme-wallet-proto.*)
      rm -rf -- "${generation_root}"
      ;;
    *)
      return 1
      ;;
  esac
}
trap cleanup_generation_root EXIT

# Buffa packaging discovers adjacent ReallyMe crates when generation runs in a
# multi-repository checkout. Isolating the module prevents a schema update in
# Wallet from rewriting or requiring write access to sibling repositories.
mkdir -p "${generation_root}/crates/proto"
cp -R \
  "${repository_root}/crates/proto/proto" \
  "${generation_root}/crates/proto/proto"
cp "${repository_root}/buf.yaml" "${generation_root}/buf.yaml"
cp "${repository_root}/buf.lock" "${generation_root}/buf.lock"
cp "${repository_root}/buf.gen.yaml" "${generation_root}/buf.gen.yaml"

(
  cd "${generation_root}"
  # Validate the complete descriptor set before invoking code generators. This
  # prevents a generator-specific parser from becoming the schema validator.
  buf build .
  buf lint
  buf generate
)

readonly generated_relative_root="crates/proto/src/generated/buffa"
find "${generation_root}/${generated_relative_root}" -name '*.rs' -print0 |
  xargs -0 rustfmt --edition 2021
if "${check_only}"; then
  diff -qr -- "${generation_root}/${generated_relative_root}" "${repository_root}/${generated_relative_root}"
else
  # Replace the complete derived tree so deleted schemas cannot leave stale owners.
  rm -rf -- "${repository_root}/${generated_relative_root}"
  cp -R "${generation_root}/${generated_relative_root}" "${repository_root}/${generated_relative_root}"
fi
