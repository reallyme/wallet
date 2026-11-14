#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: %s <directory containing vaultwallet, vault, vaultkit, and vaultsync Git checkouts>\n' "$0" >&2
  exit 2
fi

fixture_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
wallet_dir="$(git -C "$fixture_dir" rev-parse --show-toplevel)"
checkout_dir="$(cd -- "$1" && pwd)"
stage="$(mktemp -d "${TMPDIR:-/tmp}/wallet-lifecycle-provider.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT

# Use committed provider sources so working changes in sibling repositories
# cannot silently alter the implementation being tested.
for repository in vaultwallet vault vaultkit vaultsync; do
  revision="$(git -C "$checkout_dir/$repository" rev-parse HEAD)"
  printf '%s %s\n' "$repository" "$revision"
  mkdir "$stage/$repository"
  git -C "$checkout_dir/$repository" archive "$revision" | tar -x -C "$stage/$repository"
done

wallet_revision="$(git -C "$wallet_dir" rev-parse HEAD)"
printf 'wallet %s\n' "$wallet_revision"
mkdir "$stage/wallet"
git -C "$wallet_dir" archive "$wallet_revision" | tar -x -C "$stage/wallet"

# Only the staged copy exposes a row-insert hook and enables rusqlite hooks.
# The provider keeps its real transaction implementation and schema.
provider="$stage/vaultwallet"
cat "$fixture_dir/provider/sqlite_update_hook.rs" >> "$provider/crates/sqlite-vaultkit/src/store.rs"
cp "$fixture_dir/provider/lifecycle_storage_tests.rs" \
  "$provider/crates/wallet-store/tests/formal_lifecycle_storage_tests.rs"
python3 - "$provider" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
crate = root / "crates/sqlite-vaultkit/Cargo.toml"
text = crate.read_text()
entry = "rusqlite.workspace = true"
if text.count(entry) != 1:
    raise SystemExit("unexpected provider rusqlite dependency declaration")
crate.write_text(text.replace(entry, 'rusqlite = { workspace = true, features = ["hooks"] }'))

# The provider's path-dependency lockfile predates Wallet's use of subtle
# in the keystore. Keep every resolved version and checksum unchanged.
lock = root / "Cargo.lock"
text = lock.read_text()
entry = ('name = "reallyme-wallet-keystore"\nversion = "0.1.2"\ndependencies = [\n'
         ' "reallyme-wallet-lifecycle",\n "reallyme-wallet-types",\n')
if text.count(entry) != 1:
    raise SystemExit("unexpected provider Wallet keystore lock entry")
if entry + ' "subtle",\n' not in text:
    lock.write_text(text.replace(entry, entry + ' "subtle",\n'))
PY

cargo test --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
  --test lifecycle_sqlite_store_tests --test formal_lifecycle_storage_tests
cargo clippy --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
  --test formal_lifecycle_storage_tests -- -D warnings
