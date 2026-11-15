#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  printf 'Usage: %s <directory containing provider Git checkouts> [--checkpoint-control]\n' "$0" >&2
  exit 2
fi
mode="${2:-}"
if [[ -n "$mode" && "$mode" != --checkpoint-control ]]; then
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
native_checkpoint=false
if [[ -f "$provider/crates/wallet-store/tests/lifecycle_checkpoint_tests.rs" &&
      -f "$provider/crates/sqlite-vaultkit/tests/checkpoint_retirement_tests.rs" ]]; then
  native_checkpoint=true
fi
if [[ "$native_checkpoint" == true && "$mode" == --checkpoint-control ]]; then
  printf 'The negative control requires a VaultWallet revision before the retained-history guard.\n' >&2
  exit 2
fi
cat "$fixture_dir/provider/sqlite_update_hook.rs" >> "$provider/crates/sqlite-vaultkit/src/store.rs"
cp "$fixture_dir/provider/lifecycle_storage_tests.rs" \
  "$provider/crates/wallet-store/tests/formal_lifecycle_storage_tests.rs"
cp "$fixture_dir/provider/lifecycle_store_fixture.rs" \
  "$provider/crates/wallet-store/tests/support/lifecycle_store_fixture.rs"
checkpoint_suite=formal_lifecycle_checkpoint_tests
if [[ "$native_checkpoint" == true ]]; then
  checkpoint_suite=lifecycle_checkpoint_tests
else
  cp "$fixture_dir/provider/lifecycle_checkpoint_tests.rs" \
    "$provider/crates/wallet-store/tests/formal_lifecycle_checkpoint_tests.rs"
fi
python3 - "$provider" "$fixture_dir/provider" "$mode" "$native_checkpoint" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
fixtures = Path(sys.argv[2])
mode = sys.argv[3]
native_checkpoint = sys.argv[4] == "true"

def replace_once(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"unexpected provider layout in {path.name}")
    path.write_text(text.replace(old, new))

if not native_checkpoint:
    tests = root / "crates/wallet-store/tests"
    replace_once(
        tests / "support/r02_checkpoint_fixture.rs",
        "\nfn checkpoint_transfer_segment(",
        "\npub(crate) fn checkpoint_transfer_segment(",
    )
if not native_checkpoint and mode != "--checkpoint-control":
    activation = root / "crates/sqlite-vaultkit/src/checkpoint_activation.rs"
    replace_once(
        activation,
        "        rebase_unpublished_outbox(&transaction, self, &stored)?;",
        "        rebase_unpublished_outbox(&transaction, self, &stored)?;\n"
        "        validate_retained_active_history(&transaction, &stored.projection_id)?;",
    )
    replace_once(
        activation,
        "        if stored.lifecycle != INSTALL_COMPLETED {\n"
        "            return Err(Error::new(ErrorReason::CheckpointFrameOrder));\n"
        "        }",
        "        if stored.lifecycle != INSTALL_COMPLETED {\n"
        "            return Err(Error::new(ErrorReason::CheckpointFrameOrder));\n"
        "        }\n"
        "        validate_retained_active_history(&transaction, &stored.projection_id)?;",
    )
    guard = (fixtures / "checkpoint_history_guard.rs").read_text().split("\n\n", 1)[1]
    with activation.open("a") as source:
        source.write("\n" + guard)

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
    text = text.replace(entry, entry + ' "subtle",\n')
lifecycle = 'name = "reallyme-wallet-lifecycle"\nversion = "0.1.2"\ndependencies = [\n'
if text.count(lifecycle) != 1:
    raise SystemExit("unexpected provider Wallet lifecycle lock entry")
bindings = ' "reallyme-codec",\n "reallyme-crypto-sha2-256",\n'
if lifecycle + bindings not in text:
    text = text.replace(lifecycle, lifecycle + bindings)
lock.write_text(text)
PY

if [[ "$mode" == --checkpoint-control ]]; then
  cargo test --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
    --test formal_lifecycle_checkpoint_tests -- \
    --ignored --exact unmodified_installer_can_discard_published_history_and_reuse_an_id
  exit
fi

cargo test --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
  --test lifecycle_sqlite_store_tests --test formal_lifecycle_storage_tests \
  --test "$checkpoint_suite" --test vaultwallet_r02_recovery_tests
cargo clippy --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
  --test formal_lifecycle_storage_tests --test "$checkpoint_suite" -- -D warnings
if [[ -f "$provider/crates/wallet-store/tests/migration_cutover_tests.rs" ]]; then
  cargo test --locked --manifest-path "$provider/Cargo.toml" -p reallyme-wallet-store \
    --test migration_cutover_tests
fi
if [[ "$native_checkpoint" == true ]]; then
  cargo test --locked --manifest-path "$provider/Cargo.toml" -p reallyme-vaultwallet-sqlite-vaultkit \
    --test checkpoint_retirement_tests
fi
