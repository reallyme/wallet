#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Fail closed when staged, committed, or packaged paths violate local privacy."""

from __future__ import annotations

import argparse
from pathlib import Path
import os
import subprocess
import sys

sys.dont_write_bytecode = True

from repository_privacy_archives import check_archive
from repository_privacy_core import (
    Matcher, PrivacyError, Reason, check_history, entry_paths, git, index_entries,
    push_tips, snapshot_policy, worktree_policy,
)


def install_hooks(root: Path) -> None:
    configured = git(root, "config", "--get", "core.hooksPath", allowed=(0, 1)).strip()
    common = Path(os.fsdecode(git(root, "rev-parse", "--git-common-dir")).strip())
    if not common.is_absolute():
        common = root / common
    destination = common.resolve() / "hooks" / "repository-privacy"
    if configured and configured not in (b".githooks", os.fsencode(destination)):
        raise PrivacyError(Reason.HOOK_CONFLICT)
    if not configured and any(
            item.is_file() and not item.name.endswith(".sample")
            for item in (common / "hooks").glob("*")):
        raise PrivacyError(Reason.HOOK_CONFLICT)
    sources = {}
    for name in ("pre-commit", "pre-push"):
        source = root / ".githooks" / name
        if source.is_symlink() or not source.is_file() or not os.access(source, os.X_OK):
            raise PrivacyError(Reason.HOOK_CONFLICT)
        sources[name] = source.read_bytes()
        installed = destination / name
        if installed.is_symlink() or (installed.exists() and installed.read_bytes() != sources[name]):
            raise PrivacyError(Reason.HOOK_CONFLICT)
    if destination.is_symlink():
        raise PrivacyError(Reason.HOOK_CONFLICT)
    # A relative hook directory disappears on older branches. Keep the active
    # wrappers in Git's local storage so branch switches cannot disable them.
    # Missing checker code in an old worktree then fails closed at invocation.
    destination.mkdir(parents=True, exist_ok=True)
    for name, content in sources.items():
        installed = destination / name
        if not installed.exists():
            with installed.open("xb") as output:
                output.write(content)
        installed.chmod(0o755)
    git(root, "config", "--local", "core.hooksPath", str(destination))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--index", action="store_true")
    mode.add_argument("--worktree", action="store_true")
    mode.add_argument("--pre-push", action="store_true")
    mode.add_argument("--archive", type=Path)
    mode.add_argument("--install-hooks", action="store_true")
    parser.add_argument("--prefix", default="")
    parser.add_argument("--history", nargs="+")
    args = parser.parse_args()
    if (args.prefix and not args.archive) or (args.history and not args.worktree):
        parser.error("history requires worktree mode; prefix requires archive mode")
    root = Path(os.fsdecode(git(Path.cwd(), "rev-parse", "--show-toplevel")).strip())
    if args.install_hooks:
        install_hooks(root)
        print("Repository privacy hooks installed")
        return
    current = Matcher(worktree_policy(root))
    try:
        if args.archive:
            count = check_archive(args.archive, args.prefix, current)
        elif args.pre_push:
            data = sys.stdin.buffer.read(1_048_577)
            if len(data) > 1_048_576:
                raise PrivacyError(Reason.INVALID_PUSH)
            tips = push_tips(data)
            count = check_history(root, tips, current) if tips else 0
        else:
            entries = index_entries(root)
            current.check(entry_paths(entries))
            if args.index:
                staged = Matcher(snapshot_policy(root, entries))
                try:
                    staged.check(entry_paths(entries))
                finally:
                    staged.close()
            count = len(entries)
            if args.history:
                count = check_history(root, args.history, current)
    finally:
        current.close()
    print(f"Repository privacy check passed ({count} entries or commits)")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    try:
        main()
    except PrivacyError as error:
        sys.stderr.write("Repository privacy check failed: " + error.reason.value + "\n")
        sys.exit(1)
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
        sys.stderr.write("Repository privacy check failed: " + Reason.IO_FAILED.value + "\n")
        sys.exit(1)
