# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Evaluate repository exclusions using Git, without developer-global ignores."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory
from enum import Enum


class Reason(Enum):
    GIT_FAILED = "git-failed"
    INVALID_PATH = "invalid-path"
    INVALID_INDEX = "invalid-index"
    INVALID_POLICY = "invalid-policy"
    MISSING_POLICY = "missing-mandatory-policy"
    EXCLUDED_PATH = "excluded-path"
    INCOMPLETE_HISTORY = "incomplete-history"
    INVALID_PUSH = "invalid-push-input"
    INVALID_ARCHIVE = "invalid-archive"
    ARCHIVE_LIMIT = "archive-limit"
    HOOK_CONFLICT = "hook-conflict"
    IO_FAILED = "io-failed"


class PrivacyError(Exception):
    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


LOCAL_FILES = frozenset({"AGENTS.md"})
LOCAL_DIRECTORIES = frozenset({".agents", ".claude", ".codex", ".local", ".build"})
MANDATORY_RULES = LOCAL_FILES | {name + "/" for name in LOCAL_DIRECTORIES}
MAX_PATH_BYTES = 16_384
MAX_POLICY_BYTES = 1_048_576
MAX_PATHS = 100_000
MAX_GIT_OUTPUT = 64 * 1_048_576
OBJECT_ID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def git(root: Path, *args: str, data: bytes | None = None,
        isolated: bool = False, allowed: tuple[int, ...] = (0,)) -> bytes:
    env = os.environ.copy()
    if isolated:
        # Hooks export repository and index variables. They must never redirect
        # the temporary matcher back into the caller's repository.
        for key in tuple(env):
            if key.startswith("GIT_"):
                env.pop(key)
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.excludesFile=" + os.devnull, "-C", str(root), *args],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            check=False,
        )
    except OSError as error:
        raise PrivacyError(Reason.GIT_FAILED) from error
    if result.returncode not in allowed or len(result.stdout) > MAX_GIT_OUTPUT:
        raise PrivacyError(Reason.GIT_FAILED)
    return result.stdout


def validate_path(path: str) -> str:
    # Reject aliases before joining paths or asking Git to interpret pathspecs.
    # Backslashes are forbidden so the same archive has one meaning on all hosts.
    parts = path.split("/")
    if (not path or len(os.fsencode(path)) > MAX_PATH_BYTES or "\0" in path
            or "\\" in path or any(part in ("", ".", "..") for part in parts)
            or any(part.casefold() == ".git" for part in parts)
            or PurePosixPath(path).is_absolute() or ":" in parts[0]):
        raise PrivacyError(Reason.INVALID_PATH)
    return path


def mandatory_exclusion(path: str) -> bool:
    # Nested negations cannot re-admit private instruction files or local state.
    reserved = {part.casefold() for part in LOCAL_FILES | LOCAL_DIRECTORIES}
    return any(part.casefold() in reserved for part in path.split("/"))


def index_entries(root: Path) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for record in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not record:
            continue
        header, raw_path = record.split(b"\t", 1)
        mode, oid, stage = header.split(b" ")
        if stage != b"0" or not OBJECT_ID.fullmatch(oid):
            raise PrivacyError(Reason.INVALID_INDEX)
        entries[validate_path(os.fsdecode(raw_path))] = (mode.decode(), oid.decode())
    if len(entries) > MAX_PATHS:
        raise PrivacyError(Reason.INVALID_INDEX)
    return entries


def tree_entries(root: Path, ref: str) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for record in git(root, "ls-tree", "-r", "-z", ref).split(b"\0"):
        if not record:
            continue
        header, raw_path = record.split(b"\t", 1)
        mode, _kind, oid = header.split(b" ")
        entries[validate_path(os.fsdecode(raw_path))] = (mode.decode(), oid.decode())
    if len(entries) > MAX_PATHS:
        raise PrivacyError(Reason.INVALID_INDEX)
    return entries


def entry_paths(entries: dict[str, tuple[str, str]]) -> list[str]:
    # Gitlinks represent directories even though their children are outside the
    # superproject index. Directory-only ignore rules must cover them too.
    return [path + "/" if mode == "160000" else path for path, (mode, _oid) in entries.items()]


def snapshot_policy(root: Path, entries: dict[str, tuple[str, str]]) -> dict[str, bytes]:
    policy: dict[str, bytes] = {}
    for path, (mode, oid) in entries.items():
        if PurePosixPath(path).name != ".gitignore":
            continue
        if mode not in ("100644", "100755"):
            raise PrivacyError(Reason.INVALID_POLICY)
        size = int(git(root, "cat-file", "-s", oid))
        if size > MAX_POLICY_BYTES:
            raise PrivacyError(Reason.INVALID_POLICY)
        policy[path] = git(root, "cat-file", "blob", oid)
    return policy


def worktree_policy(root: Path) -> dict[str, bytes]:
    policy: dict[str, bytes] = {}
    # Include new ignore files before staging, but never traverse ignored local
    # directories. Their contents are not inputs to the publication policy.
    paths = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    for raw in set(paths.split(b"\0")) - {b""}:
        path = os.fsdecode(raw)
        if path.split("/")[-1] != ".gitignore":
            continue
        validate_path(path)
        source = root / path
        if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_POLICY_BYTES:
            raise PrivacyError(Reason.INVALID_POLICY)
        policy[path] = source.read_bytes()
    return policy


class Matcher:
    """An isolated Git worktree containing only the selected ignore files."""

    def __init__(self, policy: dict[str, bytes], require_rules: bool = True) -> None:
        if require_rules and not MANDATORY_RULES.issubset(
                set(policy.get(".gitignore", b"").decode("utf-8").splitlines())):
            raise PrivacyError(Reason.MISSING_POLICY)
        self.temporary = TemporaryDirectory(prefix="repository-privacy-")
        self.root = Path(self.temporary.name)
        try:
            git(self.root, "init", "--quiet", "--template=", isolated=True)
            for path, content in policy.items():
                destination = self.root / validate_path(path)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self.temporary.cleanup()

    def excluded(self, paths: list[str]) -> set[str]:
        if len(paths) > MAX_PATHS:
            raise PrivacyError(Reason.INVALID_PATH)
        canonical = []
        for path in paths:
            name = validate_path(path[:-1] if path.endswith("/") else path)
            canonical.append(name)
            if path.endswith("/"):
                # Git needs the directory type when evaluating a directory-only
                # rule. A trailing slash can instead match a child wildcard with
                # an empty basename and misclassify negated source containers.
                (self.root / name).mkdir(parents=True, exist_ok=True)
        reserved = {path for path in canonical if mandatory_exclusion(path)}
        if not paths:
            return reserved
        result = git(self.root, "check-ignore", "--no-index", "--stdin", "-z",
                     data=b"\0".join(os.fsencode(path) for path in canonical) + b"\0",
                     isolated=True, allowed=(0, 1))
        return reserved | {os.fsdecode(path) for path in result.split(b"\0") if path}

    def check(self, paths: list[str]) -> None:
        if self.excluded(paths):
            # Paths may themselves disclose personal data. Diagnostics expose a
            # stable reason only; local audits can inspect paths separately.
            raise PrivacyError(Reason.EXCLUDED_PATH)


def commit_id(root: Path, ref: str) -> str:
    oid = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    if not OBJECT_ID.fullmatch(oid):
        raise PrivacyError(Reason.GIT_FAILED)
    return oid.decode()


def check_history(root: Path, refs: list[str], current: Matcher) -> int:
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise PrivacyError(Reason.INCOMPLETE_HISTORY)
    grafts = Path(os.fsdecode(git(root, "rev-parse", "--git-path", "info/grafts")).strip())
    if not grafts.is_absolute():
        grafts = root / grafts
    if grafts.is_file() and grafts.stat().st_size:
        raise PrivacyError(Reason.INCOMPLETE_HISTORY)
    tips = [commit_id(root, ref) for ref in refs]
    commits = git(root, "rev-list", *tips).decode().splitlines()
    seen: set[bytes] = set()
    for commit in commits:
        tree = git(root, "rev-parse", commit + "^{tree}").strip()
        if tree in seen:
            continue
        seen.add(tree)
        entries = tree_entries(root, tree.decode())
        current.check(entry_paths(entries))
        historical = Matcher(snapshot_policy(root, entries), require_rules=False)
        try:
            historical.check(entry_paths(entries))
        finally:
            historical.close()
    return len(commits)


def push_tips(data: bytes) -> list[str]:
    tips: list[str] = []
    for line in data.splitlines():
        parts = line.split()
        if len(parts) != 4 or not OBJECT_ID.fullmatch(parts[1]) or not OBJECT_ID.fullmatch(parts[3]):
            raise PrivacyError(Reason.INVALID_PUSH)
        if set(parts[1]) != {ord("0")}:
            tips.append(parts[1].decode())
    return tips
