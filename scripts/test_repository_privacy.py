# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real Git indexes, histories, hooks, and hostile archive headers."""

from __future__ import annotations

from io import BytesIO
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

sys.dont_write_bytecode = True
from repository_privacy_core import (  # noqa: E402
    MANDATORY_RULES, Matcher, PrivacyError, Reason, check_history, git,
    index_entries, push_tips, snapshot_policy, worktree_policy,
)
from repository_privacy_archives import MAX_MEMBER_BYTES, check_archive  # noqa: E402

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parent
SCRIPT = SOURCE / "check_repository_privacy.py"
POLICY = "\n".join(sorted(MANDATORY_RULES)) + "\n*.private\ncache/\n!public.private\n"


class RepositoryFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = TemporaryDirectory(prefix="wallet-privacy-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        git(self.root, "init", "--quiet", "--template=", "--initial-branch=main", isolated=True)
        # Disposable commits inherit the real source repository's human identity.
        # No identity is installed or changed in the user's repository.
        for field, format_code in (("name", "%an"), ("email", "%ae")):
            identity = git(ROOT, "log", "-1", "--format=" + format_code).decode().strip()
            git(self.root, "config", "user." + field, identity)
        self.write(".gitignore", POLICY)
        self.write("src/lib.rs", "pub fn value() -> u8 { 1 }\n")
        git(self.root, "add", ".")

    def write(self, path: str, content: str = "private fixture\n") -> Path:
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
        return destination

    def run_check(self, *args: str, data: bytes | None = None,
                  env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args],
                              cwd=self.root, input=data, capture_output=True, env=env, check=False)

    def commit(self) -> str:
        git(self.root, "commit", "--quiet", "--no-gpg-sign", "-m", "Privacy regression fixture")
        return git(self.root, "rev-parse", "HEAD").decode().strip()

    def assert_reason(self, result: subprocess.CompletedProcess[bytes], reason: Reason) -> None:
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"Repository privacy check failed: " + reason.value.encode() + b"\n")

    def test_clean_index_and_negated_source_exception(self) -> None:
        self.write("public.private")
        git(self.root, "add", "public.private")
        self.assertEqual(self.run_check("--index").returncode, 0)

    def test_force_added_local_paths_at_every_depth(self) -> None:
        candidates = ["AGENTS.md", "src/AGENTS.md", "different/agents.MD"]
        candidates += [name + "/private.txt" for name in (".agents", ".claude", ".codex", ".local", ".build")]
        candidates += ["crates/unit/src/" + name + "/private.rs" for name in (".agents", ".claude", ".codex", ".local", ".build")]
        for path in candidates:
            with self.subTest(path=path):
                source = self.write(path)
                original = source.read_bytes()
                git(self.root, "add", "-f", "--", path)
                self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)
                self.assertEqual(source.read_bytes(), original)
                git(self.root, "rm", "--cached", "--", path)

    def test_arbitrary_repository_ignore_patterns(self) -> None:
        for path in ("credential.private", "cache/response.json", "dir/space name.private", "dir/line\nbreak.private"):
            with self.subTest(path=path):
                self.write(path)
                git(self.root, "add", "-f", "--", path)
                result = self.run_check("--index")
                self.assert_reason(result, Reason.EXCLUDED_PATH)
                self.assertNotIn(os.fsencode(path), result.stderr)
                git(self.root, "rm", "--cached", "--", path)

    def test_unstaged_unignore_does_not_hide_staged_policy(self) -> None:
        self.write("credential.private")
        git(self.root, "add", "-f", "credential.private")
        self.write(".gitignore", POLICY.replace("*.private\n", ""))
        self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)

    def test_unstaged_ignore_also_protects_staged_files(self) -> None:
        self.write("src/local.txt")
        git(self.root, "add", "src/local.txt")
        self.write(".gitignore", POLICY + "src/local.txt\n")
        self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)

    def test_missing_mandatory_rule_is_rejected(self) -> None:
        self.write(".gitignore", POLICY.replace(".local/\n", ""))
        self.assert_reason(self.run_check("--index"), Reason.MISSING_POLICY)

    def test_nested_negation_cannot_admit_local_files(self) -> None:
        self.write("src/.gitignore", "!AGENTS.md\n!*.private\n")
        self.write("src/AGENTS.md")
        git(self.root, "add", "-f", "src/.gitignore", "src/AGENTS.md")
        self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)

    def test_nested_patterns_and_valid_negations_use_git_semantics(self) -> None:
        self.write("src/.gitignore", "*.fixture\n!public.fixture\n")
        self.write("src/public.fixture")
        git(self.root, "add", "src/.gitignore", "src/public.fixture")
        self.assertEqual(self.run_check("--index").returncode, 0)
        self.write("src/private.fixture")
        git(self.root, "add", "-f", "src/private.fixture")
        self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)

    def test_global_ignore_does_not_change_repository_policy(self) -> None:
        global_file = self.write("developer-global", "src/lib.rs\n")
        config = self.write("developer-config", "[core]\nexcludesFile = " + str(global_file) + "\n")
        env = os.environ.copy()
        env["GIT_CONFIG_GLOBAL"] = str(config)
        self.assertEqual(self.run_check("--index", env=env).returncode, 0)

    def test_alternate_index_is_checked_without_contaminating_matcher(self) -> None:
        alternate = self.root / "alternate-index"
        original = Path(git(self.root, "rev-parse", "--git-path", "index").decode().strip())
        if not original.is_absolute():
            original = self.root / original
        shutil.copyfile(original, alternate)
        self.write("credential.private")
        env = os.environ.copy()
        env["GIT_INDEX_FILE"] = str(alternate)
        subprocess.run(["git", "add", "-f", "credential.private"], cwd=self.root, env=env, check=True)
        self.assert_reason(self.run_check("--index", env=env), Reason.EXCLUDED_PATH)
        self.assertEqual(self.run_check("--index").returncode, 0)

    def test_symlinked_policy_is_rejected(self) -> None:
        self.write("policy", POLICY)
        (self.root / ".gitignore").unlink()
        (self.root / ".gitignore").symlink_to("policy")
        self.assert_reason(self.run_check("--index"), Reason.INVALID_POLICY)

    def test_dirty_worktree_policy_can_be_checked_before_staging(self) -> None:
        self.write(".gitignore", POLICY + "new-local/\n")
        self.assertEqual(self.run_check("--worktree").returncode, 0)

    def test_history_catches_file_removed_at_tip(self) -> None:
        self.write("credential.private")
        git(self.root, "add", "-f", "credential.private")
        self.commit()
        git(self.root, "rm", "--cached", "credential.private")
        self.commit()
        self.assertEqual(self.run_check("--index").returncode, 0)
        self.assert_reason(self.run_check("--worktree", "--history", "HEAD"), Reason.EXCLUDED_PATH)

    def test_history_catches_rules_removed_at_tip(self) -> None:
        self.write(".gitignore", POLICY + "old-only.txt\n")
        self.write("old-only.txt")
        git(self.root, "add", "-f", ".gitignore", "old-only.txt")
        self.commit()
        git(self.root, "rm", "--cached", "old-only.txt")
        self.write(".gitignore", POLICY)
        git(self.root, "add", ".gitignore")
        self.commit()
        self.assert_reason(self.run_check("--worktree", "--history", "HEAD"), Reason.EXCLUDED_PATH)

    def test_pre_push_checks_proposed_branch_and_annotated_tag(self) -> None:
        self.write("AGENTS.md")
        git(self.root, "add", "-f", "AGENTS.md")
        oid = self.commit()
        git(self.root, "tag", "--annotate", "release-fixture", "-m", "Privacy regression fixture")
        tag = git(self.root, "rev-parse", "release-fixture").decode().strip()
        for target in (oid, tag):
            data = f"refs/heads/main {target} refs/heads/main {'0' * 40}\n".encode()
            self.assert_reason(self.run_check("--pre-push", data=data), Reason.EXCLUDED_PATH)

    def test_pre_push_rejects_noncommit_tag(self) -> None:
        self.commit()
        blob = git(self.root, "hash-object", "src/lib.rs").decode().strip()
        data = f"refs/tags/file {blob} refs/tags/file {'0' * 40}\n".encode()
        self.assert_reason(self.run_check("--pre-push", data=data), Reason.GIT_FAILED)

    def test_ignored_gitlink_is_rejected(self) -> None:
        oid = self.commit()
        git(self.root, "update-index", "--add", "--cacheinfo", "160000," + oid + ",cache")
        self.assert_reason(self.run_check("--index"), Reason.EXCLUDED_PATH)

    def test_replacement_objects_cannot_hide_private_history(self) -> None:
        self.write("credential.private")
        git(self.root, "add", "-f", "credential.private")
        bad = self.commit()
        git(self.root, "rm", "--cached", "credential.private")
        self.commit()
        tree = git(self.root, "rev-parse", "HEAD^{tree}").decode().strip()
        clean = git(self.root, "commit-tree", tree, "-m", "Privacy regression fixture").decode().strip()
        git(self.root, "replace", bad, clean)
        self.assert_reason(self.run_check("--worktree", "--history", "HEAD"), Reason.EXCLUDED_PATH)

    def test_pre_push_deletion_has_no_publication_tip(self) -> None:
        self.assertEqual(push_tips(f"(delete) {'0' * 40} refs/heads/old {'1' * 40}\n".encode()), [])

    def test_pre_push_rejects_malformed_input(self) -> None:
        for data in (b"invalid\n", b"a bad b bad\n", b"a " + b"0" * 41 + b" b " + b"0" * 40):
            with self.subTest(data=data):
                self.assert_reason(self.run_check("--pre-push", data=data), Reason.INVALID_PUSH)

    def test_shallow_history_fails_closed(self) -> None:
        self.commit()
        clone = self.root / "shallow"
        subprocess.run(["git", "clone", "--quiet", "--depth=1", "--template=", self.root.as_uri(), str(clone)], check=True)
        matcher = Matcher(worktree_policy(self.root))
        try:
            with self.assertRaises(PrivacyError) as context:
                check_history(clone, ["HEAD"], matcher)
            self.assertEqual(context.exception.reason, Reason.INCOMPLETE_HISTORY)
        finally:
            matcher.close()

    def install_fixture_hooks(self) -> None:
        (self.root / "scripts").mkdir()
        for name in ("check_repository_privacy.py", "repository_privacy_core.py", "repository_privacy_archives.py"):
            shutil.copyfile(SOURCE / name, self.root / "scripts" / name)
        shutil.copytree(ROOT / ".githooks", self.root / ".githooks")

    def test_installed_pre_commit_rejects_force_add_and_preserves_file(self) -> None:
        self.install_fixture_hooks()
        self.assertEqual(self.run_check("--install-hooks").returncode, 0)
        private = self.write("AGENTS.md")
        git(self.root, "add", "-f", "AGENTS.md")
        result = subprocess.run(["git", "commit", "--no-gpg-sign", "-m", "Privacy regression fixture"], cwd=self.root, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"excluded-path", result.stderr)
        self.assertEqual(private.read_text(), "private fixture\n")

    def test_installer_preserves_existing_hook_configuration(self) -> None:
        git(self.root, "config", "core.hooksPath", "existing-hooks")
        self.assert_reason(self.run_check("--install-hooks"), Reason.HOOK_CONFLICT)
        self.assertEqual(git(self.root, "config", "--get", "core.hooksPath").strip(), b"existing-hooks")

    def test_installed_hook_survives_source_hook_directory_removal(self) -> None:
        self.install_fixture_hooks()
        self.assertEqual(self.run_check("--install-hooks").returncode, 0)
        shutil.rmtree(self.root / ".githooks")
        self.write("AGENTS.md")
        git(self.root, "add", "-f", "AGENTS.md")
        result = subprocess.run(["git", "commit", "--no-gpg-sign", "-m", "Privacy regression fixture"], cwd=self.root, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"excluded-path", result.stderr)

    def test_installed_pre_push_checks_stdin_without_publishing(self) -> None:
        private = self.write("AGENTS.md")
        git(self.root, "add", "-f", "AGENTS.md")
        oid = self.commit()
        self.install_fixture_hooks()
        self.assertEqual(self.run_check("--install-hooks").returncode, 0)
        hooks = Path(git(self.root, "config", "--get", "core.hooksPath").decode().strip())
        data = f"refs/heads/main {oid} refs/heads/main {'0' * 40}\n".encode()
        result = subprocess.run([str(hooks / "pre-push"), "origin", "unused-local-fixture"], cwd=self.root, input=data, capture_output=True, check=False)
        self.assert_reason(result, Reason.EXCLUDED_PATH)
        self.assertEqual(private.read_text(), "private fixture\n")

    def test_installer_preserves_existing_default_hook(self) -> None:
        hook = self.write(".git/hooks/pre-commit", "#!/bin/sh\nexit 1\n")
        self.assert_reason(self.run_check("--install-hooks"), Reason.HOOK_CONFLICT)
        self.assertEqual(hook.read_text(), "#!/bin/sh\nexit 1\n")

    def test_archive_members(self) -> None:
        for member, allowed in (("src/lib.rs", True), ("src/AGENTS.md", False), ("src/.local/private.rs", False),
                                ("src/credential.private", False), ("src/cache/private.txt", False),
                                ("public.private", True), ("../escape", False), ("/absolute", False), ("src\\private.rs", False)):
            with self.subTest(member=member):
                archive = self.archive([(member, tarfile.REGTYPE, b"fixture")])
                result = self.run_check("--archive", str(archive), "--prefix", "crates/unit")
                self.assertEqual(result.returncode == 0, allowed, result.stderr)

    def archive(self, members: list[tuple[str, bytes, bytes]]) -> Path:
        path = self.root / "package-1.0.0.crate"
        with tarfile.open(path, "w:gz") as archive:
            for name, kind, data in members:
                info = tarfile.TarInfo("package-1.0.0/" + name if not name.startswith("/") else name)
                info.type = kind
                info.size = len(data) if kind == tarfile.REGTYPE else 0
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    info.linkname = "../../AGENTS.md"
                archive.addfile(info, BytesIO(data) if kind == tarfile.REGTYPE else None)
        return path

    def test_archive_empty_ignored_directory(self) -> None:
        archive = self.archive([("cache/", tarfile.DIRTYPE, b"")])
        self.assert_reason(self.run_check("--archive", str(archive)), Reason.EXCLUDED_PATH)

    def test_archive_preserves_negated_source_container(self) -> None:
        self.write(".gitignore", POLICY + "generated/\n!generated/\ngenerated/*\n!generated/public.rs\n")
        archive = self.archive([("generated/", tarfile.DIRTYPE, b""), ("generated/public.rs", tarfile.REGTYPE, b"fixture")])
        self.assertEqual(self.run_check("--archive", str(archive)).returncode, 0)

    def test_archive_links_and_duplicate_members(self) -> None:
        for members in ([('src/link.rs', tarfile.SYMTYPE, b'')], [('src/link.rs', tarfile.LNKTYPE, b'')],
                        [('src/lib.rs', tarfile.REGTYPE, b'a'), ('src/lib.rs', tarfile.REGTYPE, b'b')]):
            with self.subTest(members=members):
                self.assert_reason(self.run_check("--archive", str(self.archive(members))), Reason.INVALID_ARCHIVE)

    def test_archive_oversized_header_is_rejected_without_allocating_payload(self) -> None:
        path = self.root / "package-1.0.0.crate"
        info = tarfile.TarInfo("package-1.0.0/huge.rs")
        info.size = MAX_MEMBER_BYTES + 1
        with gzip.open(path, "wb") as archive:
            archive.write(info.tobuf())
            archive.write(b"\0" * 1024)
        self.assert_reason(self.run_check("--archive", str(path)), Reason.ARCHIVE_LIMIT)

    def test_archive_empty_or_corrupt_is_rejected(self) -> None:
        self.assert_reason(self.run_check("--archive", str(self.archive([]))), Reason.INVALID_ARCHIVE)
        path = self.write("corrupt.crate", "invalid archive")
        self.assert_reason(self.run_check("--archive", str(path)), Reason.INVALID_ARCHIVE)

    def test_archive_requires_expected_package_root(self) -> None:
        archive = self.archive([("src/lib.rs", tarfile.REGTYPE, b"fixture")])
        target = self.root / "different-1.0.0.crate"
        archive.rename(target)
        self.assert_reason(self.run_check("--archive", str(target)), Reason.INVALID_ARCHIVE)

    def test_source_archive_attributes_strip_reserved_paths(self) -> None:
        self.write(".gitattributes", (ROOT / ".gitattributes").read_text())
        private_paths = ("AGENTS.md", ".local/fixture.txt", "src/nested/AGENTS.md", "src/.codex/fixture.rs")
        for path in private_paths:
            self.write(path)
        git(self.root, "add", "-f", ".gitattributes", *private_paths)
        tree = git(self.root, "write-tree").decode().strip()
        data = git(self.root, "archive", "--format=tar", tree)
        with tarfile.open(fileobj=BytesIO(data), mode="r:") as archive:
            names = set(archive.getnames())
        self.assertIn("src/lib.rs", names)
        self.assertTrue(all(path not in names for path in private_paths))


if __name__ == "__main__":
    unittest.main()
