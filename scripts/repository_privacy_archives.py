# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check archive members before extraction, attestation, or publication."""

from pathlib import Path
import tarfile

from repository_privacy_core import Matcher, PrivacyError, Reason, MAX_PATHS, validate_path

MAX_ARCHIVE_BYTES = 512 * 1_048_576
MAX_MEMBER_BYTES = 64 * 1_048_576


def check_archive(path: Path, prefix: str, matcher: Matcher) -> int:
    if prefix:
        validate_path(prefix)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise PrivacyError(Reason.INVALID_ARCHIVE)
    paths: list[str] = []
    total = 0
    root_name: str | None = None
    seen: set[str] = set()
    try:
        # Streaming headers avoids extracting untrusted paths or buffering file
        # payloads. Cargo archives have one package directory at their root.
        with tarfile.open(path, mode="r|gz") as archive:
            for member in archive:
                if len(seen) >= MAX_PATHS or member.size > MAX_MEMBER_BYTES:
                    raise PrivacyError(Reason.ARCHIVE_LIMIT)
                total += member.size
                if total > MAX_ARCHIVE_BYTES:
                    raise PrivacyError(Reason.ARCHIVE_LIMIT)
                name = validate_path(member.name.rstrip("/") if member.isdir() else member.name)
                if name in seen or not (member.isfile() or member.isdir()):
                    raise PrivacyError(Reason.INVALID_ARCHIVE)
                seen.add(name)
                parts = name.split("/")
                if root_name is None:
                    root_name = parts[0]
                    if path.name.endswith(".crate") and root_name != path.name[:-6]:
                        raise PrivacyError(Reason.INVALID_ARCHIVE)
                if parts[0] != root_name:
                    raise PrivacyError(Reason.INVALID_ARCHIVE)
                if len(parts) == 1:
                    if not member.isdir():
                        raise PrivacyError(Reason.INVALID_ARCHIVE)
                    continue
                relative = "/".join(parts[1:])
                # The output directory (usually target/package) is ignored; the
                # source-relative member is what must satisfy repository policy.
                candidate = prefix + "/" + relative if prefix else relative
                paths.append(candidate + "/" if member.isdir() else candidate)
    except (tarfile.TarError, EOFError, OSError) as error:
        raise PrivacyError(Reason.INVALID_ARCHIVE) from error
    if not paths:
        raise PrivacyError(Reason.INVALID_ARCHIVE)
    matcher.check(paths)
    return len(paths)
