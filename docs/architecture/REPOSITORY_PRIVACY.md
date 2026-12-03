# Repository privacy and publication

Every effectively ignored path is local data and is forbidden in the Git index,
outgoing commit history, and release archives. The policy includes nested
`.gitignore` files and uses Git's matcher, including the explicit negations for
reviewed source files. Negated source files are not ignored files. Private
instruction files and reserved local directories cannot be admitted by a
negation or a filename case change.

Install the repository hooks in each clone:

```sh
python3 -B scripts/check_repository_privacy.py --install-hooks
```

The installer preserves existing hooks and refuses conflicting configuration.
Active wrappers live in Git's local storage and survive branch switches; a
worktree without the checker fails closed instead of disabling the hooks.
The pre-commit hook checks the entire proposed index against both staged and
working ignore rules. It catches previously tracked files and `git add -f`.
The pre-push hook checks every ancestor of each proposed branch or annotated tag,
including files removed from the tip. Shallow history, grafts, malformed push
input, non-commit publication targets, and invalid policy files fail closed.
Replacement objects cannot conceal the original history. Checks do not print
excluded filenames or file contents.

Run the same checks explicitly:

```sh
python3 -B scripts/check_repository_privacy.py --index
python3 -B scripts/check_repository_privacy.py --worktree --history HEAD
python3 -B -m unittest discover -s scripts -p 'test_repository_privacy*.py'
```

An index check requires the mandatory ignore rules to be staged with the change.
The worktree check supports reviewing changes before staging. Neither command
deletes files, removes index entries, or rewrites commits. If a violation is
found, preserve the local file and remove only its index entry with
`git rm --cached -- path`. Historical violations require a separate, approved
remediation plan; deleting a file from the tip does not remove earlier copies.

The Repository privacy workflow runs on every push, pull request, merge group,
and manual invocation, without path or branch filters. Release qualification
also checks source history before proceeding. The crate publisher checks every
archive before extraction or the first upload, evaluates archive members at
their source-relative package paths, rejects links and malformed or oversized
archives, and rejects extra crate archives outside the reviewed release set.
This is necessary because Cargo include lists can override Git exclusions.
The source archive attributes provide an additional exclusion for reserved
local paths. Arbitrary ignored paths remain prohibited by the tracking gate.

Local hooks can be disabled or bypassed. A failing CI job cannot retract a file
that has already reached a public branch. Repository administrators must require
the `Reject excluded repository paths` check, protect the policy and workflow
with owner review, and restrict direct publication privileges. Changes to remote
protection settings need explicit approval. Where all incoming pushes must be
rejected before public exposure, use a supported server-side path policy or a
controlled publisher that validates commits before pushing. Branch checks alone
do not provide that guarantee for arbitrary public feature branches or forks.

Incident inventories, downloaded exposure evidence, and recovery backups belong
in ignored local storage. Never add them to source, release evidence, workflow
uploads, or a pull request. Rotate exposed credentials immediately; history
cleanup cannot invalidate them or erase third-party clones and caches.
