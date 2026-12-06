"""Independent verification of what a task claims it produced.

A result file is the task's own statement. Before a commit is accepted as the
outcome, Git is asked the same questions directly:

* does the commit exist at all;
* is it reachable from the task branch, and only the task branch;
* does the approved base commit actually precede it;
* does the diff hash the task reported match the diff Git produces.

Every command here is read-only. A mismatch fails the task; nothing is
"repaired", rewritten or force-updated.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .errors import AiLinkError
from .gitpreflight import GitAdapter
from .util import sha256


MAX_PATCH_BYTES = 8 * 1024 * 1024


@dataclass
class CommitEvidence:
    commit: str
    branch: str
    base_sha: str
    diff_sha256: str
    patch: bytes
    changed_files: int
    changed_paths: tuple[str, ...]

    def describe(self) -> dict[str, object]:
        return {
            "commit": self.commit,
            "branch": self.branch,
            "base_sha": self.base_sha,
            "diff_sha256": self.diff_sha256,
            "patch_bytes": len(self.patch),
            "changed_files": self.changed_files,
            "changed_paths": list(self.changed_paths),
        }


def verify_result_commit(
    git: GitAdapter,
    repo_path: Path,
    *,
    base_sha: str,
    branch: str,
    commit: str,
    claimed_diff_sha256: str | None = None,
) -> CommitEvidence:
    if not git.run(["cat-file", "-e", f"{commit}^{{commit}}"], repo_path).ok:
        raise AiLinkError(f"the reported commit does not exist in the repository: {commit}")

    on_branch = git.run(
        ["merge-base", "--is-ancestor", commit, f"refs/heads/{branch}"], repo_path
    )
    if not on_branch.ok:
        raise AiLinkError(
            f"commit {commit} is not reachable from the task branch {branch}; "
            "ai-link only accepts work done on the isolated task branch"
        )

    from_base = git.run(["merge-base", "--is-ancestor", base_sha, commit], repo_path)
    if not from_base.ok:
        raise AiLinkError(
            f"commit {commit} does not descend from the approved base {base_sha}; "
            "the task built on something the owner did not approve"
        )

    diff = git.run(["diff", "--no-color", "--no-ext-diff", f"{base_sha}..{commit}"], repo_path)
    if not diff.ok:
        raise AiLinkError(f"cannot read the task diff: {diff.stderr.strip()[:200]}")
    patch = diff.stdout.encode("utf-8")
    if len(patch) > MAX_PATCH_BYTES:
        raise AiLinkError(
            f"the task diff is larger than {MAX_PATCH_BYTES} bytes; review it directly in Git"
        )
    digest = sha256(patch)
    if claimed_diff_sha256 is not None and claimed_diff_sha256 != digest:
        raise AiLinkError(
            "the diff hash in the result file does not match the diff Git produces; "
            f"claimed {claimed_diff_sha256}, actual {digest}"
        )

    names = git.run(
        ["diff", "--no-color", "--no-ext-diff", "--name-only", f"{base_sha}..{commit}"], repo_path
    )
    changed_paths = tuple(sorted(names.lines()))
    changed = len(changed_paths)
    return CommitEvidence(
        commit=commit,
        branch=branch,
        base_sha=base_sha,
        diff_sha256=digest,
        patch=patch,
        changed_files=changed,
        changed_paths=changed_paths,
    )


def scope_violations(evidence: CommitEvidence, scope: list[str], git: GitAdapter, repo_path: Path) -> list[str]:
    """Files the task touched that its declared scope did not cover.

    An empty scope means the task did not narrow itself, so nothing is out of
    scope. This is reported, not silently enforced: the owner decides whether a
    scope overrun is acceptable when merging.
    """
    if not scope:
        return []
    names = git.run(
        [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--name-only",
            f"{evidence.base_sha}..{evidence.commit}",
        ],
        repo_path,
    ).lines()
    outside = []
    for name in names:
        if not any(name == entry or name.startswith(entry.rstrip("/") + "/") for entry in scope):
            outside.append(name)
    return outside
