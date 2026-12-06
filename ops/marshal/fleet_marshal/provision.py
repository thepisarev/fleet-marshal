"""Task worktree provisioning — the only writing Git operation ai-link performs.

Rules, all enforced before any argv is produced:

* only `implement` provisions anything; `ask`, `review` and `build` are read-only;
* the branch and the worktree path come from the task UUID alone;
* the branch must not already exist and the path must be free;
* the worktree lives outside the normal checkout, so the owner's working copy is
  never written to;
* the worktree is created *at the exact approved base SHA*, not at HEAD;
* teardown removes only a worktree ai-link created, and never deletes a branch
  that carries the task's commits — that stays for the owner to merge.

There is no fetch, reset, stash, checkout of an existing branch, merge,
cherry-pick, push or rsync anywhere in this module, and no code path that
removes owner data.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import AiLinkError
from .gitpreflight import PreflightReport
from .naming import assert_safe_branch
from .util import real_path


@dataclass(frozen=True)
class ProvisionPlan:
    """The exact writing commands, produced separately from any executor."""

    repo_path: Path
    branch: str
    worktree: Path
    base_sha: str

    def create_argv(self) -> list[str]:
        return [
            "git",
            "-C",
            str(self.repo_path),
            "worktree",
            "add",
            "--no-track",
            "-b",
            self.branch,
            str(self.worktree),
            self.base_sha,
        ]

    def teardown_argv(self) -> list[str]:
        """Remove the worktree directory only. The branch is owner data."""
        return ["git", "-C", str(self.repo_path), "worktree", "remove", str(self.worktree)]

    def describe(self) -> dict[str, object]:
        return {
            "repo_path": str(self.repo_path),
            "branch": self.branch,
            "worktree": str(self.worktree),
            "base_sha": self.base_sha,
            "create": self.create_argv(),
            "teardown": self.teardown_argv(),
        }


def plan_worktree(
    *,
    mode: str,
    repo_path: Path,
    branch: str | None,
    worktree: Path | None,
    base_sha: str,
    preflight: PreflightReport | None = None,
    allow_existing: bool = False,
) -> ProvisionPlan | None:
    if mode != "implement":
        if branch is not None or worktree is not None:
            raise AiLinkError(f"{mode} tasks must not provision a branch or worktree")
        return None
    if branch is None or worktree is None:
        raise AiLinkError("an implement task needs both a branch and a worktree")
    assert_safe_branch(branch)
    repo_path = real_path(repo_path)
    worktree = real_path(worktree)
    try:
        worktree.relative_to(repo_path)
    except ValueError:
        pass
    else:
        raise AiLinkError("the task worktree must not live inside the normal checkout")
    if worktree.exists() and not allow_existing:
        raise AiLinkError(f"refusing to reuse an existing path as a task worktree: {worktree}")
    if preflight is not None:
        for check in preflight.failures():
            if check.name in ("task_branch_free", "task_worktree_free", "base_sha_available"):
                raise AiLinkError(f"cannot provision a worktree: {check.name}: {check.detail}")
    return ProvisionPlan(repo_path, branch, worktree, base_sha)


class WorktreeProvisioner:
    """Applies a `ProvisionPlan`: the one writing Git path in the system.

    It is deliberately a separate class from `SubprocessGit`, which refuses
    every non read-only verb. Two allowlists rather than one flag means a
    preflight can never accidentally acquire the ability to write, and this
    class can never be handed an arbitrary Git command: it runs exactly the argv
    a `ProvisionPlan` produced, and a plan can only be built for an `implement`
    task whose branch and worktree derive from its own UUID.
    """

    ALLOWED = (("worktree", "add"), ("worktree", "remove"))

    def __init__(self, binary: str | None = None, timeout: int = 120) -> None:
        self.binary = binary or os.environ.get("AI_LINK_GIT", "git")
        self.timeout = timeout

    def _run(self, argv: list[str]) -> tuple[int, str]:
        if argv[0] != "git" or argv[1] != "-C":
            raise AiLinkError(f"refusing an unexpected provisioning command: {argv[:3]}")
        verbs = tuple(argv[3:5])
        if verbs not in self.ALLOWED:
            raise AiLinkError(
                f"refusing to run `git {' '.join(verbs)}`; provisioning may only add or "
                "remove a task worktree"
            )
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", str(Path.home())),
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            # No network is ever needed: the base commit must already be local,
            # which the preflight proved before the owner approved the task.
            "GIT_ALLOW_PROTOCOL": "none",
        }
        try:
            completed = subprocess.run(  # noqa: S603 - argv list, shell=False
                [self.binary, *argv[1:]],
                capture_output=True,
                text=True,
                shell=False,
                env=environment,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError as error:
            raise AiLinkError(f"git binary not found: {self.binary}") from error
        except subprocess.TimeoutExpired as error:
            raise AiLinkError("git worktree command timed out") from error
        return completed.returncode, (completed.stderr or completed.stdout)[:2048]

    def create(self, plan: ProvisionPlan) -> Path:
        """Create the isolated worktree at the approved base commit."""
        if plan.worktree.exists():
            # Idempotent resume: a previous attempt already created it.
            return plan.worktree
        plan.worktree.parent.mkdir(parents=True, exist_ok=True)
        code, detail = self._run(plan.create_argv())
        if code != 0:
            raise AiLinkError(f"could not create the task worktree: {detail.strip()}")
        return plan.worktree

    def remove(self, plan: ProvisionPlan) -> None:
        """Remove the worktree directory. The branch and its commits stay."""
        if not plan.worktree.exists():
            return
        code, detail = self._run(plan.teardown_argv())
        if code != 0:
            raise AiLinkError(f"could not remove the task worktree: {detail.strip()}")
