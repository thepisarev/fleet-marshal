"""Branch and worktree names derived only from the task UUID.

Names never contain prompt text, repository text, owner input or anything else
an agent can influence. A name is a function of the task id alone, so a task can
never talk its way into an existing branch or a path outside the worktree root.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .errors import AiLinkError
from .util import real_path, task_uuid


BRANCH_PREFIX = "ai-link"
BRANCH_RE = re.compile(
    r"^ai-link/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def default_worktree_root() -> Path:
    configured = os.environ.get("AI_LINK_WORKTREE_ROOT")
    if configured:
        return real_path(configured)
    return real_path(Path.home() / "worktrees" / BRANCH_PREFIX)


def task_branch(task_id: str) -> str:
    branch = f"{BRANCH_PREFIX}/{task_uuid(task_id)}"
    assert_safe_branch(branch)
    return branch


def task_worktree(task_id: str, root: Path | None = None) -> Path:
    """The task's worktree path, always canonical.

    Returning the canonical form is what makes the containment checks in
    `gitpreflight` and `provision` comparable on a platform that rewrites `/var`
    into `/private/var`.
    """
    base = real_path(root) if root else default_worktree_root()
    path = real_path(base / task_uuid(task_id))
    try:
        path.relative_to(base)
    except ValueError as error:  # pragma: no cover - uuid cannot contain separators
        raise AiLinkError(f"worktree path escapes {base}") from error
    return path


def assert_safe_branch(branch: str) -> str:
    """Reject anything Git or a shell could read as more than a branch name."""
    if not BRANCH_RE.fullmatch(branch):
        raise AiLinkError(f"unsafe task branch name: {branch!r}")
    forbidden = ("..", "@{", "\\", "//", " ", "~", "^", ":", "?", "*", "[")
    if any(token in branch for token in forbidden):
        raise AiLinkError(f"unsafe task branch name: {branch!r}")
    if branch.startswith("-") or branch.endswith((".lock", "/", ".")):
        raise AiLinkError(f"unsafe task branch name: {branch!r}")
    return branch
