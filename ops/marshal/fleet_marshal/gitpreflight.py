"""Read-only Git preflight.

Every command here inspects. Nothing fetches, resets, stashes, checks out,
merges, cherry-picks, pushes or deletes, and there is no rsync or other hidden
repair path: a mismatch is reported and the task fails closed.

The adapter boundary exists so the whole policy can be tested against fixtures
without a Git binary, and so a future host adapter can be substituted without
touching the rules.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .errors import AiLinkError
from .host_git import UnsafeRepository, prove_source_ancestry, run_trusted_git, source_history
from .naming import assert_safe_branch
from .registry import Registry, canonical_remote
from .util import (
    MODES,
    WRITE_MODES,
    check_sha,
    has_symlink_component,
    now_iso,
    real_path,
)


READ_ONLY_GIT_COMMANDS = frozenset(
    {
        "rev-parse",
        "cat-file",
        "ls-tree",
        "status",
        "show-ref",
        "worktree",
        "config",
        "for-each-ref",
        "merge-base",
        "diff",
        "log",
        "rev-list",
    }
)


#: Untracked scratch directories owned by the agent tooling itself, not by the
#: repository. `.ai-link/` is created by this very system inside every managed
#: checkout, so counting it as project dirt makes AI-Link block its own writes;
#: `.claude/` is the Claude Code workspace directory. Only *untracked* entries
#: are excused: once a path is tracked, a modification is a real project change
#: that would silently ride along with the task, and it still blocks.
TOOL_OWNED_UNTRACKED_PREFIXES = (".ai-link/", ".claude/")

_GIT_C_ESCAPES = {
    "a": b"\a", "b": b"\b", "t": b"\t", "n": b"\n",
    "v": b"\v", "f": b"\f", "r": b"\r", '"': b'"', "\\": b"\\",
}


def _normalise_relative(value: str) -> str:
    """Compare paths by identity, not by spelling.

    `./.claude`, `.claude//x` and `foo/../.claude` all name the same place; a
    scope written any of those ways must still stop a tooling directory from
    being excused. Anything that escapes the repository normalises to "" and
    therefore matches nothing.
    """
    import posixpath

    text = str(value).strip().strip("/")
    if not text:
        return ""
    normalised = posixpath.normpath(text)
    if normalised in {".", ".."} or normalised.startswith("../"):
        return ""
    return normalised


def _unquote_git_path(value: str) -> str:
    """Decode Git's double-quoted C escapes, including octal UTF-8 bytes."""
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        return value
    body = value[1:-1]
    decoded = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            decoded.extend(char.encode("utf-8", errors="surrogateescape"))
            index += 1
            continue
        index += 1
        if index == len(body):
            decoded.append(ord("\\"))
            break
        escaped = body[index]
        if escaped in "01234567":
            end = index + 1
            while end < len(body) and end < index + 3 and body[end] in "01234567":
                end += 1
            decoded.append(int(body[index:end], 8))
            index = end
            continue
        decoded.extend(_GIT_C_ESCAPES.get(escaped, escaped.encode("utf-8")))
        index += 1
    return decoded.decode("utf-8", errors="surrogateescape")


def _rename_destination(value: str) -> str:
    """Take the separator outside quoted names; arrows inside names are data."""
    quoted = escaped = False
    separator = -1
    index = 0
    while index < len(value):
        char = value[index]
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and value.startswith(" -> ", index):
            separator = index
            index += 3
        index += 1
    return value[separator + 4:] if separator >= 0 else value


def _porcelain_path(line: str) -> tuple[str, str]:
    """Split one `--porcelain=v1` record into its status code and decoded path."""
    code = line[:2]
    path = line[3:] if len(line) > 3 else ""
    if code[:1] in {"R", "C"}:
        path = _rename_destination(path)
    return code, _unquote_git_path(path)


def scope_entry_findings(
    repo_path: Path, scope: Sequence[str]
) -> tuple[list[str], list[str]]:
    """Return (comma-joined values that are really several paths, missing paths).

    `--scope` is repeatable. Passing "a,b" hands argparse one literal path that
    matches nothing: the task runs and only its result gate discovers that every
    changed file is out of scope. Punctuation alone cannot decide this, because
    `docs/design notes.md` and `a,b.txt` are valid Git paths, so the repository
    is the judge. A path that simply does not exist yet (a directory the task
    will create) is recorded but allowed; a comma-joined value whose parts all
    exist is named for what it is.
    """
    missing = [entry for entry in scope if not (repo_path / entry).exists()]
    joined = []
    for entry in missing:
        if "," not in entry:
            continue
        # `--scope "a, b"` is as common as `"a,b"`; a component keeps its
        # surrounding whitespace only because a shell joined it, so compare the
        # trimmed component. A path that genuinely contains a comma is not in
        # `missing` at all, because it exists.
        parts = [part.strip() for part in entry.split(",")]
        if all(part and (repo_path / part).exists() for part in parts):
            joined.append(entry)
    return joined, missing


def split_tool_artifacts(
    dirty_lines: Sequence[str],
    scope: Sequence[str] = (),
) -> tuple[list[str], list[str]]:
    """Return (entries that block a write, untracked tooling artefacts).

    A path the task is explicitly scoped to is never excused: there the tooling
    directory is the work itself, and unexpected local content must still stop
    the write.
    """
    scoped = tuple(
        normalised
        for normalised in (_normalise_relative(entry) for entry in scope)
        if normalised
    )
    blocking: list[str] = []
    artifacts: list[str] = []
    for line in dirty_lines:
        code, path = _porcelain_path(line)
        normalised_path = _normalise_relative(path)
        in_scope = any(
            normalised_path == entry
            or normalised_path.startswith(f"{entry}/")
            or entry.startswith(f"{normalised_path}/")
            for entry in scoped
        )
        if not in_scope and code == "??" and any(
            path == prefix.rstrip("/") or path.startswith(prefix)
            for prefix in TOOL_OWNED_UNTRACKED_PREFIXES
        ):
            artifacts.append(line)
        else:
            blocking.append(line)
    return blocking, artifacts


def describe_dirty(dirty_lines: Sequence[str], limit: int = 5) -> str:
    """Name the offending paths so an operator can act without re-running git."""
    paths = [_porcelain_path(line)[1] or line for line in dirty_lines]
    shown = ", ".join(paths[:limit])
    if len(paths) > limit:
        shown = f"{shown}, +{len(paths) - limit} more"
    return f"{len(paths)} uncommitted entries: {shown}"


@dataclass
class GitResult:
    returncode: int
    stdout: str
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def lines(self) -> list[str]:
        return [line for line in self.stdout.splitlines() if line]


class GitAdapter:
    """Interface for read-only Git access."""

    def run(self, args: Sequence[str], cwd: Path) -> GitResult:  # pragma: no cover - interface
        raise NotImplementedError


class SubprocessGit(GitAdapter):
    """The real adapter: argv only, no shell, no network, bounded output."""

    def __init__(self, binary: str | None = None, timeout: int = 30) -> None:
        self.binary = binary or os.environ.get("AI_LINK_GIT", "git")
        self.timeout = timeout

    def run(self, args: Sequence[str], cwd: Path) -> GitResult:
        args = list(args)
        if not args or args[0] not in READ_ONLY_GIT_COMMANDS:
            raise AiLinkError(f"refusing non read-only git command: {args[:1]}")
        if args[0] == "worktree" and args[1:2] != ["list"]:
            raise AiLinkError("only `git worktree list` is permitted in preflight")
        if args[0] == "config" and "--get-regexp" not in args:
            raise AiLinkError("only `git config --get-regexp` is permitted in preflight")
        try:
            completed = run_trusted_git(
                cwd, *args, binary=self.binary, capture_output=True, text=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                     "HOME": os.environ.get("HOME", str(Path.home())), "LC_ALL": "C"},
                timeout=self.timeout,
            )
        except FileNotFoundError as error:
            raise AiLinkError(f"git binary not found: {self.binary}") from error
        except subprocess.TimeoutExpired as error:
            raise AiLinkError(f"git command timed out: {' '.join(args)}") from error
        return GitResult(completed.returncode, completed.stdout[:262144], completed.stderr[:8192])

    def source_base_reachable(self, cwd: Path, base: str) -> bool:
        try:
            with source_history(cwd, binary=self.binary, timeout=self.timeout,
                                read_only=True) as (git, env):
                prove_source_ancestry(git, env, base, timeout=self.timeout)
        except (UnsafeRepository, OSError, subprocess.TimeoutExpired):
            return False
        return True


@dataclass
class FakeGit(GitAdapter):
    """Fixture adapter for tests and for exercising failure paths safely."""

    is_work_tree: bool = True
    toplevel: str | None = None
    remotes: dict[str, str] = field(default_factory=dict)
    commits: set[str] = field(default_factory=set)
    head: str = "0" * 40
    dirty: list[str] = field(default_factory=list)
    branches: set[str] = field(default_factory=set)
    worktrees: list[str] = field(default_factory=list)
    #: descendant -> everything reachable from it, for `merge-base --is-ancestor`
    ancestry: dict[str, set[str]] = field(default_factory=dict)
    branch_heads: dict[str, str] = field(default_factory=dict)
    default_branch_head: str | None = None
    patch: str = ""
    changed_files: list[str] = field(default_factory=list)
    calls: list[list[str]] = field(default_factory=list)

    def run(self, args: Sequence[str], cwd: Path) -> GitResult:
        args = list(args)
        self.calls.append(args)
        if args[0] not in READ_ONLY_GIT_COMMANDS:
            raise AiLinkError(f"refusing non read-only git command: {args[:1]}")
        if args[:2] == ["rev-parse", "--is-inside-work-tree"]:
            return GitResult(0, "true\n") if self.is_work_tree else GitResult(128, "", "not a git repository")
        if args[:2] == ["rev-parse", "--show-toplevel"]:
            return GitResult(0, f"{self.toplevel or cwd}\n")
        if args[:2] == ["rev-parse", "HEAD"]:
            return GitResult(0, f"{self.head}\n")
        if args[0] == "config":
            body = "".join(f"remote.{name}.url {url}\n" for name, url in sorted(self.remotes.items()))
            return GitResult(0 if body else 1, body)
        if args[0] == "cat-file":
            wanted = args[-1].split("^")[0].lower()
            return GitResult(0, "") if wanted in {sha.lower() for sha in self.commits} else GitResult(1, "")
        if args[0] == "status":
            return GitResult(0, "".join(f"{line}\n" for line in self.dirty))
        if args[0] == "show-ref":
            reference = args[-1]
            name = reference.split("refs/heads/", 1)[-1]
            return GitResult(0, "") if name in self.branches else GitResult(1, "")
        if args[0] == "merge-base":
            ancestor, descendant = self._resolve(args[-2]), self._resolve(args[-1])
            reachable = self.ancestry.get(descendant, set())
            return GitResult(0, "") if ancestor in reachable else GitResult(1, "")
        if args[0] == "diff":
            if "--name-only" in args:
                return GitResult(0, "".join(f"{name}\n" for name in self.changed_files))
            return GitResult(0, self.patch)
        if args[:2] == ["worktree", "list"]:
            return GitResult(0, "".join(f"worktree {path}\n\n" for path in self.worktrees))
        raise AiLinkError(f"unsupported fake git command: {args}")  # pragma: no cover

    def _resolve(self, reference: str) -> str:
        if not reference.startswith("refs/heads/"):
            return reference
        name = reference[len("refs/heads/") :]
        return self.branch_heads.get(name, self.default_branch_head or reference)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class PreflightReport:
    host: str
    checks: list[Check]
    facts: dict[str, Any]
    checked_at: str

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    def failures(self) -> list[Check]:
        return [check for check in self.checks if not check.ok]

    def to_payload(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "host": self.host,
            "checked_at": self.checked_at,
            "checks": [
                {"name": check.name, "ok": check.ok, "detail": check.detail}
                for check in self.checks
            ],
            "facts": self.facts,
        }

    def binding_facts(self) -> dict[str, Any]:
        return {
            "canonical_remote": self.facts["canonical_remote"],
            "repo_path": self.facts["repo_path"],
            "base_sha_present": self.facts["base_sha_present"],
            "worktree_dirty": self.facts["worktree_dirty"],
        }


def _git_remotes(git: GitAdapter, path: Path) -> dict[str, str]:
    result = git.run(["config", "--local", "--get-regexp", r"^remote\..*\.url$"], path)
    remotes: dict[str, str] = {}
    for line in result.lines():
        key, _, url = line.partition(" ")
        if key.startswith("remote.") and key.endswith(".url"):
            remotes[key[len("remote.") : -len(".url")]] = url.strip()
    return remotes


def run_preflight(
    registry: Registry,
    *,
    repo: str,
    host: str,
    base_sha: str,
    mode: str,
    branch: str | None,
    worktree: Path | None,
    git: GitAdapter,
    scope: Sequence[str] = (),
    conflicting_leases: Sequence[str] = (),
    existing_worktree_ok: bool = False,
    handoff_expected_sha256: str | None = None,
    repo_path_override: Path | None = None,
    allow_dirty_source: bool = False,
    brief_spec: str | None = None,
) -> PreflightReport:
    if mode not in MODES:
        raise AiLinkError(f"unknown mode: {mode}")
    base_sha = check_sha(base_sha, "base_sha")
    checks: list[Check] = []
    facts: dict[str, Any] = {}

    location = registry.host(repo, host)
    identity = registry.identity(repo)
    repo_path = Path(repo_path_override) if repo_path_override is not None else Path(location["path"])
    facts["repo"] = repo
    facts["repo_path"] = str(repo_path)
    facts["registered_identity"] = identity
    facts["mode"] = mode

    checks.append(Check("repo_registered", True, identity))

    try:
        # Keep every local pathlib probe inside one bounded failure boundary.
        # Source-side preflight may legitimately lose access while a volume is
        # being unmounted or an operator tightens permissions.  That is a
        # failed check, not an exception that may tear down a scheduler lane.
        # Coordinator target preflight never reaches this code in the runner UID: it is
        # executed by the coordinator session runner behind the capability helper.
        path_ok = repo_path.is_dir()
        symlinked = repo_path.is_symlink() if path_ok else False
        path_detail = "" if path_ok else f"missing checkout: {repo_path}"
    except OSError as error:
        path_ok = False
        symlinked = False
        kind = type(error).__name__
        detail = str(error).replace("\r", " ").replace("\n", " ")[:200]
        path_detail = f"unreadable checkout: {repo_path} ({kind}: {detail})"
    checks.append(Check("repo_path_present", path_ok, path_detail))
    if not path_ok:
        facts.update(
            canonical_remote="", base_sha_present=False, worktree_dirty=True, head_sha=""
        )
        return PreflightReport(host, checks, facts, now_iso())

    checks.append(
        Check(
            "repo_path_not_symlink",
            not symlinked,
            "registered checkout is a symlink" if symlinked else "",
        )
    )

    inside = git.run(["rev-parse", "--is-inside-work-tree"], repo_path)
    checks.append(Check("git_work_tree", inside.ok, inside.stderr.strip()[:200]))
    if not inside.ok:
        facts.update(
            canonical_remote="", base_sha_present=False, worktree_dirty=True, head_sha=""
        )
        return PreflightReport(host, checks, facts, now_iso())

    toplevel = git.run(["rev-parse", "--show-toplevel"], repo_path).stdout.strip()
    facts["toplevel"] = toplevel
    top_ok = real_path(toplevel) == real_path(repo_path)
    checks.append(
        Check(
            "checkout_is_repository_root",
            top_ok,
            "" if top_ok else f"registered path is not the repository root ({toplevel})",
        )
    )

    remotes = _git_remotes(git, repo_path)
    canonical: dict[str, str] = {}
    for name, url in remotes.items():
        try:
            canonical[name] = canonical_remote(url, f"remote {name}")
        except AiLinkError:
            canonical[name] = ""
    facts["remotes"] = {name: canonical.get(name, "") for name in sorted(remotes)}
    origin = canonical.get("origin", "")
    facts["canonical_remote"] = origin
    remote_ok = origin == identity
    checks.append(
        Check(
            "remote_matches_registry",
            remote_ok,
            ""
            if remote_ok
            else f"origin resolves to {origin or 'nothing usable'}, registry expects {identity}",
        )
    )

    present = git.run(["cat-file", "-e", f"{base_sha}^{{commit}}"], repo_path).ok
    if present and remote_ok and top_ok and isinstance(git, SubprocessGit):
        present = git.source_base_reachable(repo_path, base_sha)
    facts["base_sha"] = base_sha
    facts["base_sha_present"] = present
    checks.append(
        Check("base_sha_available", present, "" if present else f"{base_sha} is not reachable from registered repository refs")
    )

    if brief_spec is not None and present and top_ok and remote_ok:
        spec = git.run(["ls-tree", base_sha, "--", f":(literal){brief_spec}"], repo_path)
        # A symlink also has object type blob. Check the regular file modes.
        if spec.ok and spec.stdout.startswith(("100644 blob ", "100755 blob ")):
            facts["brief_spec"] = brief_spec

    status = git.run(
        ["status", "--porcelain=v1", "--untracked-files=normal"], repo_path
    )
    dirty_lines = status.lines()
    blocking_dirty, tool_artifacts = split_tool_artifacts(dirty_lines, scope)
    facts["worktree_dirty"] = bool(dirty_lines)
    facts["dirty_entries"] = len(dirty_lines)
    facts["dirty_blocking_entries"] = len(blocking_dirty)
    facts["dirty_tool_artifacts"] = len(tool_artifacts)
    facts["source_snapshot_policy"] = (
        "exact-base-unchanged" if allow_dirty_source else None
    )
    facts["head_sha"] = git.run(["rev-parse", "HEAD"], repo_path).stdout.strip()
    # Dirty state is recorded, never repaired. It is a hard failure only for a
    # writing mode, where an unexpected local change would silently ride along.
    if handoff_expected_sha256 is not None:
        from .util import check_hex64

        handoff_expected_sha256 = check_hex64(
            handoff_expected_sha256, "handoff_expected_sha256"
        )
    dirty_blocks = (
        bool(blocking_dirty)
        and mode in WRITE_MODES
        and handoff_expected_sha256 is None
        and not allow_dirty_source
    )
    checks.append(
        Check(
            "checkout_clean",
            not dirty_blocks,
            describe_dirty(blocking_dirty) if blocking_dirty else "",
        )
    )
    facts["handoff_expected_sha256"] = handoff_expected_sha256

    if mode in WRITE_MODES:
        if branch is None or worktree is None:
            raise AiLinkError("a writing mode requires a task branch and worktree")
        assert_safe_branch(branch)
        # On a first attempt nothing may exist. On a resumed or retried attempt
        # the branch and worktree are this task's own, created by an earlier
        # attempt of the same task; demanding they be free would make every
        # retry impossible and tempt someone into deleting owner data.
        exists = git.run(["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], repo_path).ok
        checks.append(
            Check(
                "task_branch_free",
                not exists or existing_worktree_ok,
                f"branch already exists: {branch}" if exists and not existing_worktree_ok else "",
            )
        )
        listed = {
            line.split(" ", 1)[1]
            for line in git.run(["worktree", "list", "--porcelain"], repo_path).lines()
            if line.startswith("worktree ")
        }
        resolved_worktree = real_path(worktree)
        listed = {str(real_path(entry)) if Path(entry).exists() else entry for entry in listed}
        conflict = str(resolved_worktree) in listed or resolved_worktree.exists()
        checks.append(
            Check(
                "task_worktree_free",
                not conflict or existing_worktree_ok,
                f"worktree path is taken: {resolved_worktree}"
                if conflict and not existing_worktree_ok
                else "",
            )
        )
        facts["branch"] = branch
        facts["worktree"] = str(resolved_worktree)
        try:
            resolved_worktree.relative_to(real_path(repo_path))
            inside_repo = True
        except ValueError:
            inside_repo = False
        checks.append(
            Check(
                "task_worktree_outside_checkout",
                not inside_repo,
                "task worktree must not live inside the normal checkout" if inside_repo else "",
            )
        )
    else:
        checks.append(
            Check(
                "read_only_mode_has_no_write_target",
                branch is None and worktree is None,
                "read-only mode must not carry a branch or worktree",
            )
        )

    scope_ok = True
    scope_detail = ""
    for entry in scope:
        target = real_path(repo_path / entry)
        try:
            target.relative_to(real_path(repo_path))
        except ValueError:
            scope_ok, scope_detail = False, f"scope entry escapes the repository: {entry}"
            break
        if has_symlink_component(real_path(repo_path), target):
            scope_ok, scope_detail = False, f"scope entry traverses a symlink: {entry}"
            break
    checks.append(Check("scope_confined", scope_ok, scope_detail))
    facts["scope_entries"] = len(scope)
    joined, missing = scope_entry_findings(repo_path, scope)
    facts["scope_missing_entries"] = list(missing)
    checks.append(
        Check(
            "scope_entries_are_separate",
            not joined,
            (
                f"{joined[0]!r} is several existing paths in one --scope value; "
                "pass them as separate repeatable --scope flags"
            )
            if joined
            else "",
        )
    )

    leases = list(conflicting_leases)
    facts["conflicting_leases"] = leases[:8]
    checks.append(
        Check(
            "no_conflicting_lease",
            not leases,
            f"active tasks hold this checkout: {', '.join(leases[:8])}" if leases else "",
        )
    )

    return PreflightReport(host, checks, facts, now_iso())


def compare_binding_facts(approved: dict[str, Any], observed: dict[str, Any]) -> list[str]:
    """Differences that invalidate an existing approval."""
    drift: list[str] = []
    for key in ("canonical_remote", "repo_path", "base_sha_present", "worktree_dirty"):
        if approved.get(key) != observed.get(key):
            drift.append(f"{key}: approved {approved.get(key)!r}, now {observed.get(key)!r}")
    return drift
