"""Provider-neutral project memory policy and the Claude adapter.

Two policies exist:

`clean`
    Stateless. The task sees the repository at the exact base SHA and nothing
    else. Mandatory for `review` and `build`, so an independent judgement can
    never depend on private memory the reviewer cannot cite.

`project_readonly`
    The owner's "project-native" policy. Authoritative shared memory stays the
    repository's own instructions (`AGENTS.md`, `CLAUDE.md`, `.claude/`, docs) at
    the base SHA. On top of that, a Claude task for a *registered* checkout may
    additionally read the coordinator's Claude project memory for that checkout, and only
    through an explicit read-only snapshot with a recorded SHA manifest.

Hard rules, enforced by construction rather than by convention:

* only `*.md` files directly under the project's `memory/` directory tree are
  ever read; the snapshot source path is recomputed and confirmed to be exactly
  `<projects>/<encoded checkout>/memory`;
* account and session state is never touched: `~/.claude.json`,
  `.credentials.json`, OAuth/account files, `*.jsonl` transcripts, session
  directories, shell history and other projects' memory are all outside the one
  directory this module will open, and an explicit denylist makes a future
  loosening fail a test instead of leaking;
* a worktree path that differs from the registered checkout receives memory only
  as this hashed snapshot. Claude Code is *not* assumed to map a worktree to the
  original project memory;
* absent, empty, oversized or unreadable memory degrades to
  `status="unavailable"` and the task continues on repository instructions;
* the snapshot lives under the ai-link state directory, never inside the
  worktree, so it cannot be committed;
* the result report always discloses which snapshot, if any, was used.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import memory_index
from .core_profile import COORDINATOR, PROFILE
from .errors import AiLinkError
from .util import (
    canonical_json,
    hash_object,
    now_iso,
    secure_dir,
    sha256,
)


#: Only used for the repository-instruction disclosure below; the memory
#: selection itself is bounded in `memory_index`.
MAX_MEMORY_FILES = 512
MAX_MEMORY_FILE_BYTES = memory_index.MAX_MEMORY_FILE_BYTES
MAX_MEMORY_TOTAL_BYTES = memory_index.MAX_SELECTION_BYTES

# Never read, never copied, never referenced. Present as an explicit tripwire.
FORBIDDEN_NAMES = frozenset(
    {
        ".claude.json",
        ".credentials.json",
        "credentials.json",
        ".config.json",
        "oauth.json",
        "account.json",
        "history.jsonl",
        "shell-snapshots",
        "sessions",
        "statsig",
        "todos",
        "ide",
        "projects",
    }
)
FORBIDDEN_SUFFIXES = (".jsonl", ".json", ".pem", ".key", ".log")

REPO_INSTRUCTION_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    ".claude/rules",
    ".claude/skills",
    ".mcp.json",
)


@dataclass
class MemoryResult:
    """What a task is allowed to know, and a receipt for exactly that.

    The receipt is what reaches the ledger: a selection type, the hash of the
    index, the hash of the selection, a file count and a byte count. Not the
    paths, and certainly not the content. A durable, replayable log of what an
    agent privately remembered would be a worse leak than the memory itself.
    """

    policy: str
    status: str  # bound | unavailable | disabled | rejected
    provider: str
    reason: str
    snapshot_sha256: str | None = None
    receipt: dict[str, Any] | None = None
    snapshot_dir: Path | None = None

    def to_payload(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "status": self.status,
            "provider": self.provider,
            "reason": self.reason,
            "snapshot_sha256": self.snapshot_sha256,
            "receipt": self.receipt,
        }

    def disclosure(self) -> str:
        if self.status != "bound":
            return f"memory {self.policy}: {self.status} ({self.reason or 'no detail'})"
        assert self.receipt is not None
        return (
            f"memory {self.policy}: bound {self.receipt['file_count']} curated file(s) "
            f"({self.receipt['total_bytes']} bytes) from {self.provider}, "
            f"selection {self.snapshot_sha256}"
        )


class MemoryProvider:
    """Interface a provider adapter implements."""

    name = "none"

    def locate(self, checkout: Path) -> Path | None:  # pragma: no cover - interface
        raise NotImplementedError


class ClaudeProjectMemory(MemoryProvider):
    """Discovery for Claude Code's per-project memory directory on the coordinator.

    The path mapping (`/home/x/y` -> `-home-x-y`) is Claude Code's, not ours, and
    it is lossy: `/a/b.c` and `/a/b/c` encode identically. The adapter therefore
    never treats the computed name as proof. It requires the directory to exist
    and refuses when a second registered checkout could claim the same name.
    """

    name = "claude-project-memory"

    def __init__(self, home: Path | None = None) -> None:
        configured = os.environ.get("AI_LINK_CLAUDE_HOME")
        base = Path(configured) if configured else (Path(home) if home else Path.home() / ".claude")
        self.claude_home = Path(base).expanduser()
        self.projects = self.claude_home / "projects"

    @staticmethod
    def encode(checkout: Path) -> str:
        text = str(Path(checkout))
        return "".join("-" if character in "/." else character for character in text)

    def project_dir(self, checkout: Path) -> Path:
        return self.projects / self.encode(checkout)

    def locate(self, checkout: Path) -> Path | None:
        candidate = self.project_dir(checkout) / "memory"
        if candidate.is_symlink() or not candidate.is_dir():
            return None
        return candidate

    def ambiguous_with(self, checkout: Path, other_checkouts: Iterable[Path]) -> list[str]:
        encoded = self.encode(checkout)
        clashes = []
        for other in other_checkouts:
            if Path(other) == Path(checkout):
                continue
            if self.encode(Path(other)) == encoded:
                clashes.append(str(other))
        return clashes


def build_snapshot(
    *,
    task_id: str,
    policy: str,
    provider: MemoryProvider,
    checkout: Path,
    snapshot_root: Path,
    other_checkouts: Iterable[Path] = (),
    workdir: Path | None = None,
) -> MemoryResult:
    """Capture the curated project memory read-only, or explain why not."""
    if policy == "clean":
        return MemoryResult(
            policy=policy,
            status="disabled",
            provider=provider.name,
            reason="policy clean: repository instructions at the base SHA only",
        )
    if policy != "project_readonly":
        raise AiLinkError(f"unknown memory policy: {policy}")

    if isinstance(provider, ClaudeProjectMemory):
        clashes = provider.ambiguous_with(checkout, other_checkouts)
        if clashes:
            return MemoryResult(
                policy=policy,
                status="rejected",
                provider=provider.name,
                reason=(
                    "the project memory directory name is ambiguous between registered "
                    f"checkouts ({', '.join(clashes)}); refusing to guess"
                ),
            )

    try:
        memory_dir = provider.locate(Path(checkout))
    except OSError as error:
        return MemoryResult(
            policy=policy,
            status="unavailable",
            provider=provider.name,
            reason=f"cannot inspect project memory: {error}",
        )
    if memory_dir is None:
        return MemoryResult(
            policy=policy,
            status="unavailable",
            provider=provider.name,
            reason=f"no project memory for the registered checkout {checkout}",
        )

    try:
        selection = memory_index.select(memory_dir)
    except FileNotFoundError:
        return MemoryResult(
            policy=policy,
            status="unavailable",
            provider=provider.name,
            reason=(
                f"{memory_dir} has no {memory_index.INDEX_NAME}; a curated index is "
                "what makes project memory selectable at all"
            ),
        )
    except AiLinkError as error:
        # A bad index is a refusal, not a partial selection: an agent must never
        # be handed a silently incomplete picture of what it is supposed to know.
        return MemoryResult(
            policy=policy, status="rejected", provider=provider.name, reason=str(error)
        )
    except OSError as error:
        return MemoryResult(
            policy=policy,
            status="unavailable",
            provider=provider.name,
            reason=f"cannot read project memory: {error}",
        )

    # A snapshot the agent cannot read is not a memory policy, so the per-task
    # directory and its files inherit whatever sharing the deployment gave the
    # snapshot root: 0700/0400 on a single-account build, 0750/0440 where the
    # runner and the agent are different users.
    root = secure_dir(Path(snapshot_root), preserve_group_read=True)
    shared = bool(stat.S_IMODE(root.stat().st_mode) & stat.S_IRGRP)
    destination = secure_dir(root / task_id, preserve_group_read=shared)
    if shared:
        os.chmod(destination, 0o2750)
    if workdir is not None:
        # A snapshot inside the worktree could be committed by the task itself.
        try:
            destination.resolve().relative_to(Path(workdir).resolve())
        except ValueError:
            pass
        else:
            raise AiLinkError("the memory snapshot must not live inside the task worktree")

    written: list[dict[str, str]] = []
    _write_snapshot_file(
        destination, memory_index.INDEX_NAME, _index_bytes(memory_dir), shared=shared
    )
    written.append({"path": memory_index.INDEX_NAME, "sha256": selection.index_sha256})
    for relative, data in selection.entries:
        _write_snapshot_file(destination, relative, data, shared=shared)
        written.append({"path": relative, "sha256": sha256(data)})

    # The selection hash covers every path and every hash, so two selections are
    # comparable without either being written down anywhere durable.
    selection_sha = hash_object(written)
    receipt = {
        "selection": "curated-index",
        "index_sha256": selection.index_sha256,
        "selection_sha256": selection_sha,
        "file_count": selection.file_count,
        "total_bytes": selection.total_bytes,
        "binding": "read_only_snapshot",
    }
    return MemoryResult(
        policy=policy,
        status="bound",
        provider=provider.name,
        reason=(
            f"curated {memory_index.INDEX_NAME} selected {selection.file_count} file(s); "
            "unreferenced memory, including any archive, was not read"
        ),
        snapshot_sha256=selection_sha,
        receipt=receipt,
        snapshot_dir=destination,
    )


MEMORY_WIRE_VERSION = 1
MAX_MEMORY_ARCHIVE_BYTES = 8 * 1024 * 1024


def capture_memory_archive(
    *, task_id: str, checkout: Path, provider: ClaudeProjectMemory
) -> bytes:
    """Agent-side capture for the coordinator's split-UID boundary.

    The caller runs as the Claude service account. Only the curated index and its direct
    Markdown references are opened; credentials, transcripts and the rest of
    ``~/.claude`` never enter this function.
    """
    memory_dir = provider.locate(checkout)
    if memory_dir is None:
        raise FileNotFoundError(f"no project memory for {checkout}")
    selection = memory_index.select(memory_dir)
    entries = [(memory_index.INDEX_NAME, _index_bytes(memory_dir)), *selection.entries]
    files = [
        {
            "path": relative,
            "sha256": sha256(data),
            "bytes": len(data),
            "data": base64.b64encode(data).decode("ascii"),
        }
        for relative, data in entries
    ]
    manifest = [{"path": item["path"], "sha256": item["sha256"]} for item in files]
    value = {
        "schema_version": MEMORY_WIRE_VERSION,
        "task_id": task_id,
        "checkout": str(checkout),
        "selection": "curated-index",
        "index_sha256": selection.index_sha256,
        "selection_sha256": hash_object(manifest),
        "file_count": selection.file_count,
        "total_bytes": selection.total_bytes,
        "files": files,
    }
    data = canonical_json(value)
    if len(data) > MAX_MEMORY_ARCHIVE_BYTES:
        raise AiLinkError("curated memory archive exceeds its transfer bound")
    return data


def install_memory_archive(
    data: bytes,
    *,
    task_id: str,
    checkout: Path,
    snapshot_root: Path,
    workdir: Path | None = None,
) -> MemoryResult:
    """Runner-side verification/install of an agent-produced curated archive."""
    if not data or len(data) > MAX_MEMORY_ARCHIVE_BYTES:
        raise AiLinkError("memory boundary returned an empty or oversized archive")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("memory boundary returned malformed JSON") from error
    required = {
        "schema_version", "task_id", "checkout", "selection", "index_sha256",
        "selection_sha256", "file_count", "total_bytes", "files",
    }
    if not isinstance(value, dict) or set(value) != required or canonical_json(value) != data:
        raise AiLinkError("memory archive schema is malformed or non-canonical")
    if (
        value["schema_version"] != MEMORY_WIRE_VERSION
        or value["task_id"] != task_id
        or value["checkout"] != str(checkout)
        or value["selection"] != "curated-index"
    ):
        raise AiLinkError("memory archive belongs to a different task or checkout")
    files = value["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_MEMORY_FILES:
        raise AiLinkError("memory archive file manifest is outside its bound")
    decoded: list[tuple[str, bytes]] = []
    manifest: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(files):
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "bytes", "data"}:
            raise AiLinkError(f"memory archive file {index} has a malformed schema")
        relative = item["path"]
        if relative != memory_index.INDEX_NAME:
            relative = memory_index.normalise_target(relative)
        if relative in seen:
            raise AiLinkError("memory archive repeats a path")
        seen.add(relative)
        try:
            raw = base64.b64decode(item["data"], validate=True)
        except (ValueError, binascii.Error) as error:
            raise AiLinkError("memory archive contains invalid base64") from error
        if item["bytes"] != len(raw) or item["sha256"] != sha256(raw):
            raise AiLinkError("memory archive file hash or size differs from its bytes")
        if len(raw) > MAX_MEMORY_FILE_BYTES:
            raise AiLinkError("memory archive contains an oversized file")
        decoded.append((relative, raw))
        manifest.append({"path": relative, "sha256": item["sha256"]})
    if decoded[0][0] != memory_index.INDEX_NAME:
        raise AiLinkError("memory archive does not start with its curated index")
    if hash_object(manifest) != value["selection_sha256"]:
        raise AiLinkError("memory archive selection hash differs from its manifest")
    if value["index_sha256"] != manifest[0]["sha256"]:
        raise AiLinkError("memory archive index hash differs from its index bytes")
    if value["file_count"] != len(decoded) or value["total_bytes"] != sum(
        len(raw) for _path, raw in decoded
    ):
        raise AiLinkError("memory archive totals differ from its manifest")
    if value["total_bytes"] > MAX_MEMORY_TOTAL_BYTES:
        raise AiLinkError("memory archive exceeds the curated selection bound")

    root = secure_dir(Path(snapshot_root), preserve_group_read=True)
    shared = bool(stat.S_IMODE(root.stat().st_mode) & stat.S_IRGRP)
    destination = secure_dir(root / task_id, preserve_group_read=shared)
    if shared:
        os.chmod(destination, 0o2750)
    if workdir is not None:
        try:
            destination.resolve().relative_to(Path(workdir).resolve())
        except ValueError:
            pass
        else:
            raise AiLinkError("the memory snapshot must not live inside the task worktree")
    for relative, raw in decoded:
        _write_snapshot_file(destination, relative, raw, shared=shared)
    receipt = {
        "selection": "curated-index",
        "index_sha256": value["index_sha256"],
        "selection_sha256": value["selection_sha256"],
        "file_count": value["file_count"],
        "total_bytes": value["total_bytes"],
        "binding": "read_only_snapshot",
    }
    coordinator = COORDINATOR.upper() if PROFILE.name == "private" else COORDINATOR
    return MemoryResult(
        policy="project_readonly",
        status="bound",
        provider="claude-project-memory-boundary",
        reason=f"curated memory captured through the split-UID {coordinator} boundary",
        snapshot_sha256=value["selection_sha256"],
        receipt=receipt,
        snapshot_dir=destination,
    )


def _index_bytes(memory_dir: Path) -> bytes:
    directory_fd = os.open(str(memory_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return memory_index.read_confined(
            directory_fd, memory_index.INDEX_NAME, memory_index.MAX_INDEX_BYTES
        )
    finally:
        os.close(directory_fd)


def _write_snapshot_file(
    destination: Path, relative: str, data: bytes, *, shared: bool = False
) -> None:
    """Read-only, never writable, never through a symlink."""
    mode = 0o440 if shared else 0o400
    target = destination / relative
    secure_dir(target.parent, preserve_group_read=shared)
    if shared:
        os.chmod(target.parent, 0o2750)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(target, mode)


def verify_snapshot(snapshot_root: Path, task_id: str, receipt: dict[str, Any]) -> list[str]:
    """Confirm a snapshot on disk still matches the receipt in the ledger.

    The receipt holds no path list, so this recomputes the selection hash from
    what is on disk and compares that one value. It detects any change, and it
    keeps the ledger free of a durable index of private memory.
    """
    directory = Path(snapshot_root) / task_id
    if not directory.is_dir():
        return [f"the memory snapshot directory is gone: {directory}"]
    written: list[dict[str, str]] = []
    problems: list[str] = []
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            problems.append(f"{path.relative_to(directory)}: became a symlink")
            continue
        if not path.is_file():
            continue
        try:
            written.append(
                {"path": str(path.relative_to(directory)), "sha256": sha256(path.read_bytes())}
            )
        except OSError as error:
            problems.append(f"{path.relative_to(directory)}: {error}")
    if problems:
        return problems
    if hash_object(written) != receipt.get("selection_sha256"):
        return ["the snapshot no longer matches the selection recorded in the ledger"]
    return []


def repository_instructions(root: Path) -> list[dict[str, Any]]:
    """Disclose which repository instruction sources exist in a checkout.

    These are authoritative shared memory and travel with the commit, so only
    their presence and hash are recorded; nothing is copied anywhere.
    """
    found: list[dict[str, Any]] = []
    base = Path(root)
    for name in REPO_INSTRUCTION_FILES:
        path = base / name
        if path.is_symlink() or not path.exists():
            continue
        if path.is_dir():
            children = sorted(
                child for child in path.rglob("*.md") if child.is_file() and not child.is_symlink()
            )
            digest = hash_object(
                [
                    {"path": str(child.relative_to(base)), "sha256": sha256(child.read_bytes())}
                    for child in children[:MAX_MEMORY_FILES]
                ]
            )
            found.append({"path": name, "kind": "directory", "sha256": digest, "files": len(children)})
        else:
            found.append(
                {
                    "path": name,
                    "kind": "file",
                    "sha256": sha256(path.read_bytes()),
                    "files": 1,
                }
            )
    return found
