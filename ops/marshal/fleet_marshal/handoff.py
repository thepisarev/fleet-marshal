"""Semantic handoff: leaving a Codex session and picking the work up on Pro.

What this is not: an import of a running session. A Codex rollout is hundreds of
megabytes of internal format, and adopting one would mean claiming a new thread
*is* the old chat. It is not, and pretending otherwise would quietly lose the
distinction between "the model was told what happened" and "the model remembers
what happened".

What this is: the session writes down what it knows — goal, constraints, what is
done, what remains, the next step, the exact revisions — and ai-link carries that
plus the working tree faithfully to an isolated worktree on Pro. The task is
labelled `semantic_handoff` and keeps the original thread id as audit metadata,
so nobody later mistakes it for the same conversation.

Dirty state is the interesting part. Uncommitted work must not be lost and must
not be committed behind the owner's back, so it travels as data:

* tracked changes as one `git diff --binary` patch against the exact base;
* untracked files as a content-addressed manifest plus their bytes.

Both are bounded and refused outright on a symlink, an escaping
path or an oversized file. Nothing is applied anywhere except inside the task's
own worktree on Pro, at the approved base, after the base is verified.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .errors import AiLinkError, UsageError
from .util import (
    MAX_TEXT_BYTES,
    HEX64_RE,
    SHA_RE,
    TASK_ID_RE,
    canonical_json,
    check_choice,
    check_int,
    check_keys,
    check_text,
    hash_object,
    now_iso,
    real_path,
    relative_path_entry,
    sha256,
)


CHECKPOINT_FIELDS = {
    "schema_version",
    "goal",
    "constraints",
    "done",
    "remaining",
    "next_step",
    "repo",
    "base_sha",
    "head_sha",
    "branch",
    "plan",
    "source_thread_id",
    "artifacts",
}
OPTIONAL_CHECKPOINT_FIELDS = {"source_thread_id", "artifacts", "constraints", "plan"}

MAX_CHECKPOINT_BYTES = 256 * 1024
MAX_PATCH_BYTES = 8 * 1024 * 1024
MAX_UNTRACKED_FILES = 128
MAX_UNTRACKED_FILE_BYTES = 2 * 1024 * 1024
MAX_BUNDLE_BYTES = 12 * 1024 * 1024
MAX_HANDOFF_ARCHIVE_BYTES = 24 * 1024 * 1024

SCHEMA_VERSION = 1
THREAD_ID_MAX = 128

HANDOFF_ARCHIVE_VERSION = 1
_PATCH_PATH_RE = re.compile(rb"^(?:diff --git a/[^ ]+ b/([^\n]+)|(?:---|\+\+\+) [ab]/([^\n]+))$", re.M)
_SENSITIVE_NAMES = frozenset(
    {
        ".claude.json",
        ".credentials.json",
        "credentials.json",
        "auth.json",
        "id_rsa",
        "id_ed25519",
        "known_hosts",
    }
)


def _refuse_private_agent_path(path: str, field: str) -> None:
    """Keep account/auth/session state out of semantic handoffs.

    Project instructions and skills under ``.claude`` are legitimate source
    files.  The private state that must remain target-native is narrower:
    credentials, transcripts, per-project memory and model-client state.
    """
    relative = relative_path_entry(path, field)
    parts = tuple(part.lower() for part in Path(relative).parts)
    name = parts[-1]
    if name in _SENSITIVE_NAMES:
        raise UsageError(f"refusing private credentials path in handoff: {relative}")
    if parts and parts[0] == ".ssh":
        raise UsageError(f"refusing SSH state in handoff: {relative}")
    if parts and parts[0] in (".codex", ".grok"):
        raise UsageError(f"refusing model-client state in handoff: {relative}")
    if parts and parts[0] == ".claude" and any(
        part in {"projects", "sessions", "memory", "history", "statsig"} for part in parts[1:]
    ):
        raise UsageError(f"refusing Claude session or memory state in handoff: {relative}")


def _scan_patch_paths(patch: bytes) -> None:
    for match in _PATCH_PATH_RE.finditer(patch):
        raw = match.group(1) or match.group(2)
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise UsageError("the patch contains a non-UTF-8 path") from error
        if path != "/dev/null":
            _refuse_private_agent_path(path, "patch path")


@dataclass
class Checkpoint:
    """What the leaving session says about its own work."""

    goal: str
    done: str
    remaining: str
    next_step: str
    repo: str
    base_sha: str
    head_sha: str
    branch: str
    constraints: str = ""
    plan: str = ""
    source_thread_id: str | None = None
    artifacts: list[dict[str, str]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "goal": self.goal,
            "constraints": self.constraints,
            "done": self.done,
            "remaining": self.remaining,
            "next_step": self.next_step,
            "repo": self.repo,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "branch": self.branch,
            "plan": self.plan,
            "source_thread_id": self.source_thread_id,
            "artifacts": list(self.artifacts),
        }

    def prompt(self) -> str:
        """The task text the receiving session actually reads."""
        lines = [
            "This is a semantic handoff from another Codex session. You are not "
            "that session and you do not share its history: everything it knew "
            "that matters is written below.",
            "",
            f"# Goal\n{self.goal}",
        ]
        if self.constraints:
            lines.append(f"\n# Constraints\n{self.constraints}")
        lines.append(f"\n# Already done\n{self.done}")
        lines.append(f"\n# Remaining\n{self.remaining}")
        lines.append(f"\n# Next step\n{self.next_step}")
        if self.plan:
            lines.append(f"\n# Plan\n{self.plan}")
        lines.append(
            f"\n# Revisions\nrepository {self.repo}, base {self.base_sha}, "
            f"source head {self.head_sha}, source branch {self.branch}"
        )
        if self.source_thread_id:
            lines.append(
                f"\nThe originating thread was {self.source_thread_id}. It is recorded "
                "for audit only; do not assume you can read it."
            )
        return "\n".join(lines) + "\n"


def parse_checkpoint(data: bytes) -> Checkpoint:
    """Read a checkpoint document, refusing anything unbounded or unsafe."""
    import json

    if not data.strip():
        raise UsageError("the checkpoint is empty; describe the work you are leaving")
    if len(data) > MAX_CHECKPOINT_BYTES:
        raise UsageError(f"the checkpoint exceeds {MAX_CHECKPOINT_BYTES} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise UsageError("the checkpoint must be UTF-8") from error
    except ValueError as error:
        raise UsageError(f"the checkpoint is not valid JSON: {error}") from error
    if not isinstance(value, dict):
        raise UsageError("the checkpoint must be a JSON object")

    for optional in ("constraints", "plan"):
        value.setdefault(optional, "")
    value.setdefault("source_thread_id", None)
    value.setdefault("schema_version", SCHEMA_VERSION)
    value.setdefault("artifacts", [])
    check_keys(value, "checkpoint", CHECKPOINT_FIELDS)
    if value["schema_version"] != SCHEMA_VERSION:
        raise UsageError(f"the checkpoint must declare schema_version {SCHEMA_VERSION}")

    text_fields = {}
    for name in ("goal", "done", "remaining", "next_step"):
        text_fields[name] = check_text(
            value[name], f"checkpoint.{name}", max_bytes=MAX_TEXT_BYTES, allow_newlines=True
        )
    for name in ("constraints", "plan"):
        text_fields[name] = check_text(
            value[name] or "",
            f"checkpoint.{name}",
            max_bytes=MAX_TEXT_BYTES,
            allow_newlines=True,
            allow_empty=True,
        )
    repo = check_text(value["repo"], "checkpoint.repo", max_bytes=128)
    branch = check_text(value["branch"], "checkpoint.branch", max_bytes=256)
    for name in ("base_sha", "head_sha"):
        if not isinstance(value[name], str) or not SHA_RE.fullmatch(value[name]):
            raise UsageError(f"checkpoint.{name} must be a full hex commit id")

    thread = value["source_thread_id"]
    if thread is not None:
        thread = check_text(thread, "checkpoint.source_thread_id", max_bytes=THREAD_ID_MAX)

    artifacts = value["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) > 64:
        raise UsageError("checkpoint.artifacts must be a bounded list")
    parsed_artifacts = []
    for index, artifact in enumerate(artifacts):
        field_name = f"checkpoint.artifacts[{index}]"
        check_keys(artifact, field_name, {"path", "sha256"})
        parsed_artifacts.append(
            {
                "path": relative_path_entry(artifact["path"], f"{field_name}.path"),
                "sha256": check_text(artifact["sha256"], f"{field_name}.sha256", max_bytes=64),
            }
        )
        if not HEX64_RE.fullmatch(parsed_artifacts[-1]["sha256"]):
            raise UsageError(f"{field_name}.sha256 must be a lowercase SHA-256")

    return Checkpoint(
        goal=text_fields["goal"],
        constraints=text_fields["constraints"],
        done=text_fields["done"],
        remaining=text_fields["remaining"],
        next_step=text_fields["next_step"],
        repo=repo,
        base_sha=value["base_sha"].lower(),
        head_sha=value["head_sha"].lower(),
        branch=branch,
        plan=text_fields["plan"],
        source_thread_id=thread,
        artifacts=parsed_artifacts,
    )


# ---------------------------------------------------------------------------
# the working-tree bundle
# ---------------------------------------------------------------------------


@dataclass
class Bundle:
    """Uncommitted work, carried as data and applied only in a task worktree."""

    base_sha: str
    patch: bytes = b""
    untracked: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not self.patch and not self.untracked

    @property
    def total_bytes(self) -> int:
        return len(self.patch) + sum(entry["bytes"] for entry in self.untracked)

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "base_sha": self.base_sha,
            "patch_base64": base64.b64encode(self.patch).decode("ascii"),
            "patch_sha256": sha256(self.patch),
            "patch_bytes": len(self.patch),
            "untracked": [
                {
                    "path": entry["path"],
                    "sha256": entry["sha256"],
                    "bytes": entry["bytes"],
                    "content_base64": base64.b64encode(entry["data"]).decode("ascii"),
                }
                for entry in self.untracked
            ],
        }

    def digest(self) -> str:
        """A hash over what will be applied, not over its encoding."""
        return hash_object(
            {
                "base_sha": self.base_sha,
                "patch_sha256": sha256(self.patch),
                "untracked": [
                    {"path": entry["path"], "sha256": entry["sha256"]}
                    for entry in self.untracked
                ],
            }
        )

    def summary(self) -> dict[str, Any]:
        return {
            "patch_bytes": len(self.patch),
            "untracked_files": len(self.untracked),
            "total_bytes": self.total_bytes,
            "bundle_sha256": self.digest(),
        }


def collect_bundle(
    *,
    repo_path: Path,
    base_sha: str,
    patch: bytes,
    untracked_paths: Sequence[str],
) -> Bundle:
    """Package uncommitted work, refusing anything unsafe to carry.

    The patch is produced by the caller with `git diff --binary`, so binary files
    survive. Untracked files are read here, under the same confinement rules the
    rest of the system uses: no symlink, nothing outside the repository, bounded
    count and size. Content-based secret scanning is disabled by owner policy.
    """
    if len(patch) > MAX_PATCH_BYTES:
        raise UsageError(
            f"the uncommitted diff is {len(patch)} bytes, over the {MAX_PATCH_BYTES} limit; "
            "commit the bulk of it first"
        )
    _scan_patch_paths(patch)

    root = real_path(repo_path)
    if len(untracked_paths) > MAX_UNTRACKED_FILES:
        raise UsageError(
            f"{len(untracked_paths)} untracked files, over the {MAX_UNTRACKED_FILES} limit; "
            "clean up or ignore what should not travel"
        )

    collected: list[dict[str, Any]] = []
    total = len(patch)
    for raw in untracked_paths:
        relative = relative_path_entry(raw, "untracked path")
        _refuse_private_agent_path(relative, "untracked path")
        target = root / relative
        if target.is_symlink():
            raise UsageError(f"refusing to carry a symlink: {relative}")
        if not target.is_file():
            continue
        if real_path(target).parent != real_path(target.parent) or not str(
            real_path(target)
        ).startswith(str(root)):
            raise UsageError(f"untracked path escapes the repository: {relative}")
        size = target.stat().st_size
        if size > MAX_UNTRACKED_FILE_BYTES:
            raise UsageError(
                f"untracked file {relative} is {size} bytes, over the "
                f"{MAX_UNTRACKED_FILE_BYTES} limit"
            )
        data = target.read_bytes()
        total += len(data)
        if total > MAX_BUNDLE_BYTES:
            raise UsageError(f"the handoff bundle exceeds {MAX_BUNDLE_BYTES} bytes")
        collected.append(
            {"path": relative, "sha256": sha256(data), "bytes": len(data), "data": data}
        )

    return Bundle(base_sha=base_sha.lower(), patch=patch, untracked=collected)


def validate_bundle_document(value: Any) -> dict[str, Any]:
    """Validate a bundle as received, before anything touches a filesystem."""
    check_keys(
        value,
        "bundle",
        {
            "schema_version",
            "base_sha",
            "patch_base64",
            "patch_sha256",
            "patch_bytes",
            "untracked",
        },
    )
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"bundle.schema_version must be {SCHEMA_VERSION}")
    if not SHA_RE.fullmatch(str(value["base_sha"])):
        raise AiLinkError("bundle.base_sha must be a full hex commit id")
    check_int(value["patch_bytes"], "bundle.patch_bytes", minimum=0, maximum=MAX_PATCH_BYTES)
    try:
        patch = base64.b64decode(value["patch_base64"], validate=True)
    except (ValueError, TypeError) as error:
        raise AiLinkError("bundle.patch_base64 is not valid base64") from error
    if len(patch) != value["patch_bytes"] or sha256(patch) != value["patch_sha256"]:
        raise AiLinkError("bundle patch does not match its recorded hash or size")
    try:
        _scan_patch_paths(patch)
    except UsageError as error:
        raise AiLinkError(str(error)) from error

    untracked = value["untracked"]
    if not isinstance(untracked, list) or len(untracked) > MAX_UNTRACKED_FILES:
        raise AiLinkError("bundle.untracked must be a bounded list")
    entries = []
    total = len(patch)
    for index, entry in enumerate(untracked):
        field_name = f"bundle.untracked[{index}]"
        check_keys(entry, field_name, {"path", "sha256", "bytes", "content_base64"})
        relative = relative_path_entry(entry["path"], f"{field_name}.path")
        try:
            _refuse_private_agent_path(relative, f"{field_name}.path")
        except UsageError as error:
            raise AiLinkError(str(error)) from error
        check_int(
            entry["bytes"], f"{field_name}.bytes", minimum=0, maximum=MAX_UNTRACKED_FILE_BYTES
        )
        try:
            data = base64.b64decode(entry["content_base64"], validate=True)
        except (ValueError, TypeError) as error:
            raise AiLinkError(f"{field_name}.content_base64 is not valid base64") from error
        if len(data) != entry["bytes"] or sha256(data) != entry["sha256"]:
            raise AiLinkError(f"{field_name} does not match its recorded hash or size")
        total += len(data)
        if total > MAX_BUNDLE_BYTES:
            raise AiLinkError(f"the bundle exceeds {MAX_BUNDLE_BYTES} bytes")
        entries.append({"path": relative, "data": data})
    return {"base_sha": value["base_sha"].lower(), "patch": patch, "untracked": entries}


def bundle_bytes(bundle: Bundle) -> bytes:
    document = canonical_json(bundle.to_json())
    if len(document) > MAX_BUNDLE_BYTES * 2:
        raise UsageError("the encoded handoff bundle is too large to transport")
    return document


@dataclass(frozen=True)
class HandoffArchive:
    """Canonical bytes plus every digest needed to fence a handoff."""

    data: bytes
    blob_sha256: str
    bundle_sha256: str
    checkpoint_sha256: str
    tree_sha256: str

    @property
    def bytes(self) -> int:
        return len(self.data)

    def receipt(self) -> dict[str, Any]:
        return {
            "blob_sha256": self.blob_sha256,
            "blob_bytes": self.bytes,
            "bundle_sha256": self.bundle_sha256,
            "checkpoint_sha256": self.checkpoint_sha256,
            "tree_sha256": self.tree_sha256,
        }


def _bundle_document_digest(value: dict[str, Any]) -> str:
    return hash_object(
        {
            "base_sha": value["base_sha"].lower(),
            "patch_sha256": value["patch_sha256"],
            "untracked": [
                {"path": entry["path"], "sha256": entry["sha256"]}
                for entry in value["untracked"]
            ],
        }
    )


def _tree_digest(bundle_document: dict[str, Any]) -> str:
    """Digest the complete source tree delta, including lengths and ordering."""
    return hash_object(
        {
            "base_sha": bundle_document["base_sha"].lower(),
            "patch_sha256": bundle_document["patch_sha256"],
            "patch_bytes": bundle_document["patch_bytes"],
            "untracked": [
                {
                    "path": entry["path"],
                    "sha256": entry["sha256"],
                    "bytes": entry["bytes"],
                }
                for entry in bundle_document["untracked"]
            ],
        }
    )


def build_handoff_archive(
    *, task_id: str, checkpoint: Checkpoint, bundle: Bundle
) -> HandoffArchive:
    """Build deterministic, content-addressed semantic-handoff bytes.

    Time, host names, auth state and client session storage are deliberately
    absent.  The conversation handoff is the bounded checkpoint; project Claude
    memory stays on the target and is selected by the normal memory policy.
    """
    if not TASK_ID_RE.fullmatch(task_id):
        raise UsageError(f"invalid task id: {task_id}")
    if checkpoint.base_sha.lower() != bundle.base_sha.lower():
        raise UsageError("checkpoint and working-tree bundle name different base commits")
    checkpoint_document = checkpoint.to_json()
    # Re-validate constructed dataclasses as a boundary: callers may create one
    # directly rather than through parse_checkpoint().
    checkpoint = parse_checkpoint(canonical_json(checkpoint_document))
    checkpoint_document = checkpoint.to_json()
    bundle_document = bundle.to_json()
    validate_bundle_document(bundle_document)
    bundle_sha256 = _bundle_document_digest(bundle_document)
    tree_sha256 = _tree_digest(bundle_document)
    checkpoint_sha256 = sha256(canonical_json(checkpoint_document))
    document = {
        "schema_version": HANDOFF_ARCHIVE_VERSION,
        "kind": "semantic_handoff",
        "task_id": task_id,
        "repository": checkpoint.repo,
        "base_sha": checkpoint.base_sha,
        "source": {
            "head_sha": checkpoint.head_sha,
            "branch": checkpoint.branch,
            "thread_id": checkpoint.source_thread_id,
        },
        "checkpoint": checkpoint_document,
        "checkpoint_sha256": checkpoint_sha256,
        "working_tree": {
            "tree_sha256": tree_sha256,
            "bundle_sha256": bundle_sha256,
            "bundle": bundle_document,
        },
    }
    data = canonical_json(document)
    if len(data) > MAX_HANDOFF_ARCHIVE_BYTES:
        raise UsageError(
            f"the encoded handoff archive exceeds {MAX_HANDOFF_ARCHIVE_BYTES} bytes"
        )
    return HandoffArchive(
        data=data,
        blob_sha256=sha256(data),
        bundle_sha256=bundle_sha256,
        checkpoint_sha256=checkpoint_sha256,
        tree_sha256=tree_sha256,
    )


def validate_handoff_archive(
    data: bytes,
    *,
    expected_task_id: str | None = None,
    expected_blob_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a CAS handoff before restore; return decoded, validated values."""
    if not isinstance(data, bytes) or len(data) > MAX_HANDOFF_ARCHIVE_BYTES:
        raise AiLinkError("handoff archive is not bounded bytes")
    actual_blob = sha256(data)
    if expected_blob_sha256 is not None and actual_blob != expected_blob_sha256:
        raise AiLinkError("handoff archive does not match its ledger blob hash")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("handoff archive is not valid UTF-8 JSON") from error
    check_keys(
        value,
        "handoff",
        {
            "schema_version",
            "kind",
            "task_id",
            "repository",
            "base_sha",
            "source",
            "checkpoint",
            "checkpoint_sha256",
            "working_tree",
        },
    )
    if value["schema_version"] != HANDOFF_ARCHIVE_VERSION:
        raise AiLinkError(f"handoff.schema_version must be {HANDOFF_ARCHIVE_VERSION}")
    if value["kind"] != "semantic_handoff":
        raise AiLinkError("handoff.kind must be semantic_handoff")
    if not TASK_ID_RE.fullmatch(str(value["task_id"])):
        raise AiLinkError("handoff.task_id is malformed")
    if expected_task_id is not None and value["task_id"] != expected_task_id:
        raise AiLinkError("handoff archive belongs to a different task")
    if not SHA_RE.fullmatch(str(value["base_sha"])):
        raise AiLinkError("handoff.base_sha is malformed")
    check_text(value["repository"], "handoff.repository", max_bytes=128)
    source = value["source"]
    check_keys(source, "handoff.source", {"head_sha", "branch", "thread_id"})
    if not SHA_RE.fullmatch(str(source["head_sha"])):
        raise AiLinkError("handoff.source.head_sha is malformed")
    check_text(source["branch"], "handoff.source.branch", max_bytes=256)
    if source["thread_id"] is not None:
        check_text(source["thread_id"], "handoff.source.thread_id", max_bytes=THREAD_ID_MAX)

    checkpoint_bytes = canonical_json(value["checkpoint"])
    checkpoint = parse_checkpoint(checkpoint_bytes)
    if sha256(checkpoint_bytes) != value["checkpoint_sha256"]:
        raise AiLinkError("handoff checkpoint does not match its recorded hash")
    if (
        checkpoint.repo != value["repository"]
        or checkpoint.base_sha != value["base_sha"].lower()
        or checkpoint.head_sha != source["head_sha"].lower()
        or checkpoint.branch != source["branch"]
        or checkpoint.source_thread_id != source["thread_id"]
    ):
        raise AiLinkError("handoff envelope and checkpoint bindings disagree")

    working = value["working_tree"]
    check_keys(working, "handoff.working_tree", {"tree_sha256", "bundle_sha256", "bundle"})
    validated_bundle = validate_bundle_document(working["bundle"])
    if validated_bundle["base_sha"] != checkpoint.base_sha:
        raise AiLinkError("handoff checkpoint and bundle name different base commits")
    if _bundle_document_digest(working["bundle"]) != working["bundle_sha256"]:
        raise AiLinkError("handoff bundle does not match its semantic digest")
    if _tree_digest(working["bundle"]) != working["tree_sha256"]:
        raise AiLinkError("handoff tree does not match its recorded digest")
    if canonical_json(value) != data:
        raise AiLinkError("handoff archive is not canonical JSON")
    return {
        "document": value,
        "checkpoint": checkpoint,
        "bundle": validated_bundle,
        "bundle_bytes": canonical_json(working["bundle"]),
        "blob_sha256": actual_blob,
        "bundle_sha256": working["bundle_sha256"],
        "checkpoint_sha256": value["checkpoint_sha256"],
        "tree_sha256": working["tree_sha256"],
    }


def handoff_metadata(checkpoint: Checkpoint, bundle: Bundle) -> dict[str, Any]:
    """The audit record that travels with the task, without the payload."""
    return {
        "kind": "semantic_handoff",
        "source_thread_id": checkpoint.source_thread_id,
        "source_head_sha": checkpoint.head_sha,
        "source_branch": checkpoint.branch,
        "captured_at": now_iso(),
        **bundle.summary(),
    }
