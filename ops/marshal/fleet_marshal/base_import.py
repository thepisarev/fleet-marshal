"""Receipts for capability-bound exact Git pack transfer.

The privileged source boundary creates the pack in a root-controlled spool.  The
runner receives only this bounded receipt and a read-only file descriptor; it
never reads the pack into Python memory and cannot select an arbitrary source
path or Git ref. Named Linux enrollment also uses this module to stream a
verified pack before the executor checkout exists.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .adapters.base import FileInput
from .errors import AiLinkError, ConflictError
from .util import SHA_RE, TASK_ID_RE, canonical_json


MAX_IMPORT_BYTES = 768 * 1024 * 1024
PACK_TIMEOUT = 1800
BASE_SPOOL_ROOT = Path("/var/lib/ai-link-base-spool")
PACK_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_IDENTITY_RE = re.compile(
    r"^github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"
)


def spool_path(task_id: str, attempt: int) -> Path:
    if not TASK_ID_RE.fullmatch(task_id) or not 1 <= attempt <= 5:
        raise AiLinkError("invalid exact-base spool binding")
    return BASE_SPOOL_ROOT / task_id / f"attempt-{attempt}.pack"


def _document(raw: bytes, label: str, *, maximum: int = 128 * 1024) -> dict[str, Any]:
    if not raw or len(raw) > maximum:
        raise AiLinkError(f"{label} is empty or oversized")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"{label} is malformed JSON") from error
    if not isinstance(value, dict) or canonical_json(value) != raw.strip():
        raise AiLinkError(f"{label} is not one canonical JSON object")
    return value


@dataclass(frozen=True)
class BasePackReceipt:
    task_id: str
    attempt: int
    packet_sha256: str
    base_sha: str
    repo_identity: str
    #: HEAD observed while the immutable pack was first captured.  A replayed
    #: spool receipt intentionally keeps this historical observation even if
    #: the registered checkout has since moved.
    source_head_at_capture: str
    pack_sha256: str
    pack_bytes: int
    path: Path
    have_sha: str | None = None

    @property
    def source_head(self) -> str:
        """Schema-v1 compatibility name for ``source_head_at_capture``."""
        return self.source_head_at_capture

    @classmethod
    def parse(
        cls,
        raw: bytes,
        *,
        task_id: str,
        attempt: int,
        packet_sha256: str,
        base_sha: str,
        repo_identity: str,
    ) -> "BasePackReceipt":
        value = _document(raw, "source exact-base export receipt")
        expected_keys = {
            "schema_version",
            "state",
            "task_id",
            "attempt",
            "packet_sha256",
            "base_sha",
            "repo_identity",
            "pack_sha256",
            "pack_bytes",
            "spool_path",
            "source_head",
            "source_head_unchanged",
            "source_index_unchanged",
            "source_worktree_unchanged",
        }
        schema_version = value.get("schema_version")
        incremental = schema_version == 2
        if isinstance(schema_version, bool) or schema_version not in {1, 2} or set(value) != (
            expected_keys | ({"have_sha"} if incremental else set())
        ):
            raise AiLinkError("source exact-base export receipt has an unknown shape")
        bindings = {
            "task_id": task_id,
            "attempt": attempt,
            "packet_sha256": packet_sha256,
            "base_sha": base_sha,
            "repo_identity": repo_identity,
        }
        for field, expected in bindings.items():
            if value.get(field) != expected:
                raise ConflictError(f"exact-base export receipt changed {field}")
        # Schema v1 names these fields ``*_unchanged``. They attest that the
        # checkout was stable during the capture operation which produced this
        # immutable receipt; reuse does not claim it remained unchanged since.
        if value.get("state") != "ready" or any(
            value.get(field) is not True
            for field in (
                "source_head_unchanged",
                "source_index_unchanged",
                "source_worktree_unchanged",
            )
        ):
            raise ConflictError("exact-base export did not preserve the source checkout")
        if not isinstance(value.get("source_head"), str) or not SHA_RE.fullmatch(
            value["source_head"]
        ):
            raise AiLinkError("exact-base export receipt has no source HEAD")
        have_sha = value.get("have_sha") if incremental else None
        if incremental and (
            not isinstance(have_sha, str) or not SHA_RE.fullmatch(have_sha)
        ):
            raise AiLinkError("exact-base export receipt has a malformed have SHA")
        size = value.get("pack_bytes")
        digest = value.get("pack_sha256")
        if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_IMPORT_BYTES:
            raise AiLinkError("exact-base export size is outside its bound")
        if not isinstance(digest, str) or not PACK_SHA_RE.fullmatch(digest):
            raise AiLinkError("exact-base export digest is malformed")
        expected_path = spool_path(task_id, attempt)
        if value.get("spool_path") != str(expected_path):
            raise ConflictError("exact-base export selected a non-authoritative spool path")
        return cls(
            task_id,
            attempt,
            packet_sha256,
            base_sha,
            repo_identity,
            value["source_head"],
            digest,
            size,
            expected_path,
            have_sha,
        )

    def file_input(self) -> FileInput:
        return FileInput(
            self.path,
            self.pack_bytes,
            self.pack_sha256,
            owner_uid=0,
            # The root helper publishes the pack to the runner's primary
            # group.  Requiring the current process' gid prevents a correctly
            # named root file from widening the boundary through another
            # readable group.
            group_gid=os.getgid(),
            mode=0o640,
        )


def validate_import_receipt(
    raw: bytes,
    *,
    source: BasePackReceipt,
    project: str,
    host: str | None = None,
) -> dict[str, Any]:
    value = _document(raw, "target exact-base import receipt")
    expected_keys = {
        "schema_version",
        "state",
        "task_id",
        "project",
        "attempt",
        "packet_sha256",
        "base_sha",
        "repo_identity",
        "pack_sha256",
        "pack_bytes",
        "pack_id",
        "quarantine_ref",
        "head_unchanged",
        "index_unchanged",
        "worktree_unchanged",
        "closure_complete",
        "host",
    }
    incremental = source.have_sha is not None
    schema_version = value.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != (2 if incremental else 1) or set(value) != (
        expected_keys | ({"have_sha"} if incremental else set())
    ):
        raise AiLinkError("target exact-base import receipt has an unknown shape")
    expected = {
        "state": "imported",
        "task_id": source.task_id,
        "attempt": source.attempt,
        "packet_sha256": source.packet_sha256,
        "base_sha": source.base_sha,
        "repo_identity": source.repo_identity,
        "pack_sha256": source.pack_sha256,
        "pack_bytes": source.pack_bytes,
        "head_unchanged": True,
        "index_unchanged": True,
        "worktree_unchanged": True,
        "closure_complete": True,
        "project": project,
        "schema_version": 2 if incremental else 1,
    }
    if incremental:
        expected["have_sha"] = source.have_sha
    for field, wanted in expected.items():
        if value.get(field) != wanted:
            raise ConflictError(f"target exact-base import receipt changed {field}")
    if not isinstance(value.get("host"), str) or not value["host"]:
        raise AiLinkError("target exact-base import receipt has no host")
    if host is not None and value["host"] != host:
        raise ConflictError("exact-base import receipt names a different host")
    if not isinstance(value.get("pack_id"), str) or not SHA_RE.fullmatch(value["pack_id"]):
        raise AiLinkError("target exact-base import receipt has no pack id")
    expected_ref = (
        f"refs/ai-link/import/{source.task_id.removeprefix('task-')}"
        f"/attempt-{source.attempt}"
    )
    if value.get("quarantine_ref") != expected_ref:
        raise ConflictError("target exact-base import created a non-task-scoped ref")
    return value


def validate_cleanup_receipt(raw: bytes, *, task_id: str, attempt: int) -> dict[str, Any]:
    value = _document(raw, "source exact-base cleanup receipt")
    if set(value) != {"state", "task_id", "attempt"}:
        raise AiLinkError("source exact-base cleanup receipt has an unknown shape")
    if value.get("task_id") != task_id or value.get("attempt") != attempt:
        raise ConflictError("source exact-base cleanup receipt changed its binding")
    if value.get("state") not in {"cleaned", "absent"}:
        raise AiLinkError("source exact-base cleanup did not finish")
    return value


def build_initial_pack(checkout, repo, output):
    """Write the closure of the selected enrollment commit to a transient file."""
    from .host_git import UnsafeRepository, prove_source_ancestry, source_history, trusted_git_env
    from .registry import canonical_remote

    _, remote, base = repo
    env = trusted_git_env()
    git = ["git", "-C", str(checkout), "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]

    def query(*args):
        return subprocess.check_output([*git, *args], env=env, stderr=subprocess.DEVNULL, timeout=30).strip()

    try:
        if (not SHA_RE.fullmatch(base)
                or canonical_remote(query("config", "--local", "--get", "remote.origin.url").decode(), "source checkout")
                != canonical_remote(remote, "enrollment")):
            raise AiLinkError("Enrollment source identity differs from the selected repository.")
        with source_history(checkout, env=env) as (history_git, history_env):
            prove_source_ancestry(history_git, history_env, base, timeout=30)
            return _pack_initial_history(history_git, history_env, base, output)
    except (UnsafeRepository, OSError, subprocess.SubprocessError) as error:
        raise AiLinkError(f"Cannot prove enrollment source history or export its base: {error}") from error


def _pack_initial_history(git, env, base, output):
    deadline = time.monotonic() + PACK_TIMEOUT
    with subprocess.Popen(
        [*git, "pack-objects", "--stdout", "--revs"], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
    ) as process:
        try:
            process.stdin.write(base.encode() + b"\n")
            process.stdin.close()

            def read(size):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    raise AiLinkError("Enrollment source pack creation timed out.")
                return os.read(process.stdout.fileno(), size)

            size, digest = _copy_pack(read, output, MAX_IMPORT_BYTES)
            if not size or process.wait(timeout=max(0, deadline - time.monotonic())):
                raise AiLinkError("Could not create the enrollment source pack.")
            return size, digest
        finally:
            if process.poll() is None:
                process.kill()


def _copy_pack(read, output, limit):
    digest = hashlib.sha256()
    size = 0
    while chunk := read(min(1024 * 1024, limit - size + 1)):
        size += len(chunk)
        if size > limit:
            raise AiLinkError("Enrollment source pack exceeds its byte bound.")
        digest.update(chunk)
        output.write(chunk)
    return size, digest.hexdigest()


def receive_initial_pack(stream, output, size, digest):
    if not 0 < size <= MAX_IMPORT_BYTES or not PACK_SHA_RE.fullmatch(digest):
        raise AiLinkError("Invalid enrollment source pack receipt.")

    def timed_out(*_):
        raise AiLinkError("Enrollment source pack receive timed out.")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(PACK_TIMEOUT)
    try:
        if _copy_pack(stream.read1, output, size) != (size, digest):
            raise AiLinkError("Enrollment source pack size or SHA-256 mismatch.")
        output.seek(0)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
