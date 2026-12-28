"""Persistent result store.

Persist results independently of the transport so they remain available after
the connection closes.

Consequences enforced by this module and by `events.run_result_recorded`:

* stdout, stderr, the final answer and the run metadata are written to disk and
  fsynced *before* a task may be marked completed;
* every blob is written to a temporary name in its final directory, fsynced and
  renamed, so a crash leaves either the old state or the whole new file;
* the ledger stores hashes, never the bytes, so history stays bounded and blob
  tampering is detectable;
* `get` re-reads and re-verifies the stored bytes. It never re-runs anything.
"""

from __future__ import annotations

import datetime as dt
import json
import hashlib
import fcntl
import os
import base64
import binascii
import re
import io
import itertools
import stat
import tempfile
import zipfile
import sqlite3
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

from .errors import AiLinkError, UnavailableError
from .scan_values import scan_unified_diff
from .resultfile import MAX_CHANGED_PATHS
from .util import (
    RESULT_ID_RE,
    TASK_ID_RE,
    canonical_json,
    check_int,
    check_choice,
    check_sha,
    check_text,
    new_result_id,
    now_iso,
    parse_iso,
    relative_path_entry,
    secure_dir,
    sha256,
    contains_secret,
    hash_object,
)
from .topology import recorded_kind


# Keep result bytes for seven full days after the task ends and, if accepted,
# seven days after acceptance.
RESULT_RETENTION = dt.timedelta(days=7)
MAX_STREAM_BYTES = 4 * 1024 * 1024
MAX_FINAL_BYTES = 1024 * 1024
MAX_ARTIFACTS = 64
MAX_OOXML_ENTRIES = 4096
MAX_OOXML_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
TRUNCATION_NOTE = b"\n[ai-link] output truncated at the recorded byte limit\n"

BLOB_FILES = {
    "stdout": "stdout.log",
    "stderr": "stderr.log",
    "final": "final.txt",
    "meta": "meta.json",
}
CAS_RECEIPT_FILE = "cas-receipt.json"
QUARANTINE_FILE = "quarantine.json"


@contextmanager
def result_root_lock(root: Path, *, exclusive: bool):
    """Fence publication/cleanup on the existing result directory inode."""
    root = Path(root)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if not stat.S_ISDIR(info.st_mode):
            raise AiLinkError("result root is not a real directory")
        fcntl.flock(directory, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            current, parent = os.fstat(directory), root.lstat()
            identity = lambda value: (value.st_dev, value.st_ino, value.st_uid,
                                      value.st_gid, stat.S_IMODE(value.st_mode))
            if not stat.S_ISDIR(parent.st_mode) or identity(current) != identity(info) or identity(parent) != identity(info):
                raise AiLinkError("result root changed while locking")
            yield
            current, parent = os.fstat(directory), root.lstat()
            if identity(current) != identity(info) or identity(parent) != identity(info):
                raise AiLinkError("result root changed while locked")
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)
    finally:
        os.close(directory)

TEXT_ARTIFACT_SUFFIXES = frozenset(
    {
        ".txt", ".md", ".json", ".jsonl", ".csv", ".tsv", ".log",
        ".patch", ".diff", ".html", ".css", ".js", ".jsx", ".ts",
        ".tsx", ".py", ".sh", ".yaml", ".yml", ".toml", ".xml", ".sql",
    }
)
BINARY_ARTIFACT_SIGNATURES = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".webp": (b"RIFF",),
    ".pdf": (b"%PDF-",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
    ".wav": (b"RIFF",),
    ".webm": (b"\x1aE\xdf\xa3",),
}
OOXML_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx"})
ISO_MEDIA_SUFFIXES = frozenset({".m4a", ".mp4", ".mov"})
HIGH_RISK_BASENAMES = frozenset(
    {
        ".env", ".npmrc", ".netrc", ".credentials.json", "credentials.json",
        "auth.json", "cookies.txt", "id_rsa", "id_ed25519", ".bash_history",
        ".zsh_history",
    }
)
JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
COOKIE_RE = re.compile(r"(?:^|[;\n\r])\s*(?:cookie|set-cookie)\s*:\s*[^\r\n]{12,}", re.I)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
AGENT_CAPABILITY_RE = re.compile(
    r'(?i)(?:ai-link-task-family|"capability_id"\s*:\s*"ac-[0-9a-f]{32}"|'
    r'"(?:session_nonce|mac)"\s*:\s*"[0-9a-f]{64}")'
)


class ResultQuarantinedError(AiLinkError):
    """A result was retained only as hashes because it may contain a secret."""


def _secret_findings(label: str, data: bytes, *, require_text: bool) -> list[str]:
    findings: list[str] = []
    if b"\x00" in data and require_text:
        findings.append(f"{label}:non-text")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if require_text:
            findings.append(f"{label}:invalid-utf8")
        text = data.decode("latin-1")
    if contains_secret(text):
        findings.append(f"{label}:credential-shape")
    if JWT_RE.search(text):
        findings.append(f"{label}:jwt-shape")
    if COOKIE_RE.search(text):
        findings.append(f"{label}:cookie-header")
    if AGENT_CAPABILITY_RE.search(text):
        findings.append(f"{label}:agent-capability")
    # Common accidental concealment is one base64 layer. Decode only bounded
    # candidates and apply the same scanner; no decoded bytes are persisted.
    for match in itertools.islice(BASE64_RE.finditer(text), 128):
        candidate = match.group(0)
        try:
            decoded = base64.b64decode(candidate, validate=True)
        except (ValueError, binascii.Error):
            continue
        if len(decoded) <= 256 * 1024:
            decoded_text = decoded.decode("latin-1")
            if contains_secret(decoded_text):
                findings.append(f"{label}:base64-credential-shape")
                break
            if AGENT_CAPABILITY_RE.search(decoded_text):
                findings.append(f"{label}:base64-agent-capability")
                break
    return findings


def publishable_secret_findings(data: bytes, label: str = "published-bytes") -> list[str]:
    """Compatibility API: content quarantine was removed.

    Authorization, path confinement, byte limits and CAS hashes remain enforced.
    Do not reintroduce content-based publication refusals here.
    """
    return []


def _artifact_findings(artifact: "Artifact") -> list[str]:
    path = relative_path_entry(artifact.path, "artifact.path")
    basename = Path(path).name.lower()
    suffix = Path(path).suffix.lower()
    # A patch is source evidence.  Scan its *added values*, rather than using
    # identifier-shaped heuristics which turned harmless names such as
    # ``token_file`` into a quarantine.  Keep the generic scanner for every
    # other artifact boundary.
    if suffix in {".patch", ".diff"}:
        try:
            text = artifact.data.decode("utf-8")
        except UnicodeDecodeError:
            return [f"artifact:{path}:invalid-utf8"]
        return [f"artifact:{path}:diff-value-{item.rule_id}" for item in scan_unified_diff(text, path)]
    # File type is never a secrecy exemption. Capability bytes appended to a
    # valid PNG/PDF (or concealed in one base64 layer) are still publishable
    # bytes and must be quarantined before any CAS write.
    raw_findings = _secret_findings(
        f"artifact:{path}", artifact.data, require_text=False
    )
    if raw_findings:
        return raw_findings
    if basename in HIGH_RISK_BASENAMES or suffix in {".pem", ".key", ".p12", ".pfx"}:
        return [f"artifact:{path}:high-risk-name"]
    if suffix in TEXT_ARTIFACT_SUFFIXES:
        return _secret_findings(f"artifact:{path}", artifact.data, require_text=True)
    if suffix in OOXML_SUFFIXES:
        return _ooxml_findings(path, artifact.data)
    if suffix in ISO_MEDIA_SUFFIXES:
        return [] if len(artifact.data) >= 12 and artifact.data[4:8] == b"ftyp" else [
            f"artifact:{path}:signature-mismatch"
        ]
    signatures = BINARY_ARTIFACT_SIGNATURES.get(suffix)
    if signatures is None:
        return [f"artifact:{path}:unsupported-type"]
    if suffix in {".webp", ".wav"}:
        valid = artifact.data.startswith(b"RIFF") and artifact.data[8:12] == b"WEBP"
        if suffix == ".wav":
            valid = artifact.data.startswith(b"RIFF") and artifact.data[8:12] == b"WAVE"
    else:
        valid = any(artifact.data.startswith(signature) for signature in signatures)
    return [] if valid else [f"artifact:{path}:signature-mismatch"]


def _ooxml_findings(path: str, data: bytes) -> list[str]:
    """Validate OOXML as a bounded, non-executable ZIP and scan its text."""
    findings: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if not entries or len(entries) > MAX_OOXML_ENTRIES:
                return [f"artifact:{path}:ooxml-entry-bound"]
            total = sum(item.file_size for item in entries)
            if total > MAX_OOXML_UNCOMPRESSED_BYTES:
                return [f"artifact:{path}:ooxml-expanded-bound"]
            names = set()
            for item in entries:
                relative = relative_path_entry(item.filename.rstrip("/"), "ooxml path")
                if relative in names or item.flag_bits & 0x1:
                    return [f"artifact:{path}:ooxml-unsafe-entry"]
                names.add(relative)
                mode = (item.external_attr >> 16) & 0o170000
                if mode and mode not in {stat.S_IFREG, stat.S_IFDIR}:
                    return [f"artifact:{path}:ooxml-special-entry"]
                if item.file_size > 16 * 1024 * 1024:
                    return [f"artifact:{path}:ooxml-entry-size"]
                if relative.endswith((".xml", ".rels", ".txt")):
                    findings.extend(
                        _secret_findings(
                            f"artifact:{path}:{relative}",
                            archive.read(item),
                            require_text=True,
                        )
                    )
            if "[Content_Types].xml" not in names:
                findings.append(f"artifact:{path}:ooxml-content-types-missing")
    except (zipfile.BadZipFile, OSError, AiLinkError):
        return [f"artifact:{path}:ooxml-malformed"]
    return findings


@dataclass
class Artifact:
    path: str
    data: bytes


@dataclass
class FileArtifact:
    """A private local spool file; only its bytes enter the persisted manifest."""
    path: str
    source: Path | BinaryIO
    sha256: str
    bytes: int


def _artifact_file(path: Path | BinaryIO, destination: Path | None = None,
                   expected: tuple[str, int] | None = None) -> tuple[str, int]:
    """Hash/copy a stable regular file with bounded memory and no symlink follow."""
    if isinstance(path, (str, os.PathLike)):
        source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    else:
        if expected is None:
            raise AiLinkError("descriptor artifact requires a transfer binding")
        source = os.dup(path.fileno())
    output = None
    temporary = None
    try:
        before = os.fstat(source)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid():
            raise AiLinkError("artifact source is not an owned regular file")
        if destination is not None:
            output, temporary = tempfile.mkstemp(prefix=".artifact-", dir=destination.parent)
        digest, size = hashlib.sha256(), 0
        while size <= before.st_size and (block := os.pread(source, min(1024 * 1024, before.st_size - size + 1), size)):
            digest.update(block)
            size += len(block)
            if output is not None:
                view = memoryview(block)
                while view:
                    count = os.write(output, view)
                    if count <= 0:
                        raise AiLinkError("short artifact write")
                    view = view[count:]
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if size != before.st_size or identity(os.fstat(source)) != identity(before):
            raise AiLinkError("artifact changed while being read")
        if expected is not None and (digest.hexdigest(), size) != expected:
            raise AiLinkError("artifact differs from the verified transfer binding")
        if output is not None:
            os.fsync(output)
            os.replace(temporary, destination)
            temporary = None
            directory = os.open(destination.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return digest.hexdigest(), size
    finally:
        os.close(source)
        if output is not None:
            os.close(output)
        if temporary is not None:
            os.unlink(temporary)


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
    )
    try:
        os.fchmod(descriptor, 0o600)
        written = 0
        while written < len(data):
            count = os.write(descriptor, data[written:])
            if count <= 0:  # pragma: no cover - os.write raises instead
                raise AiLinkError(f"short write to {path}")
            written += count
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _truncate(data: bytes, limit: int) -> tuple[bytes, bool]:
    if len(data) <= limit:
        return data, False
    return data[: limit - len(TRUNCATION_NOTE)] + TRUNCATION_NOTE, True


def _validate_provenance(
    *,
    base_sha: str | None,
    result_sha: str | None,
    changed_paths: Iterable[str],
    tests: Iterable[dict[str, Any]],
    artifacts: Iterable[dict[str, Any]],
) -> dict[str, Any] | None:
    """Normalize the exact provider result facts frozen with one generation."""
    paths = [relative_path_entry(path, "provenance.changed_paths") for path in changed_paths]
    if len(paths) > MAX_CHANGED_PATHS or paths != sorted(set(paths)):
        raise AiLinkError("provenance.changed_paths must be sorted, unique and bounded")
    test_entries = list(tests)
    if len(test_entries) > 128:
        raise AiLinkError("provenance.tests exceeds its bound")
    normalized_tests = []
    for index, entry in enumerate(test_entries):
        field = f"provenance.tests[{index}]"
        if not isinstance(entry, dict) or set(entry) != {"command", "status", "detail"}:
            raise AiLinkError(f"{field} must contain command, status and detail")
        normalized_tests.append(
            {
                "command": check_text(entry["command"], f"{field}.command", max_bytes=4096),
                "status": check_choice(
                    entry["status"], f"{field}.status", ("passed", "failed", "skipped")
                ),
                "detail": check_text(
                    entry["detail"], f"{field}.detail", max_bytes=16384,
                    allow_empty=True, allow_newlines=True,
                ),
            }
        )
    manifest = [dict(item) for item in artifacts]
    if base_sha is None and result_sha is None and not paths and not normalized_tests:
        return None
    if base_sha is None or result_sha is None:
        raise AiLinkError("structured result provenance needs exact base and result commits")
    return {
        "base_sha": check_sha(base_sha, "provenance.base_sha"),
        "result_sha": check_sha(result_sha, "provenance.result_sha"),
        "changed_paths": paths,
        "tests": normalized_tests,
        "artifacts": manifest,
    }


class ResultStore:
    def __init__(self, root: Path, *, blob_client: object | None = None) -> None:
        self.root = secure_dir(Path(root))
        self.blob_client = blob_client

    def task_dir(self, task_id: str) -> Path:
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        return self.root / task_id

    def run_dir(self, task_id: str, result_id: str) -> Path:
        """One directory per persisted result, named by its immutable result id.

        Keying the directory on the result id rather than on the attempt matters:
        one attempt can persist more than one result (a run that stopped on a
        question, then continued after the owner answered). Reusing a directory
        would overwrite blobs whose hashes are already in the ledger.
        """
        if not RESULT_ID_RE.fullmatch(result_id):
            raise AiLinkError(f"invalid result id: {result_id}")
        return self.task_dir(task_id) / result_id

    def persist(
        self,
        *,
        task_id: str,
        attempt: int,
        index: int,
        lane: str,
        executor: str,
        model: str,
        exit_code: int,
        started_at: str,
        finished_at: str,
        prompt_sha256: str,
        stdout: bytes,
        stderr: bytes,
        final: str,
        artifacts: Iterable[Artifact | FileArtifact] = (),
        base_sha: str | None = None,
        result_sha: str | None = None,
        changed_paths: Iterable[str] = (),
        tests: Iterable[dict[str, Any]] = (),
        execution_profile: str = "packet-review",
    ) -> dict[str, Any]:
        """Serialize a result generation across crash/retry and concurrent callers."""
        check_int(index, "index", minimum=1, maximum=99)
        result_id = new_result_id(task_id, attempt, index)
        with result_root_lock(self.root, exclusive=False):
            directory = secure_dir(self.run_dir(task_id, result_id))
            lock_path = directory / ".persist.lock"
            descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(descriptor, 0o600)
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                return self._persist_locked(
                task_id=task_id,
                attempt=attempt,
                index=index,
                lane=lane,
                executor=executor,
                model=model,
                exit_code=exit_code,
                started_at=started_at,
                finished_at=finished_at,
                prompt_sha256=prompt_sha256,
                stdout=stdout,
                stderr=stderr,
                final=final,
                artifacts=artifacts,
                base_sha=base_sha,
                result_sha=result_sha,
                changed_paths=changed_paths,
                tests=tests,
                execution_profile=execution_profile,
                )
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)

    def _persist_locked(
        self,
        *,
        task_id: str,
        attempt: int,
        index: int,
        lane: str,
        executor: str,
        model: str,
        exit_code: int,
        started_at: str,
        finished_at: str,
        prompt_sha256: str,
        stdout: bytes,
        stderr: bytes,
        final: str,
        artifacts: Iterable[Artifact | FileArtifact] = (),
        base_sha: str | None = None,
        result_sha: str | None = None,
        changed_paths: Iterable[str] = (),
        tests: Iterable[dict[str, Any]] = (),
        execution_profile: str = "packet-review",
    ) -> dict[str, Any]:
        """Write one result and return its ledger payload; caller holds its lock."""
        check_int(index, "index", minimum=1, maximum=99)
        result_id = new_result_id(task_id, attempt, index)
        directory = secure_dir(self.run_dir(task_id, result_id))
        # A process may crash after durable local persistence (or after some CAS
        # puts) but before run_result_recorded reaches the ledger.  That retry is
        # the *same result generation*: reuse the already frozen bytes instead
        # of overwriting them with whatever a second status poll happened to
        # print.  Identity mismatch is a collision, never an overwrite.
        if (directory / BLOB_FILES["meta"]).exists():
            payload = self._existing_payload(
                task_id=task_id,
                result_id=result_id,
                attempt=attempt,
                index=index,
                lane=lane,
                executor=executor,
                model=model,
                prompt_sha256=prompt_sha256,
                base_sha=base_sha,
                result_sha=result_sha,
                changed_paths=changed_paths,
                tests=tests,
                execution_profile=execution_profile,
            )
            self._publish_to_cas(task_id, payload)
            return payload
        stdout_bytes, stdout_cut = _truncate(stdout, MAX_STREAM_BYTES)
        stderr_bytes, stderr_cut = _truncate(stderr, MAX_STREAM_BYTES)
        final_bytes, final_cut = _truncate(final.encode("utf-8"), MAX_FINAL_BYTES)

        stored: list[dict[str, Any]] = []
        artifact_dir = directory / "artifacts"
        collected = list(artifacts)
        if len(collected) > MAX_ARTIFACTS:
            raise AiLinkError(f"a result may carry at most {MAX_ARTIFACTS} artifacts")
        if collected:
            secure_dir(artifact_dir)
        for artifact in collected:
            relative = relative_path_entry(artifact.path, "artifact.path")
            target = (artifact_dir / relative).resolve()
            try:
                target.relative_to(artifact_dir.resolve())
            except ValueError as error:
                raise AiLinkError(f"artifact path escapes the result store: {relative}") from error
            secure_dir(target.parent)
            if isinstance(artifact, FileArtifact):
                digest, size = _artifact_file(artifact.source, target, (artifact.sha256, artifact.bytes))
            else:
                _atomic_write(target, artifact.data)
                digest, size = sha256(artifact.data), len(artifact.data)
            stored.append(
                {"path": relative, "sha256": digest, "bytes": size}
            )

        provenance = _validate_provenance(
            base_sha=base_sha,
            result_sha=result_sha,
            changed_paths=changed_paths,
            tests=tests,
            artifacts=stored,
        )

        meta = {
            "result_id": result_id,
            "task_id": task_id,
            "attempt": attempt,
            "index": index,
            "lane": lane,
            "executor": executor,
            "model": model,
            "exit_code": exit_code,
            "started_at": started_at,
            "finished_at": finished_at,
            "persisted_at": now_iso(),
            "prompt_sha256": prompt_sha256,
            "artifacts": stored,
            "truncated": bool(stdout_cut or stderr_cut or final_cut),
            "sizes": {
                "stdout": len(stdout_bytes),
                "stderr": len(stderr_bytes),
                "final": len(final_bytes),
            },
        }
        if provenance is not None:
            meta["provenance"] = provenance
        if execution_profile != "packet-review":
            meta["execution_profile"] = execution_profile
        meta_bytes = canonical_json(meta) + b"\n"

        # Streams first, metadata last: a crash between them leaves a directory
        # without meta.json, which reads as "no persisted result" rather than as
        # a result whose hashes disagree with its bytes.
        _atomic_write(directory / BLOB_FILES["stdout"], stdout_bytes)
        _atomic_write(directory / BLOB_FILES["stderr"], stderr_bytes)
        _atomic_write(directory / BLOB_FILES["final"], final_bytes)
        _atomic_write(directory / BLOB_FILES["meta"], meta_bytes)

        payload = {
            "result_id": result_id,
            "attempt": attempt,
            "executor": executor,
            "model": model,
            "lane": lane,
            "exit_code": exit_code,
            "started_at": started_at,
            "finished_at": finished_at,
            "prompt_sha256": prompt_sha256,
            "blobs": {
                "stdout": {"sha256": sha256(stdout_bytes), "bytes": len(stdout_bytes)},
                "stderr": {"sha256": sha256(stderr_bytes), "bytes": len(stderr_bytes)},
                "final": {"sha256": sha256(final_bytes), "bytes": len(final_bytes)},
                "meta": {"sha256": sha256(meta_bytes), "bytes": len(meta_bytes)},
            },
            "artifacts": stored,
            "truncated": meta["truncated"],
        }
        if provenance is not None:
            payload["provenance"] = provenance
        self._publish_to_cas(task_id, payload)
        return payload

    def _existing_payload(
        self,
        *,
        task_id: str,
        result_id: str,
        attempt: int,
        index: int,
        lane: str,
        executor: str,
        model: str,
        prompt_sha256: str,
        base_sha: str | None,
        result_sha: str | None,
        changed_paths: Iterable[str],
        tests: Iterable[dict[str, Any]],
        execution_profile: str,
    ) -> dict[str, Any]:
        directory = self.run_dir(task_id, result_id)
        try:
            meta_raw = (directory / BLOB_FILES["meta"]).read_bytes()
            meta = json.loads(meta_raw.decode("utf-8"))
        except (FileNotFoundError, UnicodeDecodeError, ValueError) as error:
            raise AiLinkError(f"persisted result metadata is unreadable: {result_id}") from error
        identity = {
            "task_id": task_id,
            "result_id": result_id,
            "attempt": attempt,
            "index": index,
            "lane": lane,
            "executor": executor,
            "model": model,
            "prompt_sha256": prompt_sha256,
        }
        for field, expected in identity.items():
            if meta.get(field) != expected:
                raise AiLinkError(
                    f"result id collision: existing {field} does not match this execution"
                )
        if meta.get("execution_profile", "packet-review") != execution_profile:
            raise AiLinkError(
                "result id collision: existing execution profile does not match"
            )
        expected_provenance = _validate_provenance(
            base_sha=base_sha,
            result_sha=result_sha,
            changed_paths=changed_paths,
            tests=tests,
            artifacts=meta.get("artifacts") or [],
        )
        stored_provenance = meta.get("provenance")
        if stored_provenance != expected_provenance and (
            stored_provenance is not None or expected_provenance is not None
        ):
            raise AiLinkError("result id collision: existing provenance differs")
        blobs: dict[str, dict[str, Any]] = {}
        for name, filename in BLOB_FILES.items():
            path = directory / filename
            if path.is_symlink():
                raise AiLinkError(f"refusing symlink result blob: {path}")
            try:
                data = path.read_bytes()
            except FileNotFoundError as error:
                raise AiLinkError(f"persisted result is incomplete: {filename}") from error
            blobs[name] = {"sha256": sha256(data), "bytes": len(data)}
        artifacts = meta.get("artifacts")
        if not isinstance(artifacts, list):
            raise AiLinkError("persisted result artifact manifest is malformed")
        payload = {
            "result_id": result_id,
            "attempt": attempt,
            "executor": executor,
            "model": model,
            "lane": lane,
            "exit_code": meta.get("exit_code"),
            "started_at": meta.get("started_at"),
            "finished_at": meta.get("finished_at"),
            "prompt_sha256": prompt_sha256,
            "blobs": blobs,
            "artifacts": artifacts,
            "truncated": bool(meta.get("truncated")),
        }
        if stored_provenance is not None:
            payload["provenance"] = stored_provenance
        # Reuse the ordinary reader as the final structural/hash check.
        self.load(task_id, payload)
        return payload

    def _publish_to_cas(self, task_id: str, payload: dict[str, Any]) -> None:
        """Publish every result byte before the ledger may see the payload."""
        if self.blob_client is None:
            return
        directory = self.run_dir(task_id, payload["result_id"])
        published: list[dict[str, Any]] = []
        for name, filename in BLOB_FILES.items():
            data = (directory / filename).read_bytes()
            expected = payload["blobs"][name]
            self._cas_put("result", data, expected["sha256"], expected["bytes"])
            published.append(
                {"kind": "result", "name": name, **expected}
            )
        for artifact in payload["artifacts"]:
            relative = relative_path_entry(artifact["path"], "artifact.path")
            path = directory / "artifacts" / relative
            response = self.blob_client.put_file(path, expected_sha256=artifact["sha256"])
            if not response.ok and getattr(response, "code", None) == UnavailableError.exit_code:
                raise UnavailableError("artifact CAS storage is unavailable")
            if (not response.ok or response.sha256 != artifact["sha256"]
                    or response.stored_bytes != artifact["bytes"]):
                raise AiLinkError("artifact CAS publication failed or differs from saved bytes")
            published.append(
                {"kind": "artifact", "path": relative, "sha256": artifact["sha256"], "bytes": artifact["bytes"]}
            )
        receipt = canonical_json(
            {
                "schema_version": 1,
                "task_id": task_id,
                "result_id": payload["result_id"],
                "published": published,
            }
        ) + b"\n"
        target = directory / CAS_RECEIPT_FILE
        if target.exists():
            if target.is_symlink() or target.read_bytes() != receipt:
                raise AiLinkError("CAS publication receipt conflicts with this result")
        else:
            _atomic_write(target, receipt)

    def _cas_put(self, kind: str, data: bytes, digest: str, size: int) -> None:
        if len(data) != size or sha256(data) != digest:
            raise AiLinkError("local result changed before CAS publication")
        response = self.blob_client.put(kind, data, expected_sha256=digest)  # type: ignore[attr-defined]
        if not response.ok and getattr(response, "code", None) == UnavailableError.exit_code:
            raise UnavailableError("result CAS storage is unavailable")
        if (
            not getattr(response, "ok", False)
            or getattr(response, "sha256", None) != digest
            or getattr(response, "stored_bytes", None) != size
        ):
            detail = getattr(response, "error", None) or "CAS returned a malformed receipt"
            raise AiLinkError(f"result CAS publication failed: {detail}")

    def _cas_get(self, kind: str, digest: str, size: int) -> bytes:
        if self.blob_client is None:
            raise AiLinkError("no result CAS client is configured")
        response = self.blob_client.get(digest, kind)  # type: ignore[attr-defined]
        data = getattr(response, "body", b"")
        if (
            not getattr(response, "ok", False)
            or getattr(response, "sha256", None) != digest
            or getattr(response, "stored_bytes", None) != size
            or not isinstance(data, bytes)
            or len(data) != size
            or sha256(data) != digest
        ):
            detail = getattr(response, "error", None) or "CAS returned bytes outside the ledger binding"
            raise AiLinkError(f"result CAS retrieval failed: {detail}")
        return data

    def load(
        self, task_id: str, payload: dict[str, Any], *, accepted: bool = False
    ) -> dict[str, Any]:
        """Re-read a persisted result and verify it against its ledger record."""
        if not RESULT_ID_RE.fullmatch(str(payload.get("result_id", ""))):
            raise AiLinkError("result payload has no valid result id")
        directory = self.run_dir(task_id, payload["result_id"])
        blobs: dict[str, bytes] = {}
        for name, filename in BLOB_FILES.items():
            path = directory / filename
            if path.is_symlink():
                raise AiLinkError(f"refusing symlink result blob: {path}")
            try:
                data = path.read_bytes()
            except FileNotFoundError as error:
                raise AiLinkError(
                    f"persisted result is missing {filename} for {task_id} "
                    f"result {payload['result_id']}"
                ) from error
            expected = payload["blobs"][name]
            if sha256(data) != expected["sha256"] or len(data) != expected["bytes"]:
                raise AiLinkError(
                    f"persisted result {filename} does not match the hash recorded in the ledger"
                )
            blobs[name] = data
        for artifact in payload["artifacts"] if not accepted else ():
            path = directory / "artifacts" / artifact["path"]
            if path.is_symlink():
                raise AiLinkError(f"refusing symlink artifact: {path}")
            try:
                digest, size = _artifact_file(path)
            except FileNotFoundError as error:
                raise AiLinkError(f"persisted artifact is missing: {artifact['path']}") from error
            if digest != artifact["sha256"] or size != artifact["bytes"]:
                raise AiLinkError(f"persisted artifact does not match its hash: {artifact['path']}")
        return {
            "result_id": payload["result_id"],
            "attempt": payload["attempt"],
            "directory": str(directory),
            "exit_code": payload["exit_code"],
            "executor": payload["executor"],
            "model": payload["model"],
            "lane": payload["lane"],
            "started_at": payload["started_at"],
            "finished_at": payload["finished_at"],
            "truncated": payload["truncated"],
            "stdout": blobs["stdout"].decode("utf-8", "replace"),
            "stderr": blobs["stderr"].decode("utf-8", "replace"),
            "final": blobs["final"].decode("utf-8", "replace"),
            "artifacts": list(payload["artifacts"]),
            "provenance": payload.get("provenance"),
        }

    def load_from_cas(self, task_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Owner-side retrieval: durable CAS bytes, never a provider re-run."""
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        blobs = {
            name: self._cas_get("result", entry["sha256"], entry["bytes"])
            for name, entry in payload["blobs"].items()
        }
        return {
            "result_id": payload["result_id"],
            "attempt": payload["attempt"],
            "exit_code": payload["exit_code"],
            "executor": payload["executor"],
            "model": payload["model"],
            "lane": payload["lane"],
            "started_at": payload["started_at"],
            "finished_at": payload["finished_at"],
            "truncated": payload["truncated"],
            "stdout": blobs["stdout"].decode("utf-8", "replace"),
            "stderr": blobs["stderr"].decode("utf-8", "replace"),
            "final": blobs["final"].decode("utf-8", "replace"),
            "artifacts": list(payload["artifacts"]),
            "provenance": payload.get("provenance"),
        }

    def verify_compacted_cleanup(self, state) -> None:
        """Recheck all content named by the terminal task's sealed CAS metadata."""
        for name, entry in state.cleanup_blobs.items():
            raw = self._cas_get("result", entry["sha256"], entry["bytes"])
            if name == "meta":
                meta = json.loads(raw)
        if (meta["task_id"] != state.task_id or meta["result_id"] != state.result["result_id"]
                or meta["attempt"] != state.attempt or meta["exit_code"] != 0):
            raise AiLinkError("cleanup metadata belongs to a different terminal result")
        if hash_object(meta["artifacts"]) != state.cleanup_artifacts_sha256:
            raise AiLinkError("cleanup metadata differs from the sealed artifact manifest")
        for artifact in meta["artifacts"]:
            self.verify_artifact_in_cas(state.task_id, meta, artifact["path"])
        if (state.mode == "implement" and state.cleanup_has_changes
                and not any(a["path"] == "result.patch" for a in meta["artifacts"])):
            raise AiLinkError("refusing cleanup: completed changes have no persisted patch")

    def load_artifact_from_cas(
        self, task_id: str, payload: dict[str, Any], artifact_path: str
    ) -> bytes:
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        relative = relative_path_entry(artifact_path, "artifact.path")
        matches = [item for item in payload["artifacts"] if item["path"] == relative]
        if len(matches) != 1:
            raise AiLinkError(f"artifact is not recorded for this result: {relative}")
        artifact = matches[0]
        return self._cas_get("artifact", artifact["sha256"], artifact["bytes"])

    def verify_artifact_in_cas(self, task_id: str, payload: dict[str, Any], artifact_path: str) -> None:
        """Read and hash every stored byte before destructive endpoint cleanup."""
        if not TASK_ID_RE.fullmatch(task_id) or self.blob_client is None:
            raise AiLinkError("artifact verification requires a task and CAS client")
        relative = relative_path_entry(artifact_path, "artifact.path")
        matches = [item for item in payload["artifacts"] if item["path"] == relative]
        if len(matches) != 1:
            raise AiLinkError("artifact is not recorded for this result")
        artifact = matches[0]
        digest, offset = hashlib.sha256(), 0
        if not artifact["bytes"]:
            self._cas_get("artifact", artifact["sha256"], 0)
        while offset < artifact["bytes"]:
            length = min(1024 * 1024, artifact["bytes"] - offset)
            response = self.blob_client.get_range(artifact["sha256"], offset, length)
            if (not response.ok or response.sha256 != artifact["sha256"]
                    or response.stored_bytes != artifact["bytes"] or len(response.body) != length):
                raise AiLinkError("artifact CAS verification returned an invalid range")
            digest.update(response.body)
            offset += length
        if digest.hexdigest() != artifact["sha256"]:
            raise AiLinkError("artifact CAS verification hash mismatch")


@dataclass
class _GcProjection:
    states: dict[str, Any] = field(default_factory=dict)
    seq: int = 0
    record_hash: str = "0" * 64

    def advance(self, connection):
        """Replay only the verified suffix; never retain the raw ledger in RAM."""
        from .compaction import SEGMENT_EVENTS
        from .ledger import segment_start, validate_record_shape
        from .state import apply_event, project
        from .util import CONTROL_PROJECTION_VERSION, ZERO_HASH

        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= CONTROL_PROJECTION_VERSION:
            raise AiLinkError(f"unsupported control projection version {version}; refusing result GC")
        reload = False
        if self.seq:
            anchor = connection.execute(
                "SELECT record_sha256 FROM events WHERE seq = ?", (self.seq,)
            ).fetchone()
            if not anchor or anchor[0] != self.record_hash:
                first = connection.execute(
                    "SELECT seq,event FROM events ORDER BY seq LIMIT 1"
                ).fetchone()
                if not first or first[1] != "ledger_checkpoint" or first[0] <= self.seq:
                    raise AiLinkError("control authority ledger changed since GC snapshot")
                reload = True
        seq, previous = (0, ZERO_HASH) if reload else (self.seq, self.record_hash)
        rows = connection.execute(
            "SELECT seq,event,event_id,task_id,idempotency_key,recorded_at,"
            "peer_uid,peer_role,previous_record_sha256,record_sha256,payload "
            "FROM events WHERE seq > ? ORDER BY seq", (seq,)
        )

        def verified():
            nonlocal seq, previous
            for row in rows:
                record = {
                    "schema_version": 2, "seq": row[0], "event": row[1],
                    "event_id": row[2], "task_id": row[3],
                    "idempotency_key": row[4], "recorded_at": row[5],
                    "previous_record_sha256": row[8], "payload": json.loads(row[10]),
                }
                expected = seq + 1 if seq else segment_start(record)
                if (row[0] != expected or row[8] != previous or hash_object(record) != row[9]):
                    raise AiLinkError("control authority ledger chain is invalid")
                validate_record_shape(record, historical=True)
                if (reload and seq == 0 and record["payload"]["old_seq"] == self.seq
                        and record["payload"]["old_head"] != self.record_hash):
                    raise AiLinkError("checkpoint refers to a different GC snapshot")
                seq, previous = row[0], row[9]
                yield {**record, "peer_uid": row[6], "peer_role": row[7], "record_sha256": previous}

        if reload or (not self.states and not seq):
            states = project(verified())
            if reload and not self.states.keys() <= states.keys():
                raise AiLinkError("checkpoint is missing tasks from GC snapshot")
            self.states = states
            touched = set(states)
        else:
            touched = set()
            for record in verified():
                if record["event"] in SEGMENT_EVENTS:
                    raise AiLinkError("unexpected checkpoint record after GC snapshot")
                apply_event(self.states, record)
                touched.add(record["task_id"])
        self.seq, self.record_hash = seq, previous
        return touched


@contextmanager
def _gc_db_owner(identity):
    """The single-threaded root operator must create even read-side WAL files as controld."""
    uid, gid = os.geteuid(), os.getegid()
    if uid != 0 or (uid, gid) == (identity.st_uid, identity.st_gid):
        yield
        return
    os.setegid(identity.st_gid)
    try:
        os.seteuid(identity.st_uid)
        try:
            yield
        finally:
            os.seteuid(uid)
    finally:
        os.setegid(gid)


@contextmanager
def _gc_write_connection(control_db, identity):
    with _gc_db_owner(identity):
        if not os.path.samestat(identity, control_db.lstat()):
            raise AiLinkError("control authority database changed since GC snapshot")
        fence = sqlite3.connect(control_db.resolve().as_uri() + "?mode=rw", uri=True)
    try:
        yield fence
    finally:
        with _gc_db_owner(identity):
            fence.close()


def _gc_authority_snapshot(control_db: Path) -> _GcProjection:
    before = control_db.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise AiLinkError("control authority is not a regular database")
    with _gc_db_owner(before), closing(sqlite3.connect(
        control_db.resolve().as_uri() + "?mode=ro", uri=True
    )) as connection:
        connection.execute("BEGIN")
        projection = _GcProjection()
        projection.advance(connection)
        if not os.path.samestat(before, control_db.lstat()):
            raise AiLinkError("control authority database changed during GC snapshot")
        return projection


def _gc_authority_states(control_db: Path) -> dict[str, Any]:
    """Read one verified SQLite ledger snapshot without mutating the service DB."""
    return _gc_authority_snapshot(control_db).states


def recovery_hold(state):
    """A terminal task whose result or endpoint work may still need recovery."""
    from .state import terminal_cleanup_binding

    if (state.terminal_cleanup or {}).get("state") == "blocked":
        return "blocked_cleanup"
    if state.unfinished_transfers:
        return "unfinished_transfer"
    if (state.status == "failed" and (state.failure or {}).get("stage") == "terminal-transfer"
            and state.terminal_transfer and f"transfer-rescue:{state.attempt}" not in state.idempotency_keys):
        return "transfer_rescue"
    if (recorded_kind(state.lane, state.route_binding).codex_on_darwin()
            and terminal_cleanup_binding(state)
            and (not state.compacted or getattr(state, "cleanup_launch_sha256", None)
                 or "prompt" in getattr(state, "packet", {}))
            and (state.terminal_cleanup or {}).get("state") != "completed"):
        return "endpoint_cleanup"
    if state.status == "cancelled" and (state.cancellation or {}).get("remote_state") == "unconfirmed":
        return "unconfirmed_cancellation"
    return None


def _result_expired(state, result_id, cutoff):
    if not state.is_terminal or recovery_hold(state):
        return False
    if state.status == "cancelled":
        terminal = (state.cancellation or {}).get("cancelled_at")
    elif state.status == "failed":
        terminal = (state.failure or {}).get("failed_at")
    elif state.status == "completed":
        terminal = (state.result or {}).get("completed_at")
    else:
        return False
    if not terminal or parse_iso(terminal) >= cutoff:
        return False
    acceptance = state.accepted_results.get(result_id)
    if acceptance is None:
        # A result nobody accepted within seven days of
        # the task ending is not kept forever; whatever mattered is in git.
        return True
    return parse_iso(acceptance["accepted_at"]) < cutoff


def _pending_stream_digest(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise AiLinkError(f"unsafe pre-append result stream: {path}")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise AiLinkError(f"pre-append result stream changed: {path}")
        return sha256(data)


def _result_digests(payload):
    return ({entry["sha256"] for entry in payload["blobs"].values()}
            | {entry["sha256"] for entry in payload["artifacts"]})


def _gc_bindings(state):
    from .compact_task import gc_digests
    for result_id, payload in state.results.items():
        yield result_id, payload["blobs"]["meta"]["sha256"], None, _result_digests(payload)
    for result_id, packed in getattr(state, "compacted_gc", {}).items():
        hashes = gc_digests(packed)
        yield result_id, hashes[1], hashes[0], hashes[1:]


def _gc_result_manifests(roots: tuple[Path, ...], states: dict[str, Any], cutoff):
    """Every local metadata file participates, including pre-append results."""
    expired, protected, candidates = [], set(), set()
    eligible_results = set()
    sealed = {}
    for task_id, state in states.items():
        for result_id, meta_hash, artifact_hash, digests in _gc_bindings(state):
            sealed[task_id, result_id] = meta_hash, artifact_hash
            if _result_expired(state, result_id, cutoff):
                eligible_results.add((task_id, result_id))
                candidates.update(digests)
            else:
                protected.update(digests)
    for root in roots:
        for task_dir in root.iterdir():
            if not TASK_ID_RE.fullmatch(task_dir.name) or task_dir.is_symlink() or not task_dir.is_dir():
                raise AiLinkError(f"unknown entry in result root: {task_dir}")
            for directory in task_dir.iterdir():
                if not RESULT_ID_RE.fullmatch(directory.name) or directory.is_symlink() or not directory.is_dir():
                    raise AiLinkError(f"unknown entry in result task: {directory}")
                meta_path = directory / BLOB_FILES["meta"]
                if not meta_path.exists() and not meta_path.is_symlink():
                    continue  # no CAS put can precede meta.json
                if meta_path.is_symlink() or not meta_path.is_file():
                    raise AiLinkError(f"unsafe result metadata: {meta_path}")
                if meta_path.stat().st_size > 1024 * 1024:
                    raise AiLinkError(f"oversized result metadata: {meta_path}")
                raw = meta_path.read_bytes()
                try:
                    meta = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as error:
                    raise AiLinkError(f"malformed result metadata: {meta_path}") from error
                if (not isinstance(meta, dict) or meta.get("task_id") != task_dir.name
                        or meta.get("result_id") != directory.name
                        or not isinstance(meta.get("artifacts"), list)
                        or len(meta["artifacts"]) > MAX_ARTIFACTS):
                    raise AiLinkError(f"malformed result metadata binding: {meta_path}")
                artifacts = meta["artifacts"]
                for artifact in artifacts:
                    if (not isinstance(artifact, dict) or set(artifact) != {"path", "sha256", "bytes"}
                            or not isinstance(artifact["sha256"], str)
                            or not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"])
                            or type(artifact["bytes"]) is not int or artifact["bytes"] < 0):
                        raise AiLinkError(f"malformed artifact manifest: {meta_path}")
                    relative_path_entry(artifact["path"], "artifact.path")
                digests = {item["sha256"] for item in artifacts}
                state = states.get(task_dir.name)
                ledger = state.results.get(directory.name) if state else None
                key = (task_dir.name, directory.name)
                if key not in sealed:
                    protected.update(digests)
                    protected.add(sha256(raw))
                    for name in ("stdout", "stderr", "final"):
                        limit = MAX_FINAL_BYTES if name == "final" else MAX_STREAM_BYTES
                        protected.add(_pending_stream_digest(directory / BLOB_FILES[name], limit))
                    continue
                meta_hash, artifact_hash = sealed[key]
                if (meta_hash != sha256(raw) or (artifact_hash and artifact_hash != hash_object(artifacts))
                        or (ledger is not None and (ledger["blobs"]["meta"]["bytes"] != len(raw)
                                                    or ledger["artifacts"] != artifacts))):
                    raise AiLinkError(f"result metadata differs from ledger: {meta_path}")
                if (task_dir.name, directory.name) in eligible_results:
                    for artifact in artifacts:
                        relative = Path(task_dir.name, directory.name, "artifacts", artifact["path"])
                        with _gc_local_artifact(root, relative) as parent:
                            if parent is not None:
                                expired.append((root, relative))
    return expired, candidates - protected


@contextmanager
def _gc_local_artifact(root: Path, relative: Path):
    """Walk runner-owned components without following a swapped parent symlink."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(root, flags)
    try:
        try:
            for part in relative.parts[:-1]:
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
            info = os.stat(relative.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            yield None
            return
        if not stat.S_ISREG(info.st_mode):
            raise AiLinkError(f"unsafe local artifact: {relative}")
        yield parent
    finally:
        os.close(parent)


def _gc_ref(path: Path, digest: str) -> bool:
    if not path.exists() and not path.is_symlink():
        return False
    if path.is_symlink() or not path.is_file() or path.read_bytes() != f"{digest}\n".encode("ascii"):
        raise AiLinkError(f"unsafe CAS reference: {path}")
    return True


def _gc_cas_path(root: Path, *parts: str) -> Path:
    current = root
    for component in parts[:-1]:
        current = current / component
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            raise AiLinkError(f"unsafe CAS directory: {current}")
    return current / parts[-1]


def _gc_fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def gc_accepted_results(
    control_db: Path, result_roots: tuple[Path, ...], blob_root: Path, *, execute: bool = False,
) -> dict[str, int]:
    """Expire exact terminal result references under producer and authority fences."""
    from .blobstore import blob_root_lock

    roots = tuple(sorted((Path(root) for root in result_roots), key=str))
    if not roots or len(set(roots)) != len(roots):
        raise AiLinkError("GC requires distinct configured result roots")
    with ExitStack() as locks:
        for root in roots:
            locks.enter_context(result_root_lock(root, exclusive=True))
        authority_identity = control_db.lstat()
        projection = _gc_authority_snapshot(control_db)
        cutoff = dt.datetime.now(dt.timezone.utc) - RESULT_RETENTION
        expired, candidates = _gc_result_manifests(roots, projection.states, cutoff)
        protected_results = set()
        if execute and (candidates or expired):
            fence = locks.enter_context(_gc_write_connection(control_db, authority_identity))

        @contextmanager
        def reserve():
            # One logical retirement per reservation. Publishers hold the result/CAS
            # locks; authority-only writers (e.g. acceptance) can commit during fsync.
            if not execute:
                yield
                return
            try:
                with _gc_db_owner(authority_identity):
                    fence.execute("BEGIN IMMEDIATE")
                    if not os.path.samestat(authority_identity, control_db.lstat()):
                        raise AiLinkError("control authority database changed since GC snapshot")
                    for task_id in projection.advance(fence):
                        state = projection.states[task_id]
                        for result_id, _, _, digests in _gc_bindings(state):
                            if not _result_expired(state, result_id, cutoff):
                                candidates.difference_update(digests)
                                protected_results.add((task_id, result_id))
                yield
            finally:
                with _gc_db_owner(authority_identity):
                    fence.rollback()

        eligible, eligible_bytes, removed, bytes_freed = 0, 0, 0, 0
        with blob_root_lock(Path(blob_root), exclusive=True):
            for section in ("refs", "blobs"):
                path = Path(blob_root) / section
                if path.is_symlink() or not path.is_dir():
                    raise AiLinkError(f"CAS {section} directory is unavailable or unsafe")
            for digest in sorted(candidates):
                if _gc_ref(_gc_cas_path(Path(blob_root), "refs", "handoff", digest[:2], digest), digest):
                    continue  # Handoffs may be uploaded before task admission.
                refs = []
                retired = False
                for kind in ("result", "artifact"):
                    ref = _gc_cas_path(Path(blob_root), "refs", kind, digest[:2], digest)
                    if _gc_ref(ref, digest):
                        refs.append(ref)
                    elif _gc_ref(ref.with_suffix(".expired"), digest):
                        retired = True
                if not refs and not retired:
                    continue  # No typed publication or interrupted retirement to clean up.
                blob = _gc_cas_path(Path(blob_root), "blobs", digest[:2], digest)
                if not blob.exists() and not blob.is_symlink():
                    continue
                info = blob.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != Path(blob_root).stat().st_uid):
                    raise AiLinkError(f"unsafe CAS object: {blob}")
                with reserve():
                    if digest not in candidates:
                        continue
                    if execute:
                        # Tombstones commit the logical removal while the digest
                        # is still eligible. The CAS lock serializes physical GC
                        # with re-publication until directory syncs are complete.
                        for ref in refs:
                            ref.replace(ref.with_suffix(".expired"))
                if execute:
                    for ref in refs:
                        _gc_fsync_dir(ref.parent)
                    blob.unlink()
                    _gc_fsync_dir(blob.parent)
                    removed += 1
                    bytes_freed += info.st_size
                eligible += 1
                eligible_bytes += info.st_size
        if execute:
            for root, relative in expired:
                with _gc_local_artifact(root, relative) as parent:
                    if parent is None:
                        continue
                    with reserve():
                        if relative.parts[:2] in protected_results:
                            continue
                        os.unlink(relative.name, dir_fd=parent)
                    os.fsync(parent)
        return {"candidate_objects": len(candidates), "eligible_objects": eligible,
                "eligible_bytes": eligible_bytes, "removed_objects": removed,
                "bytes_freed": bytes_freed, "eligible_local_artifacts": sum(
                    path.parts[:2] not in protected_results for _, path in expired)}
