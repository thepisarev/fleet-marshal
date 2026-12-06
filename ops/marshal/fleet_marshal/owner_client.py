"""Pinned SSH client and durable local outbox for owner RPC.

The client never accepts a hostname, remote command or SSH option from task
data.  Production uses one locally installed gate whose contents pin the key,
host and host-key policy.  The only bytes supplied dynamically are the signed
owner frame on stdin.

The exact frame is stored before transport starts.  Closing the laptop after a
lost reply therefore leaves a retryable request, not an ambiguous command line
in terminal history. Coordinator request receipts make the retry idempotent.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .errors import AiLinkError, ConflictError, ControlTransportError, UnavailableError
from .owner_protocol import (
    MAX_RESPONSE_BODY_BYTES,
    READS,
    OwnerRequest,
    OwnerResponse,
    REQUEST_ID_RE,
    build_request,
    decode_request,
    decode_response,
    encode_request,
    load_owner_key,
)
from .util import canonical_json, sha256


DEFAULT_GATE = Path.home() / ".local" / "libexec" / "ai-link-owner-ssh"
DEFAULT_KEY = Path.home() / ".config" / "ai-link" / "owner-ingress.key"
DEFAULT_OUTBOX = Path.home() / ".local" / "share" / "ai-link-owner"
OWNER_PROFILE_DIR = Path("/private/etc" if sys.platform == "darwin" else "/etc") / "ai-link"
OWNER_PROFILE_LIMIT = 128 * 1024
SSH_TARGET_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}@[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")
MAX_WIRE_RESPONSE_BYTES = MAX_RESPONSE_BODY_BYTES + 128 * 1024
RETRYABLE_RESPONSE_CODES = frozenset({69})


@dataclass(frozen=True)
class TransportResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class OwnerTransport(Protocol):
    def send(self, frame: bytes) -> TransportResult: ...


def _configured_target() -> str:
    """Read the same protected workstation profile the installed gate checks."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open("/", flags)
    try:
        for part in OWNER_PROFILE_DIR.parts[1:]:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("workstation profile directory is not root-protected")
        descriptor = os.open(
            "owner-workstation.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) not in {0o600, 0o640, 0o644}
                    or info.st_size > OWNER_PROFILE_LIMIT):
                raise ValueError("workstation profile is not a bounded root-owned file")
            data = stream.read(OWNER_PROFILE_LIMIT + 1)
        if len(data) > OWNER_PROFILE_LIMIT:
            raise ValueError("workstation profile exceeds 128 KiB")
        value = json.loads(data)
        if (not isinstance(value, dict) or type(value.get("schema_version")) is not int
                or value["schema_version"] != 1 or value.get("role") != "owner-workstation"
                or not isinstance(target := value.get("target"), str)
                or not SSH_TARGET_RE.fullmatch(target)):
            raise ValueError("workstation profile has an invalid target")
        return target
    finally:
        os.close(directory)


class PinnedSSHTransport:
    """One executable, one target, no caller-controlled SSH vocabulary."""

    def __init__(
        self,
        gate: Path | str = DEFAULT_GATE,
        target: str | None = None,
        *,
        timeout: int = 180,
    ) -> None:
        self.gate = Path(gate)
        if target is not None:
            try:
                matches = target == _configured_target()
            except (OSError, ValueError):
                matches = False
            if not matches:
                raise AiLinkError("the owner SSH target is pinned and cannot be overridden")
        self.target = target
        self.timeout = timeout

    def _validate_gate(self) -> str:
        if self.gate.is_symlink():
            raise UnavailableError(f"refusing symlink owner SSH gate: {self.gate}")
        try:
            info = self.gate.stat()
        except FileNotFoundError as error:
            raise UnavailableError(f"owner SSH gate is not installed: {self.gate}") from error
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & stat.S_IXUSR:
            raise UnavailableError(f"owner SSH gate is not an executable regular file: {self.gate}")
        if info.st_uid not in (0, os.getuid()):
            raise UnavailableError(f"owner SSH gate has an untrusted owner uid: {info.st_uid}")
        if info.st_nlink != 1 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise UnavailableError("owner SSH gate is writable or linked outside its trusted path")
        try:
            target = _configured_target()
        except (OSError, ValueError) as error:
            raise UnavailableError(f"owner SSH target is unavailable: {error}") from error
        if self.target is not None and self.target != target:
            raise UnavailableError("the pinned owner SSH target changed")
        return target

    def send(self, frame: bytes) -> TransportResult:
        target = self._validate_gate()
        try:
            result = subprocess.run(  # noqa: S603 - one pinned executable and target
                [str(self.gate), target],
                input=frame,
                capture_output=True,
                shell=False,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise ControlTransportError(f"owner SSH transport failed: {error}") from error
        except OSError as error:
            raise UnavailableError(f"owner SSH transport failed: {error}") from error
        if len(result.stdout) > MAX_WIRE_RESPONSE_BYTES:
            raise UnavailableError("owner gateway returned an oversized response")
        return TransportResult(result.returncode, result.stdout, result.stderr[:8192])


class OwnerOutbox:
    """Immutable requests plus signed responses, confined to the owner's UID."""

    def __init__(self, root: Path | str = DEFAULT_OUTBOX) -> None:
        self.root = _private_directory(Path(root))
        self.pending = _private_directory(self.root / "pending")
        self.responses = _private_directory(self.root / "responses")

    def stage(self, request_id: str, frame: bytes) -> Path:
        _request_id(request_id)
        target = self.pending / f"{request_id}.frame"
        if target.exists():
            existing = _read_regular(target)
            if existing != frame:
                raise ConflictError("request id is already staged with different bytes")
            return target
        try:
            _atomic_no_replace(target, frame)
        except ConflictError:
            if _read_regular(target) != frame:
                raise
        return target

    def request(self, request_id: str) -> bytes:
        _request_id(request_id)
        try:
            return _read_regular(self.pending / f"{request_id}.frame")
        except FileNotFoundError as error:
            raise AiLinkError(f"no staged owner request: {request_id}") from error

    def remember_response(self, request_id: str, frame: bytes) -> Path:
        _request_id(request_id)
        target = self.responses / f"{request_id}.frame"
        if target.exists():
            existing = _read_regular(target)
            if existing != frame:
                raise ConflictError("request id already has a different signed response")
            return target
        try:
            _atomic_no_replace(target, frame)
        except ConflictError:
            if _read_regular(target) != frame:
                raise
        return target

    def response(self, request_id: str) -> bytes | None:
        _request_id(request_id)
        target = self.responses / f"{request_id}.frame"
        if not target.exists():
            return None
        return _read_regular(target)


class OwnerClient:
    def __init__(
        self,
        *,
        key_path: Path | str = DEFAULT_KEY,
        transport: OwnerTransport | None = None,
        outbox: OwnerOutbox | None = None,
    ) -> None:
        self.key_path = Path(key_path)
        self.transport = transport or PinnedSSHTransport()
        self.outbox = outbox or OwnerOutbox()

    def send(self, request: OwnerRequest) -> OwnerResponse:
        key = load_owner_key(self.key_path)
        frame = encode_request(request, key)
        self.outbox.stage(request.request_id, frame)
        cached = self.outbox.response(request.request_id)
        if cached is not None:
            return self._accept(request, cached, key)
        result = self.transport.send(frame)
        if not result.stdout:
            detail = result.stderr.decode("utf-8", "replace").strip()
            raise ControlTransportError(
                f"owner gateway returned no signed response (exit {result.returncode})"
                + (f": {detail}" if detail else "")
            )
        response = self._accept(request, result.stdout, key)
        # A signed semantic failure is durable too.  Transport-unavailable is
        # the one exception: neither side records it, so the exact staged frame
        # remains retryable after the laptop reconnects.
        if response.code not in RETRYABLE_RESPONSE_CODES:
            self.outbox.remember_response(request.request_id, result.stdout)
        return response
    def retry(self, request_id: str) -> OwnerResponse:
        key = load_owner_key(self.key_path)
        frame = self.outbox.request(request_id)
        request = decode_request(frame, key, allow_expired=True)
        cached = self.outbox.response(request_id)
        if cached is not None:
            return self._accept(request, cached, key)
        result = self.transport.send(frame)
        if not result.stdout:
            raise ControlTransportError(
                f"owner request {request_id} is still unresolved; its exact bytes remain in the outbox"
            )
        response = self._accept(request, result.stdout, key)
        if response.code not in RETRYABLE_RESPONSE_CODES:
            self.outbox.remember_response(request_id, result.stdout)
        return response

    def call(
        self,
        operation: str,
        args: dict[str, object] | None = None,
        *,
        body: bytes = b"",
        content_type: str = "application/octet-stream",
        request_id: str | None = None,
    ) -> OwnerResponse:
        """Build, stage and send one operation through the same durable path."""
        return self.send(
            build_request(
                operation,
                args,
                body=body,
                content_type=content_type,
                request_id=request_id,
            )
        )

    def read(
        self,
        operation: str,
        args: dict[str, object] | None = None,
    ) -> OwnerResponse:
        """Send one fresh authenticated read without durable retry artifacts.

        Reads cannot change broker authority, so caching every status/watch
        request at the client, gateway and backend would create an unbounded
        receipt/inode leak.  The HMAC frame, gateway freshness check, backend
        peer boundary and signed response remain exactly the same.  Mutations
        are rejected here and must continue through :meth:`call`/``send``.
        """
        if operation not in READS:
            raise AiLinkError("ephemeral owner RPC is restricted to read operations")
        request = build_request(operation, args or {})
        key = load_owner_key(self.key_path)
        frame = encode_request(request, key)
        result = self.transport.send(frame)
        if not result.stdout:
            detail = result.stderr.decode("utf-8", "replace").strip()
            raise ControlTransportError(
                f"owner gateway returned no signed response (exit {result.returncode})"
                + (f": {detail}" if detail else "")
            )
        return self._accept(request, result.stdout, key)

    @staticmethod
    def _accept(request: OwnerRequest, raw: bytes, key: bytes) -> OwnerResponse:
        response = decode_response(raw, key)
        if response.request_id != request.request_id:
            raise ConflictError(
                f"owner gateway answered {response.request_id}, expected {request.request_id}"
            )
        return response


def build_submit_request(
    draft: dict[str, object],
    source_preflight: dict[str, object],
    *,
    dedupe_key: str | None,
    request_id: str | None = None,
    run_when_preflight_passes: bool = False,
    delegate_authorize: bool = False,
) -> OwnerRequest:
    """Build a submission with a preflight bound to the source checkout.

    Callers run ``run_preflight(..., host=source_host)`` locally and pass its
    ``to_payload()`` result.  The target backend must run a new preflight against
    the target checkout; it must never reuse this report for that decision.
    """
    report = dict(source_preflight)
    envelope = {
        "schema_version": 1,
        "draft": dict(draft),
        "source_preflight": {
            "stage": "source",
            "report": report,
            "report_sha256": sha256(canonical_json(report)),
        },
    }
    body = canonical_json(envelope)
    return build_request(
        "submit_draft",
        {
            "draft_sha256": sha256(body),
            "dedupe_key": dedupe_key,
            "run_when_preflight_passes": run_when_preflight_passes,
            "delegate_authorize": delegate_authorize,
        },
        body=body,
        content_type="application/json",
        request_id=request_id,
    )


def _private_directory(path: Path) -> Path:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink outbox directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise AiLinkError(f"outbox directory is not a private directory owned by this uid: {path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"outbox directory is writable by another user: {path}")
    os.chmod(path, 0o700)
    return path


def _read_regular(path: Path) -> bytes:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink outbox file: {path}")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise AiLinkError(f"outbox file has unsafe ownership or links: {path}")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise AiLinkError(f"outbox file is writable by another user: {path}")
        data = b""
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_WIRE_RESPONSE_BYTES + 24 * 1024 * 1024:
                raise AiLinkError(f"outbox file exceeds its bound: {path}")
        return data
    finally:
        os.close(descriptor)


def _atomic_no_replace(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        offset = 0
        while offset < len(data):
            count = os.write(descriptor, data[offset:])
            if count <= 0:  # pragma: no cover
                raise AiLinkError("short outbox write")
            offset += count
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError:
        temporary.unlink()
        raise ConflictError(f"outbox file already exists: {path}") from None
    temporary.unlink()
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _request_id(value: str) -> None:
    if not isinstance(value, str) or not REQUEST_ID_RE.fullmatch(value):
        raise AiLinkError("request id is malformed")
