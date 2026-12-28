"""Authenticated, bounded framing for the off-host owner transport.

The owner CLI runs on a workstation while the authority lives on the coordinator. SSH proves
which key opened the connection; this protocol independently proves the exact
decision that crossed it.  A frame is deliberately boring::

    <canonical JSON header>\n
    <exactly header.body.bytes raw bytes>

There is one frame per connection.  The sender closes its write side after the
body.  The receiver reads one additional byte and refuses trailing data, so a
valid request cannot be used as a prefix for a second request.

Every request is HMAC-SHA256 signed over the canonical unsigned header.  The
body is covered by the signed byte count and SHA-256.  Responses use the same
shape and are signed too.  Nothing in this module opens a socket, reads a task
ledger or performs an action; it is the reusable wire contract for the owner
client, the forced SSH gateway and their black-box tests.
"""

from __future__ import annotations

import datetime as dt
import hmac
import json
import os
import re
import secrets
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Mapping

from .core_profile import CODEX_MAC, COORDINATOR
from .lanes import lane_for
from .errors import AiLinkError, ForbiddenError
from .events import validate_test_policy
from .investigator import validate_profile, validate_profile_contract
from .providers import default_provider_policy
from .util import (
    HEX64_RE,
    QUESTION_ID_RE,
    RESULT_ID_RE,
    TASK_ID_RE,
    canonical_json,
    check_hex64,
    check_int,
    check_name,
    check_keys,
    check_text,
    now_iso,
    parse_iso,
    relative_path_entry,
    sha256,
)


SCHEMA_VERSION = 1
ACTOR = "owner"
MAX_HEADER_BYTES = 64 * 1024
MAX_INLINE_BODY_BYTES = 512 * 1024
MAX_HANDOFF_BODY_BYTES = 24 * 1024 * 1024
MAX_RESPONSE_BODY_BYTES = 32 * 1024 * 1024
MAX_TTL_SECONDS = 300
MIN_KEY_BYTES = 32
OWNER_AUTHORITY = f"{COORDINATOR}-owner"

REQUEST_ID_RE = re.compile(
    r"^req-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

#: Route off-host node lifecycle mutations through the signed owner transport
#: so they reach the coordinator's authoritative node log.
NODE_MUTATIONS = frozenset(
    {
        "node_stage",
        "node_enroll",
        "node_approve",
        "node_drain",
        "node_enable",
        "node_disable",
        "node_relocate",
        "node_replace",
        "node_revoke",
        "node_remove",
    }
)
#: The one node record an *observer* may write.  It is a separate operation, not
#: a parameter of the others, precisely so that granting it cannot grant an
#: authorization: its payload validator refuses any word that is a lifecycle
#: state, and the record it writes expires on its own.
NODE_OBSERVATIONS = frozenset({"node_observe_health"})

MUTATIONS = frozenset(
    {
        "submit_draft", "approve", "answer", "cancel", "retry", "cleanup_retry", "salvage", "upload_handoff", "tell", "interrupt", "accept_result",
    }
) | NODE_MUTATIONS | NODE_OBSERVATIONS
READS = frozenset(
    {
        "ping", "status", "children", "list", "cleanup_blocked", "queue", "lanes", "watch", "get", "artifacts",
        "artifact", "receipt", "node_list", "node_status", "node_topology", "messages",
    }
)
OPERATIONS = tuple(sorted(MUTATIONS | READS))
# Keep this set equal to `events.ACTIVE_STATES` so owner requests can
# address tasks in every non-terminal ledger state.
ACTIVE_STATUSES = frozenset(
    {
        "prepared", "awaiting_approval", "approved", "queued", "claimed",
        "running", "waiting", "needs_finalize",
        "cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING",
    }
)
KNOWN_STATUSES = ACTIVE_STATUSES | frozenset({"completed", "failed", "cancelled"})

DRAFT_FIELDS = frozenset(
    {
        "mode",
        "execution_profile",
        "model",
        "node_execution_profile",
        "test_policy",
        "repo",
        "target_host",
        "base_sha",
        "prompt",
        "source_agent",
        "source_host",
        "target_agent",
        "lane",
        "scope",
        "memory_policy",
        "parent_task_id",
        "priority",
        "max_attempts",
        "provider_policy",
        "fallback_lanes",
        "handoff_expected_sha256",
    }
)

REQUEST_FIELDS = {
    "schema_version",
    "kind",
    "request_id",
    "operation",
    "issued_at",
    "expires_at",
    "actor",
    "args",
    "body",
}
RESPONSE_FIELDS = {
    "schema_version",
    "kind",
    "request_id",
    "ok",
    "code",
    "error",
    "completed_at",
    "body",
}
BODY_FIELDS = {"sha256", "bytes", "content_type"}


class OwnerProtocolError(AiLinkError):
    """A malformed, stale, truncated or unauthenticated owner frame."""


@dataclass(frozen=True)
class BodySpec:
    sha256: str
    bytes: int
    content_type: str

    def to_json(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "bytes": self.bytes,
            "content_type": self.content_type,
        }


@dataclass(frozen=True)
class OwnerRequest:
    request_id: str
    operation: str
    issued_at: str
    expires_at: str
    args: dict[str, Any]
    body_spec: BodySpec
    body: bytes

    def unsigned(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "request",
            "request_id": self.request_id,
            "operation": self.operation,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "actor": ACTOR,
            "args": self.args,
            "body": self.body_spec.to_json(),
        }

    def digest(self, key: bytes) -> str:
        return hmac.new(key, canonical_json(self.unsigned()), "sha256").hexdigest()

    def fingerprint(self, key: bytes) -> str:
        """SHA-256 of the exact canonical signed frame on the wire."""
        header = self.unsigned()
        header["mac"] = hmac.new(key, canonical_json(header), "sha256").hexdigest()
        return sha256(canonical_json(header) + b"\n" + self.body)

    def assert_fresh(self, now: dt.datetime | None = None) -> None:
        issued = parse_iso(self.issued_at, "request.issued_at")
        expires = parse_iso(self.expires_at, "request.expires_at")
        if expires <= issued:
            raise OwnerProtocolError("request.expires_at must be after request.issued_at")
        if (expires - issued).total_seconds() > MAX_TTL_SECONDS:
            raise OwnerProtocolError(
                f"an owner request may live for at most {MAX_TTL_SECONDS} seconds"
            )
        current = now or dt.datetime.now(dt.timezone.utc)
        if issued - current > dt.timedelta(seconds=MAX_TTL_SECONDS):
            raise OwnerProtocolError("the owner request is dated too far in the future")
        if current > expires:
            raise OwnerProtocolError("the owner request expired before reaching the coordinator")


@dataclass(frozen=True)
class OwnerResponse:
    request_id: str
    ok: bool
    code: int
    error: str | None
    completed_at: str
    body_spec: BodySpec
    body: bytes

    def unsigned(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "response",
            "request_id": self.request_id,
            "ok": self.ok,
            "code": self.code,
            "error": self.error,
            "completed_at": self.completed_at,
            "body": self.body_spec.to_json(),
        }


def new_request_id() -> str:
    return f"req-{uuid.uuid4()}"


def load_owner_key(path: Path | str) -> bytes:
    """Read one owner-only HMAC key without following a link."""
    target = Path(path)
    if target.is_symlink():
        raise OwnerProtocolError(f"refusing symlink owner key: {target}")
    try:
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as error:
        raise OwnerProtocolError(f"owner key is missing: {target}") from error
    except OSError as error:
        raise OwnerProtocolError(f"cannot safely open owner key: {target}: {error}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OwnerProtocolError(f"owner key must be a regular file: {target}")
        if info.st_nlink != 1:
            raise OwnerProtocolError(f"owner key has more than one hard link: {target}")
        if info.st_uid != os.getuid():
            raise OwnerProtocolError(f"owner key is not owned by the invoking uid: {target}")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise OwnerProtocolError(f"owner key is readable or writable by another user: {target}")
        chunks: list[bytes] = []
        remaining = min(info.st_size, 4097)
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if len(data) > 4096:
        raise OwnerProtocolError("owner key exceeds its size bound")
    if len(data) != info.st_size:
        raise OwnerProtocolError("owner key ended before its declared file size")
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise OwnerProtocolError("owner key changed while it was being read")
    data = data.strip()
    if len(data) < MIN_KEY_BYTES:
        raise OwnerProtocolError(f"owner key must contain at least {MIN_KEY_BYTES} bytes")
    return data


def write_owner_key(path: Path | str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.parent.is_symlink():
        raise OwnerProtocolError(f"refusing symlink key directory: {target.parent}")
    descriptor = os.open(
        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400
    )
    try:
        data = secrets.token_hex(32).encode("ascii") + b"\n"
        _write_all(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(target.parent)
    return target


def body_spec(body: bytes, content_type: str = "application/octet-stream") -> BodySpec:
    check_text(content_type, "body.content_type", max_bytes=128)
    return BodySpec(sha256(body), len(body), content_type)


def build_request(
    operation: str,
    args: Mapping[str, Any] | None = None,
    *,
    body: bytes = b"",
    content_type: str = "application/octet-stream",
    request_id: str | None = None,
    issued_at: str | None = None,
    ttl_seconds: int = MAX_TTL_SECONDS,
) -> OwnerRequest:
    if not isinstance(body, bytes):
        raise OwnerProtocolError("request body must be bytes")
    check_int(ttl_seconds, "ttl_seconds", minimum=1, maximum=MAX_TTL_SECONDS)
    issued_text = issued_at or now_iso()
    issued = parse_iso(issued_text, "request.issued_at")
    expires = issued + dt.timedelta(seconds=ttl_seconds)
    request = OwnerRequest(
        request_id=request_id or new_request_id(),
        operation=operation,
        issued_at=issued_text,
        expires_at=expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
        args=dict(args or {}),
        body_spec=body_spec(body, content_type),
        body=body,
    )
    validate_request(request)
    return request


def build_response(
    request_id: str,
    *,
    ok: bool,
    code: int = 0,
    error: str | None = None,
    body: bytes = b"",
    content_type: str = "application/json",
) -> OwnerResponse:
    response = OwnerResponse(
        request_id=request_id,
        ok=ok,
        code=code,
        error=error,
        completed_at=now_iso(),
        body_spec=body_spec(body, content_type),
        body=body,
    )
    validate_response(response)
    return response


def encode_request(request: OwnerRequest, key: bytes) -> bytes:
    validate_request(request)
    header = request.unsigned()
    header["mac"] = hmac.new(key, canonical_json(header), "sha256").hexdigest()
    return canonical_json(header) + b"\n" + request.body


def encode_response(response: OwnerResponse, key: bytes) -> bytes:
    validate_response(response)
    header = response.unsigned()
    header["mac"] = hmac.new(key, canonical_json(header), "sha256").hexdigest()
    return canonical_json(header) + b"\n" + response.body


def decode_request(
    raw: bytes, key: bytes, *, allow_expired: bool = False, now: dt.datetime | None = None
) -> OwnerRequest:
    header_bytes, body = _split_frame(raw)
    value = _decode_header(header_bytes, REQUEST_FIELDS)
    _verify_mac(value, key)
    unsigned = {field: value[field] for field in REQUEST_FIELDS}
    spec = _parse_body_spec(unsigned["body"], "request.body", MAX_HANDOFF_BODY_BYTES)
    _verify_body(body, spec, "request")
    request = OwnerRequest(
        request_id=unsigned["request_id"],
        operation=unsigned["operation"],
        issued_at=unsigned["issued_at"],
        expires_at=unsigned["expires_at"],
        args=unsigned["args"],
        body_spec=spec,
        body=body,
    )
    if unsigned["kind"] != "request" or unsigned["actor"] != ACTOR:
        raise OwnerProtocolError("the frame is not an owner request")
    validate_request(request)
    if not allow_expired:
        request.assert_fresh(now)
    return request


def decode_response(raw: bytes, key: bytes) -> OwnerResponse:
    header_bytes, body = _split_frame(raw)
    value = _decode_header(header_bytes, RESPONSE_FIELDS)
    _verify_mac(value, key)
    unsigned = {field: value[field] for field in RESPONSE_FIELDS}
    if unsigned["kind"] != "response":
        raise OwnerProtocolError("the frame is not an owner response")
    spec = _parse_body_spec(unsigned["body"], "response.body", MAX_RESPONSE_BODY_BYTES)
    _verify_body(body, spec, "response")
    response = OwnerResponse(
        request_id=unsigned["request_id"],
        ok=unsigned["ok"],
        code=unsigned["code"],
        error=unsigned["error"],
        completed_at=unsigned["completed_at"],
        body_spec=spec,
        body=body,
    )
    validate_response(response)
    return response


def read_request(
    stream: BinaryIO, key: bytes, *, allow_expired: bool = False, now: dt.datetime | None = None
) -> OwnerRequest:
    return decode_request(_read_frame(stream, MAX_HANDOFF_BODY_BYTES), key, allow_expired=allow_expired, now=now)


def read_response(stream: BinaryIO, key: bytes) -> OwnerResponse:
    return decode_response(_read_frame(stream, MAX_RESPONSE_BODY_BYTES), key)


def validate_request(request: OwnerRequest) -> None:
    if not REQUEST_ID_RE.fullmatch(str(request.request_id)):
        raise OwnerProtocolError("request.request_id must be a version-4 request UUID")
    if request.operation not in OPERATIONS:
        raise OwnerProtocolError(f"unknown owner operation: {request.operation!r}")
    parse_iso(request.issued_at, "request.issued_at")
    parse_iso(request.expires_at, "request.expires_at")
    if request.body_spec.sha256 != sha256(request.body) or request.body_spec.bytes != len(request.body):
        raise OwnerProtocolError("request body does not match its hash or byte count")
    _validate_operation(request.operation, request.args, request.body, request.body_spec)


def validate_response(response: OwnerResponse) -> None:
    if not REQUEST_ID_RE.fullmatch(str(response.request_id)):
        raise OwnerProtocolError("response.request_id is malformed")
    if not isinstance(response.ok, bool):
        raise OwnerProtocolError("response.ok must be boolean")
    check_int(response.code, "response.code", minimum=0, maximum=255)
    if response.ok and (response.code != 0 or response.error is not None):
        raise OwnerProtocolError("a successful response must have code 0 and no error")
    if not response.ok:
        if response.code == 0:
            raise OwnerProtocolError("a failed response must carry a non-zero code")
        check_text(response.error, "response.error", max_bytes=4096, allow_newlines=True)
    parse_iso(response.completed_at, "response.completed_at")
    if response.body_spec.bytes > MAX_RESPONSE_BODY_BYTES:
        raise OwnerProtocolError("response body exceeds the wire limit")
    if response.body_spec.sha256 != sha256(response.body) or response.body_spec.bytes != len(response.body):
        raise OwnerProtocolError("response body does not match its hash or byte count")


def _validate_operation(operation: str, args: Any, body: bytes, spec: BodySpec) -> None:
    if not isinstance(args, dict):
        raise OwnerProtocolError("request.args must be an object")
    if operation in NODE_MUTATIONS | NODE_OBSERVATIONS or operation in {
        "node_list", "node_status", "node_topology"
    }:
        _validate_node_operation(operation, args, body)
        return
    no_body = operation not in {"submit_draft", "upload_handoff"}
    if no_body and body:
        raise OwnerProtocolError(f"{operation} does not accept a request body")
    if operation == "submit_draft":
        # A rolling control-plane upgrade must not strand an already-installed
        # owner client. The new field is an explicit opt-in; an older exact
        # frame which omits it is therefore identical to ``False``.  No other
        # optional or unknown key is accepted.
        legacy_keys = {
            "draft_sha256",
            "dedupe_key",
            "run_when_preflight_passes",
        }
        if frozenset(args) not in {
            frozenset(legacy_keys),
            frozenset({*legacy_keys, "delegate_authorize"}),
        }:
            raise OwnerProtocolError("request.args has missing or unexpected fields")
        check_hex64(args["draft_sha256"], "request.args.draft_sha256")
        if args["draft_sha256"] != spec.sha256:
            raise OwnerProtocolError("draft_sha256 does not match the request body")
        if args["dedupe_key"] is not None:
            check_text(args["dedupe_key"], "request.args.dedupe_key", max_bytes=256)
        if not isinstance(args["run_when_preflight_passes"], bool):
            raise OwnerProtocolError("run_when_preflight_passes must be boolean")
        if "delegate_authorize" in args and not isinstance(args["delegate_authorize"], bool):
            raise OwnerProtocolError("delegate_authorize must be boolean")
        if args.get("delegate_authorize", False) and args["run_when_preflight_passes"]:
            raise OwnerProtocolError(
                "delegate_authorize and run_when_preflight_passes are mutually exclusive"
            )
        if not body or len(body) > MAX_INLINE_BODY_BYTES or spec.content_type != "application/json":
            raise OwnerProtocolError("submit_draft requires bounded canonical JSON")
        _validate_submission_envelope(_require_canonical_json(body, "draft"))
        return
    if operation == "upload_handoff":
        check_keys(
            args,
            "request.args",
            {
                "task_id",
                "packet_sha256",
                "expected_seq",
                "expected_status",
                "blob_sha256",
                "bundle_sha256",
                "tree_sha256",
                "base_sha",
                "checkpoint_sha256",
                "source_head_sha",
                "source_branch",
                "repository",
            },
        )
        for field in ("blob_sha256", "bundle_sha256", "tree_sha256", "checkpoint_sha256"):
            check_hex64(args[field], f"request.args.{field}")
        _check_task(args["task_id"])
        check_hex64(args["packet_sha256"], "request.args.packet_sha256")
        check_int(args["expected_seq"], "request.args.expected_seq", minimum=1, maximum=2**63 - 1)
        if args["expected_status"] != "prepared":
            raise OwnerProtocolError("upload_handoff requires expected_status=prepared")
        if args["blob_sha256"] != spec.sha256:
            raise OwnerProtocolError("blob_sha256 does not match the handoff body")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(args["base_sha"])):
            raise OwnerProtocolError("request.args.base_sha must be a full lowercase commit SHA")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(args["source_head_sha"])):
            raise OwnerProtocolError("request.args.source_head_sha must be a full lowercase commit SHA")
        check_text(args["source_branch"], "request.args.source_branch", max_bytes=256)
        check_text(args["repository"], "request.args.repository", max_bytes=256)
        if not body or len(body) > MAX_HANDOFF_BODY_BYTES:
            raise OwnerProtocolError("upload_handoff requires a body within the 24 MiB limit")
        if spec.content_type != "application/vnd.ai-link.handoff+json":
            raise OwnerProtocolError("upload_handoff has the wrong content type")
        from .handoff import validate_handoff_archive

        archive = validate_handoff_archive(
            body,
            expected_task_id=args["task_id"],
            expected_blob_sha256=args["blob_sha256"],
        )
        if archive["bundle_sha256"] != args["bundle_sha256"]:
            raise OwnerProtocolError("handoff bundle digest does not match request args")
        if archive["tree_sha256"] != args["tree_sha256"]:
            raise OwnerProtocolError("handoff tree digest does not match request args")
        if archive["checkpoint_sha256"] != args["checkpoint_sha256"]:
            raise OwnerProtocolError("handoff checkpoint digest does not match request args")
        checkpoint = archive["checkpoint"]
        if (
            checkpoint.base_sha != args["base_sha"]
            or checkpoint.head_sha != args["source_head_sha"]
            or checkpoint.branch != args["source_branch"]
            or checkpoint.repo != args["repository"]
        ):
            raise OwnerProtocolError("handoff source identity does not match request args")
        return
    if operation == "approve":
        _task_cas(args, required_status="awaiting_approval")
        return
    if operation == "accept_result":
        check_keys(args, "request.args", {"task_id", "result_id"})
        _check_task(args["task_id"])
        _check_result(args["result_id"])
        return
    if operation == "interrupt":
        check_keys(args, "request.args", {"task_id"})
        if not TASK_ID_RE.fullmatch(str(args["task_id"])):
            raise OwnerProtocolError("request.args.task_id is malformed")
        return
    if operation == "tell":
        check_keys(args, "request.args", {"task_id", "text"})
        if not TASK_ID_RE.fullmatch(str(args["task_id"])):
            raise OwnerProtocolError("request.args.task_id is malformed")
        check_text(args["text"], "request.args.text", max_bytes=65536, allow_newlines=True)
        return
    if operation == "answer":
        _task_cas(args, required_status="waiting", extra={"question_id", "text"})
        if not QUESTION_ID_RE.fullmatch(str(args["question_id"])):
            raise OwnerProtocolError("request.args.question_id is malformed")
        check_text(args["text"], "request.args.text", max_bytes=64 * 1024, allow_newlines=True)
        return
    if operation in {"cleanup_retry", "salvage"}:
        _task_cas(args)
        if args["expected_status"] not in {"completed", "failed", "cancelled"}:
            raise OwnerProtocolError(f"{operation} requires a terminal expected_status")
        return
    if operation in {"cancel", "retry"}:
        _task_cas(args, extra={"reason"})
        check_text(args["reason"], "request.args.reason", max_bytes=4096, allow_newlines=True)
        if operation == "retry" and args["expected_status"] != "failed":
            raise OwnerProtocolError("retry requires expected_status=failed")
        if operation == "cancel" and args["expected_status"] not in ACTIVE_STATUSES:
            raise OwnerProtocolError("cancel requires an active expected_status")
        return
    if operation == "ping" or operation == "lanes":
        check_keys(args, "request.args", set())
        return
    if operation in {"status", "messages"}:
        _task_only(args)
        return
    if operation == "children":
        check_keys(args, "request.args", {"task_id", "recursive"})
        _check_task(args["task_id"])
        if not isinstance(args["recursive"], bool):
            raise OwnerProtocolError("request.args.recursive must be boolean")
        return
    if operation == "cleanup_blocked":
        check_keys(args, "request.args", set(), {"after"})
        if "after" in args:
            _check_task(args["after"])
        return
    if operation == "list":
        check_keys(args, "request.args", set(), {"state", "lane", "include_terminal"})
        if "state" in args and args["state"] is not None and args["state"] not in KNOWN_STATUSES:
            raise OwnerProtocolError("request.args.state is unknown")
        if "lane" in args and args["lane"] is not None:
            check_text(args["lane"], "request.args.lane", max_bytes=64)
        if "include_terminal" in args and not isinstance(args["include_terminal"], bool):
            raise OwnerProtocolError("request.args.include_terminal must be boolean")
        return
    if operation == "queue":
        check_keys(args, "request.args", set(), {"lane"})
        if "lane" in args and args["lane"] is not None:
            check_text(args["lane"], "request.args.lane", max_bytes=64)
        return
    if operation == "watch":
        check_keys(args, "request.args", {"task_id", "since_seq", "timeout_seconds"})
        _check_task(args["task_id"])
        check_int(args["since_seq"], "request.args.since_seq", minimum=0, maximum=2**63 - 1)
        check_int(args["timeout_seconds"], "request.args.timeout_seconds", minimum=0, maximum=60)
        return
    if operation == "get":
        check_keys(args, "request.args", {"task_id"}, {"attempt"})
        _check_task(args["task_id"])
        if args.get("attempt") is not None:
            check_int(args["attempt"], "request.args.attempt", minimum=1, maximum=5)
        return
    if operation == "artifacts":
        check_keys(args, "request.args", {"task_id", "result_id"})
        _check_task(args["task_id"])
        _check_result(args["result_id"])
        return
    if operation == "artifact":
        check_keys(args, "request.args", {"task_id", "result_id", "path"}, {"offset", "length"})
        _check_task(args["task_id"])
        _check_result(args["result_id"])
        relative_path_entry(args["path"], "request.args.path")
        if "offset" in args or "length" in args:
            if "offset" not in args or "length" not in args:
                raise OwnerProtocolError("artifact offset and length must be supplied together")
            if type(args["offset"]) is not int or args["offset"] < 0:
                raise OwnerProtocolError("artifact offset must be a nonnegative integer")
            check_int(args["length"], "request.args.length", minimum=1, maximum=4 * 1024 * 1024)
        return
    if operation == "receipt":
        check_keys(args, "request.args", {"request_id"})
        if not REQUEST_ID_RE.fullmatch(str(args["request_id"])):
            raise OwnerProtocolError("request.args.request_id is malformed")
        return
    raise OwnerProtocolError(f"no validator for operation {operation!r}")


#: A node mutation carries the same compare-and-set shape a task mutation does:
#: which generation the owner was looking at, and which state and epoch they
#: believed the node was in.  Without it a `revoke` typed against a stale
#: `node list` retires whatever the node happens to be now.
NODE_CAS_FIELDS = {"expected_generation", "expected_state", "expected_epoch"}
NODE_ID_RE = re.compile(r"^nd-[0-9a-f]{32}$")
NODE_INSTANCE_RE = re.compile(r"^in-[0-9a-f]{32}$")
NODE_ROUTE_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
NODE_FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
MAX_INVENTORY_BODY_BYTES = 256 * 1024
INVENTORY_CONTENT_TYPE = "application/vnd.ai-link.inventory+json"
#: What an observer may report.  Deliberately disjoint from the lifecycle states
#: in `fleet_marshal.nodes.NODE_STATES`; the validator below refuses the overlap by
#: construction rather than by review.
HEALTH_OBSERVATIONS = ("online", "offline", "unavailable")


def _validate_node_operation(operation: str, args: dict[str, Any], body: bytes) -> None:
    if operation == "node_stage":
        check_keys(args, "request.args", {"inventory_sha256", "activate"})
        check_hex64(args["inventory_sha256"], "request.args.inventory_sha256")
        if args["inventory_sha256"] != sha256(body):
            raise OwnerProtocolError("inventory_sha256 does not match the request body")
        if not isinstance(args["activate"], bool):
            raise OwnerProtocolError("request.args.activate must be boolean")
        if not body or len(body) > MAX_INVENTORY_BODY_BYTES:
            raise OwnerProtocolError("node_stage requires a bounded inventory body")
        return
    if body:
        raise OwnerProtocolError(f"{operation} does not accept a request body")
    if operation == "node_list":
        check_keys(args, "request.args", set())
        return
    if operation == "node_topology":
        check_keys(args, "request.args", set())
        return
    if operation == "node_status":
        check_keys(args, "request.args", {"node_id"})
        _check_node(args["node_id"])
        return

    extra: set[str] = set()
    if operation == "node_enroll":
        extra = {"profile", "fingerprints", "instance_id"}
    elif operation == "node_approve":
        extra = {"fingerprint"}
    elif operation == "node_relocate":
        extra = {"route"}
    elif operation == "node_replace":
        extra = {"instance_id"}
    elif operation == "node_observe_health":
        extra = {"status", "ttl_seconds"}
    check_keys(args, "request.args", {"node_id", "reason", *NODE_CAS_FIELDS, *extra})
    _check_node(args["node_id"])
    check_text(args["reason"], "request.args.reason", max_bytes=512, allow_empty=True)
    _validate_node_cas(operation, args)

    if operation == "node_enroll":
        check_text(args["profile"], "request.args.profile", max_bytes=64)
        fingerprints = args["fingerprints"]
        if not isinstance(fingerprints, list) or not 1 <= len(fingerprints) <= 8:
            raise OwnerProtocolError(
                "node_enroll must carry between one and eight host fingerprints"
            )
        for value in fingerprints:
            if not isinstance(value, str) or not NODE_FINGERPRINT_RE.fullmatch(value):
                raise OwnerProtocolError("request.args.fingerprints entries are malformed")
        if args["instance_id"] is not None and not NODE_INSTANCE_RE.fullmatch(
            str(args["instance_id"])
        ):
            raise OwnerProtocolError("request.args.instance_id is malformed")
    elif operation == "node_approve":
        if not NODE_FINGERPRINT_RE.fullmatch(str(args["fingerprint"])):
            raise OwnerProtocolError("request.args.fingerprint is malformed")
    elif operation == "node_relocate":
        if not NODE_ROUTE_RE.fullmatch(str(args["route"])):
            raise OwnerProtocolError("request.args.route must be a pinned route name")
    elif operation == "node_replace":
        if not NODE_INSTANCE_RE.fullmatch(str(args["instance_id"])):
            raise OwnerProtocolError("request.args.instance_id is malformed")
    elif operation == "node_observe_health":
        if args["status"] not in HEALTH_OBSERVATIONS:
            raise OwnerProtocolError(
                "node_observe_health.status must be one of "
                f"{', '.join(HEALTH_OBSERVATIONS)}; an observation is not an "
                "authorization state and may never name one"
            )
        check_int(args["ttl_seconds"], "request.args.ttl_seconds", minimum=60, maximum=86400)


def _validate_node_cas(operation: str, args: dict[str, Any]) -> None:
    generation = args["expected_generation"]
    if not isinstance(generation, str) or not 0 < len(generation) <= 128:
        raise OwnerProtocolError(
            "request.args.expected_generation must name the inventory generation "
            "the owner was looking at"
        )
    state = args["expected_state"]
    # `None` is the honest answer for an identity that has no lifecycle record
    # yet, which is exactly what `node_enroll` operates on.
    if state is not None and (not isinstance(state, str) or len(state) > 32):
        raise OwnerProtocolError("request.args.expected_state is malformed")
    if operation == "node_enroll" and state is not None:
        raise OwnerProtocolError("node_enroll expects no prior lifecycle state")
    epoch = args["expected_epoch"]
    if epoch is not None:
        check_int(epoch, "request.args.expected_epoch", minimum=1, maximum=2**31 - 1)


def _check_node(value: Any) -> None:
    if not isinstance(value, str) or not NODE_ID_RE.fullmatch(value):
        raise OwnerProtocolError("request.args.node_id is malformed")


def _task_cas(
    args: dict[str, Any], *, required_status: str | None = None, extra: set[str] = frozenset()
) -> None:
    required = {"task_id", "packet_sha256", "expected_seq", "expected_status"} | set(extra)
    check_keys(args, "request.args", required)
    _check_task(args["task_id"])
    check_hex64(args["packet_sha256"], "request.args.packet_sha256")
    check_int(args["expected_seq"], "request.args.expected_seq", minimum=1, maximum=2**63 - 1)
    if args["expected_status"] not in KNOWN_STATUSES:
        raise OwnerProtocolError("request.args.expected_status is unknown")
    if required_status is not None and args["expected_status"] != required_status:
        raise OwnerProtocolError(f"operation requires expected_status={required_status}")


def _task_only(args: dict[str, Any]) -> None:
    check_keys(args, "request.args", {"task_id"})
    _check_task(args["task_id"])


def _check_task(value: Any) -> None:
    if not isinstance(value, str) or not TASK_ID_RE.fullmatch(value):
        raise OwnerProtocolError("request.args.task_id is malformed")


def _check_result(value: Any) -> None:
    if not isinstance(value, str) or not RESULT_ID_RE.fullmatch(value):
        raise OwnerProtocolError("request.args.result_id is malformed")


def _require_canonical_json(body: bytes, field: str) -> Any:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise OwnerProtocolError(f"{field} body is not UTF-8 JSON") from error
    if canonical_json(value) != body:
        raise OwnerProtocolError(f"{field} body must use canonical JSON encoding")
    return value


def _validate_submission_envelope(value: Any) -> None:
    """Bind the workstation's preflight to the source checkout.

    The central backend must independently run the target-host preflight before
    it records ``task_prepared``.  A source report is provenance for the
    checkout from which the owner submitted, never evidence about a remote
    checkout.
    """
    check_keys(value, "draft", {"schema_version", "draft", "source_preflight"})
    if value["schema_version"] != 1 or not isinstance(value["draft"], dict):
        raise OwnerProtocolError("draft envelope schema is unsupported")
    draft = value["draft"]
    required = {"repo", "base_sha", "source_host", "target_host", "target_agent", "mode"}
    unexpected = set(draft) - DRAFT_FIELDS
    if unexpected:
        raise OwnerProtocolError(
            "draft has unknown fields: " + ", ".join(sorted(unexpected))
        )
    if not required.issubset(draft):
        raise OwnerProtocolError(
            "draft is missing routing fields: " + ", ".join(sorted(required - set(draft)))
        )
    for field in ("repo", "source_host", "target_host", "target_agent", "mode"):
        check_text(draft[field], f"draft.draft.{field}", max_bytes=256)
    # The execution profile is signed routing/effect vocabulary, not free-form
    # provider input.  Older owner clients omitted it and thereby selected the
    # historical packet-review profile; retain that exact replay meaning while
    # validating every explicit value at the wire boundary.
    execution_profile = draft.get("execution_profile", "packet-review")
    check_text(
        execution_profile,
        "draft.draft.execution_profile",
        max_bytes=64,
    )
    validate_profile(
        execution_profile,
        str(draft["mode"]),
        "draft.draft.execution_profile",
    )
    if "model" in draft:
        check_text(draft["model"], "draft.draft.model", max_bytes=128)
    if "node_execution_profile" in draft:
        check_name(draft["node_execution_profile"], "draft.draft.node_execution_profile")
    if "test_policy" in draft:
        validate_test_policy(
            draft["test_policy"], str(draft["mode"]), execution_profile,
            field="draft.draft.test_policy",
        )
    target_agent = str(draft["target_agent"])
    target_host = str(draft["target_host"])
    lane = str(
        draft.get("lane")
        or (lane_for("codex", CODEX_MAC) if (target_agent, target_host) == ("codex", CODEX_MAC)
            else "")
    )
    from .topology import recorded_kind
    memory_policy = str(
        draft.get("memory_policy")
        or (
            "project_readonly"
            if recorded_kind(lane or lane_for(target_agent, target_host)).coordinator_checkout()
            and draft["mode"] == "implement"
            else "clean"
        )
    )
    validate_profile_contract(
        execution_profile,
        mode=str(draft["mode"]),
        target_agent=target_agent,
        target_host=target_host,
        lane=lane,
        scope=draft.get("scope") or (),
        memory_policy=memory_policy,
        fallback_lanes=draft.get("fallback_lanes") or (),
        provider_policy=str(
            draft.get("provider_policy") or default_provider_policy(str(draft["mode"]))
        ),
        field="draft.draft.execution_profile",
    )
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(draft["base_sha"])):
        raise OwnerProtocolError("draft.draft.base_sha must be a full lowercase commit SHA")
    expected_handoff = draft.get("handoff_expected_sha256")
    if expected_handoff is not None:
        check_hex64(
            expected_handoff, "draft.draft.handoff_expected_sha256"
        )
        if draft["mode"] != "implement":
            raise OwnerProtocolError(
                "draft.draft.handoff_expected_sha256 requires implement mode"
            )

    source = value["source_preflight"]
    check_keys(source, "draft.source_preflight", {"stage", "report", "report_sha256"})
    if source["stage"] != "source" or not isinstance(source["report"], dict):
        raise OwnerProtocolError("source preflight must be an explicit source-stage report")
    check_hex64(source["report_sha256"], "draft.source_preflight.report_sha256")
    if sha256(canonical_json(source["report"])) != source["report_sha256"]:
        raise OwnerProtocolError("source preflight report hash does not match")
    report = source["report"]
    if report.get("host") != draft["source_host"]:
        raise OwnerProtocolError("source preflight host does not match draft.source_host")
    if report.get("ok") is not True or not isinstance(report.get("facts"), dict):
        raise OwnerProtocolError("source preflight is not a successful report")
    facts = report["facts"]
    if facts.get("repo") != draft["repo"] or facts.get("base_sha") != draft["base_sha"]:
        raise OwnerProtocolError("source preflight is bound to another repo or base SHA")
    if facts.get("handoff_expected_sha256") != expected_handoff:
        raise OwnerProtocolError("source preflight is bound to another handoff archive")


def _parse_body_spec(value: Any, field: str, maximum: int) -> BodySpec:
    check_keys(value, field, BODY_FIELDS)
    digest = check_hex64(value["sha256"], f"{field}.sha256")
    size = check_int(value["bytes"], f"{field}.bytes", minimum=0, maximum=maximum)
    content_type = check_text(value["content_type"], f"{field}.content_type", max_bytes=128)
    return BodySpec(digest, size, content_type)


def _verify_body(body: bytes, spec: BodySpec, field: str) -> None:
    if len(body) != spec.bytes:
        raise OwnerProtocolError(f"{field} body is truncated or longer than declared")
    if not hmac.compare_digest(sha256(body), spec.sha256):
        raise OwnerProtocolError(f"{field} body SHA-256 does not match its signed header")


def _decode_header(raw: bytes, fields: set[str]) -> dict[str, Any]:
    if not raw or len(raw) > MAX_HEADER_BYTES:
        raise OwnerProtocolError("owner frame header is empty or oversized")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise OwnerProtocolError("owner frame header is not UTF-8 JSON") from error
    check_keys(value, "frame", fields | {"mac"})
    if value["schema_version"] != SCHEMA_VERSION:
        raise OwnerProtocolError(f"frame.schema_version must be {SCHEMA_VERSION}")
    # One representation means one signature.  Whitespace or duplicate-key
    # tricks never produce a second accepted spelling of the same request.
    if canonical_json(value) != raw:
        raise OwnerProtocolError("owner frame header is not canonical JSON")
    return value


def _verify_mac(value: dict[str, Any], key: bytes) -> None:
    mac = value.get("mac")
    if not isinstance(mac, str) or not HEX64_RE.fullmatch(mac):
        raise OwnerProtocolError("frame.mac must be a lowercase HMAC-SHA256")
    unsigned = {field: value[field] for field in value if field != "mac"}
    expected = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    if not hmac.compare_digest(mac, expected):
        raise ForbiddenError("the owner frame is not signed by the installed owner key")


def _split_frame(raw: bytes) -> tuple[bytes, bytes]:
    header, separator, body = raw.partition(b"\n")
    if not separator:
        raise OwnerProtocolError("owner frame has no header terminator")
    if len(header) > MAX_HEADER_BYTES:
        raise OwnerProtocolError("owner frame header exceeds its limit")
    return header, body


def _read_frame(stream: BinaryIO, maximum_body: int) -> bytes:
    header = stream.readline(MAX_HEADER_BYTES + 2)
    if not header.endswith(b"\n"):
        raise OwnerProtocolError("owner frame header is missing or oversized")
    try:
        value = json.loads(header[:-1].decode("utf-8"))
        declared = value["body"]["bytes"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
        raise OwnerProtocolError("owner frame cannot declare its body length") from error
    check_int(declared, "frame.body.bytes", minimum=0, maximum=maximum_body)
    body = _read_exact(stream, declared)
    if stream.read(1):
        raise OwnerProtocolError("owner frame carries trailing bytes")
    return header + body


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise OwnerProtocolError("owner frame body ended before its declared length")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _write_all(descriptor: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(descriptor, data[offset:])
        if written <= 0:  # pragma: no cover - os.write raises instead
            raise OwnerProtocolError("short write")
        offset += written


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
