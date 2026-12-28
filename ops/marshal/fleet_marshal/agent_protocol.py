"""Canonical high-level protocol for one managed task family.

This protocol deliberately has no raw-ledger, cancellation, approval, merge,
inventory or blob-store verb.  A managed provider can propose descendants and
read results already linked below its task; it cannot turn the family socket
into an owner control socket.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from .errors import AiLinkError
from .util import canonical_json


SCHEMA_VERSION = 1
ATTEMPTS_SHADOW = "attempts_shadow"
ATTEMPT_RESULT = "attempt_result"
MAX_SHADOW_BYTES = 2 * 1024 * 1024
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_CAPABILITY_TEXT_BYTES = 24 * 1024
REQUEST_ID_RE = re.compile(r"^areq-[0-9a-f]{32}$")
SERVER_SESSION_NAMESPACE_RE = re.compile(r"^[0-9a-f]{64}$")

OPERATIONS = frozenset(
    {
        "ping",
        ATTEMPTS_SHADOW,
        ATTEMPT_RESULT,
        "submit_prepared",
        "children",
        "family_status",
        "family_result",
        "family_artifacts",
        "family_artifact",
        "family_accept_result",
        "family_rescue",
        "family_cancel",
        "family_tell",
        "family_answer",
        "family_interrupt",
        "family_messages",
        "provider_live",
        "provider_result",
        "test_database",
        "evidence",
        "evidence_fetch",
        "renew",
    }
)


def new_request_id() -> str:
    return "areq-" + secrets.token_hex(16)


def build_request(
    operation: str,
    request: dict[str, Any] | None = None,
    *,
    capability: str | None = None,
    request_id: str | None = None,
) -> bytes:
    """Return one exact newline-delimited request frame."""
    if operation not in OPERATIONS:
        raise AiLinkError(f"unknown agent operation: {operation!r}")
    identifier = request_id or new_request_id()
    if not REQUEST_ID_RE.fullmatch(identifier):
        raise AiLinkError("agent request id is malformed")
    if capability is not None and (
        not isinstance(capability, str)
        or not capability
        or len(capability.encode("ascii", "ignore")) > MAX_CAPABILITY_TEXT_BYTES
        or not capability.isascii()
    ):
        raise AiLinkError("agent capability is not bounded ASCII")
    body = request or {}
    if not isinstance(body, dict):
        raise AiLinkError("agent request body must be an object")
    value: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "request_id": identifier,
        "op": operation,
        "request": body,
    }
    if capability is not None:
        value["capability"] = capability
    frame = canonical_json(value) + b"\n"
    if len(frame) > MAX_REQUEST_BYTES:
        raise AiLinkError("agent request exceeds its protocol bound")
    return frame


def parse_request(frame: bytes) -> dict[str, Any]:
    """Strictly validate a family-surface request before authorization."""
    if not isinstance(frame, bytes) or not frame or len(frame) > MAX_REQUEST_BYTES:
        raise AiLinkError("agent request is not bounded bytes")
    try:
        value = json.loads(frame.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("agent request is not canonical JSON") from error
    if not isinstance(value, dict):
        raise AiLinkError("agent request must be an object")
    allowed = {
        "schema_version", "request_id", "op", "request", "capability",
        # Reserved for an authenticated host-side relay. Public clients never
        # emit it; the receiving server binds its use to the forced transport
        # principal before it can affect standing-root idempotency.
        "server_session_namespace",
        "client_session",
    }
    if set(value) - allowed:
        raise AiLinkError("agent request has unknown fields")
    required = {"schema_version", "request_id", "op", "request"}
    if not required.issubset(value):
        raise AiLinkError("agent request is incomplete")
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError("agent protocol version is unsupported")
    if not isinstance(value["request_id"], str) or not REQUEST_ID_RE.fullmatch(
        value["request_id"]
    ):
        raise AiLinkError("agent request id is malformed")
    if not isinstance(value["op"], str) or value["op"] not in OPERATIONS:
        raise AiLinkError("operation is not on the task-family surface")
    if not isinstance(value["request"], dict):
        raise AiLinkError("agent request body must be an object")
    capability = value.get("capability")
    if capability is not None and (
        not isinstance(capability, str)
        or not capability
        or not capability.isascii()
        or len(capability.encode("ascii")) > MAX_CAPABILITY_TEXT_BYTES
    ):
        raise AiLinkError("agent capability is not bounded ASCII")
    namespace = value.get("server_session_namespace")
    if namespace is not None and (
        not isinstance(namespace, str)
        or not SERVER_SESSION_NAMESPACE_RE.fullmatch(namespace)
    ):
        raise AiLinkError("server session namespace is malformed")
    nonce = value.get("client_session")
    if nonce is not None and (
        not isinstance(nonce, str) or not SERVER_SESSION_NAMESPACE_RE.fullmatch(nonce)
    ):
        raise AiLinkError("client session nonce is malformed")
    return value


def parse_response(frame: bytes) -> dict[str, Any]:
    if not isinstance(frame, bytes) or not frame or len(frame) > MAX_RESPONSE_BYTES:
        raise AiLinkError("agent response is not bounded bytes")
    try:
        value = json.loads(frame.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("agent response is not JSON") from error
    if not isinstance(value, dict) or not isinstance(value.get("ok"), bool):
        raise AiLinkError("agent response schema is malformed")
    return value
