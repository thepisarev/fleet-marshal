"""Signed task-family capabilities held by trusted control/session boundaries.

The token is a bounded capability, not an owner decision key.  Only the coordinator
control plane holds the MAC key, and managed providers receive a kernel-bound
family socket rather than token bytes.  The trusted coordinator session boundary or macOS-node
relay retains one canonical token for the exact already-authorized attempt.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any

from .delegation import POLICY_ID, inherited_authority_active, root_id
from .errors import AiLinkError, ForbiddenError
from .state import terminal_cleanup_binding
from .util import (
    HEX64_RE,
    TASK_ID_RE,
    canonical_json,
    check_int,
    check_keys,
    check_name,
    check_text,
    parse_iso,
    sha256,
)


SCHEMA_VERSION = 1
KIND = "ai-link-task-family"
DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60
MAX_TTL_SECONDS = DEFAULT_TTL_SECONDS
MIN_KEY_BYTES = 32
CAPABILITY_ID_RE = re.compile(r"^ac-[0-9a-f]{32}$")
CLAIM_FIELDS = {
    "capability_id",
    "purpose",
    "principal",
    "task_id",
    "root_task_id",
    "packet_sha256",
    "repo",
    "repo_identity",
    "policy",
    "provider",
    "host",
    "attempt",
    "session_nonce",
    "issued_at",
    "expires_at",
}
PURPOSES = ("managed-provider", "standing-submitter")


def managed_provider_identity(state: Any) -> tuple[str, str]:
    """Return provider/host selected by the durable current lane."""
    return state.active_provider_identity()


def load_key(path: Path | str) -> bytes:
    target = Path(path)
    if target.is_symlink():
        raise AiLinkError(f"refusing symlink agent capability key: {target}")
    info = target.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o077
    ):
        raise AiLinkError("agent capability key must be one control-owned 0600 file")
    key = target.read_bytes().strip()
    if len(key) < MIN_KEY_BYTES:
        raise AiLinkError("agent capability key is too short")
    return key


def generate_key() -> bytes:
    return secrets.token_bytes(32)


def _validate_claims(value: Any) -> dict[str, Any]:
    check_keys(value, "agent capability claims", CLAIM_FIELDS)
    if not isinstance(value["capability_id"], str) or not CAPABILITY_ID_RE.fullmatch(
        value["capability_id"]
    ):
        raise AiLinkError("agent capability id is malformed")
    if value["purpose"] not in PURPOSES:
        raise AiLinkError("agent capability purpose is unknown")
    check_text(value["principal"], "agent capability principal", max_bytes=128)
    for field in ("task_id", "root_task_id"):
        if not isinstance(value[field], str) or not TASK_ID_RE.fullmatch(value[field]):
            raise AiLinkError(f"agent capability {field} is malformed")
    if not isinstance(value["packet_sha256"], str) or not HEX64_RE.fullmatch(
        value["packet_sha256"]
    ):
        raise AiLinkError("agent capability packet hash is malformed")
    check_name(value["repo"], "agent capability repo")
    check_text(value["repo_identity"], "agent capability repo identity")
    if value["policy"] != POLICY_ID:
        raise AiLinkError("agent capability policy is unknown")
    check_name(value["provider"], "agent capability provider")
    check_name(value["host"], "agent capability host")
    check_int(value["attempt"], "agent capability attempt", minimum=0, maximum=99)
    if not isinstance(value["session_nonce"], str) or not HEX64_RE.fullmatch(
        value["session_nonce"]
    ):
        raise AiLinkError("agent capability session nonce is malformed")
    parse_iso(value["issued_at"], "agent capability issued_at")
    check_int(
        value["expires_at"],
        "agent capability expires_at",
        minimum=1,
        maximum=2**63 - 1,
    )
    return value


def claims_for_state(
    state: Any,
    *,
    session_nonce: str,
    now: int | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> dict[str, Any]:
    if getattr(state, "compacted", False):
        raise ForbiddenError("задача сжата: нельзя выдать полномочия на новую работу")
    authority = state.packet.get("delegation_authority")
    if authority is None or not inherited_authority_active(state):
        raise ForbiddenError("managed task has no active domestic delegation authority")
    if state.status not in {"claimed", "running", "waiting", "needs_finalize"}:
        raise ForbiddenError("agent capability requires one active provider attempt")
    if not HEX64_RE.fullmatch(session_nonce):
        raise AiLinkError("agent capability session nonce is malformed")
    ttl = check_int(
        ttl_seconds,
        "agent capability ttl",
        minimum=60,
        maximum=MAX_TTL_SECONDS,
    )
    issued = int(time.time() if now is None else now)
    provider, host = managed_provider_identity(state)
    return _validate_claims(
        {
            "capability_id": f"ac-{secrets.token_hex(16)}",
            "purpose": "managed-provider",
            "principal": f"{provider}@{host}",
            "task_id": state.task_id,
            "root_task_id": root_id(state),
            "packet_sha256": state.packet_sha256,
            "repo": state.repo,
            "repo_identity": state.packet["repo_identity"],
            "policy": authority["policy"],
            "provider": provider,
            "host": host,
            "attempt": state.attempt,
            "session_nonce": session_nonce,
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued)),
            "expires_at": issued + ttl,
        }
    )


def _compact_standing_reader(state: Any) -> dict[str, Any]:
    """Read context for a root whose caller binding has already been authenticated."""
    packet = state.packet
    authority = packet.get("delegation_authority") or {}
    if (
        state.status not in {"completed", "failed", "cancelled"}
        or packet.get("parent_task_id") is not None
        or authority.get("origin") != "standing-policy"
        or authority.get("root_task_id") != state.task_id
        or packet.get("delegation_submitter_role") != "standing-root"
        or packet.get("delegation_submitter_task_id", state.task_id) != state.task_id
    ):
        raise ForbiddenError("compacted task is not a standing root")
    # Deliberately insufficient fields for mint(): summaries authorize reads only.
    return {
        "purpose": "standing-submitter",
        "task_id": state.task_id,
        "principal": f"{packet['source_agent']}@{packet['source_host']}",
    }


def claims_for_standing_submitter(
    state: Any,
    *,
    session_nonce: str,
    now: int | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    read_only: bool = False,
) -> dict[str, Any]:
    if getattr(state, "compacted", False):
        if read_only:
            return _compact_standing_reader(state)
        raise ForbiddenError("задача сжата: нельзя выдать полномочия на новую работу")
    authority = state.packet.get("delegation_authority") or {}
    authorization = state.run_authorization or {}
    if (
        state.status in {"cancelled", "cancelling"}
        or
        state.packet.get("parent_task_id") is not None
        or authority.get("origin") != "standing-policy"
        or (state.mode != "dot" and (
            not inherited_authority_active(state) or authorization.get("policy") != POLICY_ID
        ))
    ):
        raise ForbiddenError(
            f"standing root {state.task_id} cannot authorize this request (status={state.status}); "
            "use the original submitting session/checkout for get/watch; "
            "a cancelled or cancelling root cannot authorize new work"
        )
    if not HEX64_RE.fullmatch(session_nonce):
        raise AiLinkError("agent capability session nonce is malformed")
    ttl = check_int(
        ttl_seconds,
        "agent capability ttl",
        minimum=60,
        maximum=MAX_TTL_SECONDS,
    )
    issued = int(time.time() if now is None else now)
    return _validate_claims(
        {
            "capability_id": f"ac-{secrets.token_hex(16)}",
            "purpose": "standing-submitter",
            "principal": f"{state.packet['source_agent']}@{state.packet['source_host']}",
            "task_id": state.task_id,
            "root_task_id": root_id(state),
            "packet_sha256": state.packet_sha256,
            "repo": state.repo,
            "repo_identity": state.packet["repo_identity"],
            "policy": authority["policy"],
            "provider": state.packet["source_agent"],
            "host": state.packet["source_host"],
            "attempt": 0,
            "session_nonce": session_nonce,
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued)),
            "expires_at": issued + ttl,
        }
    )


def mint(claims: dict[str, Any], key: bytes) -> bytes:
    claims = _validate_claims(dict(claims))
    unsigned = {"schema_version": SCHEMA_VERSION, "kind": KIND, "claims": claims}
    mac = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    return canonical_json({**unsigned, "mac": mac}) + b"\n"


def _verify(
    token: bytes,
    key: bytes,
    *,
    states: dict[str, Any],
    principal: str,
    now: int | None = None,
    allow_expired: bool = False,
    read_only: bool = False,
) -> dict[str, Any]:
    if not token or len(token) > 16 * 1024:
        raise ForbiddenError("agent capability is empty or oversized")
    try:
        document = json.loads(token.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ForbiddenError("agent capability is not UTF-8 JSON") from error
    check_keys(document, "agent capability", {"schema_version", "kind", "claims", "mac"})
    if document["schema_version"] != SCHEMA_VERSION or document["kind"] != KIND:
        raise ForbiddenError("agent capability schema/kind is unsupported")
    claims = _validate_claims(document["claims"])
    mac = document["mac"]
    if not isinstance(mac, str) or not HEX64_RE.fullmatch(mac):
        raise ForbiddenError("agent capability MAC is malformed")
    unsigned = {"schema_version": SCHEMA_VERSION, "kind": KIND, "claims": claims}
    expected = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    if not hmac.compare_digest(mac, expected):
        raise ForbiddenError("agent capability signature is invalid")
    current = int(time.time() if now is None else now)
    if claims["expires_at"] < current and not allow_expired:
        raise ForbiddenError("agent capability expired")
    if claims["principal"] != principal:
        raise ForbiddenError("agent capability belongs to another principal")
    state = states.get(claims["task_id"])
    if state is None:
        raise ForbiddenError("agent capability task is unavailable")
    reader = None
    if getattr(state, "compacted", False):
        if not read_only or claims["purpose"] != "standing-submitter":
            raise ForbiddenError("задача сжата: полномочия на новую работу недоступны")
        reader = _compact_standing_reader(state)
        if reader["principal"] != principal:
            raise ForbiddenError("agent capability belongs to another standing submitter")
    authority = state.packet.get("delegation_authority") or {}
    expected_values = {
        "root_task_id": root_id(state),
        "packet_sha256": state.packet_sha256,
        "repo": state.repo,
        "repo_identity": state.packet["repo_identity"],
        "policy": POLICY_ID if reader else authority.get("policy"),
    }
    if claims["purpose"] == "managed-provider":
        provider, host = managed_provider_identity(state)
        expected_values.update(
            {
                "provider": provider,
                "host": host,
                "attempt": state.attempt,
            }
        )
        if state.status not in {"claimed", "running", "waiting", "needs_finalize"}:
            raise ForbiddenError("managed provider capability attempt is inactive")
    else:
        expected_values.update(
            {
                "provider": state.packet["source_agent"],
                "host": state.packet["source_host"],
                "attempt": 0,
            }
        )
        if (
            state.packet.get("parent_task_id") is not None
            or authority.get("origin") != "standing-policy"
        ):
            raise ForbiddenError("standing submitter capability is not root-bound")
    for field, expected_value in expected_values.items():
        if claims[field] != expected_value:
            raise ForbiddenError(f"agent capability {field} is stale")
    if reader is None and state.mode != "dot" and not inherited_authority_active(state):
        raise ForbiddenError("agent capability task authority is inactive")
    return claims


def verify(
    token: bytes,
    key: bytes,
    *,
    states: dict[str, Any],
    principal: str,
    now: int | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    """Verify a capability for an ordinary family operation."""
    claims = _verify(
        token, key, states=states, principal=principal, now=now,
        allow_expired=False, read_only=read_only,
    )
    if getattr(states[claims["task_id"]], "compacted", False):
        return {field: claims[field] for field in ("task_id", "principal", "purpose")}
    return claims


def renew_compact_standing_claims(
    token: bytes,
    key: bytes,
    *,
    states: dict[str, Any],
    principal: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Refresh the existing relay bearer for reads after compaction.

    The caller must replace the exact stored token by compare-and-swap. Every
    operation still verifies the compact root and enforces its read-only fence.
    """
    issued = int(time.time() if now is None else now)
    claims = _verify(
        token, key, states=states, principal=principal, now=issued,
        allow_expired=True, read_only=True,
    )
    state = states[claims["task_id"]]
    if not getattr(state, "compacted", False) or state.status not in {"completed", "failed"}:
        raise ForbiddenError("read-only renewal requires a completed or failed compacted standing root")
    return {
        **claims,
        "capability_id": f"ac-{secrets.token_hex(16)}",
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued)),
        "expires_at": issued + DEFAULT_TTL_SECONDS,
    }


def verify_for_renewal(
    token: bytes,
    key: bytes,
    *,
    states: dict[str, Any],
    principal: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Authenticate old token bytes while rechecking current ledger authority.

    Expiry alone is ignored because this is the rotation path.  Signature,
    principal, immutable root/packet/repository binding, active managed attempt,
    and cancellation are checked exactly as for an ordinary operation.
    """
    return _verify(
        token, key, states=states, principal=principal, now=now,
        allow_expired=True,
    )


def verify_for_cancellation_replay(
    token: bytes,
    key: bytes,
    *,
    states: dict[str, Any],
    principal: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify original launch bytes for cancellation, transfer or cleanup.

    Cancellation has to reproduce the provider's original payload hash after
    the active family authority has been revoked.  This verifier therefore
    accepts an expired token only when its immutable task is currently
    ``cancelling`` with an exact owner fence, or parked for transfer of the
    already accepted attempt, or has pending cleanup of that terminal attempt. It is
    deliberately separate from renewal and ordinary family verification: it
    neither rotates the token nor makes it usable for an agent operation.
    """
    if not token or len(token) > 16 * 1024:
        raise ForbiddenError("agent capability is empty or oversized")
    try:
        document = json.loads(token.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ForbiddenError("agent capability is not UTF-8 JSON") from error
    check_keys(document, "agent capability", {"schema_version", "kind", "claims", "mac"})
    if document["schema_version"] != SCHEMA_VERSION or document["kind"] != KIND:
        raise ForbiddenError("agent capability schema/kind is unsupported")
    claims = _validate_claims(document["claims"])
    mac = document["mac"]
    if not isinstance(mac, str) or not HEX64_RE.fullmatch(mac):
        raise ForbiddenError("agent capability MAC is malformed")
    unsigned = {"schema_version": SCHEMA_VERSION, "kind": KIND, "claims": claims}
    expected = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    if not hmac.compare_digest(mac, expected):
        raise ForbiddenError("agent capability signature is invalid")
    if claims["purpose"] != "managed-provider" or claims["principal"] != principal:
        raise ForbiddenError("cancellation replay capability binding is invalid")
    state = states.get(claims["task_id"])
    cancellation = None if state is None else state.cancellation
    cancelling = (state is not None and state.status == "cancelling"
                  and cancellation is not None
                  and cancellation.get("attempt") == claims["attempt"])
    transferring = (
        state is not None and state.status == "REMOTE_TERMINAL_TRANSFER_PENDING"
        and state.prompt_accepted and state.session is not None
        and (state.terminal_transfer or {}).get("attempt") == claims["attempt"]
        and cancellation is None
    )
    cleanup = getattr(state, "terminal_cleanup", None) or {}
    binding = terminal_cleanup_binding(state) if state is not None else None
    cleaning = (
        state is not None and state.status in {"completed", "failed", "cancelled"}
        and (state.status != "completed" or state.prompt_accepted)
        and binding is not None and binding.get("adapter") == "heavy-codex"
        and binding.get("session_id") == state.task_id
        and cleanup.get("state") == "pending"
        and cleanup.get("attempt") == claims["attempt"]
        and cleanup.get("session_id") == state.task_id
        and cleanup.get("terminal_status") == state.status
        and cleanup.get("worktree") == binding.get("workdir")
        and bool(cleanup.get("worktree"))
        and (cancellation is None or (state.status != "completed"
             and cancellation.get("attempt") == claims["attempt"]
             and cancellation.get("remote_state") != "unconfirmed"))
    )
    if not (cancelling or transferring or cleaning):
        raise ForbiddenError("cancellation replay requires the exact cancelling attempt")
    provider, host = managed_provider_identity(state)
    expected_values = {
        "root_task_id": root_id(state),
        "packet_sha256": state.packet_sha256,
        "repo": state.repo,
        "repo_identity": state.packet["repo_identity"],
        "policy": (state.packet.get("delegation_authority") or {}).get("policy"),
        "provider": provider,
        "host": host,
        "attempt": state.attempt,
    }
    for field, expected_value in expected_values.items():
        if claims[field] != expected_value:
            raise ForbiddenError(f"cancellation replay capability {field} is stale")
    return claims


def token_sha256(token: bytes) -> str:
    return sha256(token)
