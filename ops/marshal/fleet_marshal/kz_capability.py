"""Authoritative bindings for the coordinator's privileged agent boundary.

The runner supplies a request, but it is not evidence.  The control service
reconstructs these exact values from its append-only task state and the
root-owned registry. The root-owned coordinator helper proceeds only when every
field agrees and, for session verbs, when the session is durably bound to the
same task and provider attempt.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from .core_profile import CODEX_MAC, COORDINATOR, COORDINATOR_LABEL, PROFILE
from .delegation import (
    COORDINATOR_CLAUDE,
    COORDINATOR_GROK,
    MAC_CODEX,
    POLICY_ID as DELEGATION_POLICY_ID,
    reverse_base_transfer_allowed,
)
from .errors import AiLinkError
from .lanes import lane_target
from .linux_node_catalog import LEGACY_HOST, NodeAgentRoute
from .memory import MemoryResult
from .prompts import build_answer_delivery, build_envelope
from .resultfile import execution_result_channel
from .registry import Registry
from .state import TaskState
from .topology import recorded_kind
from .util import READ_ONLY_MODES, SHA_RE, hash_object, new_result_id, sha256


SCHEMA_VERSION = 1
EMPTY_SHA256 = sha256(b"")
SESSION_VERBS = frozenset(
    {"deliver", "inspect", "result", "cancel-task", "terminal-cleanup"}
)
BASE_SPOOL_VERBS = frozenset({"export-base", "base-spool-cleanup"})
DELEGATED_PRIORITY = 5
DELEGATED_MAX_ATTEMPTS = 2
DELEGATED_PROVIDER_POLICY = "ask"
DELEGATED_MEMORY_POLICY = "clean"
BOUND_VERBS = frozenset(
    {
        "preflight",
        "prepare",
        "prepare-review",
        "import-base",
        "memory-snapshot",
        "start",
        "claude-run",
        "grok-run",
        "deliver",
        "inspect",
        "result",
        "cancel-task",
        "terminal-cleanup",
        "export-base",
        "base-spool-cleanup",
    }
)


def kz_lane_results(state: TaskState) -> list[dict[str, Any]]:
    """Return result records produced on the task's active coordinator lane."""
    return state.active_lane_results()


def kz_result_generation(state: TaskState) -> int:
    """Next provider-file generation within the durable active coordinator lane.

    Diagnostic results from a provider that deferred before an approved
    fallback remain part of the task's global forensic result history. They do
    not consume a question/result generation in the replacement provider.
    """
    return state.active_lane_result_generation()


def latest_kz_lane_result(state: TaskState) -> dict[str, Any] | None:
    return state.latest_active_lane_result()


def result_global_index(state: TaskState, result: dict[str, Any]) -> int:
    """Recover the immutable ResultStore index from its canonical result id."""
    attempt = int(result["attempt"])
    result_id = str(result["result_id"])
    for index in range(1, 100):
        if new_result_id(state.task_id, attempt, index) == result_id:
            return index
    raise AiLinkError("persisted result id has no canonical global index")


def delegated_implement_shape(
    *,
    mode: str,
    source_agent: str,
    source_host: str,
    target_agent: str,
    target_host: str,
    lane: str | None,
    fallback_lanes: object = (),
    priority: int = DELEGATED_PRIORITY,
    max_attempts: int = DELEGATED_MAX_ATTEMPTS,
    provider_policy: str | None = None,
    memory_policy: str | None = None,
    dedupe_key: str | None = None,
) -> bool:
    """The sole shape that may carry delegated Claude authorization.

    CLI drafts may omit fields whose packet defaults are fixed.  Normalize
    those defaults here so draft validation, durable authorization and the
    privileged transfer boundary cannot slowly become different policies.
    """
    return (
        mode == "implement"
        and source_agent == "claude"
        and source_host == COORDINATOR
        and target_agent == "codex"
        and target_host == CODEX_MAC
        and (lane or MAC_CODEX) == MAC_CODEX
        and not fallback_lanes
        and priority == DELEGATED_PRIORITY
        and max_attempts == DELEGATED_MAX_ATTEMPTS
        and (provider_policy or DELEGATED_PROVIDER_POLICY)
        == DELEGATED_PROVIDER_POLICY
        and (memory_policy or DELEGATED_MEMORY_POLICY) == DELEGATED_MEMORY_POLICY
        and dedupe_key is None
    )


def _delegated_base_binding_allowed(state: TaskState) -> bool:
    """Common immutable authority/source proof for export and cleanup."""
    authorization = state.run_authorization or {}
    preflight = state.preflight or {}
    facts = preflight.get("facts") or {}
    packet = state.packet
    legacy_shape = delegated_implement_shape(
            mode=state.mode,
            source_agent=str(packet.get("source_agent") or ""),
            source_host=str(packet.get("source_host") or ""),
            target_agent=str(packet.get("target_agent") or ""),
            target_host=str(packet.get("target_host") or ""),
            lane=state.lane,
            fallback_lanes=packet.get("fallback_lanes") or (),
            priority=state.priority,
            max_attempts=state.max_attempts,
            provider_policy=packet.get("provider_policy"),
            memory_policy=packet.get("memory_policy"),
            dedupe_key=packet.get("dedupe_key"),
        )
    inherited_shape = (
        state.mode in {"ask", "implement", "review"}
        # The requester may be remote; the physical source must be attested
        # on the coordinator and registry-bound when constructing export operands.
        and packet.get("target_agent") == "codex"
        and packet.get("target_host") == CODEX_MAC
        and state.lane == MAC_CODEX
        and not packet.get("fallback_lanes")
        and authorization.get("policy") == DELEGATION_POLICY_ID
        and bool(authorization.get("authority_root_task_id"))
        and authorization.get("authority_root_task_id")
        == (packet.get("delegation_authority") or {}).get("root_task_id")
        and authorization.get("parent_task_id") == packet.get("parent_task_id")
        and isinstance(facts.get("repo_path"), str)
        and facts.get("repo_path") == (packet.get("binding_facts") or {}).get("repo_path")
    )
    return (
        (legacy_shape or inherited_shape)
        and authorization.get("packet_sha256") == state.packet_sha256
        and (
            (
                authorization.get("authorized_by") == "claude"
                and authorization.get("policy") == "claude-codex-implement-v1"
            )
            or (
                authorization.get("authorized_by") == "owner"
                and "policy" not in authorization
            )
            or inherited_shape
        )
        and (
            authorization.get("priority") == DELEGATED_PRIORITY
            if legacy_shape
            else isinstance(authorization.get("priority"), int)
        )
        and preflight.get("ok") is True
        and preflight.get("host") == COORDINATOR
        and facts.get("repo") == state.repo
        and facts.get("repo_identity", facts.get("registered_identity"))
        == packet.get("repo_identity")
        and facts.get("canonical_remote") == packet.get("repo_identity")
        and facts.get("base_sha") == packet.get("base_sha")
        and facts.get("base_sha_present") is True
        and isinstance(facts.get("worktree_dirty"), bool)
        and (
            facts.get("worktree_dirty") is False
            or facts.get("source_snapshot_policy") == "exact-base-unchanged"
            # Allow read-only transfers from a dirty checkout. The pack is
            # built from the base SHA alone and the importer requires every
            # object to be reachable from that commit.
            or state.mode in READ_ONLY_MODES
        )
        and facts.get("mode") == state.mode
        and facts.get("branch") == packet.get("branch")
    )


def named_linux_base_target(state: TaskState, binding: dict | None = None) -> tuple[str, str] | None:
    target = lane_target(state.lane)
    if target is None or target != (state.packet.get("target_agent"), state.packet.get("target_host")):
        return None
    agent, host = target
    if agent not in {"claude", "codex"} or host in {LEGACY_HOST, CODEX_MAC, COORDINATOR}:
        return None
    endpoint = NodeAgentRoute(host, agent, None).endpoint_id
    profile = f"{agent}-linux"
    binding = binding if binding is not None else state.route_binding
    if binding is not None:
        return target if (binding.get("profile"), binding.get("endpoint")) == (profile, endpoint) else None
    # Preflight precedes claim. Resolve the installed endpoint instead of
    # treating the host and agent words in the packet as a route grant.
    from .execution_routes import installed_transports
    record = installed_transports().get(endpoint)
    if (record is not None and record.served and record.transport == "ssh"
            and (record.target_agent, record.host_token) == target and profile in record.profiles):
        return target
    return None


def _linux_base_binding_allowed(state: TaskState, registry: Registry) -> bool:
    target = named_linux_base_target(state)
    if target is None or state.mode not in {"ask", "review", "implement"}:
        return False
    agent, host = target
    if agent not in registry.host(state.repo, host).get("source_pack_agents", []):
        return False
    preflight = state.preflight or {}
    facts = preflight.get("facts") or {}
    # A task checked in another checkout sends nothing from here, and the project
    # may then have no coordinator entry at all: do not look for its source.
    if preflight.get("ok") is not True or preflight.get("host") != COORDINATOR:
        return False
    source = registry.source_for_packet(state.packet)
    return (
        source["host"] == COORDINATOR
        and facts.get("repo_path") == source["path"]
        and facts.get("repo") == state.repo
        and facts.get("canonical_remote") == state.packet["repo_identity"]
        and facts.get("base_sha") == state.packet["base_sha"]
        and facts.get("base_sha_present") is True
        and facts.get("mode") == state.mode
        and facts.get("branch") == state.packet["branch"]
    )


def _base_binding_allowed(state: TaskState, registry: Registry | None) -> bool:
    return _delegated_base_binding_allowed(state) or (
        registry is not None and _linux_base_binding_allowed(state, registry)
    )


def delegated_base_transfer_allowed(state: TaskState, registry: Registry | None = None) -> bool:
    """Whether this state may create or stream the next exact base pack."""
    return (
        _base_binding_allowed(state, registry)
        and state.status in {"prepared", "queued"}
        and state.attempt < state.max_attempts
        and state.lease is None
        and state.lease_recovery is None
        and state.session is None
        and (
            state.target_preflight is None
            or state.target_preflight.get("attempt") != state.attempt + 1
        )
    )


def delegated_preflight_recovery_allowed(state: TaskState) -> bool:
    """Whether one failed preclaim receipt may be superseded in place."""
    receipt = state.target_preflight or {}
    return (
        _delegated_base_binding_allowed(state)
        and state.status == "prepared"
        and state.attempt < state.max_attempts
        and state.lease is None
        and state.lease_recovery is None
        and state.session is None
        and receipt.get("attempt") == state.attempt + 1
        and receipt.get("ok") is False
    )


def delegated_base_cleanup_allowed(state: TaskState, registry: Registry | None = None) -> bool:
    """Whether this task may retire only its ledger-derived spool pathname."""
    return (
        _base_binding_allowed(state, registry)
        and state.status in {
            "prepared", "awaiting_approval", "queued", "failed", "cancelled", "completed"
        }
        and state.lease is None
        and state.lease_recovery is None
    )


def base_spool_attempt(state: TaskState) -> int:
    """Attempt whose transfer artifact can exist for this lifecycle phase."""
    if state.is_terminal and state.attempt > 0:
        return state.attempt
    return state.attempt + 1


def fencing_identity(state: TaskState) -> tuple[str | None, str | None]:
    """Current scheduler lease; terminal/cancelling tasks have no live lease."""
    if state.lease:
        return str(state.lease["lease_id"]), str(state.lease["lease_owner"])
    return None, None


def encode_request(request: dict[str, Any]) -> str:
    raw = json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_request(token: str) -> dict[str, Any]:
    if not token or len(token) > 4096:
        raise AiLinkError("malformed coordinator capability token")
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise AiLinkError("malformed coordinator capability token") from error
    if not isinstance(value, dict):
        raise AiLinkError("the coordinator capability token is not an object")
    return value


def coordinator_workdir(task_id: str, *, mode: str, provider: str) -> Path:
    """The lexical worktree path bound by the coordinator's agent boundary."""
    home = PROFILE.provider_homes["grok" if provider == "grok" else "claude"]
    subdir = "ai-link" if mode == "implement" else "ai-link-review"
    return home / "worktrees" / subdir / task_id.removeprefix("task-")


def execution_paths(state: TaskState, registry: Registry) -> tuple[Path, Path, Path]:
    """Return the coordinator source, memory checkout and task work directory."""
    location = registry.source_for_packet(state.packet)
    repo = Path(location["path"])
    memory = Path(location.get("memory_path", location["path"]))
    provider, host = state.active_provider_identity()
    provider = "grok" if provider == "grok" and host == COORDINATOR else "claude"
    workdir = coordinator_workdir(state.task_id, mode=state.mode, provider=provider)
    return repo, memory, workdir


def recorded_memory(state: TaskState) -> MemoryResult:
    value = state.memory
    if value is None:
        raise AiLinkError("the coordinator task has no authoritative memory decision")
    receipt = None
    if value.get("selection") is not None:
        receipt = {
            "selection": value.get("selection"),
            "index_sha256": value.get("index_sha256"),
            "selection_sha256": value.get("snapshot_sha256"),
            "file_count": value.get("file_count", 0),
            "total_bytes": value.get("total_bytes", 0),
            "binding": value.get("binding"),
        }
    return MemoryResult(
        policy=str(value["policy"]),
        status=str(value["status"]),
        provider=str(value["provider"]),
        reason=str(value["reason"]),
        snapshot_sha256=value.get("snapshot_sha256"),
        receipt=receipt,
        snapshot_dir=(
            Path("/var/lib/ai-link-runner/state/memory-snapshots") / state.task_id
            if value.get("status") == "bound"
            else None
        ),
    )


def expected_payload_sha256(state: TaskState, verb: str) -> str:
    if verb == "import-base":
        raise AiLinkError("import-base payload is bound by its exact transfer operands")
    if verb in {"claude-run", "grok-run"}:
        memory = recorded_memory(state)
        generation = kz_result_generation(state)
        return sha256(managed_generation_envelope(state, memory, generation))
    if verb != "deliver":
        return EMPTY_SHA256
    memory = recorded_memory(state)
    generation = kz_result_generation(state)
    if not state.prompt_delivered:
        return sha256(build_envelope(state.packet, memory, state.packet_sha256, generation))
    pending = [
        {
            "question_id": item.question_id,
            "kind": item.kind,
            "text": item.text,
            "answer": str(item.answer),
        }
        for item in state.questions.values()
        if item.answer is not None and not item.delivered_seq
    ]
    if not pending:
        raise AiLinkError("there is no authoritative owner answer waiting for delivery")
    _delivery_id, body = build_answer_delivery(state.task_id, generation, pending)
    return sha256(body)


def managed_generation_answers(state: TaskState) -> list[dict[str, str]]:
    """Owner answers belonging to the next immutable result generation.

    Delivery state is deliberately ignored here.  Once the generation starts,
    every retry must reconstruct identical prompt bytes even after the
    ``answers_delivered`` suffix was committed.  The previous persisted result
    sequence is the immutable boundary between generations.
    """
    latest = latest_kz_lane_result(state)
    result_seq = (
        state.result_seq[latest["result_id"]]
        if latest is not None
        else 0
    )
    return [
        {
            "question_id": item.question_id,
            "kind": item.kind,
            "text": item.text,
            "answer": str(item.answer),
        }
        for item in state.questions.values()
        if item.answer is not None and item.answered_seq > result_seq
    ]


def managed_generation_envelope(
    state: TaskState, memory: MemoryResult, generation: int
) -> bytes:
    """Exact managed coordinator prompt, including durable owner answers on resume."""
    envelope = build_envelope(
        state.packet, memory, state.packet_sha256, generation
    )
    latest = latest_kz_lane_result(state)
    if (
        generation == 1
        or latest is None
        or int(latest.get("attempt", 0)) != state.attempt
        # A quota/resource deferral persists diagnostic result bytes before it
        # refunds the attempt and moves to an approved fallback lane. The
        # replacement provider may therefore reuse the same attempt number,
        # but that cross-lane diagnostic is not a question/answer generation
        # to continue. Start the fallback from the immutable root envelope.
        or (
            isinstance(latest.get("lane"), str)
            and latest.get("lane") != state.lane
        )
    ):
        return envelope
    answers = managed_generation_answers(state)
    if not answers:
        raise AiLinkError("managed coordinator continuation has no owner answer")
    _delivery_id, body = build_answer_delivery(state.task_id, generation, answers)
    return envelope + b"\n" + body


def _uses_coordinator_boundary(state: TaskState, agent: str) -> bool:
    return recorded_kind(state.lane, state.route_binding).agent_boundary(agent)


def managed_session_id(
    state: TaskState, result_generation: int | None = None
) -> str:
    """Return the immutable session identity for a dedicated coordinator provider."""
    generation = (
        kz_result_generation(state) if result_generation is None else result_generation
    )
    if generation < 1 or generation > 99:
        raise AiLinkError("managed coordinator result generation is out of bounds")
    suffix = "" if generation == 1 else f"-g{generation}"
    task_uuid = state.task_id.removeprefix("task-")
    if _uses_coordinator_boundary(state, "grok"):
        return f"s-grok-{task_uuid[:16]}-a{state.attempt}{suffix}"
    if (
        _uses_coordinator_boundary(state, "claude")
        and state.mode in {"ask", "review"}
        and isinstance(state.packet.get("delegation_authority"), dict)
    ):
        return f"s-claude-managed-{task_uuid[:16]}-a{state.attempt}{suffix}"
    raise AiLinkError(f"the task has no dedicated managed {COORDINATOR_LABEL} session identity")


def expected_operands(state: TaskState, registry: Registry, verb: str) -> list[str]:
    repo, memory_checkout, workdir = execution_paths(state, registry)
    if verb in BASE_SPOOL_VERBS:
        allowed = (
            delegated_base_transfer_allowed(state, registry)
            if verb == "export-base"
            else delegated_base_cleanup_allowed(state, registry)
        )
        if not allowed:
            raise AiLinkError(
                "base transfer is limited to an authorized delegated preflight"
            )
        if (state.run_authorization or {}).get("policy") == DELEGATION_POLICY_ID:
            source = registry.source_for_packet(state.packet)
            facts = (state.preflight or {}).get("facts") or {}
            if source["host"] != COORDINATOR or source["path"] != facts.get("repo_path"):
                raise AiLinkError("base transfer source differs from the attested coordinator clone")
        return [
            str(repo),
            state.task_id,
            str(
                state.attempt + 1
                if verb == "export-base"
                else base_spool_attempt(state)
            ),
            state.packet_sha256,
            str(state.packet["base_sha"]),
            str(state.packet["repo_identity"]),
        ]
    if verb == "preflight":
        scope_sha = hash_object(list(state.packet["scope"]))
        if state.mode == "implement":
            return [
                str(repo),
                str(state.packet["base_sha"]),
                str(state.mode),
                scope_sha,
                str(state.packet["branch"]),
                str(workdir),
                str(state.packet["repo_identity"]),
            ]
        return [
            str(repo),
            str(state.packet["base_sha"]),
            str(state.mode),
            scope_sha,
            "-",
            "-",
            str(state.packet["repo_identity"]),
        ]
    if verb == "prepare":
        if state.mode != "implement":
            raise AiLinkError("a review task has no worktree to prepare")
        return [str(repo), str(workdir), str(state.packet["branch"]), str(state.packet["base_sha"])]
    if verb == "prepare-review":
        if state.mode not in {"ask", "review"}:
            raise AiLinkError("only read tasks have a review context")
        channel = execution_result_channel(
            packet_channel=state.packet.get("result_channel"),
            mode=state.mode,
            target_agent=str(state.packet["target_agent"]),
            target_host=str(state.packet["target_host"]),
            delegation_authority=state.packet.get("delegation_authority"),
            lane=state.lane,
        )
        if channel is None:
            raise AiLinkError("the coordinator review has no server-derived result channel")
        generation = kz_result_generation(state)
        previous = ["-", "-", "-", "-", "-"]
        if generation > 1:
            latest = latest_kz_lane_result(state)
            if latest is None:
                raise AiLinkError("next coordinator review generation has no prior result")
            result_artifacts = [
                item
                for item in latest.get("artifacts", [])
                if item.get("path") == "result.json"
            ]
            if len(result_artifacts) != 1:
                raise AiLinkError(
                    "prior coordinator result has no unique persisted result.json proof"
                )
            previous = [
                str(latest["attempt"]),
                str(generation - 1),
                str(result_global_index(state, latest)),
                str(latest["result_id"]),
                str(result_artifacts[0]["sha256"]),
            ]
        return [
            str(repo), str(workdir), str(state.packet["base_sha"]), state.task_id,
            str(state.attempt), str(generation), channel, *previous,
        ]
    if verb == "import-base":
        raise AiLinkError("import-base operands include a server-validated dynamic pack receipt")
    if verb == "memory-snapshot":
        return [str(memory_checkout), state.task_id]
    if verb == "start":
        values = [str(workdir), state.task_id]
        memory = recorded_memory(state)
        if memory.snapshot_dir is not None:
            values.append(str(memory.snapshot_dir))
        return values
    if verb == "grok-run":
        if (
            not _uses_coordinator_boundary(state, "grok")
            or state.mode not in {"ask", "review"}
        ):
            raise AiLinkError("grok-run is limited to read-only coordinator Grok tasks")
        return [str(workdir), state.task_id, str(state.attempt), str(kz_result_generation(state))]
    if verb == "claude-run":
        if (
            not _uses_coordinator_boundary(state, "claude")
            or state.mode not in {"ask", "review"}
            or not isinstance(state.packet.get("delegation_authority"), dict)
        ):
            raise AiLinkError(
                "claude-run is limited to inherited read-only coordinator Claude tasks"
            )
        return [str(workdir), state.task_id, str(state.attempt), str(kz_result_generation(state))]
    if verb in {"deliver", "inspect"}:
        if state.session is None:
            raise AiLinkError("the task has no authoritative coordinator session binding")
        return [str(state.session["session_id"])]
    if verb == "result":
        return [str(workdir), str(state.attempt), str(kz_result_generation(state))]
    if verb == "cancel-task":
        return [
            state.task_id,
            (
                str(state.session["session_id"])
                if state.session is not None
                else managed_session_id(state)
            ),
        ]
    if verb == "terminal-cleanup":
        if state.session is None:
            raise AiLinkError("the task has no authoritative coordinator session binding")
        return [
            state.task_id,
            str(state.attempt),
            str(state.session["session_id"]),
            str(workdir),
            state.status,
        ]
    raise AiLinkError(f"{verb!r} is not a coordinator capability verb")


def capability_request(
    *, state: TaskState, registry: Registry, verb: str, operands: list[str], payload: bytes,
    stream_sha256: str | None = None,
) -> dict[str, Any]:
    """Build the untrusted request whose values the broker will re-derive."""
    repo, _memory, workdir = execution_paths(state, registry)
    fence_id, fence_owner = fencing_identity(state)
    transfer = None
    if verb == "import-base":
        if len(operands) != 8 or not operands[-2].isdigit():
            raise AiLinkError("import-base operands are malformed")
        transfer = {"bytes": int(operands[-2]), "sha256": operands[-1]}
    elif verb == "export-base" and len(operands) == 7:
        if not SHA_RE.fullmatch(operands[-1]):
            raise AiLinkError("export-base have SHA is malformed")
        transfer = {"have_sha": operands[-1]}
    return {
        "schema_version": SCHEMA_VERSION,
        "verb": verb,
        "task_id": state.task_id,
        "attempt": state.attempt,
        "packet_sha256": state.packet_sha256,
        "payload_sha256": stream_sha256 or sha256(payload),
        "repo_path": str(repo),
        "workdir": str(workdir),
        "operands_sha256": hash_object(operands),
        "session_id": (
            str(state.session["session_id"])
            if state.session is not None and verb in SESSION_VERBS
            else (
                operands[1]
                if verb == "cancel-task" and state.session is None
                else None
            )
        ),
        "lease_id": fence_id,
        "lease_owner": fence_owner,
        "transfer": transfer,
    }


def validate_request(
    request: dict[str, Any], state: TaskState, registry: Registry
) -> tuple[str, list[str]]:
    """Validate every caller-controlled byte against authoritative state."""
    expected_keys = {
        "schema_version", "verb", "task_id", "attempt", "packet_sha256",
        "payload_sha256", "repo_path", "workdir", "operands_sha256", "session_id",
        "lease_id", "lease_owner",
    }
    if (
        set(request) - {"transfer"} != expected_keys
        or set(request) - expected_keys - {"transfer"}
        or request.get("schema_version") != SCHEMA_VERSION
    ):
        raise AiLinkError("malformed coordinator capability request")
    verb = str(request["verb"])
    if verb not in BOUND_VERBS:
        raise AiLinkError("the requested coordinator verb is not capability-bound")
    if verb == "import-base":
        if not reverse_base_transfer_allowed(state):
            raise AiLinkError("coordinator base import is not authorized for this inherited task")
    elif verb in BASE_SPOOL_VERBS:
        allowed = (
            delegated_base_transfer_allowed(state, registry)
            if verb == "export-base"
            else delegated_base_cleanup_allowed(state, registry)
        )
        if not allowed:
            raise AiLinkError(
                "base transfer is limited to an authorized delegated preflight"
            )
    elif (state.lane not in {COORDINATOR_CLAUDE, COORDINATOR_GROK}
          or not recorded_kind(state.lane, state.route_binding).agent_boundary()):
        raise AiLinkError(f"the task is not assigned to a managed {COORDINATOR_LABEL} provider lane")
    elif state.lane == COORDINATOR_GROK and verb not in {
        "preflight", "prepare-review", "grok-run", "cancel-task", "terminal-cleanup"
    }:
        raise AiLinkError("the requested verb is not available to coordinator Grok")
    elif state.lane == COORDINATOR_CLAUDE and verb == "grok-run":
        raise AiLinkError("grok-run is not available to coordinator Claude")
    elif state.lane == COORDINATOR_GROK and verb == "claude-run":
        raise AiLinkError("claude-run is not available to coordinator Grok")
    if request["task_id"] != state.task_id or request["attempt"] != state.attempt:
        raise AiLinkError("the coordinator capability names a stale or different attempt")
    if request["packet_sha256"] != state.packet_sha256:
        raise AiLinkError("the coordinator capability packet hash differs from the ledger")
    expected_fence = fencing_identity(state)
    if (
        request["lease_id"] != expected_fence[0]
        or request["lease_owner"] != expected_fence[1]
    ):
        raise AiLinkError("the coordinator capability belongs to a stale executor lease")
    allowed_statuses = {
        "preflight": {"prepared", "queued"},
        "memory-snapshot": {"claimed"},
        "prepare": {"running"},
        "prepare-review": {"running"},
        "import-base": {"prepared", "queued"},
        "start": {"running"},
        "claude-run": {"running", "waiting"},
        "grok-run": {"running", "waiting"},
        "deliver": {"running"},
        "inspect": {"running", "waiting"},
        "result": {"running", "waiting"},
        "cancel-task": {"cancelling"},
        "terminal-cleanup": {"completed", "failed", "cancelled"},
        "export-base": {"prepared", "queued"},
        "base-spool-cleanup": {
            "prepared", "awaiting_approval", "queued", "failed", "cancelled", "completed"
        },
    }[verb]
    if state.status not in allowed_statuses:
        raise AiLinkError(f"{verb} is not allowed while the task is {state.status}")
    repo, _memory, workdir = execution_paths(state, registry)
    if request["repo_path"] != str(repo) or request["workdir"] != str(workdir):
        raise AiLinkError("the coordinator capability path differs from the registered task path")
    if verb in BASE_SPOOL_VERBS:
        facts = (state.preflight or {}).get("facts") or {}
        if facts.get("repo_path") != str(repo):
            raise AiLinkError("source preflight path differs from the registered coordinator checkout")
    if verb == "import-base":
        transfer = request.get("transfer")
        if (
            not isinstance(transfer, dict)
            or set(transfer) != {"bytes", "sha256"}
            or isinstance(transfer.get("bytes"), bool)
            or not isinstance(transfer.get("bytes"), int)
            or not 0 < transfer["bytes"] <= 768 * 1024 * 1024
            or not isinstance(transfer.get("sha256"), str)
            or len(transfer["sha256"]) != 64
            or any(character not in "0123456789abcdef" for character in transfer["sha256"])
        ):
            raise AiLinkError("coordinator import-base transfer receipt is malformed")
        operands = [
            str(repo), state.task_id, str(state.attempt + 1), state.packet_sha256,
            str(state.packet["base_sha"]), str(state.packet["repo_identity"]),
            str(transfer["bytes"]), str(transfer["sha256"]),
        ]
    elif verb == "export-base":
        operands = expected_operands(state, registry, verb)
        transfer = request.get("transfer")
        if transfer is not None:
            if (
                not isinstance(transfer, dict)
                or set(transfer) != {"have_sha"}
                or not isinstance(transfer.get("have_sha"), str)
                or not SHA_RE.fullmatch(transfer["have_sha"])
            ):
                raise AiLinkError("coordinator export-base have hint is malformed")
            operands.append(transfer["have_sha"])
    else:
        if request.get("transfer") is not None:
            raise AiLinkError("non-transfer coordinator capability carries transfer fields")
        operands = expected_operands(state, registry, verb)
    if request["operands_sha256"] != hash_object(operands):
        raise AiLinkError("the coordinator capability operands differ from authoritative state")
    expected_payload = (
        str(request["transfer"]["sha256"])
        if verb == "import-base"
        else expected_payload_sha256(state, verb)
    )
    if request["payload_sha256"] != expected_payload:
        raise AiLinkError("the coordinator capability payload hash is not authoritative")
    expected_session = (
        str(state.session["session_id"])
        if state.session is not None and verb in SESSION_VERBS
        else (
            operands[1]
            if verb == "cancel-task" and state.session is None
            else None
        )
    )
    if request["session_id"] != expected_session:
        raise AiLinkError("the coordinator capability session is not owned by this task attempt")
    return verb, operands
