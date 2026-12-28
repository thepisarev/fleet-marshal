"""Broker-minted, endpoint-verified capabilities for remote providers.

The runner can ask for a token but cannot mint one.  The control service
reconstructs the exact remote operation from its ledger and root-owned
registry, signs a short-lived canonical claim with a per-host key, and the
forced-command endpoint verifies both the signature and its exact argv.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
import secrets
import subprocess
import time
from itertools import chain
from pathlib import Path
from typing import Any

from .base_import import MAX_IMPORT_BYTES
from .adapters.read_agent import REMOTE_ALLOWED as READ_AGENT_VERBS
from .core_profile import CODEX_MAC
from .delegation import reverse_base_transfer_allowed
from .retention import retention_enabled
from .errors import AiLinkError
from .events import TARGETED_TEST_FEATURE, TARGETED_TEST_POLICY
from .execution_routes import ExecutionRoute, READ_AGENT_PROTOCOL, legacy_route, transport_for, node_protocol
from .investigator import READ_PROFILES, profile_for
from .kz_capability import (
    delegated_base_transfer_allowed,
    fencing_identity,
    named_linux_base_target,
    recorded_memory,
    result_global_index,
)
from .node_contract import (
    CLAUDE_MODEL, CLAUDE_MODEL_UPGRADE, CLAUDE_WRITE_SCOPE_REQUIRED, PROFILE_BINDING_FIELDS,
    PROFILE_DIGEST_RE, PROFILE_NAME_RE, claude_write_scope_error, profile_receipt_error,
    supports_claude_models, valid_claude_model,
)
from .lanes import lane_for, lane_target
from .prompts import build_envelope, build_investigation_packet, build_review_packet
from .registry import Registry
from .result_transfer import MAX_CHUNK_BYTES
from .state import TaskState, linux_cleanup_lane, terminal_cleanup_attempt, terminal_cleanup_binding, pro_expiry_due, pro_result_delivered, pro_work_discard_due
from .task_inputs import with_initial_inputs
from .util import canonical_json, hash_object, SHA_RE, sha256
from .topology import recorded_kind


SCHEMA_VERSION = 1
TOKEN_TTL_SECONDS = 900
# Both archive publication and verification can read several GiB over a slow disk.
# Leave room for transport setup inside the remote client's one-hour deadline.
SALVAGE_TIMEOUT_SECONDS = 3300
EMPTY_SHA256 = sha256(b"")
HEALTH_OPERANDS = ("health", "task-00000000-0000-4000-8000-000000000000", "1")
#: The execution binding every remote capability carries, and the exact tuple a
#: mint, an admission and a durable receipt are all fenced against.  Optional in
#: the claim shape so the far-side verifier keeps accepting a token minted by a
#: control plane from before this existed. The coordinator, which is where the
#: decision actually is, requires it whenever the running generation has node
#: records.  See `fleet_marshal/execution_routes.py` for why the endpoint rather than
#: the host word is the thing that selects a transport.
BINDING_CLAIM_KEYS = {
    "endpoint",
    "node_id",
    "instance_id",
    "lane",
    "profile",
    "target_agent",
    "inventory_generation",
    "route_generation",
    "node_authority_epoch",
}
JTI_RE = re.compile(r"^[0-9a-f]{64}$")
CLAIM_KEYS = {
    "schema_version", "provider", "host", "verb", "task_id", "attempt",
    "packet_sha256", "operands_sha256", "payload_sha256", "lease_id",
    "lease_owner", "jti", "issued_at", "expires_at",
}
#: Which control plane minted this.  Optional so the migration can be rolling:
#: the endpoint is deployed first and accepts both shapes, the control plane
#: starts stamping an epoch second, and only then does a floor start refusing
#: anything.  A required field here would have been a flag day across an SSH
#: boundary, which is the one place a flag day cannot be coordinated.
OPTIONAL_CLAIM_KEYS = {*PROFILE_BINDING_FIELDS, "authority_epoch", "authority_id", "authority_key_id", "capacity_class",
                       "expire_attempts", "discard_work", "salvage", "test_policy", "model", *BINDING_CLAIM_KEYS}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def execution_generation(state: TaskState) -> int:
    """Return the immutable result generation for the active execution.

    ``run_result_recorded`` is deliberately durable before the terminal task
    event.  A crash or lost reply in that narrow window leaves the task
    running with its current result already present.  Advancing to
    ``len(results) + 1`` there changes the remote payload SHA and makes the
    authority refuse the exact status/get needed to finish reconciliation.

    The remote endpoint is one detached provider invocation per task attempt. A
    structured question does not create a second invocation on that attempt,
    so every status/get/cancel continues to name the first result generation
    associated with the current attempt.  A real task retry increments
    ``state.attempt`` and therefore selects the next generation normally.
    """
    for index, result in enumerate(state.results.values(), start=1):
        if result.get("attempt") == state.attempt:
            return index
    return len(state.results) + 1


def investigation_prompt(state: TaskState) -> bytes:
    # The journaled receipt belongs to this attempt and survives center restart.
    # Claude model selection and JSON scope shipped in the same node release.
    receipt = (state.target_preflight or {}).get("receipt")
    return build_investigation_packet(
        state.packet, state.packet_sha256, json_scope=supports_claude_models(receipt),
    )


def accepted_codex_launch(state: TaskState, prompt: bytes, capability: bytes | None, memory: Any,
                          *, require_recorded_match: bool = False) -> tuple[bytes, bytes]:
    """Replay a known historical template only when the ledger binds its exact bytes.

    A deployment must not silently change an accepted attempt's identity. The
    delivery digest already commits to task, attempt, session and payload; no
    endpoint-supplied identity or weaker authorization is trusted here.
    """
    from .adapters.codex_pro import CodexProAdapter

    def launch(value: bytes) -> bytes:
        return CodexProAdapter.launch_payload(value, task_id=state.task_id,
                                             attempt=state.attempt, agent_capability=capability)
    current = launch(prompt)
    acceptance = state.prompt_acceptance
    delivered = bool(state.prompt_accepted and acceptance and acceptance.get("delivery_id"))
    scoped_claude = (state.packet.get("target_agent") == "claude"
                     and "node_execution_profile" in state.packet
                     and profile_for(state.packet) == "investigate-readonly")
    # Preparation can bind bytes remotely and then fail before acceptance.
    # A scoped Claude start may have crossed the boundary before a center
    # upgrade. Resume it using the recorded plan even before acceptance.
    # Cancellation and terminal cleanup also use this pre-boundary plan.
    prepared = bool(not state.prompt_accepted
                    and (scoped_claude or getattr(state, "status", None) in {"cancelling", "failed", "cancelled"})
                    and state.session and state.session.get("session_id") == state.task_id
                    and SHA_RE.fullmatch(str(state.session.get("acceptance_plan_sha256", ""))))
    if (not state.session or not state.session.get("session_id")
            or not (delivered or prepared)):
        return prompt, current
    def matches(value: bytes) -> bool:
        if prepared:
            return CodexProAdapter.acceptance_plan_sha256(
                project=state.session["workdir"], task_id=state.task_id,
                attempt=state.attempt, payload_sha256=sha256(value),
                mode="write" if state.mode == "implement" else "read-only",
                execution_binding=execution_binding(state),
                execution_profile=state.packet.get("execution_profile", "packet-review"),
                model=state.packet.get("model"),
                test_policy=state.packet.get("test_policy"),
            ) == state.session["acceptance_plan_sha256"]
        return hash_object({"task_id": state.task_id, "attempt": state.attempt,
                            "session_id": state.session["session_id"],
                            "payload_sha256": sha256(value)}) == acceptance.get("delivery_id")
    if matches(current):
        return prompt, current
    if state.mode == "implement":
        historical_prompts = (
            build_envelope(state.packet, memory, state.packet_sha256,
                           execution_generation(state), native_subagents=native,
                           protocol_output_notice=notice)
            for notice in (True, False) for native in (True, False)
        )
        # Pre-profile implementation tasks used the older worker/question
        # wording. Reconstruct it, but accept only the ledger-bound digest.
        if "execution_profile" not in state.packet and "test_policy" not in state.packet:
            historical_prompts = chain(historical_prompts, (build_envelope(
                state.packet, memory, state.packet_sha256, execution_generation(state),
                native_subagents=False, protocol_output_notice=False,
                legacy_worker_notice=True, legacy_clean_worktree=clean)
                for clean in (False, True)))
            # Reconstruct prompts containing the legacy task branch wording.
            historical_prompts = chain(historical_prompts, (build_envelope(
                state.packet, memory, state.packet_sha256, execution_generation(state),
                native_subagents=False, protocol_output_notice=False,
                legacy_worker_notice=True, legacy_clean_worktree=True,
                legacy_task_branch=True),))
            # Try the legacy review renderer for compatible implementation
            # prompts. The accepted digest must match the rendered bytes.
            historical_prompts = chain(historical_prompts, (
                build_review_packet(state.packet, state.packet_sha256),))
    elif profile_for(state.packet) in READ_PROFILES:
        historical_prompts = (build_investigation_packet(
            state.packet, state.packet_sha256, native_subagents=native, text_questions=questions,
            json_scope=json_scope)
            for json_scope in ((True, False) if scoped_claude else (False,))
            for questions in (True, False) for native in (True, False))
    else:
        historical_prompts = ()
    for historical in historical_prompts:
        historical = with_initial_inputs(state, historical)
        candidate = launch(historical)
        if matches(candidate):
            return historical, candidate
    if require_recorded_match:
        raise AiLinkError("cannot reconstruct the recorded Codex launch")
    # Unknown drift retains the existing downstream refusal, never a new identity.
    return prompt, current


def execution_payload(
    state: TaskState,
    provider: str,
    *,
    managed_agent_capability: bytes | None = None,
    project_operands: bool = False,
    require_recorded_match: bool = False,
) -> bytes:
    if provider == "codex" or project_operands:
        if state.mode == "implement":
            prompt = build_envelope(
                state.packet, recorded_memory(state), state.packet_sha256,
                execution_generation(state),
            )
        elif profile_for(state.packet) in READ_PROFILES:
            prompt = investigation_prompt(state)
        else:
            prompt = build_review_packet(state.packet, state.packet_sha256)
        prompt = with_initial_inputs(state, prompt)
        if managed_agent_capability is not None:
            if state.packet.get("delegation_authority") is None:
                raise AiLinkError(
                    "a legacy Codex task cannot carry a managed agent capability"
                )
        memory = recorded_memory(state) if state.mode == "implement" else None
        return accepted_codex_launch(state, prompt, managed_agent_capability, memory,
                                     require_recorded_match=require_recorded_match)[1]
    return build_envelope(
        state.packet, recorded_memory(state), state.packet_sha256, len(state.results) + 1
    )


def _execution_route(state: TaskState, topology: Any | None = None) -> ExecutionRoute:
    """Reproject this task's execution route inside the caller's transaction.

    The runner sends nothing about placement — not the node, not the endpoint,
    not the epoch.  This derives all of it from the ledger record the *authority*
    wrote when it admitted the task, and then asks the live topology whether that
    exact incarnation may still execute.  Both halves matter:

    * deriving it from the ledger is what makes a forged binding impossible;
    * re-asking the live topology is what makes a drain, a revoke, a replacement
      or a relocate take effect on the next operation rather than the next
      restart.  `Topology.permits_execution` is deliberately drain-tolerant: work
      already bound to a draining node must be allowed to finish.
    """
    from .execution_routes import route_for_state
    from .topology import RouteBinding

    route = None
    if topology is not None:
        live = topology.live()
        if state.route_binding:
            allowed, detail = live.permits_execution(
                RouteBinding.from_payload(state.route_binding)
            )
            if not allowed:
                raise AiLinkError(f"execution binding is fenced: {detail}")
        elif live.nodes:
            # Target preflight runs before claim, so there is not yet a
            # recorded binding. Use the same placement the next claim would
            # write; falling through to the legacy route would refuse the
            # start once an inventory generation exists.
            from .execution_routes import route_for_binding

            provisional = live.binding_for(state.lane)
            if provisional is None:
                raise AiLinkError(
                    f"lane {state.lane} has no schedulable served node for "
                    "preflight; the task stays queued"
                )
            route = route_for_binding(provisional)
    if route is None:
        route = route_for_state(state)
    return route


def execution_binding(state: TaskState, topology: Any | None = None) -> dict[str, Any]:
    return _binding_claims(_execution_route(state, topology))


def require_pro_service_replay(state: TaskState, verb: str) -> None:
    """Fence Pro cleanup and cancellation independently of family authority."""
    cancellation = state.cancellation or {}
    if verb == "cancel":
        if (state.status != "cancelling" or cancellation.get("attempt") != state.attempt
                or not state.session or state.session.get("adapter") != "heavy-codex"
                or state.session.get("session_id") != state.task_id):
            raise AiLinkError("cancellation replay requires the exact cancelling attempt")
        return
    if verb != "cleanup":
        raise AiLinkError("unsupported Pro service replay verb")
    cleanup = state.terminal_cleanup or {}
    binding = terminal_cleanup_binding(state) or {}
    # A retry keeps the earlier attempt's cancellation record (for example a
    # provider-start failure); only a cancellation of this attempt fences it.
    current_cancellation = cancellation.get("attempt", state.attempt) == state.attempt
    if (state.status not in {"completed", "failed", "cancelled"}
            or binding.get("adapter") != "heavy-codex"
            or binding.get("session_id") != state.task_id
            or not binding.get("workdir")
            or cleanup.get("state") != "pending"
            or cleanup.get("attempt") != state.attempt
            or cleanup.get("lane") != state.lane
            or cleanup.get("session_id") != state.task_id
            or cleanup.get("worktree") != binding["workdir"]
            or cleanup.get("terminal_status") != state.status
            or (current_cancellation and cancellation.get("remote_state") == "unconfirmed")
            or (state.status == "cancelled" and not current_cancellation)):
        raise AiLinkError("cleanup replay requires the exact pending terminal attempt")


def _binding_claims(route: ExecutionRoute) -> dict[str, Any]:
    fields = route.binding_fields()
    # The node's authority epoch is a different fence from the *control plane's*
    # epoch, which already occupies `authority_epoch` in these claims.  Naming
    # them apart is not cosmetic: conflating them would let a control-plane
    # restore look like a node replacement and vice versa.
    fields["node_authority_epoch"] = fields.pop("authority_epoch")
    # A legacy generation has an endpoint and a lane but genuinely no node,
    # incarnation or profile.  Those keys are dropped rather than carried as
    # empty strings: a fence field that is present and empty reads as "checked
    # and satisfied", which is the opposite of what it means here.
    return {key: value for key, value in fields.items() if value != ""}


def expected_remote_request(
    state: TaskState,
    registry: Registry,
    verb: str,
    topology: Any | None = None,
    *,
    managed_agent_capability: bytes | None = None,
) -> dict[str, Any]:
    from .dot import DOT_MODE_FIELD, DOT_VERBS, send_payload
    if (verb in DOT_VERBS) != (state.mode == "dot"):
        raise AiLinkError("Dot transport requires an exact Dot task and verb")
    if verb in DOT_VERBS:
        if verb == "dot-send" and DOT_MODE_FIELD not in state.packet:
            raise AiLinkError("legacy Dot tasks can only recover an earlier send")
        route = _execution_route(state, topology)
        if (route.target_agent != "codex" or route.host_token != CODEX_MAC
                or route.transport != "ssh" or route.lane != state.lane or state.approval is None):
            raise AiLinkError("Dot is unavailable on this route")
        project = Path(registry.host(state.repo, CODEX_MAC)["path"]).name
        digest = sha256(send_payload(state.packet))
        lease_id, lease_owner = fencing_identity(state)
        return {
            "provider": "codex", "host": CODEX_MAC, "endpoint": route.endpoint,
            "binding": _binding_claims(route), "verb": verb, "task_id": state.task_id,
            "attempt": state.attempt, "packet_sha256": state.packet_sha256,
            "operands": [project, state.task_id, str(state.attempt), digest],
            "payload_sha256": digest if verb == "dot-send" else EMPTY_SHA256,
            "lease_id": lease_id, "lease_owner": lease_owner,
        }
    if verb == "export-base":
        if not reverse_base_transfer_allowed(state):
            raise AiLinkError("reverse base export is not authorized for this inherited task")
        route = legacy_route(lane_for("codex", CODEX_MAC))
        binding = _binding_claims(route)
        attempt = state.attempt + 1
        project = Path(registry.host(state.repo, CODEX_MAC)["path"]).name
        return {
            "provider": "codex", "host": CODEX_MAC, "endpoint": route.endpoint,
            "binding": binding, "verb": verb, "task_id": state.task_id,
            "attempt": attempt, "packet_sha256": state.packet_sha256,
            "operands": [
                project, state.task_id, str(attempt), state.packet_sha256,
                state.packet["base_sha"], state.packet["repo_identity"],
            ],
            "payload_sha256": EMPTY_SHA256,
            "lease_id": None, "lease_owner": None,
        }
    route = _execution_route(state, topology)
    binding = _binding_claims(route)
    provider, host, endpoint = route.target_agent, route.host_token, route.endpoint
    target = lane_target(state.lane)
    if route.lane != state.lane or (target is not None and target[0] != provider):
        raise AiLinkError("the bound remote endpoint differs from the task lane")
    project_operands = node_protocol(provider, route.protocol)
    if project_operands:
        if state.mode not in transport_for(endpoint).modes:
            raise AiLinkError("the node endpoint does not serve this mode")
        if route.transport != "ssh" or target != (provider, host):
            raise AiLinkError("the bound remote Codex endpoint differs from the task lane")
    else:
        # Read agents share the endpoint protocol and require a read-only lane.
        kind = (topology.kind(state.lane) if topology is not None
                else recorded_kind(state.lane, state.route_binding))
        if not kind.remote_read_endpoint():
            raise AiLinkError("the task is not assigned to a remote provider lane")
        if route.protocol != READ_AGENT_PROTOCOL or route.transport != "ssh":
            raise AiLinkError(
                f"endpoint {endpoint} is not a served read-agent endpoint; refusing to mint")
        if verb not in READ_AGENT_VERBS or verb == "health":
            raise AiLinkError(f"a read-agent endpoint does not mint capabilities for {verb!r}")
        if state.mode not in {"ask", "review", "audit"}:
            raise AiLinkError("a read-agent endpoint never receives a writing task")
    attempt = state.attempt + 1 if verb in {"preflight", "import-base"} else state.attempt
    if verb == "cleanup" and linux_cleanup_lane(state):
        attempt = terminal_cleanup_attempt(state)
    if not 1 <= attempt <= 5:
        raise AiLinkError("the remote capability attempt is outside the approved budget")
    if project_operands:
        if verb == "cleanup" and recorded_kind(state.lane, state.route_binding).codex_on_darwin():
            project = registry.cleanup_project(state, host)
        else:
            project = Path(registry.host(state.repo, host)["path"]).name
        if verb == "preflight":
            operands = [
                project, state.task_id, str(attempt), state.packet_sha256,
                state.packet["base_sha"], state.packet["mode"],
                hash_object(list(state.packet["scope"])), state.packet["repo_identity"],
            ]
            payload_sha = EMPTY_SHA256
        elif verb == "import-base":
            operands = [
                project, state.task_id, str(attempt), state.packet_sha256,
                state.packet["base_sha"], state.packet["repo_identity"],
            ]
            payload_sha = EMPTY_SHA256
        else:
            if verb == "cleanup" and attempt > state.attempt:
                identity_sha = state.packet_sha256
            elif verb == "cleanup" and state.cleanup_launch_sha256:
                identity_sha = state.cleanup_launch_sha256
            else:
                identity_sha = sha256(execution_payload(
                    state, provider, managed_agent_capability=managed_agent_capability,
                    project_operands=True,
                    require_recorded_match=(managed_agent_capability is not None
                                            and verb in {"cleanup", "cancel"}),
                ))
            payload_sha = identity_sha if verb == "start" else EMPTY_SHA256
            operands = [project, state.task_id, str(attempt), identity_sha]
            if verb == "prepare":
                operands.append(state.packet["base_sha"])
            elif verb == "manifest":
                operands.append(str(state.active_lane_result_generation()))
            elif verb == "chunk":
                # The caller supplies one bounded file/range after the
                # authority pins the task/generation identity below.
                operands.append(str(state.active_lane_result_generation()))
            elif verb == "restore":
                if state.handoff is None:
                    raise AiLinkError("the remote restore has no authoritative handoff")
                # The immutable archive and semantic bundle are ledger-bound.
                # The document digest is supplied by the runner, then bound in
                # the signed token and independently checked against stdin.
                operands += [state.handoff["blob_sha256"], state.handoff["bundle_sha256"]]
            elif verb == "start" and state.mode == "implement":
                operands.append("--write")
            elif verb == "start":
                operands += ["--read-only-base", state.packet["base_sha"]]
        if verb in {"preflight", "start"}:
            from .adapters.codex_pro import profile_operands
            operands.extend(profile_operands(profile_for(state.packet), state.packet.get("model"), provider))
    else:
        if verb == "preflight":
            operands = [
                state.task_id, str(attempt), state.packet_sha256,
                state.packet["base_sha"], state.packet["mode"],
                hash_object(list(state.packet["scope"])), state.packet["repo_identity"],
            ]
            payload_sha = EMPTY_SHA256
        else:
            identity_sha = sha256(execution_payload(state, provider))
            payload_sha = identity_sha if verb == "start" else EMPTY_SHA256
            operands = [state.task_id, str(attempt), identity_sha]
    fence_id, fence_owner = fencing_identity(state)
    return {
        "provider": provider,
        "host": host,
        "endpoint": endpoint,
        "binding": binding,
        "verb": verb,
        "task_id": state.task_id,
        "attempt": attempt,
        "packet_sha256": state.packet_sha256,
        "operands": operands,
        "payload_sha256": payload_sha,
        "lease_id": fence_id,
        "lease_owner": fence_owner,
    }


def validate_mint_request(
    request: dict[str, Any],
    state: TaskState,
    registry: Registry,
    topology: Any | None = None,
    *,
    managed_agent_capability: bytes | None = None,
) -> dict[str, Any]:
    keys = {
        "provider", "host", "endpoint", "verb", "task_id", "attempt", "operands",
        "payload_sha256",
    }
    if set(request) != keys or not isinstance(request.get("operands"), list):
        raise AiLinkError("malformed remote capability request")
    verb = str(request["verb"])
    allowed_statuses = {
        "dot-send": {"running"},
        "dot-poll": {"running", "completed"},
        "preflight": {"prepared", "queued"},
        "import-base": {"prepared", "queued"},
        "export-base": {"prepared", "queued"},
        "prepare": {"running"},
        "restore": {"running"},
        "start": {"running", "needs_finalize"},
        "status": {"running", "waiting", "needs_finalize"},
        "get": {"running", "waiting", "needs_finalize"},
        "manifest": {"running", "waiting", "needs_finalize", "cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"},
        "chunk": {"running", "waiting", "needs_finalize", "cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"},
        "cancel": {"cancelling"},
        "cleanup": {"completed", "failed", "cancelled"},
    }
    if verb not in allowed_statuses:
        raise AiLinkError("the remote verb is not capability-bound")
    if verb == "import-base" and not delegated_base_transfer_allowed(state, registry):
        raise AiLinkError(
            "remote base import is limited to an authorized delegated preflight"
        )
    if verb == "export-base" and not reverse_base_transfer_allowed(state):
        raise AiLinkError("remote base export is not authorized for this inherited task")
    if state.status not in allowed_statuses[verb]:
        raise AiLinkError(f"remote {verb} is not allowed while the task is {state.status}")
    if verb == "dot-send" and (state.lease is None or state.dot_sent_at is not None):
        raise AiLinkError("Dot send requires an active lease and no send receipt")
    if verb == "dot-poll" and (
        (state.status == "completed" and not state.dot_lookup_seq)
        or (state.status == "running" and state.lease is None)
    ):
        raise AiLinkError("Dot poll has no active wait or requested lookup")
    if verb == "cleanup" and linux_cleanup_lane(state):
        cleanup = state.terminal_cleanup or {}
        if (cleanup.get("state") != "pending" or state.unfinished_transfers
                or (state.cancellation or {}).get("remote_state") == "unconfirmed"):
            raise AiLinkError("Linux terminal cleanup requires a confirmed, pending cleanup")
    if verb in {"cleanup", "cancel"} and recorded_kind(state.lane, state.route_binding).codex_on_darwin():
        require_pro_service_replay(state, verb)
    expected = expected_remote_request(
        state,
        registry,
        verb,
        topology,
        managed_agent_capability=managed_agent_capability,
    )
    if (verb == "import-base" and not delegated_base_transfer_allowed(state)
            and named_linux_base_target(state, expected["binding"]) != (expected["provider"], expected["host"])):
        raise AiLinkError("source pack import requires the authorized Linux pair")
    if verb == "start" and expected["provider"] == "claude" and state.mode == "implement":
        if not state.packet["scope"]:
            raise AiLinkError(CLAUDE_WRITE_SCOPE_REQUIRED)
        if error := claude_write_scope_error(state.packet, (state.target_preflight or {}).get("receipt")):
            raise AiLinkError(error)
    test_policy_claim = {}
    if verb == "start" and state.packet.get("test_policy") == TARGETED_TEST_POLICY:
        preflight = state.target_preflight or {}
        features = (preflight.get("receipt") or {}).get("features")
        if (
            expected["provider"] != "codex"
            or not recorded_kind(state.lane, expected["binding"]).codex_on_darwin()
            or preflight.get("ok") is not True
            or preflight.get("attempt") != state.attempt
            or preflight.get("packet_sha256") != state.packet_sha256
            or preflight.get("target_host") != expected["host"]
            or not isinstance(features, dict)
            or type(features.get(TARGETED_TEST_FEATURE)) is not int
            or features[TARGETED_TEST_FEATURE] != 1
        ):
            raise AiLinkError("targeted-v1 launch requires a compatible endpoint preflight for this attempt")
        test_policy_claim["test_policy"] = TARGETED_TEST_POLICY
    if verb in {"start", "status", "get", "manifest", "chunk", "cancel", "cleanup"}:
        adapter = "heavy-codex" if expected["provider"] == "codex" else expected["provider"]
        binding = terminal_cleanup_binding(state) if verb == 'cleanup' else state.session
        if (
            binding is None
            or binding.get("adapter") != adapter
            or binding.get("session_id") != state.task_id
        ):
            raise AiLinkError("the remote operation has no exact ledger endpoint binding")
        if verb == 'cleanup' and state.session is None:
            cleanup = state.terminal_cleanup or {}
            if (cleanup.get('state') != 'pending' or cleanup.get('attempt') != expected['attempt']
                    or cleanup.get('session_id') != binding['session_id']
                    or cleanup.get('worktree') != binding['workdir']
                    or cleanup.get('terminal_status') != state.status):
                raise AiLinkError('pre-session cleanup has no exact pending ledger binding')
    actual_operands = [str(value) for value in request["operands"]]
    expected_operands = list(expected["operands"])
    if verb in {"restore", "import-base"}:
        extra_operands = 2 if verb == "import-base" else 1
        if verb == "import-base":
            if len(actual_operands) not in {
                len(expected_operands) + 2,
                len(expected_operands) + 3,
            }:
                raise AiLinkError("the import-base capability has malformed operands")
            if len(actual_operands) == len(expected_operands) + 3:
                have_sha = actual_operands[-3]
                if not SHA_RE.fullmatch(have_sha):
                    raise AiLinkError("the import-base have SHA is malformed")
                expected_operands.append(have_sha)
            size = actual_operands[-2]
            if not size.isdigit() or not 0 < int(size) <= MAX_IMPORT_BYTES:
                raise AiLinkError("the import-base byte count is outside its bound")
            expected_operands.extend((size, actual_operands[-1]))
        elif len(actual_operands) != len(expected_operands) + extra_operands:
            raise AiLinkError(f"the {verb} capability has malformed operands")
        else:
            expected_operands.append(actual_operands[-1])
        if request["payload_sha256"] != actual_operands[-1]:
            raise AiLinkError(f"the {verb} payload differs from its document digest")
    if verb == "chunk":
        if len(actual_operands) != len(expected_operands) + 3:
            raise AiLinkError("the chunk capability has malformed operands")
        name, offset, length = actual_operands[-3:]
        if name not in {"meta", "final", "stdout", "stderr", "patch", "agent_result", "finalizer_stdout", "finalizer_stderr"}:
            raise AiLinkError("the chunk capability names an unsupported result file")
        if not offset.isdigit() or not length.isdigit() or not 0 <= int(offset) or not 1 <= int(length) <= MAX_CHUNK_BYTES:
            raise AiLinkError("the chunk capability range is outside its bound")
        expected_operands.extend((name, offset, length))
    checks = {
        "provider": expected["provider"], "host": expected["host"],
        "endpoint": expected["endpoint"], "verb": verb,
        "task_id": expected["task_id"], "attempt": expected["attempt"],
        "payload_sha256": (
            request["payload_sha256"]
            if verb in {"restore", "import-base"}
            else expected["payload_sha256"]
        ),
    }
    for field, value in checks.items():
        if request.get(field) != value:
            raise AiLinkError(f"the remote capability {field} differs from authoritative state")
    if actual_operands != expected_operands:
        raise AiLinkError("the remote capability operands differ from authoritative state")
    retention = {}
    if verb == "cleanup" and recorded_kind(state.lane, state.route_binding).codex_on_darwin():
        cleanup = state.terminal_cleanup or {}
        if cleanup.get("state") == "pending" and "salvage" in cleanup:
            retention["salvage"] = cleanup["salvage"]
        if state.unfinished_transfers:
            raise AiLinkError("remote result transfer is unfinished")
        if (state.terminal_cleanup or {}).get("expire_attempts"):
            if (state.terminal_cleanup["state"] != "pending"
                    or not retention_enabled()
                    or not pro_expiry_due(state, dt.datetime.now(dt.timezone.utc))):
                raise AiLinkError("macOS Codex attempt expiry disabled or outside retention policy")
        discard_work = (retention_enabled() and cleanup.get("salvage") is not True
                        and pro_work_discard_due(state, dt.datetime.now(dt.timezone.utc)))
        if cleanup.get("expire_attempts") or discard_work:
            # Bind each published endpoint snapshot to a persisted ledger
            # generation. A retry may leave older, undelivered snapshots.
            generations = {index: list(items) for index, items in state.cleanup_generations.items()}
            for result in state.results.values():
                if pro_result_delivered(state, result):
                    generations.setdefault(str(result["attempt"]), []).append(result_global_index(state, result))
            if cleanup.get("expire_attempts"):
                retention["expire_attempts"] = generations
            if discard_work:
                retention["discard_work"] = generations
    profile_claims = {}
    if verb in {"preflight", "start"}:
        profile_claims = _node_profile_claims(expected, state, verb)
    return {
        **profile_claims,
        **retention,
        **test_policy_claim,
        "schema_version": SCHEMA_VERSION,
        **expected["binding"],
        "provider": expected["provider"],
        "host": expected["host"],
        "verb": verb,
        "task_id": expected["task_id"],
        "attempt": expected["attempt"],
        "packet_sha256": expected["packet_sha256"],
        "operands_sha256": hash_object(actual_operands),
        "payload_sha256": str(request["payload_sha256"]),
        "lease_id": expected["lease_id"],
        "lease_owner": expected["lease_owner"],
    }


def mint(claims: dict[str, Any], private_key: Path, *, now: int | None = None,
         signer_ids: tuple[int, int] | None = None) -> str:
    """Sign a bounded claim with the authority-only host key.

    The private key never appears in argv, environment, stdout or the token.
    It is a control-owned file and the runner receives only the resulting
    short-lived authority object.
    """
    issued = int(time.time() if now is None else now)
    jti = claims.get("jti")
    if jti is None:
        # Direct crypto consumers/tests receive the same unguessable identity;
        # the broker supplies it explicitly so it can durably reserve it.
        jti = secrets.token_hex(32)
    if not isinstance(jti, str) or not JTI_RE.fullmatch(jti):
        raise AiLinkError("malformed remote capability jti")
    body = canonical_json(
        {**claims, "jti": jti, "issued_at": issued, "expires_at": issued + TOKEN_TTL_SECONDS}
    )
    identity = (dict(user=signer_ids[0], group=signer_ids[1], extra_groups=())
                if signer_ids is not None else {})
    completed = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(private_key), "-n", "ai-link-remote"],
        input=body, capture_output=True, shell=False, check=False, timeout=15, **identity,
    )
    signature = completed.stdout
    if completed.returncode != 0 or not signature.startswith(b"-----BEGIN SSH SIGNATURE-----\n"):
        raise AiLinkError("the remote capability signer is unavailable")
    return f"{_b64(body)}.{_b64(signature)}"


def mint_health(host: str, endpoint: str, private_key: Path, *,
                signer_ids: tuple[int, int] | None = None) -> str:
    """Prove the per-host signing route without creating a task or granting a lease."""
    return mint({
        "schema_version": SCHEMA_VERSION, "provider": "codex", "verb": "health",
        "host": host, "endpoint": endpoint, "task_id": HEALTH_OPERANDS[1], "attempt": 1,
        "packet_sha256": EMPTY_SHA256, "operands_sha256": hash_object(list(HEALTH_OPERANDS)),
        "payload_sha256": EMPTY_SHA256, "lease_id": None, "lease_owner": None,
    }, private_key, signer_ids=signer_ids)


def token_claims(token: str) -> dict[str, Any]:
    """Decode claims for a token already authenticated by its trusted caller.

    This never establishes authority by itself. The endpoint calls it only
    after SSHSIG verification; the control service calls it only for a token it
    has just signed, before storing the token hash and one-time jti.
    """
    if len(token) > 8192:
        raise AiLinkError("malformed remote capability")
    try:
        encoded, _signed = token.split(".", 1)
        claims = json.loads(_unb64(encoded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise AiLinkError("malformed remote capability") from error
    if not isinstance(claims, dict) or set(claims) - OPTIONAL_CLAIM_KEYS != CLAIM_KEYS:
        raise AiLinkError("malformed remote capability claims")
    return claims


def _node_profile_claims(expected: dict[str, Any], state: TaskState, verb: str) -> dict[str, str]:
    requested = {key: state.packet[key] for key in PROFILE_BINDING_FIELDS if key in state.packet}
    provider = expected["provider"]
    if not requested and provider == "codex":
        return {}  # The legacy start must survive an endpoint rollback after preflight.
    record = transport_for(expected["endpoint"])
    if not requested:
        if node_protocol(provider, record.protocol):
            raise AiLinkError("a Linux node agent requires an approved execution profile")
        return {}  # A read-agent endpoint uses a separate protocol.
    if not node_protocol(provider, record.protocol) or f"{provider}-linux" not in record.profiles:
        raise AiLinkError("node execution profile requires a Linux node endpoint")
    validate_profile_claims(requested, verb)
    if verb == "start":
        target = state.target_preflight or {}
        if (target.get("ok") is not True or target.get("attempt") != state.attempt
                or target.get("target_host") != expected["host"]
                or target.get("packet_sha256") != state.packet_sha256):
            raise AiLinkError("start requires a matching node execution profile preflight")
        error = profile_receipt_error(requested, target.get("receipt") or {})
        if error:
            raise AiLinkError(error)
    model = state.packet.get("model")
    if provider == "claude" and model not in (None, CLAUDE_MODEL):
        if not valid_claude_model(model):
            raise AiLinkError("malformed remote capability Claude model")
        if verb == "start":
            receipt = (state.target_preflight or {}).get("receipt") or {}
            if not supports_claude_models(receipt):
                raise AiLinkError(CLAUDE_MODEL_UPGRADE)
            if receipt.get("model") != model:
                raise AiLinkError("target receipt model differs from the task binding")
        requested["model"] = model
    return requested


def validate_profile_claims(claims: dict[str, Any], verb: str) -> None:
    if not any(key in claims for key in PROFILE_BINDING_FIELDS):
        return
    name = claims.get("node_execution_profile")
    digest = claims.get("node_execution_profile_sha256")
    if (verb not in {"start", "preflight"}
            or not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name)
            or not isinstance(digest, str) or not PROFILE_DIGEST_RE.fullmatch(digest)):
        raise AiLinkError("malformed remote capability node execution profile")


def validate_claim_shape(claims: dict[str, Any]) -> None:
    if set(claims) - OPTIONAL_CLAIM_KEYS != CLAIM_KEYS:
        raise AiLinkError("malformed remote capability claims")
    validate_profile_claims(claims, claims["verb"])
    if "model" in claims and (
        claims["provider"] != "claude" or claims["verb"] not in {"preflight", "start"}
        or "node_execution_profile" not in claims or not valid_claude_model(claims["model"])
    ):
        raise AiLinkError("malformed remote capability Claude model")
    if "test_policy" in claims and (
        claims["test_policy"] != TARGETED_TEST_POLICY
        or claims["provider"] != "codex"
        or claims["verb"] != "start"
    ):
        raise AiLinkError("malformed remote capability test_policy")
    if "capacity_class" in claims and claims["capacity_class"] != "partner":
        raise AiLinkError("malformed remote capability capacity_class")
    epoch = claims.get("authority_epoch")
    for field, prefix in (("authority_id", "au"), ("authority_key_id", "ak")):
        value = claims.get(field)
        if value is not None and (
            not isinstance(value, str) or not re.fullmatch(prefix + r"-[0-9a-f]{32}", value)
        ):
            raise AiLinkError(f"malformed remote capability {field}")
    if epoch is not None and (
        isinstance(epoch, bool) or not isinstance(epoch, int) or not 1 <= epoch <= 2**31 - 1
    ):
        raise AiLinkError("malformed remote capability authority_epoch")
    if not isinstance(claims.get("jti"), str) or not JTI_RE.fullmatch(claims["jti"]):
        raise AiLinkError("malformed remote capability jti")
    for field in ("packet_sha256", "operands_sha256", "payload_sha256"):
        value = claims.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise AiLinkError(f"malformed remote capability {field}")
    if not isinstance(claims.get("task_id"), str) or len(claims["task_id"]) > 128:
        raise AiLinkError("malformed remote capability task")
    if not isinstance(claims.get("attempt"), int) or not 1 <= claims["attempt"] <= 5:
        raise AiLinkError("malformed remote capability attempt")
    for field in ("endpoint", "lane", "profile", "target_agent", "inventory_generation"):
        value = claims.get(field)
        if value is not None and (not isinstance(value, str) or not 0 < len(value) <= 128):
            raise AiLinkError(f"malformed remote capability {field}")
    for field in ("node_id", "instance_id"):
        value = claims.get(field)
        if value is not None and (not isinstance(value, str) or len(value) > 64):
            raise AiLinkError(f"malformed remote capability {field}")
    for field in ("route_generation", "node_authority_epoch"):
        value = claims.get(field)
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int)
            or not 1 <= value <= 2**31 - 1
        ):
            raise AiLinkError(f"malformed remote capability {field}")
    lease_id, lease_owner = claims.get("lease_id"), claims.get("lease_owner")
    if (lease_id is None) != (lease_owner is None):
        raise AiLinkError("malformed remote capability fence")
    if lease_id is not None and (
        not isinstance(lease_id, str) or not isinstance(lease_owner, str)
        or not lease_id or not lease_owner or len(lease_id) > 256 or len(lease_owner) > 256
    ):
        raise AiLinkError("malformed remote capability fence")


def verify(
    token: str,
    allowed_signers: Path,
    *,
    provider: str,
    host: str,
    verb: str,
    operands: list[str],
    payload_sha256: str,
    endpoint: str | None = None,
    now: int | None = None,
    pass_fds: tuple[int, ...] = (),
    project_operands: bool = False,
) -> dict[str, Any]:
    if len(token) > 8192:
        raise AiLinkError("malformed remote capability")
    try:
        encoded, signed = token.split(".", 1)
        body, signature = _unb64(encoded), _unb64(signed)
    except (ValueError, UnicodeDecodeError) as error:
        raise AiLinkError("malformed remote capability") from error
    principal_id = f"{host}-{provider}" if project_operands and provider != "codex" else host
    import tempfile
    with tempfile.TemporaryDirectory(prefix="ai-link-verify-") as temporary:
        signature_file = Path(temporary) / "claim.sig"
        signature_file.write_bytes(signature)
        completed = subprocess.run(
            [
                "/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed_signers),
                "-I", f"ai-link-control:{principal_id}", "-n", "ai-link-remote",
                "-s", str(signature_file),
            ],
            input=body, capture_output=True, shell=False, check=False, timeout=15,
            pass_fds=pass_fds,
        )
    if completed.returncode != 0:
        raise AiLinkError("invalid remote capability signature")
    claims = token_claims(token)
    # The decoded bytes above must be the exact signed body, not merely another
    # JSON spelling that happens to decode to the same object.
    if canonical_json(claims) != body:
        raise AiLinkError("remote capability body is not canonical")
    validate_claim_shape(claims)
    moment = int(time.time() if now is None else now)
    if not isinstance(claims.get("issued_at"), int) or not isinstance(claims.get("expires_at"), int):
        raise AiLinkError("malformed remote capability lifetime")
    if claims["issued_at"] > moment + 30 or claims["expires_at"] < moment:
        raise AiLinkError("stale remote capability")
    exact = {
        "schema_version": SCHEMA_VERSION,
        "provider": provider,
        "host": host,
        "verb": verb,
        "operands_sha256": hash_object(operands),
        "payload_sha256": payload_sha256,
    }
    for field, value in exact.items():
        if claims.get(field) != value:
            raise AiLinkError(f"remote capability does not bind exact {field}")
    # An endpoint-bound token may only be presented at the endpoint it names.
    # A token minted before endpoints selected the transport carries none, and is
    # admitted on the shipped route exactly as before.
    if endpoint is not None and claims.get("endpoint") not in (None, endpoint):
        raise AiLinkError(
            f"remote capability was minted for endpoint {claims['endpoint']!r} and "
            f"is being presented at {endpoint!r}"
        )
    task_index = 1 if provider == "codex" or project_operands else 0
    if claims.get("task_id") != operands[task_index]:
        raise AiLinkError("remote capability does not bind exact task")
    if claims.get("attempt") != int(operands[task_index + 1]):
        raise AiLinkError("remote capability does not bind exact attempt")
    return claims
