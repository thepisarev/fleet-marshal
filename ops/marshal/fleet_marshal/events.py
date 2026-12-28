"""Event vocabulary, payload schemas and the legal transition table.

The ledger is the authority. Every rule that decides whether a task may move
forward lives here and is enforced twice: when an event is written, and again
whenever history is replayed. A hand-edited ledger that skips a transition is a
verification failure, not a shortcut.

State machine::

    prepared -> awaiting_approval -> approved -> queued -> claimed -> running
                                                   ^                    |
                                     lease_expired |            question_raised
                                     task_requeued |                    v
                                                   |                 waiting
                                                   |                    |
                                                   +-- (recovery) ------+
                                                                        v
                                              completed | failed | cancelled

`queued` and `claimed` are what make the queue durable: a submit is accepted
while a lane is busy, and exactly one claimant may move a queued task forward.
A result is persisted (`run_result_recorded`) *before* `task_completed`, so a
dropped SSH connection can never be the only place a finished run existed.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from .node_contract import PROFILE_BINDING_FIELDS, PROFILE_NAME_RE
from .core_profile import CODEX_MAC
from .dot import DOT_FIELDS, DOT_MODE_FIELD, DOT_MODES, DOT_NOTICES, options as dot_options
from .errors import AiLinkError
from .util import (
    CHALLENGE_ID_RE,
    MAX_ARGV_ITEMS,
    MAX_COMMAND_BYTES,
    MAX_PROMPT_BYTES,
    MAX_SCOPE_ENTRIES,
    MAX_TEXT_BYTES,
    MEMORY_POLICIES,
    MODES,
    QUESTION_ID_RE,
    RESULT_ID_RE,
    SCHEMA_VERSION,
    SOURCE_AGENTS,
    TARGET_AGENTS,
    TASK_ID_RE,
    WRITE_MODES,
    check_bool,
    check_choice,
    check_hex64,
    check_int,
    check_keys,
    check_name,
    check_sha,
    check_string_list,
    check_text,
    hash_object,
    parse_iso,
    relative_path_entry,
    sha256_text,
)
from .lanes import LANES
from .task_inputs import INPUT_STATES, validate_input, validate_live
from .providers import PROVIDER_CLASSES, PROVIDER_POLICIES, PROVIDERS
from .delegation import (
    MAC_CODEX,
    MAX_DELEGATION_DEPTH,
    ORIGINS as DELEGATION_ORIGINS,
    POLICY_ID as DELEGATION_POLICY_ID,
    validate_grant as validate_delegation_grant,
)


STATES = (
    "prepared",
    "awaiting_approval",
    "approved",
    "queued",
    "claimed",
    "running",
    "waiting",
    "needs_finalize",
    "REMOTE_TERMINAL_TRANSFER_PENDING",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)
TERMINAL_STATES = frozenset({"completed", "failed", "cancelled"})
ACTIVE_STATES = frozenset(STATES) - TERMINAL_STATES
LEASED_STATES = frozenset({"claimed", "running", "needs_finalize"})

RESULT_PATH = ".ai-link/result.json"
MAX_ATTEMPTS_LIMIT = 5
MAX_TARGET_PREFLIGHT_DEFERRALS = 8
QUESTION_KINDS = ("clarification", "destructive_request", "expansion_request")

#: A lane name that is not in the built-in table but is well formed.
#:
#: The ledger has to keep loading forever.  Once a node inventory can add a
#: lane, a record written under one generation would stop validating the moment
#: that node was removed, and a whole history would become unreadable because of
#: a machine that no longer exists.  So a *payload* lane is checked for shape,
#: and whether the lane may actually receive work is decided by
#: `lanes.resolve_lane` at submit time and by `topology.placement` at claim time,
#: where the answer can change without invalidating the past.
LANE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")


def check_lane_name(value: Any, field: str) -> str:
    """Durable lane validation: known, or well formed."""
    if isinstance(value, str) and (value in LANES or LANE_NAME_RE.fullmatch(value)):
        return value
    raise AiLinkError(f"{field} is not a lane name: {value!r}")


#: Every field of the immutable route binding an admitted task carries.
#:
#: `lane`, `profile` and `target_agent` are not decoration: they are what makes
#: the binding name a *kind of machine* and not only a label.  Without them a
#: generation that keeps the same node and incarnation while moving it to another
#: lane or provider passes every identity check and then runs the bound task
#: through a different adapter.
ROUTE_BINDING_FIELDS = {
    "generation_id",
    "node_id",
    "instance_id",
    "route",
    "endpoint",
    "authority_epoch",
    "lane",
    "profile",
    "target_agent",
    "route_generation",
}


def validate_route_binding(value: Any, field: str = "payload.route") -> dict[str, Any]:
    """The (generation, node, incarnation, class, route) tuple a claim pins.

    Optional on purpose: every record written before Mobility v2 has no binding,
    and those tasks keep running under the legacy generation.  When it *is*
    present it is validated exactly, because it is what later decides whether a
    re-claim may proceed.
    """
    from .inventory import INSTANCE_ID_RE, NODE_ID_RE, PROFILES, ROUTE_NAME_RE

    check_keys(value, field, ROUTE_BINDING_FIELDS)
    check_text(value["generation_id"], f"{field}.generation_id", max_bytes=64)
    for key, pattern in (
        ("node_id", NODE_ID_RE),
        ("instance_id", INSTANCE_ID_RE),
        ("route", ROUTE_NAME_RE),
    ):
        candidate = value[key]
        if not isinstance(candidate, str) or not pattern.fullmatch(candidate):
            raise AiLinkError(f"{field}.{key} is malformed")
    check_name(value["endpoint"], f"{field}.endpoint")
    check_int(
        value["authority_epoch"], f"{field}.authority_epoch", minimum=1, maximum=2**31 - 1
    )
    check_lane_name(value["lane"], f"{field}.lane")
    if value["profile"] not in PROFILES:
        raise AiLinkError(f"{field}.profile is not a known node profile")
    if value["target_agent"] != PROFILES[value["profile"]].target_agent:
        raise AiLinkError(
            f"{field}.target_agent disagrees with the profile it names; a binding "
            "may not describe a provider its machine class does not run"
        )
    check_int(
        value["route_generation"],
        f"{field}.route_generation",
        minimum=1,
        maximum=2**31 - 1,
    )
    return value


# --------------------------------------------------------------------------
# packet
# --------------------------------------------------------------------------

TARGETED_TEST_POLICY = "targeted-v1"
TARGETED_TEST_FEATURE = "targeted_test_policy"

PACKET_FIELDS = {
    "schema_version",
    "task_id",
    "created_at",
    "mode",
    "execution_profile",
    "model",
    *PROFILE_BINDING_FIELDS,
    "test_policy",
    "repo",
    "repo_identity",
    "base_sha",
    "source_agent",
    "source_host",
    "target_agent",
    "target_host",
    "lane",
    "scope",
    "memory_policy",
    "prompt",
    "prompt_sha256",
    "branch",
    "worktree",
    "result_path",
    "parent_task_id",
    "delegation_depth",
    "max_attempts",
    "dedupe_key",
    "provider_policy",
    "fallback_lanes",
    "binding_facts",
    "handoff_expected_sha256",
    "delegated_implement_intent",
    "delegation_authority",
    "effect_class",
    "delegation_submitter_role",
    "delegation_submitter_task_id",
    "result_channel",
}
PACKET_FIELDS |= DOT_FIELDS | {DOT_MODE_FIELD}
PACKET_OPTIONAL_FIELDS = {
    *DOT_FIELDS,
    DOT_MODE_FIELD,
    "execution_profile",
    "model",
    *PROFILE_BINDING_FIELDS,
    "test_policy",
    "handoff_expected_sha256",
    "delegated_implement_intent",
    "delegation_authority",
    "effect_class",
    "delegation_submitter_role",
    "delegation_submitter_task_id",
    "result_channel",
}

BINDING_FACT_FIELDS = {
    "canonical_remote",
    "repo_path",
    "base_sha_present",
    "worktree_dirty",
}


def validate_binding_facts(value: Any, field: str = "binding_facts") -> dict[str, Any]:
    check_keys(value, field, BINDING_FACT_FIELDS)
    check_text(value["canonical_remote"], f"{field}.canonical_remote", allow_empty=True)
    check_text(value["repo_path"], f"{field}.repo_path")
    check_bool(value["base_sha_present"], f"{field}.base_sha_present")
    check_bool(value["worktree_dirty"], f"{field}.worktree_dirty")
    return value


def validate_test_policy(
    value: Any, mode: str, execution_profile: str, field: str = "test_policy"
) -> str:
    from .investigator import SPARK_APPLY

    if value != TARGETED_TEST_POLICY:
        raise AiLinkError(f"{field} is not a known test policy")
    if mode != "implement" or execution_profile == SPARK_APPLY:
        raise AiLinkError(f"{field} requires non-Spark implement mode")
    return TARGETED_TEST_POLICY


def validate_packet(packet: Any, field: str = "packet") -> dict[str, Any]:
    if not isinstance(packet, dict):
        raise AiLinkError(f"{field} must be an object")
    unexpected = set(packet) - PACKET_FIELDS
    missing = (PACKET_FIELDS - PACKET_OPTIONAL_FIELDS) - set(packet)
    if unexpected or missing:
        detail = []
        if missing:
            detail.append("missing: " + ", ".join(sorted(missing)))
        if unexpected:
            detail.append("unexpected: " + ", ".join(sorted(unexpected)))
        raise AiLinkError(f"{field} has invalid fields ({'; '.join(detail)})")
    if packet["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"{field}.schema_version must be {SCHEMA_VERSION}")
    if not isinstance(packet["task_id"], str) or not TASK_ID_RE.fullmatch(packet["task_id"]):
        raise AiLinkError(f"{field}.task_id is not a valid task id")
    parse_iso(packet["created_at"], f"{field}.created_at")
    mode = check_choice(packet["mode"], f"{field}.mode", MODES)
    if any(key in packet for key in PROFILE_BINDING_FIELDS):
        name = packet.get("node_execution_profile")
        if not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name):
            raise AiLinkError(f"{field}.node_execution_profile is malformed")
        check_hex64(packet.get("node_execution_profile_sha256"), f"{field}.node_execution_profile_sha256")
        if packet.get("fallback_lanes"):
            raise AiLinkError("node execution profiles are bound to a single target")
    if "test_policy" in packet:
        validate_test_policy(
            packet["test_policy"], mode, packet.get("execution_profile", "packet-review"),
            f"{field}.test_policy",
        )
    from .investigator import validate_model, validate_profile_contract
    if "model" in packet and packet["model"] is None:
        raise AiLinkError("model cannot be null")
    model = packet.get("model")
    if packet["target_agent"] == "claude" and model is not None:
        from .node_contract import CLAUDE_PROFILES, valid_claude_model

        if ("node_execution_profile" not in packet or not valid_claude_model(model)
                or packet.get("execution_profile", "packet-review") not in CLAUDE_PROFILES):
            raise AiLinkError("an exact Claude model requires a Claude node execution profile")
    else:
        validate_model(packet.get("execution_profile", "packet-review"), model)
    validate_profile_contract(
        packet.get("execution_profile", "packet-review"),
        mode=mode,
        target_agent=str(packet["target_agent"]),
        target_host=str(packet["target_host"]),
        lane=str(packet["lane"]),
        scope=packet["scope"],
        memory_policy=str(packet["memory_policy"]),
        fallback_lanes=packet["fallback_lanes"],
        provider_policy=str(packet["provider_policy"]),
        field=f"{field}.execution_profile",
    )
    if "effect_class" in packet:
        expected_effect = {"implement": "repo_write_scoped", "dot": "personal_message"}.get(mode, "repo_read_only")
        if packet["effect_class"] != expected_effect:
            raise AiLinkError(f"{field}.effect_class differs from its task mode")
    if "delegation_submitter_role" in packet:
        check_choice(
            packet["delegation_submitter_role"],
            f"{field}.delegation_submitter_role",
            (
                "owner-root", "standing-root", "standing-coordinator",
                "managed-provider", "ancestor-coordinator",
            ),
        )
    if "delegation_submitter_task_id" in packet:
        submitter = packet["delegation_submitter_task_id"]
        if not isinstance(submitter, str) or not TASK_ID_RE.fullmatch(submitter):
            raise AiLinkError(f"{field}.delegation_submitter_task_id is malformed")
    check_name(packet["repo"], f"{field}.repo")
    check_text(packet["repo_identity"], f"{field}.repo_identity")
    check_sha(packet["base_sha"], f"{field}.base_sha")
    source = check_choice(packet["source_agent"], f"{field}.source_agent", SOURCE_AGENTS)
    target = check_choice(packet["target_agent"], f"{field}.target_agent", TARGET_AGENTS)
    check_name(packet["source_host"], f"{field}.source_host")
    check_name(packet["target_host"], f"{field}.target_host")
    # A peer may ask a fresh session of the same provider on the same host for
    # an independent review.  Task-tree loops are prevented by immutable task
    # IDs, an existing parent, exact depth and root lineage; provider equality
    # is not a graph cycle.
    lane = packet["lane"]
    check_lane_name(lane, f"{field}.lane")
    if lane in LANES:
        if LANES[lane].target_agent != target or LANES[lane].host != packet["target_host"]:
            raise AiLinkError(f"{field}.lane does not match the declared target")
    else:
        # A lane an inventory generation added.  There is no table to consult
        # here — and there must not be, or this packet would stop validating the
        # day that node is retired — so the lane must be the *derived* name for
        # the target it claims.  That keeps lane and target in agreement without
        # making a durable record depend on today's topology.
        from .lanes import lane_for

        if lane != lane_for(target, packet["target_host"]):
            raise AiLinkError(
                f"{field}.lane {lane!r} is not the lane name of "
                f"{target}@{packet['target_host']}"
            )

    scope = packet["scope"]
    if not isinstance(scope, list) or len(scope) > MAX_SCOPE_ENTRIES:
        raise AiLinkError(f"{field}.scope must be a list of at most {MAX_SCOPE_ENTRIES} entries")
    for index, entry in enumerate(scope):
        relative_path_entry(entry, f"{field}.scope[{index}]")
    if scope != sorted(set(scope)):
        raise AiLinkError(f"{field}.scope must be sorted and unique")

    policy = check_choice(packet["memory_policy"], f"{field}.memory_policy", MEMORY_POLICIES)
    # Packet replay precedes route binding. Only the built-in checkout can bind memory.
    from .topology import recorded_kind
    if policy != "clean" and not recorded_kind(lane).coordinator_checkout():
        raise AiLinkError(f"{field}: only a Claude target may bind project memory")
    if mode in ("review", "build") and policy != "clean":
        raise AiLinkError(
            f"{field}: {mode} runs stateless so its judgement cannot depend on private memory"
        )

    prompt_limit = MAX_COMMAND_BYTES if mode == "build" else MAX_PROMPT_BYTES
    prompt = check_text(
        packet["prompt"], f"{field}.prompt", max_bytes=prompt_limit, allow_newlines=mode != "build"
    )
    if mode == "dot":
        if (
            not DOT_FIELDS.issubset(packet)
            or (target, packet["target_host"], lane) != ("codex", CODEX_MAC, MAC_CODEX)
            or scope or packet["fallback_lanes"] or policy != "clean"
            or packet["max_attempts"] != 1 or packet.get("delegated_implement_intent")
            or packet.get("effect_class") != "personal_message"
            or packet.get("execution_profile", "packet-review") != "packet-review"
            or any(key in packet for key in PROFILE_BINDING_FIELDS)
            or not re.fullmatch(r"[0-9a-f]{8}", str(packet["dot_session"]))
        ):
            raise AiLinkError("invalid Dot task contract")
        check_hex64(packet["dot_request_sha256"], f"{field}.dot_request_sha256")
        if DOT_MODE_FIELD in packet:
            check_choice(packet[DOT_MODE_FIELD], f"{field}.{DOT_MODE_FIELD}", DOT_MODES)
        # Replay pre-existing approvals with their original wait and packet hash.
        dot_options(prompt, packet["dot_wait"], packet["dot_reply_to"], packet["dot_category"],
                    legacy=DOT_MODE_FIELD not in packet, stored=True)
    elif (DOT_FIELDS | {DOT_MODE_FIELD}).intersection(packet):
        raise AiLinkError("Dot fields require Dot mode")
    if packet["prompt_sha256"] != sha256_text(prompt):
        raise AiLinkError(f"{field}.prompt_sha256 does not match the prompt")

    if mode in WRITE_MODES:
        check_text(packet["branch"], f"{field}.branch")
        check_text(packet["worktree"], f"{field}.worktree")
    elif packet["branch"] is not None or packet["worktree"] is not None:
        raise AiLinkError(f"{field}: read-only modes must not carry a branch or worktree")

    if packet["result_path"] != RESULT_PATH:
        raise AiLinkError(f"{field}.result_path must be {RESULT_PATH}")
    if "result_channel" in packet:
        from .resultfile import KZ_RESULT_CHANNELS, kz_result_channel

        channel = check_choice(
            packet["result_channel"], f"{field}.result_channel", KZ_RESULT_CHANNELS
        )
        expected_channel = kz_result_channel(
            mode=mode,
            target_agent=target,
            target_host=packet["target_host"],
            delegation_authority=packet.get("delegation_authority"),
        )
        if channel != expected_channel:
            raise AiLinkError(
                f"{field}.result_channel differs from the server-derived provider boundary"
            )

    parent = packet["parent_task_id"]
    if parent is not None and not TASK_ID_RE.fullmatch(str(parent)):
        raise AiLinkError(f"{field}.parent_task_id is malformed")
    depth = check_int(
        packet["delegation_depth"], f"{field}.delegation_depth", minimum=0, maximum=MAX_DELEGATION_DEPTH
    )
    if (parent is None) != (depth == 0):
        raise AiLinkError(f"{field}: delegation_depth must be 0 exactly when there is no parent")
    check_int(packet["max_attempts"], f"{field}.max_attempts", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_choice(packet["provider_policy"], f"{field}.provider_policy", PROVIDER_POLICIES)
    fallbacks = packet["fallback_lanes"]
    if not isinstance(fallbacks, list) or len(fallbacks) > 4:
        raise AiLinkError(f"{field}.fallback_lanes must be a list of at most 4 lanes")
    for index, name in enumerate(fallbacks):
        if name not in LANES:
            raise AiLinkError(f"{field}.fallback_lanes[{index}] is not a known lane")
        if name == packet["lane"]:
            raise AiLinkError(f"{field}.fallback_lanes must not repeat the primary lane")
    if len(set(fallbacks)) != len(fallbacks):
        raise AiLinkError(f"{field}.fallback_lanes must be unique")
    if "test_policy" in packet and (
        (packet["target_agent"], packet["target_host"], packet["lane"])
        != ("codex", CODEX_MAC, MAC_CODEX)
        or fallbacks
    ):
        raise AiLinkError(f"{field}.test_policy requires the {MAC_CODEX} lane without fallback")
    if packet["dedupe_key"] is not None:
        check_text(packet["dedupe_key"], f"{field}.dedupe_key", max_bytes=256)
    if packet.get("handoff_expected_sha256") is not None:
        check_hex64(
            packet.get("handoff_expected_sha256"),
            f"{field}.handoff_expected_sha256",
        )
        if mode != "implement":
            raise AiLinkError(f"{field}.handoff_expected_sha256 requires implement mode")
    if "delegated_implement_intent" in packet:
        check_bool(
            packet["delegated_implement_intent"],
            f"{field}.delegated_implement_intent",
        )
    if "delegation_authority" in packet:
        authority = validate_delegation_grant(
            packet["delegation_authority"], f"{field}.delegation_authority"
        )
        if authority["repo"] != packet["repo"]:
            raise AiLinkError(f"{field}.delegation_authority names another repository")
        if authority["repo_identity"] != packet["repo_identity"]:
            raise AiLinkError(f"{field}.delegation_authority changed repository identity")
        if not parent and authority["root_task_id"] != packet["task_id"]:
            raise AiLinkError(f"{field}: a root authority must name its own task")
        if parent and authority["root_task_id"] == packet["task_id"]:
            raise AiLinkError(f"{field}: a descendant cannot become a new authority root")
    validate_binding_facts(packet["binding_facts"], f"{field}.binding_facts")
    return packet


def packet_sha256(packet: dict[str, Any]) -> str:
    return hash_object(packet)


# --------------------------------------------------------------------------
# payload validators
# --------------------------------------------------------------------------


def _validate_preflight_report(value: Any, field: str) -> None:
    check_keys(value, field, {"ok", "host", "checked_at", "checks", "facts"})
    check_bool(value["ok"], f"{field}.ok")
    check_name(value["host"], f"{field}.host")
    parse_iso(value["checked_at"], f"{field}.checked_at")
    checks = value["checks"]
    if not isinstance(checks, list) or not checks or len(checks) > 64:
        raise AiLinkError(f"{field}.checks must be a non-empty bounded list")
    for index, check in enumerate(checks):
        check_keys(check, f"{field}.checks[{index}]", {"name", "ok", "detail"})
        check_name(check["name"], f"{field}.checks[{index}].name")
        check_bool(check["ok"], f"{field}.checks[{index}].ok")
        check_text(check["detail"], f"{field}.checks[{index}].detail", allow_empty=True)
    facts = value["facts"]
    if not isinstance(facts, dict) or len(facts) > 32:
        raise AiLinkError(f"{field}.facts must be a bounded object")


def _validate_prepared(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet", "packet_sha256", "preflight"})
    packet = validate_packet(payload["packet"])
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    if payload["packet_sha256"] != packet_sha256(packet):
        raise AiLinkError("payload.packet_sha256 does not match the packet")
    _validate_preflight_report(payload["preflight"], "payload.preflight")


def _validate_approval_requested(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet_sha256", "requested_by", "channel"})
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_choice(payload["requested_by"], "payload.requested_by", SOURCE_AGENTS)
    check_choice(payload["channel"], "payload.channel", ("cli", "telegram"))


def _validate_run_authorized(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet_sha256", "authorized_by", "request_id", "priority"})
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    if payload["authorized_by"] != "owner":
        raise AiLinkError("only the owner may preauthorize execution")
    check_text(payload["request_id"], "payload.request_id", max_bytes=256)
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)


def _validate_delegated_authorized(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"packet_sha256", "authorized_by", "policy", "request_id", "priority"},
    )
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    if payload["authorized_by"] != "claude":
        raise AiLinkError("delegated authorization must come from Claude")
    if payload["policy"] != "claude-codex-implement-v1":
        raise AiLinkError("unknown delegated authorization policy")
    check_text(payload["request_id"], "payload.request_id", max_bytes=256)
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)


def _validate_inherited_authorized(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "packet_sha256",
            "authorized_by",
            "policy",
            "origin",
            "authority_root_task_id",
            "parent_task_id",
            "request_id",
            "priority",
        },
        optional={"submitted_by_principal", "submitted_by_task_id", "submission_role"},
    )
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_choice(payload["authorized_by"], "payload.authorized_by", SOURCE_AGENTS)
    if payload["authorized_by"] == "owner":
        raise AiLinkError("inherited authorization is an agent/standing-policy decision")
    if payload["policy"] != DELEGATION_POLICY_ID:
        raise AiLinkError("unknown inherited delegation policy")
    check_choice(payload["origin"], "payload.origin", DELEGATION_ORIGINS)
    if not isinstance(payload["authority_root_task_id"], str) or not TASK_ID_RE.fullmatch(
        payload["authority_root_task_id"]
    ):
        raise AiLinkError("payload.authority_root_task_id is malformed")
    parent = payload["parent_task_id"]
    if parent is not None and (
        not isinstance(parent, str) or not TASK_ID_RE.fullmatch(parent)
    ):
        raise AiLinkError("payload.parent_task_id is malformed")
    if payload["origin"] == "owner" and parent is None:
        raise AiLinkError("owner-root authority is activated only by owner events")
    if payload["origin"] == "standing-policy" and parent is None:
        if payload["authority_root_task_id"] == "":  # pragma: no cover - regex above
            raise AiLinkError("standing root authority is unbound")
    check_text(payload["request_id"], "payload.request_id", max_bytes=256)
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)
    if "submitted_by_principal" in payload:
        check_text(payload["submitted_by_principal"], "payload.submitted_by_principal")
    if "submitted_by_task_id" in payload:
        if not isinstance(payload["submitted_by_task_id"], str) or not TASK_ID_RE.fullmatch(
            payload["submitted_by_task_id"]
        ):
            raise AiLinkError("payload.submitted_by_task_id is malformed")
    if "submission_role" in payload:
        check_choice(
            payload["submission_role"],
            "payload.submission_role",
            (
                "standing-root", "standing-coordinator", "managed-provider",
                "ancestor-coordinator",
            ),
        )


def _validate_child_linked(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "child_task_id",
            "child_packet_sha256",
            "authority_root_task_id",
            "policy",
            "mode",
            "scope",
        },
    )
    if not isinstance(payload["child_task_id"], str) or not TASK_ID_RE.fullmatch(
        payload["child_task_id"]
    ):
        raise AiLinkError("payload.child_task_id is malformed")
    check_hex64(payload["child_packet_sha256"], "payload.child_packet_sha256")
    if not isinstance(payload["authority_root_task_id"], str) or not TASK_ID_RE.fullmatch(
        payload["authority_root_task_id"]
    ):
        raise AiLinkError("payload.authority_root_task_id is malformed")
    if payload["policy"] != DELEGATION_POLICY_ID:
        raise AiLinkError("child link uses an unknown delegation policy")
    check_choice(payload["mode"], "payload.mode", ("ask", "review", "implement"))
    check_string_list(payload["scope"], "payload.scope", max_items=MAX_SCOPE_ENTRIES)


def _validate_child_completed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "child_task_id",
            "child_packet_sha256",
            "terminal_status",
            "result_id",
            "result_sha256",
        },
        optional={"attempt"},
    )
    if not isinstance(payload["child_task_id"], str) or not TASK_ID_RE.fullmatch(
        payload["child_task_id"]
    ):
        raise AiLinkError("payload.child_task_id is malformed")
    check_hex64(payload["child_packet_sha256"], "payload.child_packet_sha256")
    check_choice(payload["terminal_status"], "payload.terminal_status", tuple(TERMINAL_STATES))
    if "attempt" in payload:
        check_int(
            payload["attempt"], "payload.attempt", minimum=0, maximum=MAX_ATTEMPTS_LIMIT
        )
    if payload["result_id"] is not None:
        if not isinstance(payload["result_id"], str) or not RESULT_ID_RE.fullmatch(
            payload["result_id"]
        ):
            raise AiLinkError("payload.result_id is malformed")
    if payload["result_sha256"] is not None:
        check_hex64(payload["result_sha256"], "payload.result_sha256")


def _validate_scope_blocked(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"repo", "scope", "conflicting_task_ids"})
    check_name(payload["repo"], "payload.repo")
    check_string_list(payload["scope"], "payload.scope", max_items=MAX_SCOPE_ENTRIES)
    conflicts = check_string_list(
        payload["conflicting_task_ids"], "payload.conflicting_task_ids", max_items=32
    )
    if not conflicts or conflicts != sorted(set(conflicts)):
        raise AiLinkError("payload.conflicting_task_ids must be non-empty, sorted and unique")
    for task_id in conflicts:
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError("payload.conflicting_task_ids contains a malformed task")


def _validate_preauthorized_queued(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet_sha256", "request_id", "priority", "attempt", "lane", "authorization_sha256"})
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_text(payload["request_id"], "payload.request_id", max_bytes=256)
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_hex64(payload["authorization_sha256"], "payload.authorization_sha256")


def _validate_approved(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet_sha256", "approved_by", "channel", "approval_id"})
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    if payload["approved_by"] != "owner":
        raise AiLinkError("only the owner may approve a task")
    check_choice(payload["channel"], "payload.channel", ("cli", "telegram"))
    check_hex64(payload["approval_id"], "payload.approval_id")


def _validate_queued(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"lane", "priority", "attempt", "reason"})
    check_lane_name(payload["lane"], "payload.lane")
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_choice(payload["reason"], "payload.reason", ("approved", "lease_expired", "owner_retry"))


def _validate_claimed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"lease_id", "lease_owner", "expires_at", "attempt", "lane", "gate"},
        optional={"route"},
    )
    if "route" in payload:
        validate_route_binding(payload["route"])
    check_hex64(payload["lease_id"], "payload.lease_id")
    check_text(payload["lease_owner"], "payload.lease_owner", max_bytes=256)
    parse_iso(payload["expires_at"], "payload.expires_at")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    gate = payload["gate"]
    check_keys(gate, "payload.gate", {"ok", "detail", "facts"})
    check_bool(gate["ok"], "payload.gate.ok")
    if not gate["ok"]:
        raise AiLinkError("a task may only be claimed after its resource gate passes")
    check_text(gate["detail"], "payload.gate.detail", max_bytes=1024, allow_empty=True)
    if not isinstance(gate["facts"], dict) or len(gate["facts"]) > 16:
        raise AiLinkError("payload.gate.facts must be a bounded object")


def _validate_reclaimed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "lease_id",
            "previous_lease_id",
            "lease_owner",
            "expires_at",
            "attempt",
            "lane",
            "gate",
        },
        optional={"route"},
    )
    check_hex64(payload["previous_lease_id"], "payload.previous_lease_id")
    _validate_claimed({key: value for key, value in payload.items() if key != "previous_lease_id"})


def _validate_execution_started(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"lease_id", "executor", "attempt", "plan_sha256"})
    check_hex64(payload["lease_id"], "payload.lease_id")
    check_choice(payload["executor"], "payload.executor", ("plan", "fake", "live"))
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_hex64(payload["plan_sha256"], "payload.plan_sha256")


def _validate_lease_renewed(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"lease_id", "expires_at"})
    check_hex64(payload["lease_id"], "payload.lease_id")
    parse_iso(payload["expires_at"], "payload.expires_at")


def _validate_lease_expired(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"lease_id", "observed_at", "reason", "attempt"})
    check_hex64(payload["lease_id"], "payload.lease_id")
    parse_iso(payload["observed_at"], "payload.observed_at")
    check_text(payload["reason"], "payload.reason")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)


def _validate_terminal_transfer_pending(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"attempt", "lane", "receipt_sha256", "detail"})
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")
    check_text(payload["detail"], "payload.detail", max_bytes=4096)


def _validate_memory_snapshot(payload: dict[str, Any]) -> None:
    """The ledger records a receipt for the memory, never the memory.

    Paths and content stay out of durable history on purpose: a replayable log
    of what an agent privately remembered would be a worse leak than the memory
    directory itself. The selection hash is enough to prove later that a given
    snapshot is the one a task actually ran with.
    """
    check_keys(
        payload,
        "payload",
        {"policy", "status", "provider", "snapshot_sha256", "receipt", "reason"},
    )
    check_choice(payload["policy"], "payload.policy", MEMORY_POLICIES)
    check_choice(
        payload["status"], "payload.status", ("bound", "unavailable", "disabled", "rejected")
    )
    check_text(payload["provider"], "payload.provider", max_bytes=64)
    check_text(payload["reason"], "payload.reason", max_bytes=1024, allow_empty=True)
    if payload["status"] != "bound":
        if payload["snapshot_sha256"] is not None or payload["receipt"] is not None:
            raise AiLinkError("an unbound memory result must not carry a receipt")
        return
    check_hex64(payload["snapshot_sha256"], "payload.snapshot_sha256")
    receipt = payload["receipt"]
    check_keys(
        receipt,
        "payload.receipt",
        {
            "selection",
            "index_sha256",
            "selection_sha256",
            "file_count",
            "total_bytes",
            "binding",
        },
    )
    check_choice(receipt["selection"], "payload.receipt.selection", ("curated-index",))
    check_hex64(receipt["index_sha256"], "payload.receipt.index_sha256")
    check_hex64(receipt["selection_sha256"], "payload.receipt.selection_sha256")
    if receipt["selection_sha256"] != payload["snapshot_sha256"]:
        raise AiLinkError("payload.receipt.selection_sha256 must match snapshot_sha256")
    check_int(receipt["file_count"], "payload.receipt.file_count", minimum=1, maximum=512)
    check_int(
        receipt["total_bytes"], "payload.receipt.total_bytes", minimum=0, maximum=8 * 1024 * 1024
    )
    check_choice(
        receipt["binding"],
        "payload.receipt.binding",
        ("read_only_snapshot", "pending_live_binding"),
    )


def _validate_session_started(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"adapter", "session_id", "workdir", "plan_sha256", "executor"},
        optional={
            "acceptance_plan_sha256",
            "acceptance_lease_id",
            "acceptance_lease_owner",
            "result_generation",
        },
    )
    check_text(payload["adapter"], "payload.adapter", max_bytes=64)
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_text(payload["workdir"], "payload.workdir")
    check_hex64(payload["plan_sha256"], "payload.plan_sha256")
    check_choice(payload["executor"], "payload.executor", ("plan", "fake", "live"))
    if "result_generation" in payload:
        check_int(
            payload["result_generation"],
            "payload.result_generation",
            minimum=1,
            maximum=99,
        )
    acceptance_fields = {
        "acceptance_plan_sha256",
        "acceptance_lease_id",
        "acceptance_lease_owner",
    }
    present = acceptance_fields & set(payload)
    if present and present != acceptance_fields:
        raise AiLinkError("payload must carry the complete remote acceptance fence")
    if present:
        check_hex64(
            payload["acceptance_plan_sha256"],
            "payload.acceptance_plan_sha256",
        )
        check_hex64(payload["acceptance_lease_id"], "payload.acceptance_lease_id")
        check_text(
            payload["acceptance_lease_owner"],
            "payload.acceptance_lease_owner",
            max_bytes=256,
        )


def _validate_handoff_uploaded(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "packet_sha256",
            "blob_sha256",
            "blob_bytes",
            "bundle_sha256",
            "checkpoint_sha256",
            "tree_sha256",
            "base_sha",
            "source_head_sha",
            "source_branch",
            "repository",
        },
    )
    for field in (
        "packet_sha256",
        "blob_sha256",
        "bundle_sha256",
        "checkpoint_sha256",
        "tree_sha256",
    ):
        check_hex64(payload[field], f"payload.{field}")
    check_int(payload["blob_bytes"], "payload.blob_bytes", minimum=1, maximum=24 * 1024 * 1024)
    check_sha(payload["base_sha"], "payload.base_sha")
    check_sha(payload["source_head_sha"], "payload.source_head_sha")
    check_text(payload["source_branch"], "payload.source_branch", max_bytes=256)
    check_name(payload["repository"], "payload.repository")


def _validate_handoff_restored(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt",
            "packet_sha256",
            "blob_sha256",
            "bundle_sha256",
            "bundle_document_sha256",
            "restore_receipt_sha256",
        },
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    for field in (
        "packet_sha256",
        "blob_sha256",
        "bundle_sha256",
        "bundle_document_sha256",
        "restore_receipt_sha256",
    ):
        check_hex64(payload[field], f"payload.{field}")


def _validate_target_preflight(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt",
            "packet_sha256",
            "target_host",
            "provider",
            "ok",
            "checked_at",
            "receipt_sha256",
            "receipt",
            "binding_facts",
            "detail",
        },
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_name(payload["target_host"], "payload.target_host")
    check_name(payload["provider"], "payload.provider")
    check_bool(payload["ok"], "payload.ok")
    parse_iso(payload["checked_at"], "payload.checked_at")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")
    # Diagnostic text may include a sanitized git stderr. Newlines are
    # allowed so a historical receipt cannot poison ledger reads.
    check_text(
        payload["detail"],
        "payload.detail",
        max_bytes=4096,
        allow_empty=True,
        allow_newlines=True,
    )
    receipt = payload["receipt"]
    if not isinstance(receipt, dict) or len(receipt) > 32:
        raise AiLinkError("payload.receipt must be a bounded object")
    if hash_object(receipt) != payload["receipt_sha256"]:
        raise AiLinkError("payload.receipt_sha256 does not match the target receipt")
    facts = payload["binding_facts"]
    if not isinstance(facts, dict) or len(facts) > 32:
        raise AiLinkError("payload.binding_facts must be a bounded object")


def _validate_target_preflight_recovery(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"attempt", "packet_sha256", "receipt_sha256", "reason"},
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")
    check_choice(
        payload["reason"],
        "payload.reason",
        ("stranded_exact_base_export_preflight",),
    )


def _validate_target_preflight_deferred(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt",
            "packet_sha256",
            "failure_count",
            "retry_at",
            "detail",
            "exit_code",
        },
        optional={"capacity_wait"},
    )
    if "capacity_wait" in payload and type(payload["capacity_wait"]) is not bool:
        raise AiLinkError("payload.capacity_wait must be boolean")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")
    check_int(
        payload["failure_count"],
        "payload.failure_count",
        minimum=1,
        maximum=1000000,
    )
    parse_iso(payload["retry_at"], "payload.retry_at")
    check_text(payload["detail"], "payload.detail", max_bytes=4096)
    check_int(payload["exit_code"], "payload.exit_code", minimum=1, maximum=255)


def _validate_retry_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"reason", "requested_by", "attempt", "lane", "priority"},
        optional={"delegated_implement_intent"},
    )
    check_text(payload["reason"], "payload.reason", max_bytes=4096)
    check_text(payload["requested_by"], "payload.requested_by", max_bytes=128)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_name(payload["lane"], "payload.lane")
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)
    if "delegated_implement_intent" in payload:
        check_bool(
            payload["delegated_implement_intent"],
            "payload.delegated_implement_intent",
        )


def _validate_prompt_delivered(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"adapter", "session_id", "prompt_sha256", "delivery"})
    check_text(payload["adapter"], "payload.adapter", max_bytes=64)
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_hex64(payload["prompt_sha256"], "payload.prompt_sha256")
    check_choice(payload["delivery"], "payload.delivery", ("stdin",))


def _validate_prompt_accepted(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"adapter", "session_id", "prompt_sha256", "delivery_id", "receipt_sha256"},
    )
    check_text(payload["adapter"], "payload.adapter", max_bytes=64)
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_hex64(payload["prompt_sha256"], "payload.prompt_sha256")
    check_hex64(payload["delivery_id"], "payload.delivery_id")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")


def _validate_prompt_delivery_deferred(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"attempt", "failure_count", "detail"})
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_int(payload["failure_count"], "payload.failure_count", minimum=1, maximum=1000)
    check_text(payload["detail"], "payload.detail", max_bytes=1024)


def _validate_provider_start_deferred(payload: dict[str, Any]) -> None:
    required = {"attempt", "failure_count", "detail", "endpoint_state"}
    check_keys(payload, "payload", required, optional={"deadline_at", "capacity_wait"})
    if "capacity_wait" in payload and type(payload["capacity_wait"]) is not bool:
        raise AiLinkError("payload.capacity_wait must be boolean")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_int(payload["failure_count"], "payload.failure_count", minimum=1, maximum=1000000)
    check_text(payload["detail"], "payload.detail", max_bytes=1024)
    check_choice(
        payload["endpoint_state"],
        "payload.endpoint_state",
        (
            "absent", "prepared", "starting", "crashed", "unreachable",
            "ambiguous", "invalid-binding",
        ),
    )
    deadline = payload.get("deadline_at")
    if deadline is not None:
        check_int(deadline, "payload.deadline_at", minimum=1, maximum=2**63 - 1)


def _validate_provider_start_reconcile_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"attempt", "lane", "endpoint_state", "reason", "result_id"},
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_text(payload["endpoint_state"], "payload.endpoint_state", max_bytes=64)
    check_text(payload["reason"], "payload.reason", max_bytes=4096)
    if not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")


def _validate_provider_start_reconcile_completed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt", "lane", "provider", "remote_state", "receipt_sha256",
            "reason", "result_id",
        },
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_choice(payload["provider"], "payload.provider", ("codex",))
    check_choice(
        payload["remote_state"],
        "payload.remote_state",
        ("absent", "already-terminal", "cancelled", "unconfirmed"),
    )
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")
    check_text(payload["reason"], "payload.reason", max_bytes=4096)
    if not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")


def _validate_answers_delivered(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"session_id", "delivery_id", "question_ids", "result_generation"},
    )
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_hex64(payload["delivery_id"], "payload.delivery_id")
    questions = payload["question_ids"]
    if not isinstance(questions, list) or not questions or len(questions) > 16:
        raise AiLinkError("payload.question_ids must be a non-empty bounded list")
    for index, identifier in enumerate(questions):
        if not QUESTION_ID_RE.fullmatch(str(identifier)):
            raise AiLinkError(f"payload.question_ids[{index}] is malformed")
    if len(set(questions)) != len(questions):
        raise AiLinkError("payload.question_ids must be unique")
    check_int(payload["result_generation"], "payload.result_generation", minimum=2, maximum=99)


def _validate_worker_run_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload, "payload", {"challenge_id", "worker", "argv", "input_sha256", "requested_at"}
    )
    if not CHALLENGE_ID_RE.fullmatch(str(payload["challenge_id"])):
        raise AiLinkError("payload.challenge_id is malformed")
    check_name(payload["worker"], "payload.worker")
    argv = check_string_list(payload["argv"], "payload.argv", max_items=MAX_ARGV_ITEMS)
    if not argv:
        raise AiLinkError("payload.argv must not be empty")
    check_hex64(payload["input_sha256"], "payload.input_sha256")
    parse_iso(payload["requested_at"], "payload.requested_at")


def _validate_evidence_receipt(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"receipt"})
    receipt = payload["receipt"]
    check_keys(receipt, "payload.receipt", {
        "schema_version", "receipt_id", "root_task_id", "task_id", "attempt",
        "profile", "policy_id", "operation", "target", "request_sha256",
        "result_sha256", "recorded_at", "result",
    })
    if receipt["schema_version"] != 1 or not str(receipt["receipt_id"]).startswith("ev-"):
        raise AiLinkError("evidence receipt schema/id is malformed")
    for field in ("root_task_id", "task_id"):
        if not TASK_ID_RE.fullmatch(str(receipt[field])):
            raise AiLinkError(f"payload.receipt.{field} is malformed")
    check_int(receipt["attempt"], "payload.receipt.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_choice(receipt["profile"], "payload.receipt.profile", ("investigate-readonly",))
    check_text(receipt["policy_id"], "payload.receipt.policy_id", max_bytes=128)
    check_choice(receipt["operation"], "payload.receipt.operation", ("health", "service", "network", "database"))
    check_text(receipt["target"], "payload.receipt.target", max_bytes=64)
    check_hex64(receipt["request_sha256"], "payload.receipt.request_sha256")
    check_hex64(receipt["result_sha256"], "payload.receipt.result_sha256")
    parse_iso(receipt["recorded_at"], "payload.receipt.recorded_at")
    check_text(receipt["result"], "payload.receipt.result", max_bytes=64 * 1024, allow_newlines=True)


def _validate_worker_receipt(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"receipt", "receipt_sha256"})
    receipt = payload["receipt"]
    check_keys(
        receipt,
        "payload.receipt",
        {
            "challenge_id",
            "worker",
            "argv",
            "input_sha256",
            "started_at",
            "finished_at",
            "exit_code",
            "output_sha256",
            "output_bytes",
            "artifact_sha256",
            "produced_by",
            "mac",
        },
    )
    if not CHALLENGE_ID_RE.fullmatch(str(receipt["challenge_id"])):
        raise AiLinkError("payload.receipt.challenge_id is malformed")
    check_name(receipt["worker"], "payload.receipt.worker")
    check_string_list(receipt["argv"], "payload.receipt.argv", max_items=MAX_ARGV_ITEMS)
    check_hex64(receipt["input_sha256"], "payload.receipt.input_sha256")
    parse_iso(receipt["started_at"], "payload.receipt.started_at")
    parse_iso(receipt["finished_at"], "payload.receipt.finished_at")
    check_int(receipt["exit_code"], "payload.receipt.exit_code", minimum=-255, maximum=255)
    check_hex64(receipt["output_sha256"], "payload.receipt.output_sha256")
    check_int(receipt["output_bytes"], "payload.receipt.output_bytes", minimum=0, maximum=1 << 34)
    if receipt["artifact_sha256"] is not None:
        check_hex64(receipt["artifact_sha256"], "payload.receipt.artifact_sha256")
    if receipt["produced_by"] != "ai-link-worker-receipt":
        raise AiLinkError("a worker receipt must be produced by the receipt writer")
    check_hex64(receipt["mac"], "payload.receipt.mac")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")
    unsigned = {key: value for key, value in receipt.items() if key != "mac"}
    if payload["receipt_sha256"] != hash_object(unsigned):
        raise AiLinkError("payload.receipt_sha256 does not match the receipt")


def _validate_question(payload: dict[str, Any]) -> None:
    """Every recorded question blocks.

    A question that does not stop the run is a log line, not durable state. The
    ledger carries the ones an owner must answer before work continues,
    including destructive and scope-expanding requests.
    """
    check_keys(payload, "payload", {"question_id", "text", "asked_by", "kind"})
    if not QUESTION_ID_RE.fullmatch(str(payload["question_id"])):
        raise AiLinkError("payload.question_id is malformed")
    check_text(payload["text"], "payload.text", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    check_choice(payload["asked_by"], "payload.asked_by", TARGET_AGENTS)
    check_choice(payload["kind"], "payload.kind", QUESTION_KINDS)


def _validate_answer(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"question_id", "text", "answered_by"})
    if not QUESTION_ID_RE.fullmatch(str(payload["question_id"])):
        raise AiLinkError("payload.question_id is malformed")
    check_text(payload["text"], "payload.text", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    if payload["answered_by"] != "owner" and not TASK_ID_RE.fullmatch(str(payload["answered_by"])):
        raise AiLinkError("answer must name the owner or the authenticated coordinating task")


RESULT_BLOB_FIELDS = {"stdout", "stderr", "final", "meta"}


def _validate_run_result(payload: dict[str, Any]) -> None:
    """The durable result pointer, written before a task may complete.

    Bytes live in the result store; their hashes live here. This is the record
    that makes a finished run survive a dropped transport: SSH carries a result,
    it never stores one.
    """
    check_keys(
        payload,
        "payload",
        {
            "result_id",
            "attempt",
            "executor",
            "model",
            "lane",
            "exit_code",
            "started_at",
            "finished_at",
            "prompt_sha256",
            "blobs",
            "artifacts",
            "truncated",
        },
        optional={"provenance"},
    )
    if not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_choice(payload["executor"], "payload.executor", ("plan", "fake", "live"))
    check_text(payload["model"], "payload.model", max_bytes=128, allow_empty=True)
    check_lane_name(payload["lane"], "payload.lane")
    check_int(payload["exit_code"], "payload.exit_code", minimum=-255, maximum=255)
    parse_iso(payload["started_at"], "payload.started_at")
    parse_iso(payload["finished_at"], "payload.finished_at")
    check_hex64(payload["prompt_sha256"], "payload.prompt_sha256")
    blobs = payload["blobs"]
    check_keys(blobs, "payload.blobs", RESULT_BLOB_FIELDS)
    for name in sorted(RESULT_BLOB_FIELDS):
        entry = blobs[name]
        check_keys(entry, f"payload.blobs.{name}", {"sha256", "bytes"})
        check_hex64(entry["sha256"], f"payload.blobs.{name}.sha256")
        check_int(entry["bytes"], f"payload.blobs.{name}.bytes", minimum=0, maximum=1 << 30)
    artifacts = payload["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) > 64:
        raise AiLinkError("payload.artifacts must be a bounded list")
    for index, artifact in enumerate(artifacts):
        field = f"payload.artifacts[{index}]"
        check_keys(artifact, field, {"path", "sha256", "bytes"})
        relative_path_entry(artifact["path"], f"{field}.path")
        check_hex64(artifact["sha256"], f"{field}.sha256")
        if type(artifact["bytes"]) is not int or artifact["bytes"] < 0:
            raise AiLinkError(f"{field}.bytes must be a nonnegative integer")
    check_bool(payload["truncated"], "payload.truncated")
    if "provenance" in payload and payload["provenance"] is not None:
        _validate_result_provenance(payload["provenance"], "payload.provenance")


def _validate_result_accepted(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"result_id", "accepted_by"})
    if not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")
    if payload["accepted_by"] != "owner" and not TASK_ID_RE.fullmatch(str(payload["accepted_by"])):
        raise AiLinkError("payload.accepted_by is malformed")


def _validate_result_provenance(value: Any, field: str) -> None:
    # Import lazily: resultfile reuses RESULT_PATH from this immutable event
    # vocabulary, while all producer/consumer boundaries share this one bound.
    from .resultfile import MAX_CHANGED_PATHS

    check_keys(
        value, field,
        {"base_sha", "result_sha", "changed_paths", "tests", "artifacts"},
    )
    check_sha(value["base_sha"], f"{field}.base_sha")
    check_sha(value["result_sha"], f"{field}.result_sha")
    paths = value["changed_paths"]
    if not isinstance(paths, list) or len(paths) > MAX_CHANGED_PATHS:
        raise AiLinkError(f"{field}.changed_paths must be a bounded list")
    for index, path in enumerate(paths):
        relative_path_entry(path, f"{field}.changed_paths[{index}]")
    if paths != sorted(set(paths)):
        raise AiLinkError(f"{field}.changed_paths must be sorted and unique")
    tests = value["tests"]
    if not isinstance(tests, list) or len(tests) > 128:
        raise AiLinkError(f"{field}.tests must be a bounded list")
    for index, test in enumerate(tests):
        test_field = f"{field}.tests[{index}]"
        check_keys(test, test_field, {"command", "status", "detail"})
        check_text(test["command"], f"{test_field}.command", max_bytes=4096)
        check_choice(test["status"], f"{test_field}.status", ("passed", "failed", "skipped"))
        check_text(
            test["detail"], f"{test_field}.detail", max_bytes=16384,
            allow_empty=True, allow_newlines=True,
        )
    artifacts = value["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) > 64:
        raise AiLinkError(f"{field}.artifacts must be a bounded list")
    for index, artifact in enumerate(artifacts):
        item_field = f"{field}.artifacts[{index}]"
        check_keys(artifact, item_field, {"path", "sha256", "bytes"})
        relative_path_entry(artifact["path"], f"{item_field}.path")
        check_hex64(artifact["sha256"], f"{item_field}.sha256")
        if type(artifact["bytes"]) is not int or artifact["bytes"] < 0:
            raise AiLinkError(f"{item_field}.bytes must be a nonnegative integer")


def _validate_completed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "result_id",
            "result_sha",
            "branch",
            "diff_sha256",
            "report_sha256",
            "exit_code",
            "memory_disclosure",
            "receipt_ids",
        },
        optional={"provenance"},
    )
    if not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")
    if payload["result_sha"] is not None:
        check_sha(payload["result_sha"], "payload.result_sha")
    if payload["branch"] is not None:
        check_text(payload["branch"], "payload.branch")
    if payload["diff_sha256"] is not None:
        check_hex64(payload["diff_sha256"], "payload.diff_sha256")
    check_hex64(payload["report_sha256"], "payload.report_sha256")
    check_int(payload["exit_code"], "payload.exit_code", minimum=-255, maximum=255)
    check_text(payload["memory_disclosure"], "payload.memory_disclosure", max_bytes=1024)
    challenges = payload["receipt_ids"]
    if not isinstance(challenges, list) or len(challenges) > 64:
        raise AiLinkError("payload.receipt_ids must be a bounded list")
    for index, challenge in enumerate(challenges):
        if not CHALLENGE_ID_RE.fullmatch(str(challenge)):
            raise AiLinkError(f"payload.receipt_ids[{index}] is malformed")
    if "provenance" in payload and payload["provenance"] is not None:
        _validate_result_provenance(payload["provenance"], "payload.provenance")


def _validate_failed(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"reason", "stage", "exit_code", "result_id", "attempt"})
    check_text(payload["reason"], "payload.reason", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    check_text(payload["stage"], "payload.stage", max_bytes=64)
    if payload["exit_code"] is not None:
        check_int(payload["exit_code"], "payload.exit_code", minimum=-255, maximum=255)
    if payload["result_id"] is not None and not RESULT_ID_RE.fullmatch(str(payload["result_id"])):
        raise AiLinkError("payload.result_id is malformed")
    check_int(payload["attempt"], "payload.attempt", minimum=0, maximum=MAX_ATTEMPTS_LIMIT)


def _validate_finalization_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt", "lane", "work_preserved", "worktree", "branch", "base",
            "head", "patch_sha256", "final_sha256", "changed_path_count",
            "generated_path_count", "finalizer_attempts", "recovery_patch_complete",
        },
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_bool(payload["work_preserved"], "payload.work_preserved")
    if payload["work_preserved"] is not True:
        raise AiLinkError("finalization must preserve the useful worktree")
    check_text(payload["worktree"], "payload.worktree")
    check_text(payload["branch"], "payload.branch")
    check_sha(payload["base"], "payload.base")
    check_sha(payload["head"], "payload.head")
    check_hex64(payload["patch_sha256"], "payload.patch_sha256")
    check_hex64(payload["final_sha256"], "payload.final_sha256")
    check_bool(payload["recovery_patch_complete"], "payload.recovery_patch_complete")
    check_int(payload["finalizer_attempts"], "payload.finalizer_attempts", minimum=0, maximum=2)
    check_int(payload["changed_path_count"], "payload.changed_path_count", minimum=0, maximum=256)
    check_int(payload["generated_path_count"], "payload.generated_path_count", minimum=0, maximum=256)


def _validate_deferred(payload: dict[str, Any]) -> None:
    """A provider condition sent the task back to its queue.

    This is not a failure and it does not consume an attempt: quota, a rate
    limit or an expired login say nothing about the work. The host goes into
    bounded cooldown and the task waits its turn again.
    """
    check_keys(
        payload,
        "payload",
        {
            "provider",
            "host",
            "classification",
            "detail",
            "evidence_sha256",
            "cooldown_until",
            "consecutive",
            "attempt",
            "lane",
        },
    )
    check_choice(payload["provider"], "payload.provider", PROVIDERS)
    check_name(payload["host"], "payload.host")
    check_choice(payload["classification"], "payload.classification", PROVIDER_CLASSES)
    check_text(payload["detail"], "payload.detail", max_bytes=4096, allow_empty=True, allow_newlines=True)
    check_hex64(payload["evidence_sha256"], "payload.evidence_sha256")
    parse_iso(payload["cooldown_until"], "payload.cooldown_until")
    check_int(payload["consecutive"], "payload.consecutive", minimum=1, maximum=64)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")


def _validate_reassigned(payload: dict[str, Any]) -> None:
    """The task moved to a pre-approved fallback lane."""
    check_keys(
        payload, "payload", {"from_lane", "to_lane", "reason", "classification", "decided_by"}
    )
    for key in ("from_lane", "to_lane"):
        check_lane_name(payload[key], f"payload.{key}")
    if payload["from_lane"] == payload["to_lane"]:
        raise AiLinkError("a reassignment must change the lane")
    check_text(payload["reason"], "payload.reason", max_bytes=4096, allow_newlines=True)
    check_choice(payload["classification"], "payload.classification", PROVIDER_CLASSES)
    check_choice(payload["decided_by"], "payload.decided_by", ("policy", "owner"))


def _validate_requeued(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"reason", "requested_by", "attempt", "lane", "priority"})
    check_text(payload["reason"], "payload.reason", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    if payload["requested_by"] != "owner":
        raise AiLinkError("only the owner retries a failed task")
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_int(payload["priority"], "payload.priority", minimum=0, maximum=9)


WAITING_EXPIRY_REASON = "вопрос без ответа 7 дней — снята по сроку"


def _validate_waiting_expiry(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"reason"})
    check_choice(payload["reason"], "payload.reason", (WAITING_EXPIRY_REASON,))


def _check_cancel_actor(payload: dict[str, Any]) -> None:
    """Who ended this task, recorded as evidence rather than assumed.

    The owner ends anything. An ancestor may end work below itself, and then
    the record must name it: a cancellation whose author is not in the ledger
    is indistinguishable from one nobody asked for. The family boundary itself
    is proven by the control plane before the event reaches here.
    """
    actor = payload["cancelled_by"]
    if actor == "owner":
        if "cancelled_by_task_id" in payload:
            raise AiLinkError("an owner cancellation names no cancelling task")
        return
    if actor != "family":
        raise AiLinkError("a task is cancelled by its owner or by an ancestor task")
    ancestor = payload.get("cancelled_by_task_id")
    if not isinstance(ancestor, str) or not TASK_ID_RE.fullmatch(ancestor):
        raise AiLinkError("a family cancellation names its exact ancestor task")


def _validate_cancelled(payload: dict[str, Any]) -> None:
    check_keys(
        payload, "payload", {"reason", "cancelled_by"},
        optional={"cancelled_by_task_id"},
    )
    check_text(payload["reason"], "payload.reason", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    _check_cancel_actor(payload)


def _validate_cancel_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload, "payload", {"reason", "cancelled_by", "attempt", "lane"},
        optional={"cancelled_by_task_id"},
    )
    check_text(payload["reason"], "payload.reason", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    _check_cancel_actor(payload)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")


def _validate_cancel_reconciled(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"attempt", "lane", "provider", "remote_state", "receipt_sha256"},
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_choice(payload["provider"], "payload.provider", ("claude", "codex", "grok", "worker"))
    check_choice(
        payload["remote_state"],
        "payload.remote_state",
        ("cancelled", "absent", "already-terminal", "unconfirmed"),
    )
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")


def _validate_terminal_cleanup_requested(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"attempt", "lane", "session_id", "worktree", "terminal_status"},
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_lane_name(payload["lane"], "payload.lane")
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_text(payload["worktree"], "payload.worktree")
    check_choice(payload["terminal_status"], "payload.terminal_status", tuple(TERMINAL_STATES))


def validate_salvage_archives(archives, attempt):
    if not isinstance(archives, list) or not 1 <= len(archives) <= attempt:
        raise AiLinkError("invalid salvage archive count")
    seen = set()
    for archive in archives:
        check_keys(archive, "archive", {"attempt", "archive_path", "archive_size", "archive_sha256"})
        index = check_int(archive["attempt"], "archive.attempt", minimum=1, maximum=attempt)
        if index in seen:
            raise AiLinkError("duplicate salvage attempt")
        seen.add(index)
        path = check_text(archive["archive_path"], "archive.archive_path", max_bytes=1024)
        if not path.startswith("/") or ".." in path.split("/"):
            raise AiLinkError("invalid salvage archive path")
        check_hex64(archive["archive_sha256"], "archive.archive_sha256")
        check_int(archive["archive_size"], "archive.archive_size", minimum=1, maximum=2**63-1)


def _validate_terminal_cleanup_salvaged(payload):
    check_keys(payload, "payload", {"attempt", "request_seq", "archives"})
    check_int(payload["attempt"], "attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_int(payload["request_seq"], "request_seq", minimum=1, maximum=2**63-1)
    validate_salvage_archives(payload["archives"], payload["attempt"])


def _validate_terminal_cleanup_deferred(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {"attempt", "failure_count", "next_retry_at", "detail"},
    )
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_int(payload["failure_count"], "payload.failure_count", minimum=1, maximum=1000000)
    if payload["next_retry_at"] is not None:
        parse_iso(payload["next_retry_at"], "payload.next_retry_at")
    check_text(payload["detail"], "payload.detail", max_bytes=1024)


def _validate_terminal_cleanup_completed(payload: dict[str, Any]) -> None:
    check_keys(
        payload,
        "payload",
        {
            "attempt", "session_id", "kzc_title", "worktree", "terminal_status",
            "receipt_id", "receipt_sha256",
        },
        optional={"attempt_expiry"},
    )
    if "attempt_expiry" in payload:
        check_choice(payload["attempt_expiry"], "payload.attempt_expiry", ("unsupported",))
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=MAX_ATTEMPTS_LIMIT)
    check_text(payload["session_id"], "payload.session_id", max_bytes=256)
    check_text(payload["kzc_title"], "payload.kzc_title", max_bytes=256)
    check_text(payload["worktree"], "payload.worktree")
    check_choice(payload["terminal_status"], "payload.terminal_status", tuple(TERMINAL_STATES))
    check_hex64(payload["receipt_id"], "payload.receipt_id")
    check_hex64(payload["receipt_sha256"], "payload.receipt_sha256")


# --------------------------------------------------------------------------
# transition table
# --------------------------------------------------------------------------


from .compaction import (
    CHECKPOINT, SUMMARY, RETAINED, LINK, PART, validate_part, validate_checkpoint, validate_summary,
    validate_retained, validate_link,
)


class EventSpec:
    __slots__ = ("name", "sources", "target", "validate")

    def __init__(
        self,
        name: str,
        sources: frozenset[str] | None,
        target: str | None,
        validate: Callable[[dict[str, Any]], None],
    ) -> None:
        self.name = name
        self.sources = sources
        self.target = target
        self.validate = validate


def _spec(name: str, sources, target, validate) -> EventSpec:
    return EventSpec(name, frozenset(sources) if sources is not None else None, target, validate)


_RUNNING_OR_WAITING = frozenset({"running", "waiting", "needs_finalize"})
# A terminal frame can arrive while the control plane is between any two
# lifecycle observations.  Parking it must never turn that race into a second
# provider start, a reclaim or a lost result.
_TERMINAL_TRANSFER_PARKABLE = frozenset(
    {"queued", "claimed", "running", "waiting", "needs_finalize", "cancelling", "failed"}
)

def _validate_dot_empty(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", set())


def _validate_dot_policy_queued(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"packet_sha256"})
    check_hex64(payload["packet_sha256"], "payload.packet_sha256")

def _validate_dot_notice(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"notice"})
    check_choice(payload["notice"], "payload.notice", DOT_NOTICES)


EVENT_SPECS: dict[str, EventSpec] = {
    spec.name: spec
    for spec in (
        _spec(PART, (), None, validate_part),
        _spec(CHECKPOINT, (), None, validate_checkpoint),
        _spec(SUMMARY, (), None, validate_summary),
        _spec(RETAINED, (), None, validate_retained),
        _spec(LINK, (), None, validate_link),
        _spec("task_prepared", None, "prepared", _validate_prepared),
        _spec("task_input_recorded", INPUT_STATES, None, validate_input),
        _spec("task_live_updated", {"running", "waiting", "cancelling", "needs_finalize"}, None, validate_live),
        _spec(
            "approval_requested", {"prepared"}, "awaiting_approval", _validate_approval_requested
        ),
        _spec("dot_policy_queued", {"prepared"}, "queued", _validate_dot_policy_queued),
        _spec("dot_approval_expired", {"awaiting_approval"}, "cancelled", _validate_dot_empty),
        _spec("dot_sent", {"running"}, None, _validate_dot_empty),
        _spec("dot_wait_observed", {"running"}, None, _validate_dot_notice),
        _spec("dot_lookup_requested", {"completed"}, None, _validate_dot_empty),
        _spec("dot_lookup_finished", {"completed"}, None, _validate_dot_empty),
        _spec("task_run_authorized", {"prepared"}, None, _validate_run_authorized),
        _spec(
            "task_delegated_authorized",
            {"prepared", "awaiting_approval"},
            None,
            _validate_delegated_authorized,
        ),
        _spec(
            "task_inherited_authorized",
            {"prepared", "awaiting_approval"},
            None,
            _validate_inherited_authorized,
        ),
        _spec(
            "task_child_linked",
            ACTIVE_STATES | {"completed", "failed"},
            None,
            _validate_child_linked,
        ),
        _spec("task_child_completed", STATES, None, _validate_child_completed),
        _spec("task_scope_blocked", {"queued"}, None, _validate_scope_blocked),
        _spec(
            "task_preauthorized_queued",
            {"prepared", "awaiting_approval"},
            "queued",
            _validate_preauthorized_queued,
        ),
        _spec("task_approved", {"awaiting_approval"}, "approved", _validate_approved),
        _spec("task_queued", {"approved"}, "queued", _validate_queued),
        _spec("task_claimed", {"queued"}, "claimed", _validate_claimed),
        _spec("task_reclaimed", {"queued"}, "claimed", _validate_reclaimed),
        _spec("execution_started", {"claimed"}, "running", _validate_execution_started),
        _spec("lease_renewed", LEASED_STATES, None, _validate_lease_renewed),
        _spec("lease_expired", LEASED_STATES | {"waiting"}, "queued", _validate_lease_expired),
        _spec(
            "memory_snapshot_recorded", {"claimed", "running"}, None, _validate_memory_snapshot
        ),
        _spec("handoff_uploaded", {"prepared", "awaiting_approval"}, None, _validate_handoff_uploaded),
        _spec("target_preflight_recorded", {"prepared", "queued"}, None, _validate_target_preflight),
        _spec(
            "target_preflight_recovery_requested",
            {"prepared"},
            None,
            _validate_target_preflight_recovery,
        ),
        _spec(
            "target_preflight_deferred",
            {"prepared", "queued"},
            None,
            _validate_target_preflight_deferred,
        ),
        _spec("handoff_restored", {"running"}, None, _validate_handoff_restored),
        _spec("session_started", {"running"}, None, _validate_session_started),
        _spec("prompt_delivered", {"running"}, None, _validate_prompt_delivered),
        _spec(
            "prompt_delivery_deferred", {"running"}, None,
            _validate_prompt_delivery_deferred,
        ),
        _spec("prompt_accepted", {"running"}, None, _validate_prompt_accepted),
        _spec(
            "codex_finalization_requested", {"running", "needs_finalize"},
            "needs_finalize", _validate_finalization_requested,
        ),
        _spec(
            "provider_start_deferred", {"running"}, None,
            _validate_provider_start_deferred,
        ),
        _spec(
            "provider_start_reconcile_requested", {"running"}, "cancelling",
            _validate_provider_start_reconcile_requested,
        ),
        _spec(
            "provider_start_reconcile_completed", {"cancelling"}, "failed",
            _validate_provider_start_reconcile_completed,
        ),
        _spec("answers_delivered", {"running"}, None, _validate_answers_delivered),
        _spec("worker_run_requested", _RUNNING_OR_WAITING, None, _validate_worker_run_requested),
        _spec("evidence_receipt_recorded", _RUNNING_OR_WAITING, None, _validate_evidence_receipt),
        _spec("worker_receipt_recorded", _RUNNING_OR_WAITING, None, _validate_worker_receipt),
        _spec("waiting_question_expired", {"waiting"}, "cancelled", _validate_waiting_expiry),
        _spec("question_raised", _RUNNING_OR_WAITING, "waiting", _validate_question),
        _spec("answer_provided", {"waiting"}, "queued", _validate_answer),
        _spec(
            "remote_terminal_transfer_pending",
            _TERMINAL_TRANSFER_PARKABLE,
            "REMOTE_TERMINAL_TRANSFER_PENDING",
            _validate_terminal_transfer_pending,
        ),
        _spec(
            "run_result_recorded",
            frozenset({"claimed", *_RUNNING_OR_WAITING, "REMOTE_TERMINAL_TRANSFER_PENDING", "completed"}),
            None,
            _validate_run_result,
        ),
        _spec("result_accepted", TERMINAL_STATES, None, _validate_result_accepted),
        _spec("task_completed", {"running", "needs_finalize", "REMOTE_TERMINAL_TRANSFER_PENDING"}, "completed", _validate_completed),
        _spec(
            "task_failed",
            {"prepared", "approved", "queued", "claimed", "running", "waiting", "needs_finalize", "REMOTE_TERMINAL_TRANSFER_PENDING"},
            "failed",
            _validate_failed,
        ),
        _spec("task_retry_requested", {"failed"}, "prepared", _validate_retry_requested),
        _spec("task_requeued", {"prepared"}, "queued", _validate_requeued),
        _spec("task_deferred", LEASED_STATES, "queued", _validate_deferred),
        _spec("task_reassigned", {"queued"}, "queued", _validate_reassigned),
        _spec(
            "task_cancel_requested",
            frozenset({*LEASED_STATES, "waiting"}),
            "cancelling",
            _validate_cancel_requested,
        ),
        _spec("task_cancel_reconciled", {"cancelling"}, "cancelled", _validate_cancel_reconciled),
        _spec(
            "terminal_cleanup_requested", TERMINAL_STATES, None,
            _validate_terminal_cleanup_requested,
        ),
        _spec("terminal_cleanup_salvaged", TERMINAL_STATES, None, _validate_terminal_cleanup_salvaged),
        _spec(
            "terminal_cleanup_deferred", TERMINAL_STATES, None,
            _validate_terminal_cleanup_deferred,
        ),
        _spec(
            "terminal_cleanup_completed", TERMINAL_STATES, None,
            _validate_terminal_cleanup_completed,
        ),
        # Work that never crossed an execution boundary can still be cancelled
        # atomically; there is no remote process to reconcile.
        #
        # `cancelling` is included deliberately.  Normally that state ends in
        # `task_cancel_reconciled`, once the provider confirms.  When the
        # provider cannot be reached at all the task would otherwise stay
        # non-terminal forever, holding its session bound and re-asking the
        # unreachable endpoint every thirty seconds, indefinitely.  The owner
        # keeps the last word, and the
        # reason recorded here states that the remote side never confirmed, so
        # a stale worktree there remains visible for `cleanup`.
        _spec(
            "task_cancelled",
            ACTIVE_STATES - LEASED_STATES,
            "cancelled",
            _validate_cancelled,
        ),
    )
}

EVENT_NAMES = tuple(sorted(EVENT_SPECS))
