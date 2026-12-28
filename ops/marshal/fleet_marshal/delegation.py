"""Immutable domestic task authority and family-scope checks.

Delegation is authority derived from an already-authorized root task, not an
agent role and not a bearer copy of the owner's key.  Every descendant carries
the same grant bytes in its packet.  The state reducer then proves the grant is
identical to its parent's grant, the repository did not change, and the path
scope only became narrower.

This module is deliberately free of filesystem and network access.  The same
checks therefore run both before append and during complete ledger replay.
"""

from __future__ import annotations

import copy
from typing import Any, Iterable

from .core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE
from .lanes import lane_for
from .errors import AiLinkError, ConflictError, ForbiddenError
from .investigator import (
    CODEX_PROFILES, INVESTIGATE_READONLY, PACKET_REVIEW, SELECTABLE_PROFILES, PROFILES,
    READ_PROFILES, WRITE_PROFILES, profile_for,
)
from .node_contract import CLAUDE_PROFILES, valid_claude_model
from .topology import recorded_kind
from .util import (
    NAME_RE,
    SOURCE_AGENTS,
    TASK_ID_RE,
    check_choice,
    check_int,
    check_keys,
    check_name,
    check_string_list,
    check_text,
    relative_path_entry,
)


SCHEMA_VERSION = 1
POLICY_ID = "domestic-inherited-v1"
LEGACY_POLICY_ID = "claude-codex-implement-v1"
ORIGINS = ("owner", "standing-policy")
ALLOWED_MODES = ("ask", "review", "implement")
MAX_DELEGATION_DEPTH = 8
MAX_DESCENDANTS = 32

# These are authority-expanding intents, not ordinary source work.  A prompt is
# also passed through the common credential scanner by Engine.prepare().
FORBIDDEN_INTENT_MARKERS = (
    "live deploy",
    "deploy live",
    "production deploy",
    "service restart",
    "systemctl restart",
    "sudo ",
    "git push",
    "merge to main",
    "merge into main",
    "credential",
    "private key",
)

GRANT_FIELDS = {
    "schema_version",
    "policy",
    "origin",
    "root_task_id",
    "repo",
    "repo_identity",
    "scope",
    "allowed_modes",
    "allowed_execution_profiles",
    "allowed_target_agents",
    "allowed_target_hosts",
    "allowed_lanes",
    "allowed_memory_policies",
    "max_attempts",
    "max_priority",
    "allowed_provider_policies",
    "allowed_fallback_lanes",
    "allowed_effect_routes",
    "max_depth",
    "max_descendants",
}
LEGACY_OPTIONAL_GRANT_FIELDS = {
    "allowed_execution_profiles",
    "allowed_target_agents", "allowed_target_hosts", "allowed_lanes",
    "allowed_memory_policies", "max_attempts", "max_priority",
    "allowed_provider_policies", "allowed_fallback_lanes",
    "allowed_effect_routes",
}
# Hosts by the role the authority rules mean, from the installation profile.
COORDINATOR_CLAUDE = lane_for("claude", COORDINATOR)
COORDINATOR_GROK = lane_for("grok", COORDINATOR)
LOCAL_REVIEW_LANES = tuple(
    lane["name"] for lane in PROFILE.lanes
    if lane["agent"] == "grok" and lane["host"] == "local"
)
MAC_CODEX = lane_for("codex", CODEX_MAC)
LINUX_CODEX = lane_for("codex", CODEX_LINUX)

DOMESTIC_TARGET_AGENTS = ("claude", "codex", "grok")
DOMESTIC_TARGET_HOSTS = (COORDINATOR, "local", CODEX_MAC, CODEX_LINUX)
DOMESTIC_LANES = (
    COORDINATOR_CLAUDE, COORDINATOR_GROK, *LOCAL_REVIEW_LANES, MAC_CODEX, LINUX_CODEX,
)
DOMESTIC_MEMORY_POLICIES = ("clean", "project_readonly")
DOMESTIC_PROVIDER_POLICIES = ("ask", "fallback", "wait")
DOMESTIC_EFFECT_ROUTES = (
    f"repo_read_only:claude@{COORDINATOR}:{COORDINATOR_CLAUDE}",
    f"repo_read_only:codex@{CODEX_MAC}:{MAC_CODEX}",
    f"repo_read_only:codex@{CODEX_LINUX}:{LINUX_CODEX}",
    f"repo_read_only:grok@{COORDINATOR}:{COORDINATOR_GROK}",
    f"repo_write_scoped:codex@{CODEX_MAC}:{MAC_CODEX}",
    f"repo_write_scoped:codex@{CODEX_LINUX}:{LINUX_CODEX}",
)
DOMESTIC_EXECUTION_PROFILES = PROFILES

# Schema-1 grants existed before the optional execution-bound fields were
# introduced.  Their absent values are historical bytes, not an invitation to
# inherit whatever the installed policy permits today.  Keep those defaults
# frozen for each installation. In particular, a grant from before the
# coordinator Grok lane can never acquire it by being replayed under a newer package.
LEGACY_GRANT_DEFAULTS: dict[str, Any] = {
    "allowed_target_agents": ("claude", "codex", "grok"),
    "allowed_target_hosts": (COORDINATOR, "local", CODEX_MAC),
    "allowed_lanes": (COORDINATOR_CLAUDE, *LOCAL_REVIEW_LANES, MAC_CODEX),
    "allowed_memory_policies": ("clean", "project_readonly"),
    "max_attempts": 5,
    "max_priority": 9,
    "allowed_provider_policies": ("ask", "fallback", "wait"),
    "allowed_fallback_lanes": (COORDINATOR_CLAUDE, *LOCAL_REVIEW_LANES, MAC_CODEX),
    "allowed_effect_routes": (
        f"repo_read_only:claude@{COORDINATOR}:{COORDINATOR_CLAUDE}",
        f"repo_read_only:codex@{CODEX_MAC}:{MAC_CODEX}",
        f"repo_write_scoped:codex@{CODEX_MAC}:{MAC_CODEX}",
    ),
    "allowed_execution_profiles": ("packet-review",),
}


def grant_value(grant: dict[str, Any], key: str) -> Any:
    """Return an explicit value or its immutable schema-1 legacy default."""
    if key in grant:
        return grant[key]
    value = LEGACY_GRANT_DEFAULTS[key]
    return list(value) if isinstance(value, tuple) else value


def effect_class(mode: str) -> str:
    return "repo_write_scoped" if mode == "implement" else "repo_read_only"


def claude_effect_route(host: str, mode: str) -> str:
    return f"{effect_class(mode)}:claude@{host}:{lane_for('claude', host)}"


def effect_route(packet: dict[str, Any]) -> str:
    return (
        f"{effect_class(str(packet['mode']))}:"
        f"{packet['target_agent']}@{packet['target_host']}:{packet['lane']}"
    )


def delegated_claude_node(packet: dict[str, Any]) -> bool:
    """Check the immutable route shape. Admission verifies the live enrollment."""
    host = packet["target_host"]
    return (
        packet["target_agent"] == "claude"
        and host != COORDINATOR
        and packet["lane"] == lane_for("claude", host)
        and packet["mode"] in ALLOWED_MODES
        and isinstance(packet.get("node_execution_profile"), str)
        and bool(packet.get("node_execution_profile_sha256"))
        and profile_for(packet) in CLAUDE_PROFILES
        and valid_claude_model(packet.get("model"))
        and packet["memory_policy"] == "clean"
        and packet["provider_policy"] == "wait"
        and not packet["fallback_lanes"]
    )


def normalize_scope(scope: Iterable[str]) -> list[str]:
    return sorted({
        relative_path_entry(entry, f"scope[{index}]") for index, entry in enumerate(scope)
    })


def validate_grant(value: Any, field: str = "delegation_authority") -> dict[str, Any]:
    check_keys(
        value,
        field,
        GRANT_FIELDS - LEGACY_OPTIONAL_GRANT_FIELDS,
        optional=LEGACY_OPTIONAL_GRANT_FIELDS,
    )
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"{field}.schema_version must be {SCHEMA_VERSION}")
    if value["policy"] != POLICY_ID:
        raise AiLinkError(f"{field}.policy is not an installed delegation policy")
    check_choice(value["origin"], f"{field}.origin", ORIGINS)
    if not isinstance(value["root_task_id"], str) or not TASK_ID_RE.fullmatch(
        value["root_task_id"]
    ):
        raise AiLinkError(f"{field}.root_task_id is malformed")
    check_name(value["repo"], f"{field}.repo")
    check_text(value["repo_identity"], f"{field}.repo_identity")
    scope = value["scope"]
    if not isinstance(scope, list) or scope != normalize_scope(scope):
        raise AiLinkError(f"{field}.scope must be sorted and unique")
    modes = check_string_list(
        value["allowed_modes"], f"{field}.allowed_modes", max_items=len(ALLOWED_MODES)
    )
    if modes != sorted(set(modes)) or not set(modes).issubset(ALLOWED_MODES):
        raise AiLinkError(f"{field}.allowed_modes is outside domestic delegation")
    profiles = check_string_list(
        grant_value(value, "allowed_execution_profiles"),
        f"{field}.allowed_execution_profiles", max_items=len(DOMESTIC_EXECUTION_PROFILES),
    )
    if profiles != sorted(set(profiles)) or not set(profiles).issubset(DOMESTIC_EXECUTION_PROFILES):
        raise AiLinkError(f"{field}.allowed_execution_profiles is outside domestic delegation")
    checked_routes = check_string_list(
        grant_value(value, "allowed_effect_routes"), f"{field}.allowed_effect_routes",
    )
    named_hosts = set()
    named_lanes = set()
    if checked_routes != sorted(set(checked_routes)):
        raise AiLinkError(f"{field}.allowed_effect_routes must be sorted and unique")
    # New node authority must appear in the grant itself. The route determines
    # which additional host and lane names the grant can explicitly include.
    for route in checked_routes:
        if route in DOMESTIC_EFFECT_ROUTES:
            continue
        effect, _, target = route.partition(":claude@")
        host, _, lane = target.partition(":")
        if (effect not in {"repo_read_only", "repo_write_scoped"}
                or host in {COORDINATOR, "local"} or not NAME_RE.fullmatch(host)
                or not NAME_RE.fullmatch(lane) or lane != lane_for("claude", host)):
            raise AiLinkError(f"{field}.allowed_effect_routes is outside domestic delegation")
        named_hosts.add(host)
        named_lanes.add(lane)
    for key, allowed in (
        ("allowed_target_agents", DOMESTIC_TARGET_AGENTS),
        ("allowed_target_hosts", set(DOMESTIC_TARGET_HOSTS) | named_hosts),
        ("allowed_lanes", set(DOMESTIC_LANES) | named_lanes),
    ):
        values = grant_value(value, key)
        checked = check_string_list(values, f"{field}.{key}", max_items=len(allowed))
        if checked != sorted(set(checked)) or not set(checked).issubset(allowed):
            raise AiLinkError(f"{field}.{key} is outside domestic delegation")
    for key, allowed in (
        ("allowed_memory_policies", DOMESTIC_MEMORY_POLICIES),
        ("allowed_provider_policies", DOMESTIC_PROVIDER_POLICIES),
        ("allowed_fallback_lanes", DOMESTIC_LANES),
    ):
        values = grant_value(value, key)
        checked = check_string_list(values, f"{field}.{key}", max_items=len(allowed))
        if checked != sorted(set(checked)) or not set(checked).issubset(allowed):
            raise AiLinkError(f"{field}.{key} is outside domestic delegation")
    check_int(grant_value(value, "max_attempts"), f"{field}.max_attempts", minimum=1, maximum=5)
    check_int(grant_value(value, "max_priority"), f"{field}.max_priority", minimum=0, maximum=9)
    check_int(
        value["max_depth"],
        f"{field}.max_depth",
        minimum=1,
        maximum=MAX_DELEGATION_DEPTH,
    )
    check_int(
        value["max_descendants"],
        f"{field}.max_descendants",
        minimum=1,
        maximum=MAX_DESCENDANTS,
    )
    return value


def root_grant(
    *,
    task_id: str,
    origin: str,
    repo: str,
    repo_identity: str,
    scope: Iterable[str],
    execution_profile: str = "packet-review",
    bounded_standing: bool = False,
    codex_only: bool = False,
    standing_claude_nodes: Iterable[tuple[str, bool]] = (),
) -> dict[str, Any]:
    from .investigator import ASTRA_APPLY, ASTRA_INVESTIGATE, INVESTIGATE_READONLY, SPARK_APPLY, validate_profile
    validation_mode = (
        "review" if execution_profile in READ_PROFILES
        else "implement" if execution_profile in WRITE_PROFILES
        else "ask"
    )
    validate_profile(execution_profile, validation_mode)
    # Grants are hashed into the packet. Keep the original list for legacy roots.
    excluded = set() if execution_profile in CODEX_PROFILES else set(CODEX_PROFILES)
    grant = {
        "schema_version": SCHEMA_VERSION,
        "policy": POLICY_ID,
        "origin": origin,
        "root_task_id": task_id,
        "repo": repo,
        "repo_identity": repo_identity,
        "scope": normalize_scope(scope),
        "allowed_modes": sorted(
            {"ask", "review"} if execution_profile in SELECTABLE_PROFILES and execution_profile in READ_PROFILES
            else ALLOWED_MODES
        ),
        "allowed_execution_profiles": (
            sorted({"packet-review", *READ_PROFILES, *WRITE_PROFILES} - excluded)
            if execution_profile in SELECTABLE_PROFILES and execution_profile in WRITE_PROFILES else
            sorted({"packet-review", *READ_PROFILES} - excluded)
            if execution_profile in SELECTABLE_PROFILES else
            [ASTRA_APPLY, ASTRA_INVESTIGATE, "packet-review"]
            if execution_profile == ASTRA_APPLY else
            [ASTRA_INVESTIGATE, "packet-review"]
            if execution_profile == ASTRA_INVESTIGATE else [execution_profile]
        ),
        "allowed_target_agents": sorted(DOMESTIC_TARGET_AGENTS),
        "allowed_target_hosts": sorted(DOMESTIC_TARGET_HOSTS),
        "allowed_lanes": sorted(DOMESTIC_LANES),
        "allowed_memory_policies": (
            ["clean"] if bounded_standing else sorted(DOMESTIC_MEMORY_POLICIES)
        ),
        "max_attempts": 2 if bounded_standing else 5,
        "max_priority": 5 if bounded_standing else 9,
        "allowed_provider_policies": (
            ["wait"] if bounded_standing else sorted(DOMESTIC_PROVIDER_POLICIES)
        ),
        "allowed_fallback_lanes": (
            [] if bounded_standing else sorted(DOMESTIC_LANES)
        ),
        "allowed_effect_routes": sorted(DOMESTIC_EFFECT_ROUTES),
        "max_depth": MAX_DELEGATION_DEPTH,
        "max_descendants": MAX_DESCENDANTS,
    }
    if codex_only:
        grant.update(
            allowed_target_agents=["codex"], allowed_target_hosts=[CODEX_MAC],
            allowed_lanes=[MAC_CODEX],
            allowed_effect_routes=sorted(route for route in DOMESTIC_EFFECT_ROUTES
                                         if f":codex@{CODEX_MAC}:{MAC_CODEX}" in route),
        )
    elif bounded_standing and origin == "standing-policy":
        for host, write in standing_claude_nodes:
            grant["allowed_target_hosts"].append(host)
            grant["allowed_lanes"].append(lane_for("claude", host))
            grant["allowed_effect_routes"].append(claude_effect_route(host, "review"))
            if write:
                grant["allowed_effect_routes"].append(claude_effect_route(host, "implement"))
        for field in ("allowed_target_hosts", "allowed_lanes", "allowed_effect_routes"):
            grant[field] = sorted(set(grant[field]))
    return validate_grant(grant)


def _path_covers(parent: str, child: str) -> bool:
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def scope_contains(parent_scope: Iterable[str], child_scope: Iterable[str]) -> bool:
    """Whether a child scope is equal to or narrower than its parent.

    An empty scope means the whole repository.  Consequently an empty child is
    valid only below another empty scope; treating it as an empty permission set
    would silently turn a narrowed parent into an unrestricted descendant.
    """
    parent = normalize_scope(parent_scope)
    child = normalize_scope(child_scope)
    if not parent:
        return True
    if not child:
        return False
    return all(any(_path_covers(root, entry) for root in parent) for entry in child)


def scopes_overlap(left_scope: Iterable[str], right_scope: Iterable[str]) -> bool:
    left = normalize_scope(left_scope)
    right = normalize_scope(right_scope)
    if not left or not right:
        return True
    return any(
        _path_covers(left_entry, right_entry) or _path_covers(right_entry, left_entry)
        for left_entry in left
        for right_entry in right
    )


def origin_principal(
    states: dict[str, Any], candidate: Any, *, require_root: bool = True,
) -> str | None:
    root_id = (candidate.packet.get("delegation_authority") or {}).get("root_task_id", candidate.task_id)
    root = states.get(root_id)
    if root is None:
        if require_root:
            raise AiLinkError("task origin root is unavailable")
        # Classification of legacy owner tasks must not require a family row.
        return None
    return root.packet["source_agent"] + "@" + root.packet["source_host"]


def remote_quota_full(states: dict[str, Any], candidate: Any, policies: dict) -> bool:
    if candidate is None or not recorded_kind(
        candidate.lane, getattr(candidate, "route_binding", None),
    ).codex_on_darwin():
        return False
    principal = origin_principal(states, candidate)
    policy = policies.get(principal)
    if policy is None:
        return False
    return sum(
        state.task_id != candidate.task_id
        and recorded_kind(state.lane, getattr(state, "route_binding", None)).codex_on_darwin()
        and (state.status in {"claimed", "running", "needs_finalize", "cancelling"}
             or state.status == "waiting" and state.lease is not None)
        and origin_principal(states, state) == principal
        for state in states.values()
    ) >= policy.get("max_concurrent", 3)


def overlapping_implementations(
    states: Iterable[Any], candidate: Any, policies: dict | None = None,
) -> list[Any]:
    """Preserve family exclusion; arbitrate configured agents across principals."""
    if candidate is None or candidate.mode != "implement":
        return []
    by_id = {state.task_id: state for state in states}
    by_id[candidate.task_id] = candidate
    root = (candidate.packet.get("delegation_authority") or {}).get("root_task_id")
    active = {"claimed", "running", "waiting", "needs_finalize"}
    principal = origin_principal(by_id, candidate, require_root=False) if policies else None
    conflicts = []
    for state in by_id.values():
        if (state.task_id == candidate.task_id or state.mode != "implement"
                or state.status not in active | {"cancelling"}
                or not scopes_overlap(candidate.packet["scope"], state.packet["scope"])):
            continue
        # A timed-out clarification held its scope while waiting. Keep that
        # scope while the provider is still reconciling the expiry.
        same_family = (root is not None and state.repo == candidate.repo
                       and (state.packet.get("delegation_authority") or {}).get("root_task_id") == root)
        expiry_pending = (state.status == "cancelling"
                          and (getattr(state, "cancellation", None) or {}).get("cancelled_by") == "expiry")
        if same_family and (state.status in active or expiry_pending):
            conflicts.append(state)
            continue
        if policies and state.packet["repo_identity"] == candidate.packet["repo_identity"]:
            other = origin_principal(by_id, state, require_root=False)
            if principal != other and (principal in policies or other in policies):
                # Fencing a cancelling runner does not prove its process stopped.
                conflicts.append(state)
    return conflicts


def with_scope_diagnostics(
    states: Iterable[Any], candidate: Any, observed_at: str, policies: dict | None = None,
) -> Any:
    """Attach current blockers only to a detached read, never to the journal."""
    if candidate is None or candidate.status != "queued":
        return candidate
    conflicts = overlapping_implementations(states, candidate, policies)
    ids = sorted(item.task_id for item in conflicts)
    if not ids or (candidate.scope_blocks and candidate.scope_blocks[-1]["conflicting_task_ids"] == ids):
        return candidate
    result = copy.copy(candidate)
    result.scope_blocks = [*candidate.scope_blocks, dict(
        repo=candidate.repo, scope=list(candidate.packet["scope"]),
        conflicting_task_ids=ids, blocked_at=observed_at)]
    return result


def shares_pro_codex_pool(parent: dict[str, Any], child: dict[str, Any]) -> bool:
    return parent.get("lane") == child.get("lane") == MAC_CODEX


def wait_would_deadlock(
    parent: dict[str, Any], child: dict[str, Any], *,
    ancestor_chain: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> bool:
    """Refuse descendant waits while retaining their required resource.

    Pro parents retain their provider slot during a relay call. Even a free
    slot cannot make waiting safe: concurrent parents could consume the pool.
    The caller reads authentic summaries, nearest ancestor first, excluding
    both endpoints. None retains the legacy direct-child check; an explicit
    chain (including []) must prove every edge before resource checks.
    """
    if ancestor_chain is not None:
        if (not isinstance(ancestor_chain, (list, tuple))
                or len(ancestor_chain) > MAX_DELEGATION_DEPTH - 1):
            raise AiLinkError("invalid wait ancestor chain")
        records = [child, *ancestor_chain, parent]
        seen = set()
        for record in records:
            task_id = record.get("task_id") if isinstance(record, dict) else None
            if not isinstance(task_id, str) or not task_id.strip() or task_id in seen:
                raise AiLinkError("wait ancestor chain requires unique nonempty task IDs")
            seen.add(task_id)
        if any(lower.get("parent_task_id") != upper["task_id"]
               for lower, upper in zip(records, records[1:])):
            raise AiLinkError("wait ancestor chain does not reach the specified parent")
    return bool(
        (ancestor_chain is not None or child.get("parent_task_id") == parent.get("task_id"))
        and parent.get("status") in {"claimed", "running", "waiting", "needs_finalize"}
        and child.get("status") not in {"completed", "failed", "cancelled"}
        and (
            shares_pro_codex_pool(parent, child)
            or (
                parent.get("mode") == child.get("mode") == "implement"
                and scopes_overlap(parent.get("scope") or (), child.get("scope") or ())
            )
        )
    )


def changed_paths_within_scope(
    scope: Iterable[str], changed_paths: Iterable[str], *, allow_unscoped: bool = False,
) -> bool:
    """Whether every actual changed file is covered; no changes is always safe."""
    roots = normalize_scope(scope)
    paths = normalize_scope(changed_paths)
    if not paths or (allow_unscoped and not roots):
        return True
    return all(any(_path_covers(root, path) for root in roots) for path in paths)


def prompt_expands_authority(prompt: str) -> str | None:
    lowered = prompt.casefold()
    return next((marker for marker in FORBIDDEN_INTENT_MARKERS if marker in lowered), None)


def root_id(state: Any) -> str | None:
    grant = state.packet.get("delegation_authority")
    if grant is not None:
        return str(grant["root_task_id"])
    return state.task_id if state.packet.get("parent_task_id") is None else None


def inherited_authority_active(state: Any) -> bool:
    grant = state.packet.get("delegation_authority")
    if grant is None:
        return False
    authorization = state.run_authorization or {}
    if state.packet.get("parent_task_id") is None:
        if grant["origin"] == "owner":
            return bool(
                state.approval is not None
                or authorization.get("authorized_by") == "owner"
            )
        return bool(
            (
                authorization.get("policy") == POLICY_ID
                and authorization.get("authority_root_task_id") == state.task_id
                and authorization.get("origin") == "standing-policy"
            )
            or (
                authorization.get("policy") == LEGACY_POLICY_ID
                and authorization.get("authorized_by") == "claude"
                and state.packet.get("delegated_implement_intent") is True
            )
        )
    return bool(
        (
            authorization.get("policy") == POLICY_ID
            and authorization.get("authority_root_task_id") == grant["root_task_id"]
            and authorization.get("parent_task_id") == state.packet["parent_task_id"]
        )
        or (
            authorization.get("policy") == LEGACY_POLICY_ID
            and authorization.get("authorized_by") == "claude"
            and state.packet.get("delegated_implement_intent") is True
        )
    )


def inherited_test_policy(parent: Any, states: dict[str, Any]) -> str | None:
    """A read-only intermediate task does not drop a writing policy."""
    current = parent
    seen: set[str] = set()
    while current is not None:
        if current.task_id in seen:
            raise ForbiddenError("cyclic delegation ancestry")
        seen.add(current.task_id)
        policy = current.packet.get("test_policy")
        if policy is not None:
            return policy
        current = states.get(current.packet.get("parent_task_id"))
    return None


def validate_child(
    *,
    parent: Any,
    child_packet: dict[str, Any],
    states: dict[str, Any],
) -> dict[str, Any]:
    grant = parent.packet.get("delegation_authority")
    if grant is None or not inherited_authority_active(parent):
        raise ForbiddenError("parent task has no active inherited delegation authority")
    validate_grant(grant)
    authority_root = states.get(str(grant["root_task_id"]))
    if authority_root is None or authority_root.status in {"cancelled", "cancelling"}:
        raise ForbiddenError("cancelled root authority cannot create descendants")
    if parent.status in {"cancelled", "cancelling"}:
        raise ForbiddenError("a cancelled parent cannot create descendants")
    child_grant = child_packet.get("delegation_authority")
    if child_grant != grant:
        raise ConflictError("a descendant must carry the parent's exact immutable authority")
    if child_packet["parent_task_id"] != parent.task_id:
        raise ConflictError("descendant authority is bound to a different parent")
    submitter_role = child_packet.get("delegation_submitter_role", "managed-provider")
    submitter_task_id = child_packet.get("delegation_submitter_task_id") or parent.task_id
    submitter = states.get(str(submitter_task_id))

    def is_ancestor(ancestor_id: str, descendant: Any) -> bool:
        current = descendant
        seen: set[str] = set()
        while current.packet.get("parent_task_id") is not None:
            direct = str(current.packet["parent_task_id"])
            if direct == ancestor_id:
                return True
            if direct in seen or direct not in states:
                return False
            seen.add(direct)
            current = states[direct]
        return False

    parent_provider, parent_host = parent.active_provider_identity()
    provider_submission = (
        submitter_role == "managed-provider"
        and submitter_task_id == parent.task_id
        and child_packet["source_agent"] == parent_provider
        and child_packet["source_host"] == parent_host
    )
    coordinator_submission = (
        submitter_role == "standing-coordinator"
        and grant["origin"] == "standing-policy"
        and submitter_task_id == grant["root_task_id"]
        and (
            parent.task_id == submitter_task_id
            or (
                parent.status in {"completed", "failed"}
                and is_ancestor(str(submitter_task_id), parent)
            )
        )
        and child_packet["source_agent"] == authority_root.packet["source_agent"]
        and child_packet["source_host"] == authority_root.packet["source_host"]
    )
    ancestor_submission = (
        submitter_role == "ancestor-coordinator"
        and submitter is not None
        and submitter.status in {
            "prepared", "approved", "queued", "claimed", "running", "waiting",
            "needs_finalize",
        }
        and inherited_authority_active(submitter)
        and root_id(submitter) == grant["root_task_id"]
        and parent.status in {"completed", "failed"}
        and is_ancestor(str(submitter_task_id), parent)
        and (
            child_packet["source_agent"], child_packet["source_host"]
        )
        == submitter.active_provider_identity()
    )
    if not (provider_submission or coordinator_submission or ancestor_submission):
        raise ForbiddenError(
            "a descendant must come from its managed parent provider or an exact "
            "authenticated coordinator in the same authority lineage"
        )
    if child_packet["repo"] != grant["repo"] or child_packet["repo_identity"] != grant[
        "repo_identity"
    ]:
        raise ForbiddenError("delegation cannot change the canonical repository")
    if child_packet["mode"] not in grant["allowed_modes"]:
        raise ForbiddenError("delegation cannot expand to this task mode")
    from .investigator import ASTRA_APPLY, ASTRA_INVESTIGATE, profile_contains
    child_profile = profile_for(child_packet)
    named_claude = delegated_claude_node(child_packet)
    if child_packet["mode"] == "implement":
        required_test_policy = inherited_test_policy(parent, states)
        if required_test_policy is not None and child_packet.get("test_policy") != required_test_policy:
            raise ForbiddenError("a writing descendant must retain its inherited test_policy")
        current = parent
        seen = set()
        ancestry_profiles = set()
        while current is not None:
            ancestry_profiles.add(profile_for(current.packet))
            if current.task_id in seen:
                raise ForbiddenError("cyclic delegation ancestry")
            seen.add(current.task_id)
            current = states.get(current.packet.get("parent_task_id"))
        # Preserve legacy-only replay, but a new-model lineage cannot launder
        # its read-only boundary through Astra or an old packet profile.
        if ancestry_profiles & READ_PROFILES and (
            named_claude or child_profile in SELECTABLE_PROFILES or ancestry_profiles & SELECTABLE_PROFILES
        ):
            raise ForbiddenError("a read-only model task cannot delegate implementation")
    profiles = grant_value(grant, "allowed_execution_profiles")
    # Owner-authorized model parity for legacy full Sol roots, not for roots
    # originally issued a read-only profile, even through a packet descendant.
    legacy_model_choice = (child_profile in {ASTRA_APPLY, ASTRA_INVESTIGATE, *SELECTABLE_PROFILES}
                           and "packet-review" in profiles
                           and profile_for(authority_root.packet) == "packet-review")
    if child_profile in SELECTABLE_PROFILES:
        legacy_model_choice = legacy_model_choice or (
            ASTRA_APPLY in profiles
            or (child_profile in READ_PROFILES and bool(set(profiles) & READ_PROFILES))
        )
    # An explicitly granted scoped read can narrow a legacy packet parent.
    scoped_claude_read = (
        named_claude and child_profile == INVESTIGATE_READONLY and bool(child_packet["scope"])
    )
    # A standing route grants this profile only on its named Claude lane.
    standing_node_read = (
        scoped_claude_read and grant["origin"] == "standing-policy"
        and effect_route(child_packet) in grant_value(grant, "allowed_effect_routes")
    )
    if child_profile not in profiles and not (legacy_model_choice or standing_node_read):
        raise ForbiddenError("delegation cannot expand to this execution profile")
    if not profile_contains(profile_for(parent.packet), child_profile) and not (
        scoped_claude_read and profile_for(parent.packet) == PACKET_REVIEW
    ):
        raise ForbiddenError("descendant cannot elevate or change its execution profile")
    if child_packet["target_agent"] not in grant_value(grant, "allowed_target_agents"):
        raise ForbiddenError("delegation cannot target this provider")
    expected_effect = effect_class(str(child_packet["mode"]))
    if child_packet.get("effect_class", expected_effect) != expected_effect:
        raise ForbiddenError("delegation effect class differs from its task mode")
    if child_packet["target_agent"] == "claude" and child_packet["target_host"] != COORDINATOR:
        if not named_claude:
            raise ForbiddenError("delegation requires a strict named Claude node packet")
        if child_profile == INVESTIGATE_READONLY and not child_packet["scope"]:
            raise ForbiddenError("investigate-readonly requires a non-empty read scope")
    if child_packet["target_host"] not in grant_value(grant, "allowed_target_hosts"):
        raise ForbiddenError("delegation cannot target this host")
    if child_packet["lane"] not in grant_value(grant, "allowed_lanes"):
        raise ForbiddenError("delegation cannot target this execution lane")
    if effect_route(child_packet) not in grant_value(grant, "allowed_effect_routes"):
        raise ForbiddenError("delegation route does not technically contain this effect class")
    if child_packet["memory_policy"] not in grant_value(grant, "allowed_memory_policies"):
        raise ForbiddenError("delegation cannot widen memory access")
    if (
        parent.packet.get("memory_policy") == "clean"
        and child_packet["memory_policy"] != "clean"
    ):
        raise ForbiddenError("a clean parent cannot delegate project memory")
    if child_packet["max_attempts"] > min(
        int(grant_value(grant, "max_attempts")), int(parent.packet["max_attempts"])
    ):
        raise ForbiddenError("delegation cannot widen the execution attempt budget")
    if child_packet["provider_policy"] not in grant_value(
        grant, "allowed_provider_policies"
    ):
        raise ForbiddenError("delegation cannot widen provider fallback policy")
    disallowed_fallbacks = sorted(
        set(child_packet.get("fallback_lanes") or ())
        - set(grant_value(grant, "allowed_fallback_lanes"))
    )
    if disallowed_fallbacks:
        raise ForbiddenError(
            "delegation cannot fall back to ungranted execution lane(s): "
            + ", ".join(disallowed_fallbacks)
        )
    parent_fallbacks = set(parent.packet.get("fallback_lanes") or ())
    if child_packet.get("fallback_lanes") and not set(
        child_packet["fallback_lanes"]
    ).issubset(parent_fallbacks):
        raise ForbiddenError("delegation cannot add fallback routes its parent did not hold")
    exact_parent_result = (
        parent.result.get("result_sha")
        if parent.mode == "implement" and parent.status == "completed" and parent.result
        else None
    )
    expected_base = exact_parent_result or parent.packet["base_sha"]
    if child_packet["base_sha"] != expected_base:
        raise ForbiddenError(
            "descendant base must be its parent's exact result commit when present, "
            "otherwise its immutable base"
        )
    if child_packet["delegation_depth"] > grant["max_depth"]:
        raise ForbiddenError("delegation depth guard reached")
    if not scope_contains(parent.packet["scope"], child_packet["scope"]):
        raise ForbiddenError("descendant scope must be equal to or narrower than its parent")
    if not scope_contains(grant["scope"], child_packet["scope"]):
        raise ForbiddenError("descendant scope exceeds the root authority")
    marker = prompt_expands_authority(str(child_packet["prompt"]))
    if marker is not None:
        raise ForbiddenError(
            f"descendant requests material authority expansion ({marker}); owner decision required"
        )
    descendants = sum(
        1
        for state in states.values()
        if state.task_id != child_packet["task_id"]
        and state.task_id != grant["root_task_id"]
        and root_id(state) == grant["root_task_id"]
    )
    # The root itself is not a descendant.
    if descendants >= grant["max_descendants"]:
        raise ForbiddenError("delegation descendant guard reached")
    return grant


def reverse_base_transfer_allowed(state: Any) -> bool:
    """A node-authored inherited read task may carry its exact base to the coordinator."""

    authorization = state.run_authorization or {}
    packet = state.packet
    authority = packet.get("delegation_authority") or {}
    return (
        state.mode in {"ask", "review"}
        and packet.get("source_host") == CODEX_MAC
        and packet.get("source_agent") == "codex"
        and packet.get("target_host") == COORDINATOR
        and packet.get("target_agent") in {"claude", "grok"}
        and state.lane in {COORDINATOR_CLAUDE, COORDINATOR_GROK}
        and authorization.get("policy") == POLICY_ID
        and authorization.get("authority_root_task_id") == authority.get("root_task_id")
        and authorization.get("parent_task_id") == packet.get("parent_task_id")
        and authorization.get("packet_sha256") == state.packet_sha256
        and state.status in {"prepared", "queued"}
        and state.attempt < state.max_attempts
        and state.lease is None
        and state.session is None
    )


def family_members(states: dict[str, Any], anchor: Any) -> dict[str, Any]:
    """The anchor and its descendants, never siblings or ancestors."""
    selected = {anchor.task_id: anchor}
    frontier = [anchor.task_id]
    while frontier:
        parent_id = frontier.pop(0)
        for task_id, state in states.items():
            if task_id in selected:
                continue
            if state.packet.get("parent_task_id") == parent_id:
                selected[task_id] = state
                frontier.append(task_id)
    return selected


def assert_family_access(states: dict[str, Any], anchor_task_id: str, requested_task_id: str) -> Any:
    anchor = states.get(anchor_task_id)
    requested = states.get(requested_task_id)
    if anchor is None or requested is None:
        # Do not disclose which half was absent.
        raise ForbiddenError("task is outside this delegated task family")
    if requested_task_id not in family_members(states, anchor):
        raise ForbiddenError("task is outside this delegated task family")
    return requested


def authenticated_source(value: str) -> str:
    return check_choice(value, "source_agent", tuple(agent for agent in SOURCE_AGENTS if agent != "owner"))
