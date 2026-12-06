"""Immutable execution-profile vocabulary and containment rules."""

from __future__ import annotations

from typing import Any

from .core_profile import CODEX_MAC
from .lanes import lane_for
from .errors import AiLinkError, ForbiddenError

# The macOS Codex node: the only executor of the investigation profiles.
MAC_CODEX = lane_for("codex", CODEX_MAC)


PACKET_REVIEW = "packet-review"
INVESTIGATE_READONLY = "investigate-readonly"
SPARK_APPLY = "spark-apply-v1"
ASTRA_INVESTIGATE = "astra-investigate-v1"
ASTRA_APPLY = "astra-apply-v1"
# Old profiles keep their old model forever; new tasks opt into exact models.
MODEL_PROFILES = {
    "sol62-investigate-v1": "gpt-6.2-sol", "sol62-apply-v1": "gpt-6.2-sol",
    "astra62-investigate-v1": "gpt-6.2-astra", "astra62-apply-v1": "gpt-6.2-astra",
    "sol6-investigate-v1": "gpt-6-sol", "sol6-apply-v1": "gpt-6-sol",
    "terra-investigate-v1": "gpt-5.6-terra", "terra-apply-v1": "gpt-5.6-terra",
    "luna6-investigate-v1": "gpt-6-luna", "luna6-apply-v1": "gpt-6-luna",
    "sol61-investigate-v1": "gpt-6.1-sol", "sol61-apply-v1": "gpt-6.1-sol",
    "terra61-investigate-v1": "gpt-6.1-terra", "terra61-apply-v1": "gpt-6.1-terra",
}
READ_PROFILES = frozenset({INVESTIGATE_READONLY, ASTRA_INVESTIGATE} | {
    name for name in MODEL_PROFILES if name.endswith("-investigate-v1")
})
WRITE_PROFILES = frozenset({SPARK_APPLY, ASTRA_APPLY} | {
    name for name in MODEL_PROFILES if name.endswith("-apply-v1")
})
PROFILES = (PACKET_REVIEW, INVESTIGATE_READONLY, SPARK_APPLY, ASTRA_INVESTIGATE, ASTRA_APPLY, *MODEL_PROFILES)


def profile_for(packet: dict[str, Any]) -> str:
    """Read rolling-upgrade packets as the historical packet-review profile."""
    return str(packet.get("execution_profile", PACKET_REVIEW))


def validate_profile(value: Any, mode: str, field: str = "execution_profile") -> str:
    if value not in PROFILES:
        raise AiLinkError(f"{field} is not a known execution profile")
    if value in READ_PROFILES and mode not in {"ask", "review"}:
        raise AiLinkError(f"{field} is read-only and requires ask or review mode")
    if value in WRITE_PROFILES and mode != "implement":
        raise AiLinkError(f"{field} requires implement mode")
    return str(value)


def validate_profile_contract(
    value: Any,
    *,
    mode: str,
    target_agent: str,
    target_host: str,
    lane: str,
    scope: Any,
    memory_policy: str,
    fallback_lanes: Any,
    provider_policy: str,
    field: str = "execution_profile",
) -> str:
    """Validate profile-specific routing/effect constraints before admission."""
    profile = validate_profile(value, mode, field)
    if profile == PACKET_REVIEW:
        return profile
    if profile in READ_PROFILES:
        # investigate-readonly also exists for the coordinator evidence/Claude path,
        # whose established policy is separate, so a non-Codex target passes
        # here untouched. Astra has no such second path: it is the durable
        # Codex repository read on Pro and nothing else, so a non-Codex target
        # is a refusal, not an exception.
        if target_agent != "codex":
            if profile != INVESTIGATE_READONLY:
                raise AiLinkError(f"{field} requires target_agent=codex")
            return profile
        exact = {
            "target_host": (target_host, CODEX_MAC),
            "lane": (lane, MAC_CODEX),
            "memory_policy": (memory_policy, "clean"),
        }
        for name, (actual, expected) in exact.items():
            if actual != expected:
                raise AiLinkError(f"{field} requires {name}={expected}")
        if not isinstance(scope, (list, tuple)) or not scope:
            raise AiLinkError(f"{field} requires a non-empty read scope")
        if not isinstance(fallback_lanes, (list, tuple)) or list(fallback_lanes):
            raise AiLinkError(f"{field} requires fallback_lanes=[]")
        return profile
    exact = {
        "target_agent": (target_agent, "codex"),
        "target_host": (target_host, CODEX_MAC),
        "lane": (lane, MAC_CODEX),
        "memory_policy": (memory_policy, "clean"),
        "provider_policy": (provider_policy, "wait"),
    }
    for name, (actual, expected) in exact.items():
        if actual != expected:
            raise AiLinkError(f"{field} requires {name}={expected}")
    if not isinstance(scope, (list, tuple)) or not scope:
        raise AiLinkError(f"{field} requires a non-empty scope")
    if not isinstance(fallback_lanes, (list, tuple)) or list(fallback_lanes):
        raise AiLinkError(f"{field} requires fallback_lanes=[]")
    return profile


def profile_contains(parent: str, child: str) -> bool:
    """Whether a child retained or narrowed its parent's capability surface."""
    if parent not in PROFILES or child not in PROFILES:
        return False
    if parent in MODEL_PROFILES or child in MODEL_PROFILES:
        if parent == SPARK_APPLY:
            return False
        if parent in READ_PROFILES:
            return child in READ_PROFILES or child == PACKET_REVIEW
        if parent in WRITE_PROFILES or parent == PACKET_REVIEW:
            return child in READ_PROFILES or child in WRITE_PROFILES or child == PACKET_REVIEW
    allowed = {
        PACKET_REVIEW: {PACKET_REVIEW, SPARK_APPLY, ASTRA_APPLY, ASTRA_INVESTIGATE},
        INVESTIGATE_READONLY: {INVESTIGATE_READONLY, PACKET_REVIEW},
        SPARK_APPLY: {SPARK_APPLY},
        ASTRA_INVESTIGATE: {ASTRA_INVESTIGATE, PACKET_REVIEW},
        ASTRA_APPLY: {ASTRA_APPLY, ASTRA_INVESTIGATE, PACKET_REVIEW},
    }
    return child in allowed[parent]


def require_profile_narrowing(parent: dict[str, Any], child: dict[str, Any]) -> None:
    if not profile_contains(profile_for(parent), profile_for(child)):
        raise ForbiddenError("descendant cannot elevate or change its execution profile")
