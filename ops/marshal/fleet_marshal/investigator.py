"""Immutable execution-profile vocabulary and containment rules."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from typing import Any

from .core_profile import CODEX_MAC
from .errors import AiLinkError, ForbiddenError
from .lanes import lane_for
from .util import parse_iso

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
    "astra63-investigate-v1": "gpt-6.3-astra", "astra63-apply-v1": "gpt-6.3-astra",
    "sol6-investigate-v1": "gpt-6-sol", "sol6-apply-v1": "gpt-6-sol",
    "terra-investigate-v1": "gpt-5.6-terra", "terra-apply-v1": "gpt-5.6-terra",
    "luna6-investigate-v1": "gpt-6-luna", "luna6-apply-v1": "gpt-6-luna",
    "sol61-investigate-v1": "gpt-6.1-sol", "sol61-apply-v1": "gpt-6.1-sol",
    "terra61-investigate-v1": "gpt-6.1-terra", "terra61-apply-v1": "gpt-6.1-terra",
}
CODEX_PROFILES = ("codex-investigate-v1", "codex-apply-v1")
SELECTABLE_PROFILES = frozenset((*MODEL_PROFILES, *CODEX_PROFILES))
READ_PROFILES = frozenset({INVESTIGATE_READONLY, ASTRA_INVESTIGATE} | {
    name for name in SELECTABLE_PROFILES if name.endswith("-investigate-v1")
})
WRITE_PROFILES = frozenset({SPARK_APPLY, ASTRA_APPLY} | {
    name for name in SELECTABLE_PROFILES if name.endswith("-apply-v1")
})
PROFILES = (PACKET_REVIEW, INVESTIGATE_READONLY, SPARK_APPLY, ASTRA_INVESTIGATE, ASTRA_APPLY, *MODEL_PROFILES, *CODEX_PROFILES)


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
    if parent in SELECTABLE_PROFILES or child in SELECTABLE_PROFILES:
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


# Only issuance consults the rollout flag and the most recent Pro snapshot.
# Replay, signing and receipt verification always use the immutable packet.
MODEL_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
VERSIONED = re.compile(r"gpt-([0-9]+)(?:[.]([0-9]+))?-([a-z][a-z0-9-]*)")
FAMILY_POLICY = {
    "astra": {"expensive": True, "required_for_risky_decisions": True, "admission": "astra"},
}
PINS = {"sol61": "sol61", "sol6": "sol6", "astra62": "astra62",
        "astra6": "astra", "terra56": "terra", "luna": "luna6"}
FAMILY_DEFAULTS = {"sol": "sol62", "astra": "astra63", "terra": "terra61"}
LEGACY_MODELS = {**MODEL_PROFILES, ASTRA_APPLY: "gpt-6-astra", ASTRA_INVESTIGATE: "gpt-6-astra"}


def model_family(model: Any) -> str | None:
    match = VERSIONED.fullmatch(model) if isinstance(model, str) else None
    return match[3] if match else None


def is_astra(model: str) -> bool:
    return isinstance(model, str) and any(
        FAMILY_POLICY.get(token, {}).get("admission") == "astra"
        for token in re.split(r"[-._]", model)
    )


def validate_model(profile: str, model: Any) -> None:
    if profile in CODEX_PROFILES:
        if not isinstance(model, str) or not MODEL_ID.fullmatch(model):
            raise ForbiddenError("generic Codex profile requires an exact model ID")
        if model == "gpt-5.3-codex-spark":
            raise ForbiddenError("Spark requires its dedicated execution profile")
    elif model is not None:
        raise ForbiddenError("model requires a generic Codex profile")


def catalog_snapshot(states: Iterable[Any]) -> list[str] | None:
    # Select the newest receipt *before* testing capabilities. A rollback to
    # an older Pro must supersede a previous positive capability report.
    latest = None
    timestamp = None
    for state in states:
        if state.lane != MAC_CODEX or not state.target_preflight:
            continue
        receipt = state.target_preflight.get("receipt") or {}
        checked = parse_iso(state.target_preflight.get("checked_at") or receipt.get("checked_at"))
        if timestamp is None or checked >= timestamp:
            timestamp, latest = checked, receipt
    if not latest:
        return None
    features = latest.get("features")
    version = features.get("generic_codex_profiles") if isinstance(features, dict) else None
    ids = latest.get("codex_models")
    if (type(version) is int and version == 1
            and isinstance(ids, list) and len(ids) <= 1024
            and all(isinstance(m, str) and MODEL_ID.fullmatch(m) for m in ids)):
        return ids
    return None


def latest_model(family: str, snapshot: list[str] | None) -> str:
    catalog = LEGACY_MODELS.values() if snapshot is None else snapshot
    versions = [(int(m[1]), int(m[2] or 0), name) for name in catalog
                if (m := VERSIONED.fullmatch(name)) and m[3] == family]
    if not versions:
        raise AiLinkError(f"No model for family {family} in the Codex Pro catalog")
    return max(versions)[2]


def dynamic_models_enabled() -> bool:
    return os.environ.get("AI_LINK_DYNAMIC_MODELS") == "1"


def profile_intent(profile: str, model: Any) -> tuple[str, str | None]:
    """Validate and normalize the dedupe identity before consulting the catalog."""
    enabled = dynamic_models_enabled()
    suffix = "-apply-v1" if profile in WRITE_PROFILES else "-investigate-v1"
    if isinstance(model, str) and re.fullmatch(r"family:[a-z][a-z0-9-]{0,100}", model):
        # Friendly clients send the previous default alongside a family hint.
        # An explicit historical profile without the hint stays an exact pin.
        family = model[7:]
        fallback = FAMILY_DEFAULTS.get(family)
        if profile != "codex" + suffix and (not fallback or profile != fallback + suffix):
            raise ForbiddenError("model family differs from the requested profile")
        if not enabled:
            if not fallback:
                raise ForbiddenError("dynamic Codex models are disabled")
            return fallback + suffix, None
        return "codex" + suffix, model
    validate_model(profile, model)
    if enabled and profile in LEGACY_MODELS:
        return "codex" + suffix, LEGACY_MODELS[profile]
    if not enabled and profile in CODEX_PROFILES:
        pinned = compatible_profile(profile, model, None)
        if pinned != profile:
            return pinned, None
        raise ForbiddenError("dynamic Codex models are disabled")
    return profile, model


def matches_model(intent: str | None, bound: str | None) -> bool:
    if intent and intent.startswith("family:"):
        return model_family(bound) == intent[7:]
    return intent == bound


def compatible_profile(profile: str, intent: str | None, catalog: list[str] | None) -> str:
    """Choose the wire profile before deriving the delegation grant."""
    if profile in CODEX_PROFILES and catalog is None and intent:
        suffix = profile.removeprefix("codex")
        if intent.startswith("family:"):
            default = FAMILY_DEFAULTS.get(intent[7:])
            if default:
                return default + suffix
        for old, pinned in LEGACY_MODELS.items():
            if old.endswith(suffix) and pinned == intent:
                return old
    return profile


def resolve_model(profile: str, intent: str, catalog: list[str] | None) -> str | None:
    """Bind only new packets. A retry can reuse its packet even after rollback."""
    if profile not in CODEX_PROFILES:
        return None
    if catalog is None:
        raise AiLinkError(f"Codex Pro has not confirmed generic profile support for {intent}")
    if intent.startswith("family:"):
        return latest_model(intent[7:], catalog)
    return intent


def issue_profile(
    profile: str, model: Any, snapshot: Callable[[], list[str] | None],
) -> tuple[str, str | None]:
    profile, intent = profile_intent(profile, model)
    if intent is None:
        return profile, None
    catalog = snapshot()
    profile = compatible_profile(profile, intent, catalog)
    return profile, resolve_model(profile, intent, catalog)
