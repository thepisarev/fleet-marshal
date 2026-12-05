"""Execution lanes.

A lane is a queue plus a concurrency limit for one (host, executor) pair.
Separate lanes let the coordinator accept and execute Claude tasks while the
macOS node is busy with a Codex review. A durable queue accepts submissions
immediately and waits for capacity when claiming work.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .core_profile import PROFILE as _PROFILE
from .errors import UsageError


@dataclass(frozen=True)
class Lane:
    name: str
    host: str
    target_agent: str
    concurrency: int
    description: str


# The runner's default served set (the host list narrows it, `host_lanes`).
# Live one-shot ticks use the same list.
SERVED_LIVE_LANES = tuple(lane["name"] for lane in _PROFILE.lanes if lane["served_live"])

# These queues are part of the control vocabulary, but deliberately have no
# legacy executor.  They become claimable only when an explicitly activated
# inventory generation supplies a conformant node and pinned endpoint.
INVENTORY_ONLY_LANES = frozenset(lane["name"] for lane in _PROFILE.lanes if lane["inventory_only"])

LANES: dict[str, Lane] = {
    lane["name"]: Lane(lane["name"], lane["host"], lane["agent"], lane["concurrency"],
                       lane["description"])
    for lane in _PROFILE.lanes
}

REFUSED_LANES = dict(_PROFILE.refused_lanes)


def lane_for(target_agent: str, target_host: str) -> str:
    """The default lane for a target, before any explicit override."""
    if target_agent == "worker":
        return f"{target_host}-heavy"
    return f"{target_host}-{target_agent}"


def lane_target(name: str) -> tuple[str, str] | None:
    """(target_agent, host) a lane name stands for, or None.

    The inverse of `lane_for`: a built-in lane answers from its table, and any
    other lane is accepted only as the derived name of one agent on one host —
    the rule every lane outside the table already obeys (schema 2 derives it,
    `events` refuses a packet whose lane disagrees with its target).  So the
    agent and host of a lane added by an inventory generation follow from its
    name alone, and a durable record never depends on today's topology.
    """
    lane = LANES.get(name)
    if lane is not None:
        return lane.target_agent, lane.host
    for agent in sorted({lane.target_agent for lane in LANES.values()}):
        suffix = "-heavy" if agent == "worker" else f"-{agent}"
        host = name[: -len(suffix)] if name.endswith(suffix) else ""
        if host and lane_for(agent, host) == name:
            return agent, host
    return None


def launch_host_for(target_agent: str, mode: str, source_host: str, target_host: str) -> str:
    """The host whose registered checkout the preflight must inspect.

    It is not always the target host:

    * a Claude task works inside the target host's checkout;
    * a Codex *implementation* works inside the target host's checkout;
    * a Codex ask/review runs with no repository access at all — the packet is
      built from the checkout the request is launched from;
    * a heavy build runs on a worker that mirrors the launching checkout.
    """
    if target_agent == "claude":
        return target_host
    if target_agent == "codex" and mode == "implement":
        return target_host
    if target_agent == "grok" and mode == "implement":
        return target_host
    return source_host


def resolve_lane(
    name: str, target_agent: str, target_host: str, lanes: Mapping[str, Lane] | None = None,
) -> Lane:
    """The lane a submission names, from the lanes the live generation serves
    (`lanes`, default: the built-in table)."""
    known = LANES if lanes is None else lanes
    if name in REFUSED_LANES:
        raise UsageError(f"lane {name} is not selectable: {REFUSED_LANES[name]}")
    lane = known.get(name)
    if lane is None:
        raise UsageError(f"unknown lane: {name} (known: {', '.join(sorted(known))})")
    if lane.target_agent != target_agent:
        raise UsageError(f"lane {name} runs {lane.target_agent}, not {target_agent}")
    if lane.host != target_host:
        raise UsageError(f"lane {name} runs on {lane.host}, not {target_host}")
    return lane
