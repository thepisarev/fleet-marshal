"""Which lanes this host's runner serves: a root-owned local list.

A lane is served live only when it is **both** in the running generation and
enabled here.  The generation says what exists in the park; this list says what
this host has a live executor for.  Without it, one edit of the inventory source
would start serving a lane with nobody behind it on this host.

The list is optional.  Absent, it is exactly `SERVED_LIVE_LANES` — the set the
runner unit pinned before — so installing this code changes nothing until an
administrator writes the file:

    /etc/ai-link/served-lanes.json   root-owned, not group/world-writable
    {"schema_version": 1, "lanes": ["coordinator-claude", "mac-codex", ...]}
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable

from .errors import AiLinkError
from .inventory import installation_visible, open_trusted
from .lanes import REFUSED_LANES, SERVED_LIVE_LANES, lane_target

SYSTEM_SERVED_LANES_PATH = Path("/etc/ai-link/served-lanes.json")
NODE_AGENT_LANES_PATH = SYSTEM_SERVED_LANES_PATH.with_name("node-agent-lanes.json")
SCHEMA_VERSION = 1
MAX_BYTES = 16 * 1024
MAX_LANES = 64


def parse_served_lanes(value: object, source: str) -> tuple[str, ...]:
    if not isinstance(value, dict) or set(value) != {"schema_version", "lanes"}:
        raise AiLinkError(f"{source} must be exactly {{schema_version, lanes}}")
    version = value["schema_version"]
    if type(version) is not int or version != SCHEMA_VERSION:
        raise AiLinkError(f"{source}: schema_version must be {SCHEMA_VERSION}")
    lanes = value["lanes"]
    if not isinstance(lanes, list) or len(lanes) > MAX_LANES:
        raise AiLinkError(f"{source}: lanes must be a list of at most {MAX_LANES} names")
    for name in lanes:
        if not isinstance(name, str) or lane_target(name) is None:
            raise AiLinkError(f"{source}: {name!r} is not an agent-on-host lane name")
        if name in REFUSED_LANES:
            raise AiLinkError(f"{source}: lane {name} is refused: {REFUSED_LANES[name]}")
    if len(set(lanes)) != len(lanes):
        raise AiLinkError(f"{source}: lanes must be unique")
    return tuple(lanes)


def read_lane_list(path, default):
    descriptor = open_trusted(path, missing_ok=True)
    if descriptor is None:
        return default
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise AiLinkError(f"cannot read {path}: {error}") from error
    if len(data) > MAX_BYTES:
        raise AiLinkError(f"{path} exceeds {MAX_BYTES} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"invalid served-lanes JSON: {path}: {error}") from error
    return parse_served_lanes(value, str(path))


def host_served_lanes(path: Path | None = None) -> tuple[str, ...]:
    """An explicit path is one list. Live centers also read the Step B extension."""
    if path is not None:
        return read_lane_list(path, SERVED_LIVE_LANES)
    if not installation_visible():
        return SERVED_LIVE_LANES
    legacy = read_lane_list(SYSTEM_SERVED_LANES_PATH, SERVED_LIVE_LANES)
    extended = read_lane_list(NODE_AGENT_LANES_PATH, ())
    if any(lane_target(lane)[0] != "claude" for lane in extended):
        raise AiLinkError("the node agent lane extension contains an unsupported provider")
    return tuple(dict.fromkeys((*legacy, *extended)))


def served_now(generation_lanes: Iterable[str], path: Path | None = None) -> list[str]:
    """Lanes to serve: enabled on this host **and** defined by the generation,
    in the host list's order."""
    defined = set(generation_lanes)
    return [lane for lane in host_served_lanes(path) if lane in defined]
