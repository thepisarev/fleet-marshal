"""Public labels for private deployment details in Marshal output."""

from __future__ import annotations

import re

from .core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE, PUBLIC_PROFILE
from .lanes import LANES, REFUSED_LANES
from .owner_protocol import OWNER_AUTHORITY


# Historical names can appear in diagnostic text from older peers. These
# aliases have no role in selecting or authorizing a destination.
LEGACY_LABELS = PROFILE.marshal_legacy_labels
LABELS = {} if PROFILE.source == PUBLIC_PROFILE else {
    **LEGACY_LABELS,
    **{
        record["host"]: "node-4"
        for record in PROFILE.transports
        if record["agent"] == "worker" and record["worker_pin"] is not None
    },
    CODEX_MAC: "node-1",
    COORDINATOR: "coordinator",
    CODEX_LINUX: "node-2",
    OWNER_AUTHORITY: "coordinator",
    f"{COORDINATOR} authority": "coordinator",
    f"{COORDINATOR} owner authority": "coordinator",
    **{
        lane: f"lane-{number}"
        for number, lane in enumerate(sorted(LANES.keys() | REFUSED_LANES.keys()), 1)
    },
}
IDENTIFIERS = "|".join(map(re.escape, sorted(LABELS, key=len, reverse=True)))
IDENTIFIER_PATTERN = (
    rf"|(?:(?<![^\W_])|(?<=\\[nrtbfva]))(?P<identifier>{IDENTIFIERS})(?![^\W_])"
    if IDENTIFIERS else ""
)
PRIVATE_DETAIL = re.compile(
    r"(?P<path>/home/[^\s'\"\\<>,;)\]}]*|"
    r"/var/lib/ai-link-owner(?![\w-])(?:/[^\s'\"\\<>,;)\]}]*)?)"
    + IDENTIFIER_PATTERN,
    re.IGNORECASE,
)


def public_text(text: str) -> str:
    def label(match: re.Match[str]) -> str:
        if match["path"] is not None:
            return "<configured path>"
        return LABELS.get(match["identifier"].lower(), "node")

    return PRIVATE_DETAIL.sub(label, text)
