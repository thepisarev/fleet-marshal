"""Coordinator owner policy for domestic standing sessions."""

from pathlib import Path

from .errors import AiLinkError
from .inventory import NODE_ID_RE
from .linux_node_catalog import NODE_NAME_RE, _read_config
from .node_contract import PROFILE_NAME_RE
from .util import check_keys, check_text


POLICY_PATH = Path("/etc/ai-link/agent-node-grants.json")
SCHEMA_VERSION = 1
POLICY_LIMIT = 256 * 1024
DEFAULT_PROFILE = "strict"


def grant_reason(value):
    reason = check_text(value, "reason", max_bytes=512).strip()
    if not reason:
        raise AiLinkError("Enter a reason for the agent node grant decision.")
    return reason


def load_policy(*, root=Path("/"), expected_uid=0, expected_gid=0):
    try:
        value = _read_config(
            root, POLICY_PATH, owner=expected_uid, group=expected_gid, mode=0o644,
            limit=POLICY_LIMIT,
        )
    except FileNotFoundError:
        return {}
    check_keys(value, "agent node grants", {"schema_version", "nodes"})
    if type(value["schema_version"]) is not int or value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError("Unsupported agent node grants schema version.")
    nodes = value["nodes"]
    if not isinstance(nodes, dict):
        raise AiLinkError("Agent node grants must contain a node object.")
    for host, entry in nodes.items():
        if not NODE_NAME_RE.fullmatch(host):
            raise AiLinkError("Invalid node name in agent node grants.")
        check_keys(entry, "node grant", {"agent", "node_id", "allow", "write", "reason"}, optional={"profile"})
        if (entry["agent"] != "claude"
                or not isinstance(entry["node_id"], str) or not NODE_ID_RE.fullmatch(entry["node_id"])
                or type(entry["allow"]) is not bool or type(entry["write"]) is not bool
                or (entry["write"] and not entry["allow"])
                or not isinstance(entry.get("profile", DEFAULT_PROFILE), str)
                or not PROFILE_NAME_RE.fullmatch(entry.get("profile", DEFAULT_PROFILE))):
            raise AiLinkError("Invalid Claude node grant.")
        grant_reason(entry["reason"])
    return nodes


def grant_profile(entry):
    """The node execution profile that agent tasks on this node run under."""
    return entry.get("profile", DEFAULT_PROFILE)
