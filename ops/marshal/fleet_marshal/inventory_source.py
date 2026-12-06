"""Edit a schema-2 inventory *source*: add a node, add an agent.

These edits never touch `/etc/ai-link`.  The flow stays the reviewed one
(`runbooks/MOVE-PRO.md`, section C): print the live generation with
`stage-inventory.py source`, edit that source — by hand or with these commands —
raise `generation`, then `stage` it as root.  Every edit is validated as a whole
document before it is written, so a source these commands leave behind always
parses.

A new executor always starts `disabled`, with fresh opaque identities: entering
service stays the owner's lifecycle decision (`node enable`), never a side
effect of describing the machine.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .errors import AiLinkError
from .inventory import (
    SCHEMA_VERSION_AGENTS,
    SYSTEM_INVENTORY_PATH,
    new_instance_id,
    new_node_id,
    parse_inventory,
)

INSTALLED_PREFIX = SYSTEM_INVENTORY_PATH.parent


def agent_entry(
    *, route: str, transport: str, endpoint: str, description: str,
    capacity: int = 1, exclusive_write: bool = True,
) -> dict[str, Any]:
    """One executor of an agent on a node, disabled, with fresh identities."""
    return {
        "node_id": new_node_id(),
        "instance_id": new_instance_id(),
        "authority_epoch": 1,
        "capacity": capacity,
        "state": "disabled",
        "exclusive_write": exclusive_write,
        "routes": {route: {"transport": transport, "endpoint": endpoint, "preference": 1,
                           "description": description}},
        "default_route": route,
        "fingerprints": [],
        "description": description,
    }


def _validated(document: dict[str, Any]) -> dict[str, Any]:
    parse_inventory(document, source="inventory source")
    return document


def add_node(document: dict[str, Any], name: str, platform: str, agent: str,
             entry: dict[str, Any]) -> dict[str, Any]:
    if document.get("schema_version") != SCHEMA_VERSION_AGENTS:
        raise AiLinkError("edit a schema-2 source; print one with stage-inventory.py source")
    if name in document.get("nodes", {}):
        raise AiLinkError(f"node {name} already exists; add an agent to it instead")
    edited = copy.deepcopy(document)
    edited["nodes"][name] = {"platform": platform, "agents": {agent: entry}}
    return _validated(edited)


def add_agent(document: dict[str, Any], name: str, agent: str,
              entry: dict[str, Any]) -> dict[str, Any]:
    if document.get("schema_version") != SCHEMA_VERSION_AGENTS:
        raise AiLinkError("edit a schema-2 source; print one with stage-inventory.py source")
    node = document.get("nodes", {}).get(name)
    if node is None:
        raise AiLinkError(f"no node {name}; add the node first")
    if agent in node.get("agents", {}):
        raise AiLinkError(f"node {name} already runs agent {agent}")
    edited = copy.deepcopy(document)
    edited["nodes"][name]["agents"][agent] = entry
    return _validated(edited)


def _assert_editable(path: Path) -> None:
    resolved = path.resolve()
    if resolved == INSTALLED_PREFIX or INSTALLED_PREFIX in resolved.parents:
        raise AiLinkError(
            f"{path} is inside {INSTALLED_PREFIX}; edit a source copy and stage it, "
            "never an installed file")
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink inventory source: {path}")


def read_source(path: Path) -> dict[str, Any]:
    _assert_editable(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"cannot read the inventory source {path}: {error}") from error
    if not isinstance(value, dict):
        raise AiLinkError(f"{path} is not an inventory document")
    return value


def write_source(path: Path, document: dict[str, Any]) -> None:
    """Replace the source atomically, keeping its mode."""
    _assert_editable(path)
    mode = path.stat().st_mode & 0o777
    data = json.dumps(document, indent=2, sort_keys=True) + "\n"
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
