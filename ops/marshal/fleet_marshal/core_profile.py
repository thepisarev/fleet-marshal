"""The installation profile: the core's built-in vocabulary, in one place (P3).

Lane names, transports, and node profiles define the vocabulary of the code,
ledger and signed capabilities. The profile also supplies the installation's
evidence allowlist and historical display aliases. These ship with the package
alongside the inventory schema in `inventory.py`.

Two profiles exist:

* `fleet_marshal.profiles.public` — neutral names (coordinator, mac-node, linux-node).
  It is what a public export runs.
* `fleet_marshal.private.profile` — an installation's own names, kept byte for byte
  where persisted records depend on them.
  `fleet_marshal/private/` is excluded from the public export.

Both are Python modules holding plain data, so every installer that ships the
`fleet_marshal` package (several copy only `*.py`) ships the profile with it.

The profile is chosen by what is installed, never by who runs the process: the
private profile when it is present, the public one otherwise. No environment
variable can switch it.

This module only reads and checks the document. The tables built from it live
next to the code that uses them (`lanes`, `execution_routes`, `topology`,
`inventory`), so this module imports none of them.
"""

from __future__ import annotations

import importlib
import importlib.util
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .node_contract import TARGET_AGENTS as AGENTS
from .errors import AiLinkError, UsageError

SCHEMA = "install-profile/1"
PUBLIC_PROFILE = f"{__package__}.profiles.public"
PRIVATE_PROFILE = f"{__package__}.private.profile"

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
QUALIFIED_NAME_RE = re.compile(r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*")
PLATFORMS = ("darwin", "linux", "any")
TRANSPORTS = ("ssh", "local")
#: Host words whose meaning the code relies on: the coordinator (agent boundary,
#: delegation root), the macOS Codex node and the Linux Codex node.  Authority
#: rules name the role; the profile names the host.
ROLES = ("coordinator", "codex_mac", "codex_linux")

INSTALL_NODE_PROFILE_FIELDS = {"name", "agent", "platform", "agent_authority", "writes", "description"}
TRANSPORT_FIELDS = {"endpoint", "agent", "transport", "host", "wrapper", "profiles",
                    "worker_pin", "served", "description", "protocol"}
LANE_FIELDS = {"name", "host", "agent", "concurrency", "description", "endpoint",
               "profile", "served_live", "inventory_only"}


@dataclass(frozen=True)
class InstallProfile:
    name: str
    source: str
    roles: dict[str, str]
    provider_homes: dict[str, Path]
    session_service: str
    node_profiles: tuple[dict[str, Any], ...]
    transports: tuple[dict[str, Any], ...]
    lanes: tuple[dict[str, Any], ...]
    refused_lanes: dict[str, str]
    evidence_policies: dict[str, dict[str, Any]]
    marshal_legacy_labels: dict[str, str]
    worker_adapter: str | None = None

    def lane(self, name: str) -> dict[str, Any]:
        for lane in self.lanes:
            if lane["name"] == name:
                return lane
        raise KeyError(name)


def _name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise AiLinkError(f"{where} must be a lowercase name")
    return value


def _fields(value: Any, allowed: set[str], required: set[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AiLinkError(f"{where} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise AiLinkError(f"{where} has unknown fields: {', '.join(sorted(unknown))}")
    missing = required - set(value)
    if missing:
        raise AiLinkError(f"{where} is missing: {', '.join(sorted(missing))}")
    return value


def _unique(items: list[dict[str, Any]], key: str, where: str) -> dict[str, dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for item in items:
        if item[key] in seen:
            raise AiLinkError(f"{where}: {item[key]} is declared twice")
        seen[item[key]] = item
    return seen


def parse_profile(value: Any, source: str) -> InstallProfile:
    """Validate one profile document; every inconsistency is a refusal."""
    keys = {"schema", "name", "roles", "provider_homes", "session_service",
            "node_profiles", "transports", "lanes", "refused_lanes",
            "evidence_policies", "marshal_legacy_labels"}
    doc = _fields(value, keys | {"worker_adapter"}, keys, str(source))
    if doc["schema"] != SCHEMA:
        raise AiLinkError(f"{source}: schema must be {SCHEMA}")
    roles = _fields(doc["roles"], set(ROLES), set(ROLES), f"{source}: roles")
    for role, host in roles.items():
        _name(host, f"{source}: roles.{role}")
    providers = {"claude", "grok"}
    homes = _fields(doc["provider_homes"], providers, providers, f"{source}: provider_homes")
    for provider, home in homes.items():
        path = Path(home) if isinstance(home, str) else Path()
        if not path.is_absolute() or str(path) != home or ".." in path.parts or path == path.parent:
            raise AiLinkError(f"{source}: provider_homes.{provider} must be an absolute canonical home")
    session_service = doc["session_service"]
    if not isinstance(session_service, str) or not session_service.strip():
        raise AiLinkError(f"{source}: session_service must be a non-empty label")
    for key in ("node_profiles", "transports", "lanes"):
        if not isinstance(doc[key], list) or not doc[key]:
            raise AiLinkError(f"{source}: {key} must be a non-empty list")

    for index, item in enumerate(doc["node_profiles"]):
        where = f"{source}: node_profiles[{index}]"
        _fields(item, INSTALL_NODE_PROFILE_FIELDS, INSTALL_NODE_PROFILE_FIELDS, where)
        _name(item["name"], f"{where}.name")
        if item["agent"] not in AGENTS or item["platform"] not in PLATFORMS:
            raise AiLinkError(f"{where}: unknown agent or platform")
    profiles = _unique(doc["node_profiles"], "name", f"{source}: node_profiles")

    for index, item in enumerate(doc["transports"]):
        where = f"{source}: transports[{index}]"
        _fields(item, TRANSPORT_FIELDS, TRANSPORT_FIELDS - {"protocol"}, where)
        _name(item["endpoint"], f"{where}.endpoint")
        if item["agent"] not in AGENTS or item["transport"] not in TRANSPORTS:
            raise AiLinkError(f"{where}: unknown agent or transport")
        for profile in item["profiles"]:
            if profile not in profiles or profiles[profile]["agent"] != item["agent"]:
                raise AiLinkError(f"{where}: profile {profile} does not run {item['agent']}")
    transports = _unique(doc["transports"], "endpoint", f"{source}: transports")

    for index, item in enumerate(doc["lanes"]):
        where = f"{source}: lanes[{index}]"
        _fields(item, LANE_FIELDS, LANE_FIELDS, where)
        _name(item["name"], f"{where}.name")
        profile = profiles.get(item["profile"])
        if profile is None or profile["agent"] != item["agent"]:
            raise AiLinkError(f"{where}: profile {item['profile']} does not run {item['agent']}")
        endpoint = item["endpoint"]
        if endpoint is None:
            if not item["inventory_only"]:
                raise AiLinkError(f"{where}: only an inventory-only lane has no endpoint")
        elif endpoint not in transports or transports[endpoint]["agent"] != item["agent"]:
            raise AiLinkError(f"{where}: endpoint {endpoint} does not reach {item['agent']}")
    lanes = _unique(doc["lanes"], "name", f"{source}: lanes")

    refused = doc["refused_lanes"]
    if not isinstance(refused, dict) or any(name in lanes for name in refused):
        raise AiLinkError(f"{source}: a refused lane cannot also be a lane")
    evidence = doc["evidence_policies"]
    if not isinstance(evidence, dict) or any(
        not isinstance(policy, dict) for policy in evidence.values()
    ):
        raise AiLinkError(f"{source}: evidence_policies must map repositories to policy objects")
    labels = doc["marshal_legacy_labels"]
    if not isinstance(labels, dict) or any(
        not isinstance(alias, str) or not alias or not isinstance(label, str)
        for alias, label in labels.items()
    ):
        raise AiLinkError(f"{source}: marshal_legacy_labels must map nonempty aliases to labels")
    adapter = doc.get("worker_adapter")
    if "worker_adapter" in doc and (
        not isinstance(adapter, str) or not QUALIFIED_NAME_RE.fullmatch(adapter)
    ):
        raise AiLinkError(f"{source}: worker_adapter must name an importable class")
    return InstallProfile(doc["name"], source, dict(roles),
                          {provider: Path(home) for provider, home in homes.items()}, session_service,
                          tuple(doc["node_profiles"]), tuple(doc["transports"]), tuple(doc["lanes"]),
                          dict(refused), dict(evidence), dict(labels), adapter)


def private_profile_installed() -> bool:
    # A public tree has no fleet_marshal/private package at all; find_spec then
    # raises for the missing parent instead of returning None.
    try:
        return importlib.util.find_spec(PRIVATE_PROFILE) is not None
    except ModuleNotFoundError:
        return False


def load_profile(module: str | None = None) -> InstallProfile:
    """The installed profile: private when present, public otherwise."""
    if module is None:
        module = PRIVATE_PROFILE if private_profile_installed() else PUBLIC_PROFILE
    try:
        value = importlib.import_module(module).PROFILE
    except (ImportError, AttributeError) as error:
        raise AiLinkError(f"cannot load the installation profile {module}: {error}") from error
    return parse_profile(value, module)


PROFILE = load_profile()
_profile_module = importlib.import_module(PROFILE.source)
TRANSPORT_PROFILES = _profile_module.TRANSPORT_PROFILES
GATE_MASTERS = _profile_module.GATE_MASTERS
MAC_TRANSPORT_HELPER = _profile_module.MAC_TRANSPORT_HELPER


def worker_adapter(lane: str, route: Any | None = None) -> Any:
    """Construct the worker adapter selected by the installed profile."""
    if PROFILE.worker_adapter is None:
        raise UsageError(f"lane {lane!r} requires a worker adapter in the installation profile")
    module, name = PROFILE.worker_adapter.rsplit(".", 1)
    adapter = getattr(importlib.import_module(module), name)
    return adapter(lane, route=route)


#: Host words by the role the code relies on (see ROLES).
COORDINATOR = PROFILE.roles["coordinator"]
CODEX_MAC = PROFILE.roles["codex_mac"]
CODEX_LINUX = PROFILE.roles["codex_linux"]

# A private profile may keep its own label spelling in persisted diagnostics.
COORDINATOR_LABEL = COORDINATOR.upper() if PROFILE.source == PRIVATE_PROFILE else COORDINATOR
CODEX_MAC_LABEL = CODEX_MAC.title() if PROFILE.source == PRIVATE_PROFILE else CODEX_MAC
