"""Root-owned node and transport inventory.

The first release described the executor park as a fixed set of lanes compiled
into `lanes.py`, with the address of every remote host reachable only through a
wrapper whose name encoded the machine.  That works exactly as long as nothing
moves.  This module is the other half of Mobility v2: **who** may execute is an
opaque, immutable `node_id`; **where** it currently lives is a separate,
replaceable transport record.

Three properties decide whether that separation is real:

* **identity is never derived.**  A node id is `nd-` plus 32 random hex
  characters. The parser accepts only that shape, so callers cannot supply a
  hostname, address or transport route in its place.
  The same holds for `instance_id` (`in-…`), which changes when a machine is
  reinstalled or replaced while the node keeps its history;
* **the inventory is data the owner writes, never self-registration.**  It is
  parsed with the same trust rules as `config.json`: a regular, single-link,
  root- or self-owned file that no group and no other user may write.  An
  unknown field, an unknown profile, a duplicate key, a path that could escape
  a root-owned prefix, two routes that could both satisfy the same request, or
  anything that looks like key material is a hard refusal, not a warning;
* **routes are pinned names, never addresses.**  A route names a transport
  record the installer already provisioned.
  A raw `user@host`, a port, an IP literal or a path is refused, so a relocate
  can only ever select between endpoints the owner has already approved.

What this file deliberately does *not* do: decide anything.  It parses and
validates.  `topology.py` projects the result onto lanes, `nodes.py` carries the
lifecycle, and only then does the scheduler see a capacity number.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable

from .core_profile import PROFILE as _INSTALL_PROFILE
from .node_contract import EXTENDED_NODE_PROFILES
from .errors import AiLinkError
from .lanes import REFUSED_LANES, lane_for
from .util import canonical_json, check_int, check_text, contains_secret, hash_object


SCHEMA_VERSION = 1
#: Nodes are machines and each carries the agents installed on it; a lane is
#: node x agent. Parsed by expanding onto the version-1 executor records, so a
#: migrated document keeps its node ids, its digest and its generation id.
SCHEMA_VERSION_AGENTS = 2
PLATFORMS = ("darwin", "linux", "any")
NODE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
LANE_NAME_MAX = 63
LANE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,%d}$" % (LANE_NAME_MAX - 1))
#: Fields of one agent on a node (a version-1 executor minus what is derived).
AGENT_FIELDS = frozenset({
    "node_id", "capacity", "state", "authority_epoch", "instance_id",
    "exclusive_write", "routes", "default_route", "fingerprints", "description",
})

#: The installed authority.  Absent means "no inventory generation has been
#: staged yet", which is a supported state: the legacy lane table is then the
#: running generation.  See `topology.current_topology`.
SYSTEM_INVENTORY_PATH = Path("/etc/ai-link/inventory.json")
#: Retained generations live beside it so a rollback selects an exact file
#: rather than reconstructing one.
SYSTEM_INVENTORY_DIR = Path("/etc/ai-link/inventory.d")

MAX_INVENTORY_BYTES = 256 * 1024
MAX_NODES = 64
MAX_ROUTES_PER_NODE = 4
MAX_CAPACITY = 16

NODE_ID_RE = re.compile(r"^nd-[0-9a-f]{32}$")
INSTANCE_ID_RE = re.compile(r"^in-[0-9a-f]{32}$")
ROUTE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
ENDPOINT_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")

#: Authorization states an inventory entry may declare.  `pending` is what
#: `node enroll` produces: present, described, and not schedulable until an owner
#: approval moves it on.  `revoked` is terminal in the inventory as well as in
#: the lifecycle log, so a revoked entry that is re-uploaded stays refused.
#:
#: Track `offline` as an expiring health observation (`nodes.NodeHealth`) so
#: a successful probe can restore availability without a lifecycle change.
NODE_STATES = ("pending", "active", "draining", "disabled", "revoked")
#: The subset a scheduler may hand new work to.  Everything else is a refusal
#: with a reason, never a silent skip.
SCHEDULABLE_STATES = frozenset({"active"})

TRANSPORTS = ("ssh", "local")

#: A prefix a route wrapper may live under.  A wrapper is executed by root on
#: the control host, so a path any executor account could replace would hand
#: that account the route.  These are the two prefixes the installer owns.
SAFE_WRAPPER_PREFIXES = ("/usr/local/libexec/ai-link/", "/usr/local/bin/")
#: Prefixes that are writable by a login account on at least one supported
#: platform.  Naming one is a configuration error, not a preference.
UNSAFE_PATH_PREFIXES = ("/home/", "/Users/", "/tmp/", "/var/tmp/", "/private/tmp/")

#: Keys whose mere presence means the inventory is being used to carry material
#: that belongs in a key store.  The inventory is world-readable configuration
#: by design; it must never be a place where a secret could hide.
FORBIDDEN_KEY_NAMES = (
    "private_key",
    "privatekey",
    "secret",
    "password",
    "passphrase",
    "token",
    "api_key",
    "identity_file",
)


@dataclass(frozen=True)
class NodeProfile:
    """A machine class, not a machine.

    Project paths and provider availability are deliberately *not* here: they
    are a property of the (node, repository) pair and live in the registry.
    """

    name: str
    target_agent: str
    platform: str
    #: Whether a node of this profile may hold agent authority (run a provider
    #: CLI against a repository) or only build/test capacity.
    agent_authority: bool
    #: Whether work on this profile writes.  A writing profile needs exactly one
    #: fenced owner per lane; a read profile may be scaled out.
    writes: bool
    description: str

    def describe(self) -> dict[str, Any]:
        return {
            "profile": self.name,
            "target_agent": self.target_agent,
            "platform": self.platform,
            "agent_authority": self.agent_authority,
            "writes": self.writes,
            "description": self.description,
        }


PROFILES: dict[str, NodeProfile] = {
    profile["name"]: NodeProfile(
        profile["name"], profile["agent"], profile["platform"],
        profile["agent_authority"], profile["writes"], profile["description"])
    for profile in _INSTALL_PROFILE.node_profiles
}


@dataclass(frozen=True)
class Route:
    """One pinned transport record.

    `endpoint` is a name the installer provisioned, never an address.  That is
    the whole point: `relocate` may only ever choose between records the owner
    has already approved, so a task packet can never smuggle in an SSH host.
    """

    name: str
    transport: str
    endpoint: str
    preference: int
    wrapper_path: str | None = None
    #: The hop this route depends on, displayed by `node status`.
    via: str | None = None
    description: str = ""

    def describe(self) -> dict[str, Any]:
        return {
            "route": self.name,
            "transport": self.transport,
            "endpoint": self.endpoint,
            "preference": self.preference,
            "wrapper_path": self.wrapper_path,
            "via": self.via,
            "description": self.description,
        }


@dataclass(frozen=True)
class Node:
    """One executor identity plus every route that may currently reach it."""

    node_id: str
    profile: str
    lane: str
    host: str
    capacity: int
    state: str
    authority_epoch: int
    instance_id: str
    exclusive_write: bool
    routes: dict[str, Route]
    default_route: str
    fingerprints: tuple[str, ...]
    description: str

    @property
    def target_agent(self) -> str:
        return PROFILES[self.profile].target_agent

    @property
    def writes(self) -> bool:
        return PROFILES[self.profile].writes

    def route(self, name: str | None = None) -> Route:
        chosen = name or self.default_route
        try:
            return self.routes[chosen]
        except KeyError as error:
            raise AiLinkError(
                f"node {self.node_id} has no pinned route {chosen!r} "
                f"(pinned: {', '.join(sorted(self.routes))})"
            ) from error

    def describe(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "profile": self.profile,
            "lane": self.lane,
            "host": self.host,
            "target_agent": self.target_agent,
            "capacity": self.capacity,
            "state": self.state,
            "authority_epoch": self.authority_epoch,
            "instance_id": self.instance_id,
            "exclusive_write": self.exclusive_write,
            "default_route": self.default_route,
            "routes": [self.routes[name].describe() for name in sorted(self.routes)],
            "fingerprints": list(self.fingerprints),
            "description": self.description,
        }


@dataclass(frozen=True)
class Inventory:
    """A parsed, validated inventory generation."""

    generation: int
    nodes: dict[str, Node]
    source: str
    #: Digest of the canonical parsed content.  Two files that differ only in
    #: whitespace are the same generation; one that differs in a single node is
    #: not, and the scheduler treats it as a different route generation.
    content_sha256: str
    #: The exact bytes the digest was taken over, so a staged generation can be
    #: compared with the live one without re-reading a file that may have moved.
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def generation_id(self) -> str:
        """`gen-<number>-<12 hex>`: monotonic and content-bound at once."""
        return f"gen-{self.generation}-{self.content_sha256[:12]}"

    def node(self, node_id: str) -> Node:
        try:
            return self.nodes[node_id]
        except KeyError as error:
            raise AiLinkError(f"unknown node: {node_id}") from error

    def lanes(self) -> dict[str, list[Node]]:
        lanes: dict[str, list[Node]] = {}
        for node in sorted(self.nodes.values(), key=lambda item: item.node_id):
            lanes.setdefault(node.lane, []).append(node)
        return lanes

    def writer_for(self, lane: str) -> Node | None:
        for node in self.lanes().get(lane, []):
            if node.exclusive_write:
                return node
        return None

    def describe(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "generation_id": self.generation_id,
            "content_sha256": self.content_sha256,
            "source": self.source,
            "nodes": [
                self.nodes[node_id].describe() for node_id in sorted(self.nodes)
            ],
        }


# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------


def new_node_id() -> str:
    """An opaque, immutable executor identity.

    Random by construction so it cannot carry a hostname, an address or a
    marketing name, and so a replaced machine cannot accidentally inherit the
    identity of the one it replaced by being given the same name.
    """
    return f"nd-{secrets.token_hex(16)}"


def new_instance_id() -> str:
    """A per-boot / per-replacement incarnation of one node.

    The node id survives a reinstall; this does not.  Fencing uses it to tell
    "the same machine, restarted" from "a different machine wearing the same
    identity", which is the difference between resuming a task and refusing it.
    """
    return f"in-{secrets.token_hex(16)}"


def assert_opaque_node_id(value: Any, field_name: str = "node_id") -> str:
    if not isinstance(value, str) or not NODE_ID_RE.fullmatch(value):
        raise AiLinkError(
            f"{field_name} must be an opaque random identity of the form "
            "nd-<32 hex>; a name derived from a hostname, address, route or "
            "machine model is refused so identity cannot follow the hardware"
        )
    return value


def assert_instance_id(value: Any, field_name: str = "instance_id") -> str:
    if not isinstance(value, str) or not INSTANCE_ID_RE.fullmatch(value):
        raise AiLinkError(
            f"{field_name} must be an opaque random incarnation of the form in-<32 hex>"
        )
    return value


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`json.loads` keeps the last of two identical keys.  We refuse both.

    A duplicated key is how a reviewed inventory and an executed inventory come
    to disagree: the reader sees the first `state: active`, the parser keeps the
    second `state: revoked`.  There is no benign reason for one here.
    """
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise AiLinkError(f"duplicate key in inventory object: {key!r}")
        seen[key] = value
    return seen


def open_trusted(path: Path, *, missing_ok: bool = False) -> int | None:
    """Open an inventory-grade file and validate *the inode we opened*.

    Checking the path and then opening it is two decisions about two possibly
    different files.  Everything here is decided from the descriptor: `O_NOFOLLOW`
    refuses a symlink at open time, and `fstat` describes exactly the bytes that
    will be read.

    `missing_ok` distinguishes an exact `ENOENT` — the only absence this system
    treats as "not staged yet" — from every other failure.  A permission error,
    a symlink, a dangling mount or an IO error is terminal: answering "no
    inventory" to any of those would silently drop the whole park back to the
    legacy generation, which is precisely the state an attacker who can make a
    file unreadable would like to force.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise AiLinkError(f"the inventory {path} does not exist")
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise AiLinkError(f"refusing symlink inventory file: {path}") from error
        raise AiLinkError(
            f"cannot open the inventory {path}: {error}; an inventory that cannot "
            "be read is a refusal, never an empty park"
        ) from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AiLinkError(f"inventory must be a regular file: {path}")
        if info.st_uid not in (os.getuid(), 0):
            raise AiLinkError(
                f"inventory is owned by uid {info.st_uid}, which is neither root nor "
                f"the invoking user: {path}"
            )
        if info.st_nlink != 1:
            raise AiLinkError(f"inventory file has more than one hard link: {path}")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise AiLinkError(f"inventory file is group- or world-writable: {path}")
        if info.st_size > MAX_INVENTORY_BYTES:
            raise AiLinkError(f"{path} exceeds {MAX_INVENTORY_BYTES} bytes")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _assert_trustworthy(path: Path) -> None:
    """An inventory anyone else can write is not an authority."""
    descriptor = open_trusted(Path(path))
    if descriptor is not None:
        os.close(descriptor)


def _assert_no_key_material(raw: str) -> None:
    if contains_secret(raw):
        raise AiLinkError(
            "the inventory contains something shaped like a credential; "
            "transport keys are provisioned by the owner outside this file"
        )
    if "BEGIN OPENSSH PRIVATE KEY" in raw or "PRIVATE KEY-----" in raw:
        raise AiLinkError("the inventory must never contain private key material")


def _assert_no_forbidden_names(value: Any, where: str) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_KEY_NAMES:
                raise AiLinkError(
                    f"{where}.{key} is refused: the inventory describes routes, "
                    "never the material used to travel them"
                )
            _assert_no_forbidden_names(nested, f"{where}.{key}")
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            _assert_no_forbidden_names(nested, f"{where}[{index}]")


def _check_wrapper_path(value: Any, where: str) -> str:
    text = check_text(value, where, max_bytes=512)
    candidate = Path(text)
    if not candidate.is_absolute():
        raise AiLinkError(f"{where} must be an absolute path")
    if str(candidate) != text or ".." in candidate.parts:
        raise AiLinkError(f"{where} must be normalized and must not contain '..'")
    if any(text.startswith(prefix) for prefix in UNSAFE_PATH_PREFIXES):
        raise AiLinkError(
            f"{where} names a prefix a login account can write; a route wrapper "
            "must live where only root can replace it"
        )
    if not any(text.startswith(prefix) for prefix in SAFE_WRAPPER_PREFIXES):
        raise AiLinkError(
            f"{where} must live under one of: {', '.join(SAFE_WRAPPER_PREFIXES)}"
        )
    return text


def _parse_route(name: str, value: Any, where: str) -> Route:
    if not ROUTE_NAME_RE.fullmatch(name):
        raise AiLinkError(f"{where}: route name must match {ROUTE_NAME_RE.pattern}")
    if not isinstance(value, dict):
        raise AiLinkError(f"{where} must be an object")
    allowed = {"transport", "endpoint", "preference", "wrapper_path", "via", "description"}
    unexpected = set(value) - allowed
    if unexpected:
        raise AiLinkError(f"{where} has unknown fields: {', '.join(sorted(unexpected))}")
    missing = {"transport", "endpoint", "preference"} - set(value)
    if missing:
        raise AiLinkError(f"{where} is missing: {', '.join(sorted(missing))}")
    transport = value["transport"]
    if transport not in TRANSPORTS:
        raise AiLinkError(
            f"{where}.transport must be one of {', '.join(TRANSPORTS)}; a new "
            "transport needs its own endpoint boundary, not a new string here"
        )
    endpoint = value["endpoint"]
    if not isinstance(endpoint, str) or not ENDPOINT_RE.fullmatch(endpoint):
        raise AiLinkError(
            f"{where}.endpoint must be a pinned endpoint name, not an address; "
            "a host, port, path or user@host is refused"
        )
    preference = check_int(value["preference"], f"{where}.preference", minimum=1, maximum=9)
    wrapper = value.get("wrapper_path")
    wrapper_path = _check_wrapper_path(wrapper, f"{where}.wrapper_path") if wrapper is not None else None
    via = value.get("via")
    if via is not None and (not isinstance(via, str) or not ENDPOINT_RE.fullmatch(via)):
        raise AiLinkError(f"{where}.via must be a pinned endpoint name")
    description = check_text(
        value.get("description", ""), f"{where}.description", max_bytes=256, allow_empty=True
    )
    return Route(name, transport, endpoint, preference, wrapper_path, via, description)


def _parse_node(node_id: str, value: Any, where: str) -> Node:
    assert_opaque_node_id(node_id, f"{where} key")
    if not isinstance(value, dict):
        raise AiLinkError(f"{where} must be an object")
    allowed = {
        "profile", "lane", "host", "capacity", "state", "authority_epoch",
        "instance_id", "exclusive_write", "routes", "default_route",
        "fingerprints", "description",
    }
    unexpected = set(value) - allowed
    if unexpected:
        raise AiLinkError(f"{where} has unknown fields: {', '.join(sorted(unexpected))}")
    missing = allowed - {"fingerprints", "description"} - set(value)
    if missing:
        raise AiLinkError(f"{where} is missing: {', '.join(sorted(missing))}")

    profile = value["profile"]
    if profile not in PROFILES:
        raise AiLinkError(
            f"{where}.profile is not a known node profile: {profile!r} "
            f"(known: {', '.join(sorted(PROFILES))})"
        )
    lane = check_text(value["lane"], f"{where}.lane", max_bytes=64)
    if not LANE_NAME_RE.fullmatch(lane):
        raise AiLinkError(f"{where}.lane must be a lane name")
    host = check_text(value["host"], f"{where}.host", max_bytes=64)
    if not re.fullmatch(r"^[a-z][a-z0-9-]{0,62}$", host):
        raise AiLinkError(f"{where}.host must be a lane host token")
    capacity = check_int(value["capacity"], f"{where}.capacity", minimum=1, maximum=MAX_CAPACITY)
    state = value["state"]
    if state not in NODE_STATES:
        raise AiLinkError(
            f"{where}.state must be one of {', '.join(NODE_STATES)}, not {state!r}"
        )
    epoch = check_int(
        value["authority_epoch"], f"{where}.authority_epoch", minimum=1, maximum=2**31 - 1
    )
    instance_id = assert_instance_id(value["instance_id"], f"{where}.instance_id")
    exclusive = value["exclusive_write"]
    if not isinstance(exclusive, bool):
        raise AiLinkError(f"{where}.exclusive_write must be a boolean")

    raw_routes = value["routes"]
    if not isinstance(raw_routes, dict) or not raw_routes:
        raise AiLinkError(f"{where}.routes must be a non-empty object")
    if len(raw_routes) > MAX_ROUTES_PER_NODE:
        raise AiLinkError(f"{where}.routes must declare at most {MAX_ROUTES_PER_NODE} routes")
    routes = {
        name: _parse_route(name, entry, f"{where}.routes.{name}")
        for name, entry in raw_routes.items()
    }
    _assert_unambiguous_routes(routes, f"{where}.routes")

    default_route = value["default_route"]
    if not isinstance(default_route, str) or default_route not in routes:
        raise AiLinkError(
            f"{where}.default_route must name one of its own pinned routes"
        )

    fingerprints = value.get("fingerprints", [])
    if not isinstance(fingerprints, list) or len(fingerprints) > 8:
        raise AiLinkError(f"{where}.fingerprints must be a bounded list")
    for index, fingerprint in enumerate(fingerprints):
        if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
            raise AiLinkError(
                f"{where}.fingerprints[{index}] must be an OpenSSH SHA256 fingerprint"
            )
    description = check_text(
        value.get("description", ""), f"{where}.description", max_bytes=256, allow_empty=True
    )

    # Whether this node may be the writer of its lane is a per-lane question,
    # so it is answered once in `_assert_lane_invariants` rather than here.
    return Node(
        node_id=node_id,
        profile=profile,
        lane=lane,
        host=host,
        capacity=capacity,
        state=state,
        authority_epoch=epoch,
        instance_id=instance_id,
        exclusive_write=exclusive,
        routes=routes,
        default_route=default_route,
        fingerprints=tuple(fingerprints),
        description=description,
    )


def _assert_unambiguous_routes(routes: dict[str, Route], where: str) -> None:
    """Two routes that could both satisfy one request are a coin flip.

    A relocate must produce a decision the owner can predict, so preferences are
    unique and one endpoint appears once.
    """
    preferences = [route.preference for route in routes.values()]
    if len(set(preferences)) != len(preferences):
        raise AiLinkError(
            f"{where}: two routes share a preference, so route selection would be "
            "ambiguous; give every route a distinct preference"
        )
    endpoints = [route.endpoint for route in routes.values()]
    if len(set(endpoints)) != len(endpoints):
        raise AiLinkError(f"{where}: the same endpoint is pinned by two routes")


def _assert_lane_invariants(nodes: dict[str, Node]) -> None:
    lanes: dict[str, list[Node]] = {}
    for node in nodes.values():
        lanes.setdefault(node.lane, []).append(node)
    for lane, members in sorted(lanes.items()):
        agents = {node.target_agent for node in members}
        if len(agents) != 1:
            raise AiLinkError(
                f"lane {lane} is claimed by nodes of different providers "
                f"({', '.join(sorted(agents))}); one lane runs one provider"
            )
        hosts = {node.host for node in members}
        if len(hosts) != 1:
            raise AiLinkError(
                f"lane {lane} is claimed by nodes declaring different hosts "
                f"({', '.join(sorted(hosts))})"
            )
        writers = [node for node in members if node.exclusive_write]
        if len(writers) > 1:
            raise AiLinkError(
                f"lane {lane} declares {len(writers)} exclusive writers; a write "
                "resource has exactly one fenced owner, and extra nodes may only "
                "add non-exclusive capacity"
            )
        if any(node.writes for node in members) and not writers:
            raise AiLinkError(
                f"lane {lane} may write but names no exclusive writer; refusing "
                "an unowned write resource"
            )
        if len(members) > 1 and any(node.writes for node in members):
            non_exclusive = [node for node in members if not node.exclusive_write]
            for node in non_exclusive:
                if node.writes:
                    raise AiLinkError(
                        f"node {node.node_id} adds capacity to writing lane {lane} "
                        "without owning its write resource; use a read profile"
                    )
    # One instance may not appear twice: an incarnation identifies one running
    # machine, and two nodes sharing one would defeat fencing.
    instances = [node.instance_id for node in nodes.values()]
    if len(set(instances)) != len(instances):
        raise AiLinkError("two nodes declare the same instance_id")
    # Two nodes reaching the same pinned endpoint would make an address, not an
    # identity, the thing the scheduler actually selects.
    endpoints: dict[str, str] = {}
    for node in sorted(nodes.values(), key=lambda item: item.node_id):
        for route in node.routes.values():
            owner = endpoints.get(route.endpoint)
            if owner is not None and owner != node.node_id:
                raise AiLinkError(
                    f"endpoint {route.endpoint!r} is pinned by both {owner} and "
                    f"{node.node_id}; one endpoint reaches one node"
                )
            endpoints[route.endpoint] = node.node_id


def _entry_transport(entry: dict[str, Any]) -> str | None:
    routes = entry.get("routes")
    default = entry.get("default_route")
    if isinstance(routes, dict) and isinstance(default, str):
        route = routes.get(default)
        if isinstance(route, dict):
            return route.get("transport")
    return None


def profile_for(agent: str, platform: str, transport: str | None = None) -> str:
    """The node profile of one agent on a platform: exact platform, else `any`."""
    for wanted in (platform, "any"):
        for profile in PROFILES.values():
            if profile.name in EXTENDED_NODE_PROFILES:
                if transport != "ssh":
                    continue
            elif profile.target_agent == "claude" and transport == "ssh":
                continue
            if profile.target_agent == agent and profile.platform == wanted:
                return profile.name
    agents = sorted({profile.target_agent for profile in PROFILES.values()})
    if agent not in agents:
        raise AiLinkError(f"unknown agent {agent!r} (known: {', '.join(agents)})")
    raise AiLinkError(f"agent {agent} has no profile for platform {platform}")


def _agent_lane(agent: str, node: str, platform: str, where: str) -> str:
    """The lane of one agent on one node, refused here with the reason a
    version-2 author can act on rather than later as a version-1 field error."""
    # `auto` is the heavy dispatcher itself (capacity chosen worker-side); any
    # other heavy node is pinned capacity on one real platform.
    if agent == "worker" and (node == "auto") != (platform == "any"):
        raise AiLinkError(
            f"{where}: the worker on node auto is the heavy dispatcher and needs "
            "platform any; a worker on any other node needs darwin or linux")
    lane = lane_for(agent, node)
    if lane in REFUSED_LANES:
        raise AiLinkError(f"{where}: lane {lane} is refused: {REFUSED_LANES[lane]}")
    if not LANE_NAME_RE.fullmatch(lane):
        raise AiLinkError(
            f"{where}: node name {node!r} is too long for agent {agent}; "
            f"its lane {lane} must fit {LANE_NAME_MAX} characters")
    return lane


def _expand_agents(value: dict[str, Any]) -> dict[str, Any]:
    """Map a version-2 document (node x agent) onto version-1 executor records."""
    unexpected = set(value) - {"schema_version", "generation", "nodes"}
    if unexpected:
        raise AiLinkError(f"unknown inventory keys: {', '.join(sorted(unexpected))}")
    raw_nodes = value.get("nodes")
    if not isinstance(raw_nodes, dict):
        raise AiLinkError("inventory.nodes must be an object")
    executors: dict[str, Any] = {}
    for name, node in raw_nodes.items():
        where = f"inventory.nodes.{name}"
        if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
            raise AiLinkError(f"{where}: a node name is a lowercase host token")
        if not isinstance(node, dict):
            raise AiLinkError(f"{where} must be an object")
        # No node-level description: it would not be part of the digest, so
        # editing it could not form a new generation. Agents carry descriptions.
        extra = set(node) - {"platform", "agents"}
        if extra:
            raise AiLinkError(f"{where} has unknown fields: {', '.join(sorted(extra))}")
        platform = node.get("platform")
        if platform not in PLATFORMS:
            raise AiLinkError(f"{where}.platform must be one of {', '.join(PLATFORMS)}")
        agents = node.get("agents")
        if not isinstance(agents, dict) or not agents:
            raise AiLinkError(f"{where}.agents must be a non-empty object")
        for agent, value_ in agents.items():
            at = f"{where}.agents.{agent}"
            # One executor is an object; several executors of the same agent on
            # one node (one lane, summed capacity) are a non-empty list.
            if isinstance(value_, list):
                if not value_:
                    raise AiLinkError(f"{at} must be an object or a non-empty list")
                entries = [(f"{at}[{index}]", item) for index, item in enumerate(value_)]
            else:
                entries = [(at, value_)]
            lane = _agent_lane(agent, name, platform, at)
            writers = [item for _, item in entries
                       if isinstance(item, dict) and item.get("exclusive_write") is True]
            if len(writers) > 1:
                raise AiLinkError(
                    f"{at}: {len(writers)} executors claim exclusive_write; lane {lane} "
                    "has exactly one writer, the others may only add non-exclusive capacity")
            for here, entry in entries:
                if not isinstance(entry, dict):
                    raise AiLinkError(f"{here} must be an object")
                extra = set(entry) - AGENT_FIELDS
                if extra:
                    raise AiLinkError(f"{here} has unknown fields: {', '.join(sorted(extra))}")
                node_id = assert_opaque_node_id(entry.get("node_id"), f"{here}.node_id")
                if node_id in executors:
                    raise AiLinkError(f"{here}.node_id is declared twice")
                record = {key: item for key, item in entry.items() if key != "node_id"}
                record.update(profile=profile_for(agent, platform, _entry_transport(entry)), lane=lane, host=name)
                executors[node_id] = record
    return {"schema_version": SCHEMA_VERSION, "generation": value.get("generation"),
            "nodes": executors}


def to_agents_document(inventory: Inventory) -> dict[str, Any]:
    """Migrate a parsed generation to the version-2 (node x agent) document.

    Refuses rather than guesses: an executor whose lane is not `node-agent`, or
    a node whose agents disagree on the platform.  Several executors of one
    agent on one node become a list ordered by `node_id`, so `source` -> `stage`
    reproduces the same generation; a single executor stays an object (the
    canonical form), so one document never has two spellings.
    """
    rendered = json.loads(render(inventory).decode("utf-8"))["nodes"]
    nodes: dict[str, Any] = {}
    for node_id, executor in sorted(rendered.items()):
        profile = PROFILES[executor["profile"]]
        host, agent = executor["host"], profile.target_agent
        if executor["lane"] != lane_for(agent, host):
            raise AiLinkError(
                f"node {node_id}: lane {executor['lane']} is not {lane_for(agent, host)}; "
                "a version-2 lane is always node x agent")
        node = nodes.setdefault(host, {"platform": "any", "agents": {}})
        if profile.platform != "any":
            if node["platform"] not in ("any", profile.platform):
                raise AiLinkError(f"node {host} mixes {node['platform']} and {profile.platform}")
            node["platform"] = profile.platform
        node["agents"].setdefault(agent, []).append({"node_id": node_id, **{
            key: item for key, item in executor.items() if key not in ("profile", "lane", "host")}})
    for host, node in nodes.items():
        for agent, entries in node["agents"].items():
            for entry in entries:
                if profile_for(agent, node["platform"], _entry_transport(entry)) != rendered[entry["node_id"]]["profile"]:
                    raise AiLinkError(f"node {host}: agent {agent} would change its profile")
            # `rendered` is iterated in node_id order, so the list already is.
            node["agents"][agent] = entries[0] if len(entries) == 1 else entries
    return {"schema_version": SCHEMA_VERSION_AGENTS, "generation": inventory.generation,
            "nodes": nodes}


def parse_inventory(value: Any, *, source: str) -> Inventory:
    """Validate one inventory document.  Every failure is a refusal."""
    if not isinstance(value, dict):
        raise AiLinkError("the inventory must be a JSON object")
    version = value.get("schema_version")
    if type(version) is not int or version not in (SCHEMA_VERSION, SCHEMA_VERSION_AGENTS):
        raise AiLinkError(
            f"the inventory must declare schema_version {SCHEMA_VERSION} or "
            f"{SCHEMA_VERSION_AGENTS} as an integer")
    if version == SCHEMA_VERSION_AGENTS:
        _assert_no_forbidden_names(value, "inventory")
        original, value = value, _expand_agents(value)
        return replace(parse_inventory(value, source=source), raw=original)
    unexpected = set(value) - {"schema_version", "generation", "nodes"}
    if unexpected:
        raise AiLinkError(f"unknown inventory keys: {', '.join(sorted(unexpected))}")
    generation = check_int(
        value.get("generation"), "inventory.generation", minimum=1, maximum=2**31 - 1
    )
    raw_nodes = value.get("nodes")
    if not isinstance(raw_nodes, dict):
        raise AiLinkError("inventory.nodes must be an object")
    if len(raw_nodes) > MAX_NODES:
        raise AiLinkError(f"the inventory declares more than {MAX_NODES} nodes")
    _assert_no_forbidden_names(value, "inventory")
    nodes = {
        node_id: _parse_node(node_id, entry, f"inventory.nodes.{node_id}")
        for node_id, entry in raw_nodes.items()
    }
    _assert_lane_invariants(nodes)
    canonical = {
        "schema_version": SCHEMA_VERSION,
        "generation": generation,
        "nodes": {node_id: nodes[node_id].describe() for node_id in sorted(nodes)},
    }
    return Inventory(
        generation=generation,
        nodes=nodes,
        source=source,
        content_sha256=hash_object(canonical),
        raw=value,
    )


def load_inventory_bytes(path: Path | str) -> tuple[Inventory, bytes]:
    """Read one trusted inventory and return the exact bytes from its descriptor."""
    target = Path(path)
    descriptor = open_trusted(target)
    assert descriptor is not None  # missing_ok=False raises instead
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            data = handle.read(MAX_INVENTORY_BYTES + 1)
    except OSError as error:
        raise AiLinkError(f"cannot read the inventory {target}: {error}") from error
    if len(data) > MAX_INVENTORY_BYTES:
        raise AiLinkError(f"{target} exceeds {MAX_INVENTORY_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise AiLinkError(f"the inventory is not valid UTF-8: {target}") from error
    _assert_no_key_material(text)
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as error:
        raise AiLinkError(f"invalid inventory JSON: {target}: {error}") from error
    return parse_inventory(value, source=str(target)), data


def load_inventory(path: Path | str) -> Inventory:
    """Read a root-owned inventory file with the config-grade trust checks."""
    inventory, _data = load_inventory_bytes(path)
    return inventory


def installation_visible(prefix: Path = SYSTEM_INVENTORY_PATH.parent) -> bool:
    """Whether this process belongs to the installation `prefix` describes.

    There are two genuinely different absences and conflating them is what makes
    a fail-closed rule either useless or unusable:

    * **there is no installation here** — no `/etc/ai-link` at all, or one this
      process cannot traverse.  A developer workstation and the test suite are
      both this case, and so is any account outside the `ai-link` group.  The
      legacy lane table applies;
    * **there is an installation and something inside it is wrong** — the
      inventory is unreadable, symlinked, hard-linked, group-writable, truncated
      or malformed.  That is terminal, because answering "no generation is
      staged" to it would let a broken permission bit silently un-stage a
      reviewed generation.

    The prefix itself is what separates them, and it is checked rather than
    assumed: it must be root-owned and not writable by group or others.  Making
    it untraversable therefore requires root, and a root that wants to disable
    the park can simply delete the file.

    A production *runner* never reaches the first case by accident: its
    root-owned `runner.json` is required, and a runner that cannot read
    `/etc/ai-link` fails there first, before any topology is resolved.
    """
    try:
        info = os.stat(prefix)
    except FileNotFoundError:
        return False
    except PermissionError:
        # The parent of the prefix is not traversable either. Nothing about this
        # installation is visible, including whether one exists.
        return False
    except OSError as error:
        raise AiLinkError(f"cannot inspect the ai-link prefix {prefix}: {error}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise AiLinkError(f"the ai-link prefix must be a directory: {prefix}")
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(
            f"{prefix} must be root-owned and not writable by group or others; a "
            "prefix anyone can rearrange is not an installation boundary"
        )
    return os.access(prefix, os.X_OK)


def installed_inventory_path() -> Path | None:
    """The staged live generation, or None when the legacy table still rules."""
    if not installation_visible():
        return None
    descriptor = open_trusted(SYSTEM_INVENTORY_PATH, missing_ok=True)
    if descriptor is None:
        return None
    os.close(descriptor)
    return SYSTEM_INVENTORY_PATH


def render(inventory: Inventory) -> bytes:
    """Canonical bytes for one generation, suitable for staging and diffing."""
    return canonical_json(
        {
            "schema_version": SCHEMA_VERSION,
            "generation": inventory.generation,
            "nodes": {
                node_id: {
                    "profile": node.profile,
                    "lane": node.lane,
                    "host": node.host,
                    "capacity": node.capacity,
                    "state": node.state,
                    "authority_epoch": node.authority_epoch,
                    "instance_id": node.instance_id,
                    "exclusive_write": node.exclusive_write,
                    "routes": {
                        name: {
                            key: entry
                            for key, entry in (
                                ("transport", route.transport),
                                ("endpoint", route.endpoint),
                                ("preference", route.preference),
                                ("wrapper_path", route.wrapper_path),
                                ("via", route.via),
                                ("description", route.description),
                            )
                            if entry is not None and entry != ""
                        }
                        for name, route in sorted(node.routes.items())
                    },
                    "default_route": node.default_route,
                    "fingerprints": list(node.fingerprints),
                    "description": node.description,
                }
                for node_id, node in sorted(inventory.nodes.items())
            },
        }
    )


def iter_nodes(inventory: Inventory) -> Iterable[Node]:
    for node_id in sorted(inventory.nodes):
        yield inventory.nodes[node_id]
