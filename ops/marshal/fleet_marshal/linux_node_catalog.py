"""Administrator-installed nodes and their agent-specific SSH routes."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .node_contract import NODE_AGENTS as LINUX_AGENTS
from .core_profile import PROFILE
from .profiles.public import PROFILE as PUBLIC_PROFILE
from .util import canonical_json, sha256

CATALOG_PATH = Path("/etc/ai-link/linux-nodes.json")
QUALIFICATIONS = CATALOG_PATH.parent / "node-qualifications"
PENDING_CATALOG_PATH = Path("/var/lib/marshal-install/node-add/pending-catalog.json")
LINUX_HELPER = "ai-link-linux-node-transport"
LINUX_GATE = "ai-link-linux-node-ssh"
ROUTE_DIGEST_ENV = "MARSHAL_LINUX_ROUTE_SHA256"
PENDING_HEALTH_ENV = "MARSHAL_LINUX_PENDING_HEALTH"
FORCED_COMMAND = "ai-link-codex-linux-task"
MACOS_FORCED_COMMAND = "ai-link-codex-task"
MACOS_EXECUTOR = "marshal"
MACOS_EXECUTOR_HOME = Path("/private/var/db/marshal/mac-node")
SIGNERS_DIR = Path("/etc/ai-link/remote-authority-public")
LEGACY_HOST = "linux-node"
LEGACY_ENDPOINT = f"{LEGACY_HOST}-ssh"
NODE_NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,56}")
SSH_FIELDS = {"host", "user", "port", "identity", "known_hosts"}
AGENT_ROUTE_FIELDS = SSH_FIELDS - {"host"}
SSH_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")
LOGIN_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
PATH_RE = re.compile(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+")
LEGACY_DIRECTORY = Path("/etc/ai-link/transports")


@dataclass(frozen=True)
class NodeAgentRoute:
    host_id: str
    agent: str
    # The old transport files contain root-only configuration. Unprivileged
    # readers can establish that the installation exists but cannot read it.
    ssh: dict | None

    @property
    def forced_command(self) -> str:
        return f"ai-link-{self.agent}-linux-task"

    @property
    def endpoint_id(self) -> str:
        # Keep the original Codex endpoint in claims and enrolled workers.
        endpoint = self.host_id if self.agent == "codex" else self.lane_id
        return f"{endpoint}-ssh"

    @property
    def lane_id(self) -> str:
        return f"{self.host_id}-{self.agent}"

    @property
    def allowed_signers(self) -> Path:
        signer = self.host_id if self.agent == "codex" else self.lane_id
        return SIGNERS_DIR / f"{signer}.allowed_signers"

    @property
    def route_digest(self) -> str:
        if self.ssh is None:
            raise ValueError("Linux node SSH route is unavailable")
        return sha256(canonical_json({"endpoint": self.endpoint_id, "ssh": self.ssh}))


@dataclass(frozen=True, init=False)
class LinuxNode:
    host_id: str
    platform: str
    host: str | None
    routes: dict[str, NodeAgentRoute]

    def __init__(self, host_id, ssh=None, *, platform="linux", host=None, routes=None):
        # Keep the single-agent constructor for existing Linux Codex callers.
        if routes is None:
            routes = {"codex": NodeAgentRoute(host_id, "codex", ssh)}
            host = ssh["host"] if ssh is not None else None
        object.__setattr__(self, "host_id", host_id)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "routes", routes)

    @property
    def agents(self) -> tuple[str, ...]:
        return tuple(self.routes)

    @property
    def serves_linux_codex(self) -> bool:
        return self.platform == "linux" and "codex" in self.routes

    @property
    def serves_macos_codex(self) -> bool:
        return self.platform == "macos" and "codex" in self.routes

    @property
    def inventory_platform(self) -> str:
        return "darwin" if self.platform == "macos" else self.platform

    @property
    def forced_command(self) -> str:
        return MACOS_FORCED_COMMAND if self.platform == "macos" else FORCED_COMMAND

    def route(self, agent: str) -> NodeAgentRoute:
        return self.routes[agent]

    @property
    def endpoint_id(self) -> str:
        return self.route("codex").endpoint_id

    @property
    def lane_id(self) -> str:
        return self.route("codex").lane_id

    @property
    def allowed_signers(self) -> Path:
        return self.route("codex").allowed_signers

    @property
    def ssh(self) -> dict | None:
        return self.route("codex").ssh

    @property
    def route_digest(self) -> str:
        digest = self.route("codex").route_digest
        if self.serves_macos_codex:
            return sha256(canonical_json({"platform": self.platform, "route": digest}))
        return digest


def valid_ssh_host(host) -> bool:
    if not isinstance(host, str):
        return False
    if SSH_HOST_RE.fullmatch(host):
        return True
    if "%" in host:
        return False
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def ssh_pin_host(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def validate_ssh(value) -> dict:
    if not isinstance(value, dict) or set(value) != SSH_FIELDS:
        raise ValueError("unexpected fields in Linux node SSH route")
    host, user, port = value["host"], value["user"], value["port"]
    if not valid_ssh_host(host):
        raise ValueError("invalid pinned SSH host")
    if not isinstance(user, str) or not LOGIN_RE.fullmatch(user) or user == "root":
        raise ValueError("invalid pinned SSH login")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid pinned SSH port")
    identity, known_hosts = value["identity"], value["known_hosts"]
    if any(not isinstance(path, str) or not PATH_RE.fullmatch(path)
           or {".", ".."}.intersection(path.split("/")) for path in (identity, known_hosts)):
        raise ValueError("transport credential paths must be literal")
    if identity == known_hosts:
        raise ValueError("transport identity and host pin must be separate files")
    return dict(value)


def _parse_node(name: str, entry, schema_version: int) -> LinuxNode:
    if schema_version == 1:
        return LinuxNode(name, validate_ssh(entry))
    required = {"platform", "host", "routes"}
    if not isinstance(entry, dict) or set(entry) - {"agents"} != required:
        raise ValueError("unexpected fields in node catalog entry")
    platform, host, routes = (entry[field] for field in ("platform", "host", "routes"))
    agents = entry.get("agents", ["codex"])
    if platform not in ("linux", "macos") or not valid_ssh_host(host):
        raise ValueError("invalid node platform or SSH host")
    if (not isinstance(agents, list) or not agents
            or any(agent not in LINUX_AGENTS
                   for agent in agents) or len(agents) != len(set(agents))):
        raise ValueError("invalid node agent list")
    if not isinstance(routes, dict) or set(routes) != set(agents):
        raise ValueError("node agents require matching SSH routes")
    pairs = {}
    for agent in agents:
        route = routes[agent]
        if not isinstance(route, dict) or set(route) != AGENT_ROUTE_FIELDS:
            raise ValueError("unexpected fields in node agent SSH route")
        pairs[agent] = NodeAgentRoute(name, agent, validate_ssh({"host": host, **route}))
    return LinuxNode(name, platform=platform, host=host, routes=pairs)


def catalog_document(nodes: dict[str, LinuxNode]) -> dict:
    """Serialize candidate nodes without changing any existing route binding."""
    document = {}
    for name, node in nodes.items():
        routes = {}
        for agent in node.agents:
            ssh = node.route(agent).ssh
            if ssh is None:
                raise ValueError("node agent SSH route is unavailable")
            routes[agent] = {field: ssh[field] for field in AGENT_ROUTE_FIELDS}
        document[name] = {
            "platform": node.platform, "host": node.host, "agents": list(node.agents), "routes": routes,
        }
    return {"schema_version": 2, "nodes": document}


def parse_linux_nodes(value, *, reserved_hosts=(), reserved_endpoints=()) -> dict[str, LinuxNode]:
    if (not isinstance(value, dict) or set(value) != {"schema_version", "nodes"}
            or type(value["schema_version"]) is not int or value["schema_version"] not in (1, 2)
            or not isinstance(value["nodes"], dict)):
        raise ValueError("invalid Linux node catalog")
    reserved = {
        "local",
        *reserved_hosts, *reserved_endpoints,
        *PROFILE.roles, *PUBLIC_PROFILE["roles"],
        *(host for role, host in PROFILE.roles.items() if role != "codex_linux" or host != LEGACY_HOST),
        *(host for role, host in PUBLIC_PROFILE["roles"].items() if role != "codex_linux"),
        *(row["host"] for row in PROFILE.transports if row["host"] != LEGACY_HOST),
        *(row["endpoint"] for row in PROFILE.transports
          if (row["endpoint"], row["host"], tuple(row["profiles"])) != (
              LEGACY_ENDPOINT, LEGACY_HOST, ("codex-linux",))),
        *(row["name"] for row in PROFILE.lanes
          if (row["name"], row["host"], row["profile"]) != (
              f"{LEGACY_HOST}-codex", LEGACY_HOST, "codex-linux")),
        *PROFILE.refused_lanes,
    }
    result = {}
    identities = set()
    for name, entry in value["nodes"].items():
        if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
            raise ValueError("node name must start with a lowercase letter and fit 57 characters")
        node = _parse_node(name, entry, value["schema_version"])
        if name == LEGACY_HOST and node.platform != "linux":
            raise ValueError(f"node ID is reserved for the legacy Linux route: {name}")
        names = [name]
        for pair in node.routes.values():
            if len(pair.lane_id) > 63:
                raise ValueError("node agent lane must fit 63 characters")
            names.extend((pair.endpoint_id, pair.lane_id))
            identity = pair.ssh["identity"]
            if identity in identities:
                raise ValueError("node agents require distinct transport identity paths")
            identities.add(identity)
        for identifier in names:
            if identifier in reserved:
                raise ValueError(f"node ID collides with installed name: {identifier}")
            reserved.add(identifier)
        result[name] = node
    return result


def _unique_object(pairs):
    fields = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError(f"duplicate Linux node catalog field: {name}")
        fields[name] = value
    return fields


def _present(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def catalog_installed(*, root: Path = Path("/")) -> bool:
    return _present(root / CATALOG_PATH.relative_to("/"))


def _check_directory(descriptor, owner, path):
    info = os.fstat(descriptor)
    if info.st_uid != owner or info.st_mode & 0o022:
        raise ValueError(f"unsafe Linux node catalog directory: {path}")


def _check_file(info, owner, mode, limit, path, *, group=None):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or (group is not None and info.st_gid != group)
            or stat.S_IMODE(info.st_mode) != mode or not 0 < info.st_size <= limit):
        raise ValueError(f"unsafe configuration file: {path}")


def _read_config(root, path, *, owner, mode, limit, metadata_only=False, group=None):
    """Open beneath the trusted root without following any directory or file link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(root, flags)
    try:
        _check_directory(parent, owner, root)
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
            _check_directory(parent, owner, path.parent)
        if metadata_only:
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            _check_file(info, owner, mode, limit, path, group=group)
            return None
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            _check_file(os.fstat(stream.fileno()), owner, mode, limit, path, group=group)
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"oversized Linux node catalog file: {path}")
        # Only UTF-8: the writers emit UTF-8, and a wider encoding would let a
        # rewrite of the same content outgrow the size limit.
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    finally:
        os.close(parent)


def load_linux_nodes(
    *, root: Path = Path("/"), expected_uid: int = 0, reserved_hosts=(), reserved_endpoints=()
) -> dict[str, LinuxNode]:
    """Read the catalog or project the single-node legacy installation."""
    if catalog_installed(root=root):
        value = _read_config(root, CATALOG_PATH, owner=expected_uid, mode=0o644, limit=256 * 1024)
        return parse_linux_nodes(value, reserved_hosts=reserved_hosts, reserved_endpoints=reserved_endpoints)

    transport = LEGACY_DIRECTORY / f"{LINUX_HELPER}.json"
    gate = LEGACY_DIRECTORY / f"{LINUX_GATE}.json"
    installed = [_present(root / path.relative_to("/")) for path in (transport, gate)]
    if not any(installed):
        return {}
    if not all(installed):
        raise ValueError("incomplete legacy Linux node transport")
    metadata_only = os.geteuid() != expected_uid
    policy, ssh = (
        _read_config(root, path, owner=expected_uid, mode=0o600, limit=16384, metadata_only=metadata_only)
        for path in (transport, gate)
    )
    if not metadata_only and policy != {
        "host": LEGACY_HOST, "default_endpoint": LEGACY_ENDPOINT, "endpoint": FORCED_COMMAND,
        "gates": {LEGACY_ENDPOINT: LINUX_GATE},
    }:
        raise ValueError("unexpected legacy Linux node route")
    if {LEGACY_HOST, LEGACY_ENDPOINT, f"{LEGACY_HOST}-codex"}.intersection(
        {*reserved_hosts, *reserved_endpoints}
    ):
        raise ValueError("legacy Linux node ID collides with an installed name")
    return {LEGACY_HOST: LinuxNode(LEGACY_HOST, None if metadata_only else validate_ssh(ssh))}


def load_candidate_catalog(path: Path) -> dict[str, LinuxNode]:
    """Read a coordinator-staged catalog through root-owned directories."""
    return parse_linux_nodes(_read_config(
        Path("/"), path, owner=0, mode=0o644, limit=256 * 1024,
    ))


def node_agent_for_endpoint(nodes: dict[str, LinuxNode], endpoint: str) -> tuple[LinuxNode, NodeAgentRoute]:
    for node in nodes.values():
        for route in node.routes.values():
            if route.endpoint_id == endpoint:
                return node, route
    raise ValueError("endpoint is not an installed node route")


def codex_node_for_endpoint(
    nodes: dict[str, LinuxNode], endpoint: str
) -> LinuxNode:
    node = nodes.get(endpoint.removesuffix("-ssh")) if isinstance(endpoint, str) else None
    if node is None or "codex" not in node.routes or node.endpoint_id != endpoint:
        raise ValueError("endpoint is not an installed node route")
    return node

def linux_node_for_endpoint(nodes: dict[str, LinuxNode], endpoint: str) -> LinuxNode:
    node = codex_node_for_endpoint(nodes, endpoint)
    if not node.serves_linux_codex:
        raise ValueError("endpoint is not an installed Linux node route")
    return node


def qualified_claude_route(pair, *, root=Path("/"), owner=0):
    """Step A catalog records have credentials but no verified runtime."""
    from .node_contract import CLAUDE_CLI_VERSIONS

    if pair.agent != "claude":
        return False
    try:
        record = _read_config(root, QUALIFICATIONS / (pair.endpoint_id + ".json"),
                              owner=owner, mode=0o644, limit=4096)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return any(record == {"route_digest": pair.route_digest, "cli_version": version,
                          "protocol": "claude-linux-v1"} for version in CLAUDE_CLI_VERSIONS)


def project_nodes(catalog):
    """Nodes that receive a new project from here.

    The original node is served only the checkouts its owner prepared: base
    commits are not sent to it.
    """
    return {name: node for name, node in catalog.items()
            if name != LEGACY_HOST and node.platform == "linux" and {"claude", "codex"} & set(node.agents)}
