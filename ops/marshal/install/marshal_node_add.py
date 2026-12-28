#!/usr/bin/python3 -IB
"""Fixed privileged coordinator side of Fleet Marshal node enrollment."""

from __future__ import annotations

import base64
import fcntl
import grp
import json
import os
from importlib.machinery import ModuleSpec
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager

PACKAGE_NAME = "fleet_marshal"
if PACKAGE_NAME not in ("ai_link", "fleet_marshal"):
    raise ImportError(f"unsupported package name: {PACKAGE_NAME}")
__package__ = PACKAGE_NAME
__spec__ = ModuleSpec(f"{__package__}.{Path(__file__).stem}", globals().get("__loader__"))

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from .core_profile import COORDINATOR
from .errors import AiLinkError
from .agent_node_grants import POLICY_LIMIT, POLICY_PATH, SCHEMA_VERSION, grant_reason, load_policy
from .host_lanes import NODE_AGENT_LANES_PATH, SYSTEM_SERVED_LANES_PATH, host_served_lanes, parse_served_lanes, read_lane_list
from .identity_floor import SYSTEM_ACTIVATION_JOURNAL_PATH
from .inventory import SYSTEM_INVENTORY_DIR, SYSTEM_INVENTORY_PATH, load_inventory, parse_inventory, profile_for, render
from .inventory_source import agent_entry
from .linux_node_catalog import (
    CATALOG_PATH, LEGACY_HOST, LINUX_HELPER, LOGIN_RE, MACOS_EXECUTOR, MACOS_EXECUTOR_HOME,
    LINUX_AGENTS, NODE_NAME_RE, NodeAgentRoute, PENDING_CATALOG_PATH, QUALIFICATIONS,
    SIGNERS_DIR, LinuxNode, catalog_document, load_linux_nodes, parse_linux_nodes, project_nodes,
)
from .node_add_protocol import (
    InstallError, diagnostic, ed25519, endpoint, enrollment_bytes, host_pin, pair_name, read_receipt,
    test_stand_options, validate_enrollment_options,
)
from .node_contract import (
    CLAUDE_CLI_VERSION, CLAUDE_CLI_VERSIONS, CLAUDE_WRITE_SCOPE_UPGRADE, FAKE_API_KEY, MEM_AVAILABLE_KEY,
    supports_execution_profiles, supports_node_write_scope,
)
from .registry import NAME_RE, Registry, canonical_remote, load_registry, parse_registry
from .util import MAX_PROMPT_BYTES, canonical_json, sha256

STATE = PENDING_CATALOG_PATH.parent
DESCRIPTOR = Path("/etc/marshal/node-add.json")
PROFILE = Path("/etc/marshal/coordinator-install.json")
UPGRADE_PROFILE = Path("/etc/ai-link/coordinator-install.json")
REGISTRY = Path("/etc/ai-link/registry.json")
KEYS = Path("/etc/ai-link/remote-signing-keys")
SSH_DIR = Path("/etc/ai-link/ssh")
RUNNER = "ai-link-runner.service"
CONTROL = "ai-link-control.service"
OWNER_SOCKET = "ai-link-owner.socket"
OWNER = "ai-link-owner.service"
TELEGRAM_OWNER = "ai-link-telegram-owner.service"
UNITS = (CONTROL, OWNER_SOCKET, OWNER, RUNNER, TELEGRAM_OWNER)
MAX_FRAME = 256 * 1024
COMMIT = re.compile(r"[0-9a-f]{40}")


def encode(data):
    return None if data is None else base64.b64encode(data).decode("ascii")


def decode(data):
    return None if data is None else base64.b64decode(data, validate=True)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def read_file(path, *, mode=0o644, missing=False, uid=None):
    if uid is None:
        uid = os.geteuid()
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:
            return None
        raise
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != uid or stat.S_IMODE(info.st_mode) != mode):
            raise InstallError(f"Unsafe file {path}. Check its owner and permissions.", 78)
        data = stream.read(2 * 1024 * 1024 + 1)
    if len(data) > 2 * 1024 * 1024:
        raise InstallError(f"File exceeds coordinator enrollment limit: {path}", 78)
    return data


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(path, data, mode, *, uid=None, gid=None):
    if data is None:
        path.unlink()
    else:
        fd, name = tempfile.mkstemp(dir=path.parent, prefix=".marshal-")
        with os.fdopen(fd, "wb") as stream:
            temp = Path(name)
            try:
                os.fchmod(stream.fileno(), mode)
                if uid is not None:
                    os.fchown(stream.fileno(), uid, gid)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temp, path)
            finally:
                temp.unlink(missing_ok=True)
    sync_directory(path.parent)


def directory(path, mode, *, create=False):
    if create:
        try:
            path.mkdir(mode=mode)
        except FileExistsError:
            pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise InstallError(f"Unsafe directory {path}. Check its owner and permissions.", 78)
    if mode == 0o700 and stat.S_IMODE(info.st_mode) != mode:
        raise InstallError(f"Enrollment journal directory {path} requires mode 0700.", 78)


@contextmanager
def locked(state):
    fd = os.open(state / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise InstallError("Unsafe coordinator enrollment lock.", 78)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def coordinator_profile():
    data = read_file(UPGRADE_PROFILE, mode=0o600, missing=True)
    return json.loads(data if data is not None else read_file(PROFILE))


@contextmanager
def coordinator_lock():
    # Match the directory lock held by center upgrade and rollback.
    directory(REGISTRY.parent, 0o755)
    fd = os.open(REGISTRY.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise InstallError("Coordinator upgrade or enrollment is in progress. Retry shortly.", 75) from error
        yield
    finally:
        os.close(fd)


class Journal:
    def __init__(self, path):
        self.path = path
        data = read_file(path / "state.json", mode=0o600, missing=True)
        self.data = json.loads(data) if data is not None else {}

    def save(self, **changes):
        updated = {**self.data, **changes}
        if updated != self.data:
            write_file(self.path / "state.json", json_bytes(updated), 0o600)
            self.data = updated


def validate_address(name, host, port):
    if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
        raise InstallError("Choose a lowercase node name of up to 57 characters.", 64)
    endpoint(host, port)


def journal_name(name, agent):
    return name if agent == "codex" else f"{name}.{agent}"


def validate_request(request):
    optional = {"platform", "agent", "share_login", "install_cli", "source_history", MEM_AVAILABLE_KEY, FAKE_API_KEY}
    if not isinstance(request, dict) or set(request) - optional != {
        "name", "host", "port", "login", "release_sha", "repo", "known_hosts",
    }:
        raise InstallError("Malformed coordinator enrollment request.", 64)
    platform = request.get("platform", "linux")
    agent = request.get("agent", "codex")
    if agent not in LINUX_AGENTS or (agent != "codex" and platform != "linux"):
        raise InstallError("Unsupported node agent or platform.", 64)
    if ("share_login" in request and request["share_login"] is None
            or "install_cli" in request and request["install_cli"] is not True):
        raise InstallError("Invalid node enrollment option.", 64)
    if "source_history" in request and (
            request["source_history"] is not True or platform != "linux" or agent not in {"claude", "codex"}):
        raise InstallError("Source history requires explicit approval for a Linux Claude or Codex executor.", 64)
    validate_enrollment_options(agent, request.get("share_login"), request.get("install_cli", False), platform=platform)
    stand = test_stand_options(platform, agent, request.get(MEM_AVAILABLE_KEY),
                               request.get(FAKE_API_KEY, False), share_login=request.get("share_login"))
    if (request.keys() & {MEM_AVAILABLE_KEY, FAKE_API_KEY}) != stand.keys():
        raise InstallError("Invalid test stand declaration.", 64)
    if agent == "codex" and "agent" in request:
        request = {key: value for key, value in request.items() if key != "agent"}
    if platform not in ("linux", "macos"):
        raise InstallError("Use the Linux or macOS node platform.", 64)
    if platform == "linux":
        request = {key: value for key, value in request.items() if key != "platform"}
    validate_address(request["name"], request["host"], request["port"])
    if (not isinstance(request["login"], str) or not LOGIN_RE.fullmatch(request["login"])
            or request["login"] == "root"):
        raise InstallError("Specify a non-root administrator SSH login.", 64)
    if platform == "macos" and request["login"] == MACOS_EXECUTOR:
        raise InstallError(f"Use a macOS administrator other than the {MACOS_EXECUTOR} executor.", 64)
    repo = request["repo"]
    if (not isinstance(repo, list) or len(repo) != 3
            or not all(isinstance(field, str) for field in repo)
            or not NAME_RE.fullmatch(repo[0]) or not repo[1].startswith("https://")
            or any(char.isspace() or not char.isprintable() for char in repo[1])
            or not COMMIT.fullmatch(repo[2])
            or not isinstance(request["release_sha"], str)
            or not COMMIT.fullmatch(request["release_sha"])):
        raise InstallError("Use full lowercase release and repository commits and a GitHub HTTPS remote.", 64)
    canonical_remote(repo[1], "node repository")
    pin = request["known_hosts"]
    if not isinstance(pin, str) or not pin.isascii() or len(pin) > 1024:
        raise InstallError("Expected one literal Ed25519 host pin.", 65)
    pin = pin.encode()
    if pin != host_pin(request["host"], request["port"], pin.partition(b" ")[2]):
        raise InstallError("The host pin differs from the requested SSH address.", 65)
    return request


def default_run(command, *, input=None):
    return subprocess.run(command, cwd="/", capture_output=True, check=False,
                          input=input if input is not None else b"",
                          env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                               "LC_ALL": "C", "HOME": "/root"})


class Coordinator:
    def __init__(self, run=default_run, *, state=STATE):
        self.run = run
        self.state = state

    def call(self, args, *, input=None):
        command = [str(arg) for arg in args]
        result = self.run(command, input=input)
        if result.returncode:
            raise InstallError(f"{Path(command[0]).name} failed during node enrollment "
                               f"({result.returncode}). Check the coordinator journal and retry.", 70)
        return result.stdout

    def stage_command(self, *args):
        return json.loads(self.call([sys.executable, "-IB", HERE / "stage-inventory.py", *args]))

    def keypair(self, path, *, required, principal):
        if read_file(path, mode=0o600, missing=True) is None:
            if required:
                raise InstallError(f"Enrollment key {path.name} is missing. Restore the original journal.", 78)
            with tempfile.TemporaryDirectory(dir=path.parent, prefix=".key-") as directory_name:
                staged = Path(directory_name) / "key"
                self.call(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", principal, "-f", staged])
                public = ed25519(self.call(["ssh-keygen", "-y", "-P", "", "-f", staged]))
                write_file(path, read_file(staged, mode=0o600), 0o600)
                return public
        return ed25519(self.call(["ssh-keygen", "-y", "-P", "", "-f", path]))

    def route(self, request):
        name = request["name"]
        platform = request.get("platform", "linux")
        agent = request.get("agent", "codex")
        binding = pair_name(name, agent)
        user = MACOS_EXECUTOR if platform == "macos" else f"ai-link-{agent}"
        route = NodeAgentRoute(name, agent, {
            "host": request["host"], "port": request["port"], "user": user,
            "identity": str(SSH_DIR / f"{binding}.key"),
            "known_hosts": str(SSH_DIR / f"{binding}.known_hosts"),
        })
        return LinuxNode(name, platform=platform, host=request["host"], routes={agent: route})

    def candidate_catalog(self, node, known_hosts=None):
        profile = coordinator_profile()
        hosts = profile.get("hosts", {})
        reserved = {hosts.get("coordinator_host", "coordinator"), hosts.get("mac_host", "mac-node")}
        legacy = hosts.get("linux_host", LEGACY_HOST)
        if legacy != LEGACY_HOST:
            reserved.add(legacy)
        nodes = load_linux_nodes(reserved_hosts=reserved)
        existing = nodes.get(node.host_id)
        if existing and node.agents == ("claude",) and existing.routes.get("claude") == node.route("claude"):
            # Resume a step A closed enrollment using its original SSH identity.
            node = existing
        elif existing and not set(existing.agents).intersection(node.agents):
            new_route, = node.routes.values()
            if (existing.platform != node.platform or existing.host != node.host
                    or any(route.ssh["port"] != new_route.ssh["port"]
                           for route in existing.routes.values())):
                raise InstallError("Node address or platform differs from its existing enrollment.", 78)
            if known_hosts and any(known_hosts.encode() != read_file(Path(route.ssh["known_hosts"]), mode=0o600)
                                   for route in existing.routes.values()):
                raise InstallError("Host key differs from the existing node enrollment.", 78)
            node = LinuxNode(node.host_id, platform=node.platform, host=node.host,
                             routes={**existing.routes, **node.routes})
        elif existing:
            raise InstallError(f"Node {node.host_id} is already in the catalog. "
                               "Review its existing enrollment before reusing the name.", 78)
        if node.serves_macos_codex and any(entry.serves_macos_codex for entry in nodes.values()):
            raise InstallError("This coordinator already has a named Mac node.", 78)
        candidate = catalog_document({**nodes, node.host_id: node})
        try:
            parse_linux_nodes(candidate, reserved_hosts=reserved)
        except ValueError as error:
            raise InstallError(f"Node route is unavailable: {error}", 78) from error
        return candidate

    def candidate_registry(self, node, repo, *, source_history=False):
        project, remote, _ = repo
        current = load_registry(REGISTRY, require_authority=True).raw
        home = MACOS_EXECUTOR_HOME if node.serves_macos_codex else Path("/var/lib/ai-link-codex")
        expected = {"path": str(home / "projects" / project), "remote": remote}
        if project in current.get("aliases", {}):
            raise InstallError("Use the repository's canonical registry name, not its alias.", 78)
        locations = current["repositories"].setdefault(project, {"hosts": {}})["hosts"]
        if locations and any(canonical_remote(row["remote"], "registry") !=
                             canonical_remote(remote, "node repository") for row in locations.values()):
            raise InstallError("The project URL differs from the existing registry entry.", 78)
        agent, = node.agents
        if agent == "claude" and node.host_id in locations:
            expected = locations[node.host_id]
            if Path(expected["path"]).name != project:
                raise InstallError("Registered checkout name differs from the Claude project.", 78)
        elif node.host_id in locations:
            existing = load_linux_nodes().get(node.host_id)
            claude_checkout = str(Path("/var/lib/ai-link-claude/projects") / project)
            location = locations[node.host_id]
            if (agent != "codex" or node.platform != "linux" or existing is None
                    or "claude" not in existing.agents or "codex" in existing.agents
                    or location["path"] != claude_checkout):
                raise InstallError(f"Registry already defines a checkout for {node.host_id}. "
                                   "Review it before retrying.", 78)
            # Registry locations are keyed by host. The Claude runtime derives
            # its own checkout from the project name, regardless of this path.
            expected = {**location, "path": expected["path"]}
        elif agent == "claude":
            expected["path"] = str(Path("/var/lib/ai-link-claude/projects") / project)
        if source_history:
            expected["source_pack_agents"] = sorted(set(expected.get("source_pack_agents", [])) | {agent})
        locations[node.host_id] = expected
        try:
            return parse_registry(current, REGISTRY).raw
        except AiLinkError as error:
            raise InstallError(f"The node checkout would make the registry invalid. {error}", 78) from error

    def enrollment(self, journal, request):
        previous = journal.data.get("enrollment_sha")
        agent = request.get("agent", "codex")
        binding = pair_name(request["name"], agent)
        retain_keys = previous is not None or journal.data.get("retain_keys") is True
        transport = self.keypair(journal.path / "transport", required=retain_keys,
                                 principal=f"marshal-transport:{binding}")
        principal = f"ai-link-control:{binding}"
        signer = self.keypair(journal.path / "signing", required=retain_keys,
                              principal=principal)
        signers = principal.encode() + b" " + signer + b"\n"
        data = enrollment_bytes(request["host"], request["port"], signers, transport + b"\n",
                                node_name=request["name"], release_sha=request["release_sha"],
                                platform=request.get("platform", "linux"), agent=request.get("agent", "codex"),
                                **{k: request[k] for k in ("share_login", "install_cli", MEM_AVAILABLE_KEY, FAKE_API_KEY) if k in request})
        enrollment_sha = sha256(data)
        if previous is not None and previous != enrollment_sha:
            raise InstallError("Enrollment keys differ from the recorded keys. Restore the original journal.", 78)
        journal.save(enrollment_sha=enrollment_sha, signers=encode(signers))
        return data

    def prepare(self, request, journal):
        agent = request.get("agent", "codex")
        if agent == "claude" and journal.data.get("phase") == "completed" and "entry" not in journal.data:
            self.verify_completed(request, journal)
            # Re-bootstrap at the new release, retaining this pair's signer and transport keys.
            journal.save(request=request, phase="prepared", receipt=None, enrollment_sha=None, retain_keys=True)
        if not journal.data or (agent == "claude" and "entry" not in journal.data):
            node = self.route(request)
            self.candidate_catalog(node, request["known_hosts"])
            if agent == "antigravity":
                journal.save(request=request, phase="prepared")
            else:
                self.candidate_registry(node, request["repo"], source_history=request.get("source_history", False))
                label = "Claude Code" if agent == "claude" else "Codex CLI"
                entry = agent_entry(route="primary", transport="ssh", endpoint=node.route(agent).endpoint_id,
                                    description=f"{label} on {node.host_id}")
                entry["state"] = "active"
                self.inventory_with_node(node, agent, entry)
                ownership = {"owned_credentials": []} if agent == "claude" and not journal.data else {}
                journal.save(request=request, entry=entry, phase="prepared", **ownership)
        if journal.data["phase"] == "completed":
            self.verify_completed(request, journal)
            return {"status": "already-connected" if "entry" in journal.data else "enrolled-closed"}
        if journal.data.get("receipt") is not None:
            return {"status": "receipt-recorded", "receipt": journal.data["receipt"]}
        data = self.enrollment(journal, request)
        return {"status": "prepared", "enrollment": encode(data), "enrollment_sha": sha256(data)}

    def verify_completed(self, request, journal):
        node = self.route(request)
        installed = load_linux_nodes().get(node.host_id)
        agent = request.get("agent", "codex")
        route = node.route(agent)
        if (installed is None or installed.platform != node.platform or agent not in installed.routes
                or installed.route(agent) != route
                or read_file(Path(route.ssh["known_hosts"]), mode=0o600) != request["known_hosts"].encode()):
            raise InstallError("The installed node address or key changed. Inspect the coordinator catalog.", 78)
        if "entry" not in journal.data:
            return
        inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        if journal.data["entry"]["node_id"] not in inventory.nodes:
            raise InstallError("The enrolled node was removed from inventory. Review its lifecycle before reusing the name.", 78)

    def credentials(self, request, node, journal):
        directory(SSH_DIR, 0o755, create=True)
        directory(SIGNERS_DIR, 0o755)

        def record_creation(path):
            owned = journal.data.get("owned_credentials")
            if owned is not None and str(path) not in owned:
                journal.save(owned_credentials=[*owned, str(path)])

        for path, content, mode, owner in self.credential_files(request, node, journal):
            self.ensure_file(path, content, mode, on_create=record_creation, **owner)

    def credential_files(self, request, node, journal):
        agent = request.get("agent", "codex")
        route = node.route(agent)
        account = coordinator_profile().get("accounts", {}).get("service_user", "ai-link-control")
        authority = pwd.getpwnam(account)
        group = grp.getgrnam(account)
        keys = KEYS.lstat()
        if (not stat.S_ISDIR(keys.st_mode) or keys.st_uid != authority.pw_uid
                or keys.st_gid != group.gr_gid or stat.S_IMODE(keys.st_mode) != 0o700):
            raise InstallError("Unsafe remote signing key directory.", 78)
        path = KEYS / f"{pair_name(node.host_id, agent)}.ed25519"
        return (
            (Path(route.ssh["identity"]), read_file(journal.path / "transport", mode=0o600), 0o600, {}),
            (Path(route.ssh["known_hosts"]), request["known_hosts"].encode(), 0o600, {}),
            (route.allowed_signers, decode(journal.data["signers"]), 0o644, {}),
            (path, read_file(journal.path / "signing", mode=0o600), 0o600,
             {"uid": authority.pw_uid, "gid": group.gr_gid}),
        )

    @staticmethod
    def ensure_file(path, data, mode, *, uid=None, gid=None, on_create=None):
        before = read_file(path, mode=mode, uid=uid, missing=True)
        if before is None:
            if on_create is not None:
                on_create(path)
            write_file(path, data, mode, uid=uid, gid=gid)
        elif before != data:
            raise InstallError(f"{path} already exists with different content. Inspect it before retrying.", 78)

    def routed_health(self, node, *, pending=False):
        agent, = node.agents
        frame = {
            "provider": agent, "endpoint": node.route(agent).endpoint_id, "host": node.host_id,
            "verb": "health", "capability": None, "operands": [],
            "payload_bytes": 0, "payload_sha256": sha256(b""),
        }
        if pending:
            frame["pending_health"] = True
        result = self.run(
            ["runuser", "-u", coordinator_profile().get("accounts", {}).get("runner_user", "ai-link-runner"),
             "--", "/usr/bin/sudo", "-n", "--", f"/usr/local/libexec/ai-link/{LINUX_HELPER}"],
            input=json.dumps(frame).encode() + b"\n",
        )
        if result.returncode:
            reason = diagnostic(result.stderr).removeprefix("Fleet Marshal: ")
            if reason:
                raise InstallError(reason, result.returncode if 0 < result.returncode < 126 else 78)
            raise InstallError("Node health check through the runner's pinned SSH gate failed "
                               f"(exit {result.returncode}). Check the node's endpoint and retry.", 78)
        try:
            return json.loads(result.stdout)
        except ValueError as error:
            raise InstallError("Invalid node health response through the runner's pinned SSH gate.", 78) from error

    def health(self, node, *, share_login=None, fake_api=False):
        agent, = node.agents
        pair = node.route(agent)
        pending = catalog_document({node.host_id: node})
        write_file(PENDING_CATALOG_PATH, json_bytes(pending), 0o644)
        try:
            response = self.routed_health(node, pending=True)
            identity = (isinstance(response, dict) and response.get("host") == node.host_id
                        and response.get("endpoint") == pair.endpoint_id)
            if agent == "claude":
                if identity and response.get("agent") == agent:
                    if response.get("fake_api", False) is not fake_api:
                        raise InstallError("Claude health disagrees with the enrolled test stand API mode.", 78)
                    login_status = response.get("claude_login_status")
                    if login_status == "busy":
                        raise InstallError("Node is busy with a Claude task. Retry enrollment later.", 75)
                    if login_status in ("login_copy_missing", "login_copy_invalid"):
                        reason = "missing" if login_status == "login_copy_missing" else "invalid"
                        if share_login:
                            raise InstallError(f"Claude login is {reason} for {share_login}. "
                                               "Sign in again as that user on the node.", 78)
                        raise InstallError(f"Claude login session is {reason}. Sign in again with "
                                           f"marshal node claude-login {node.host_id} or set a token with "
                                           f"marshal node claude-token {node.host_id}.", 78)
                if share_login is not None and (
                    not identity or response.get("login_profile") != "share-login"
                    or response.get("login_user") != share_login
                    or type(response.get("login_uid")) is not int or response["login_uid"] <= 0
                    or response.get("cli_version") != CLAUDE_CLI_VERSION
                ):
                    raise InstallError("Claude health differs from the enrolled shared login or CLI pin.", 78)
                if share_login is None and identity and response.get("login_profile") == "share-login":
                    raise InstallError("Unexpected shared Claude login on the node.", 78)
                if (not identity or response.get("agent") != agent
                        or response.get("protocol") != "claude-linux-v1"
                        or type(response.get("claude_rc")) is not int or response["claude_rc"] != 0
                        or response.get("cli_version") not in CLAUDE_CLI_VERSIONS
                        or not isinstance(response.get("modes"), list)
                        or not all(isinstance(mode, str) for mode in response["modes"])
                        or sorted(response["modes"]) != ["ask", "implement", "review"]
                        or response.get("isolation_profile") != "strict"
                        or not supports_execution_profiles(response)
                        or response.get("auth_api_smoke") is not True):
                    raise InstallError("Claude enrollment requires the pinned CLI, modes, strict profile "
                                       "and a successful auth/API probe over the forced command.", 78)
                if share_login and response.get("shared_cli_warnings"):
                    print(f"Fleet Marshal: check {share_login}'s Claude Code version on the node. "
                          f"Shared login requires {CLAUDE_CLI_VERSION} or newer.", file=sys.stderr)
                directory(QUALIFICATIONS, 0o755, create=True)
                QUALIFICATIONS.chmod(0o755)
                return json_bytes({
                    "route_digest": pair.route_digest, "protocol": response["protocol"],
                    "cli_version": response["cli_version"]})
            elif not identity or type(response.get("codex_rc")) is not int or response["codex_rc"] != 0:
                raise InstallError("Node health response does not identify the expected Codex executor.", 78)
        finally:
            PENDING_CATALOG_PATH.unlink(missing_ok=True)

    @staticmethod
    def inventory_with_node(node, agent, entry):
        old_inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        if any(existing.host == node.host_id and existing.target_agent == agent
               for existing in old_inventory.nodes.values()):
            raise InstallError("The node or agent already exists in the inventory.", 78)
        # A legacy inventory can contain lanes and profiles that have no
        # lossless schema-2 representation. Append to its flat generation.
        updated = json.loads(render(old_inventory))
        entry = dict(entry)
        node_id = entry.pop("node_id")
        updated["nodes"][node_id] = {
            **entry, "host": node.host_id, "lane": node.route(agent).lane_id,
            "profile": profile_for(agent, node.inventory_platform, "ssh"),
        }
        updated["generation"] += 1
        return old_inventory, parse_inventory(updated, source="node enrollment")

    def plan_publication(self, request, node, journal):
        catalog = self.candidate_catalog(node, request["known_hosts"])
        registry = self.candidate_registry(node, request["repo"], source_history=request.get("source_history", False))
        agent = request.get("agent", "codex")
        lane_path = NODE_AGENT_LANES_PATH if agent == "claude" else SYSTEM_SERVED_LANES_PATH
        current_lanes = read_lane_list(lane_path, ()) if agent == "claude" else host_served_lanes(lane_path)
        lanes = [*current_lanes, node.route(agent).lane_id]
        served = {"schema_version": 1, "lanes": list(dict.fromkeys(lanes))}
        parse_served_lanes(served, str(lane_path))
        old_inventory, updated = self.inventory_with_node(node, agent, journal.data["entry"])
        inventory_file = journal.path / "inventory.json"
        catalog_file = journal.path / "catalog.json"
        write_file(inventory_file, render(updated), 0o600)
        write_file(catalog_file, json_bytes(catalog), 0o644)
        candidate = SYSTEM_INVENTORY_DIR / (updated.generation_id + ".json")
        if request.get("agent") == "claude" and not os.path.lexists(candidate):
            journal.save(owned_candidate=str(candidate))
        staged = self.stage_command("--candidate-catalog", catalog_file, "stage", inventory_file)
        self.stage_command("--candidate-catalog", catalog_file, "validate", staged["staged"])
        publication = {}
        for path, value in ((CATALOG_PATH, catalog), (REGISTRY, registry), (lane_path, served)):
            publication[str(path)] = [encode(read_file(path, missing=True)), encode(json_bytes(value))]
        journal.save(candidate=staged["staged"], generation_id=staged["generation_id"],
                     source_generation=old_inventory.generation_id, publication=publication)

    def abandoned_files(self, request, journal):
        node = self.route(request)
        files = []
        owned = journal.data.get("owned_credentials")
        if journal.data.get("receipt") is not None and owned != []:
            for path, expected, mode, owner in self.credential_files(request, node, journal):
                if owned is not None and str(path) not in owned:
                    continue
                current = read_file(path, mode=mode, missing=True, uid=owner.get("uid"))
                if current is not None and current == expected:
                    files.append(path)
                elif current is not None and owned is not None:
                    raise InstallError(f"{path} changed since enrollment. Inspect it before abandoning.", 78)
        pending = json_bytes(catalog_document({node.host_id: node}))
        if read_file(PENDING_CATALOG_PATH, missing=True) == pending:
            files.append(PENDING_CATALOG_PATH)
        candidate = journal.data.get("owned_candidate", journal.data.get("candidate"))
        if candidate and Path(candidate).parent == SYSTEM_INVENTORY_DIR:
            path = Path(candidate)
            expected = read_file(journal.path / "inventory.json", mode=0o600, missing=True)
            if expected is not None and read_file(path, missing=True) == expected:
                files.append(path)
        return files

    def abandon(self, name, *, ticket=None, node_cleanup=None):
        if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
            raise InstallError("Invalid node name.", 64)
        path = self.state / journal_name(name, "claude")
        installed = load_linux_nodes().get(name)
        inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        if ((installed is not None and "claude" in installed.agents) or
                any(node.host == name and node.target_agent == "claude" for node in inventory.nodes.values())):
            raise InstallError("Claude pair is published. Use node replace or remove.", 78)
        if not os.path.lexists(path):
            return {"status": "absent"}
        directory(path, 0o700)
        journal = Journal(path)
        if not journal.data:
            path.rmdir()
            sync_directory(self.state)
            return {"status": "absent"}
        phase = journal.data["phase"]
        if phase not in ("prepared", "receipt-recorded", "abandoning", "abandon-cleanup", "abandon-cleaned"):
            raise InstallError("Claude enrollment has reached publication. Resume it or use node replace or remove.", 78)
        request = validate_request(journal.data["request"])
        if request.get("agent") != "claude" or request["name"] != name:
            raise InstallError("Claude enrollment journal identity mismatch.", 78)
        transferred = journal.data.get("enrollment_sha") or journal.data.get("retain_keys")
        verified = journal.data.get("node_cleanup") in ("removed", "absent")
        if ticket is None:
            enrollment = self.enrollment(journal, request) if transferred and not verified else None
            if phase in ("prepared", "receipt-recorded"):
                journal.save(phase="abandoning", abandon_ticket=secrets.token_hex(16))
            if journal.data.get("admin_identity"):
                request = {**request, "admin_identity": journal.data["admin_identity"]}
            return {"status": "ready", "ticket": journal.data["abandon_ticket"],
                    "request": request, "enrollment": encode(enrollment)}
        if ticket != journal.data.get("abandon_ticket") or phase not in (
                "abandoning", "abandon-cleanup", "abandon-cleaned"):
            raise InstallError(f"Enrollment changed. Run marshal node abandon {name} again.", 78)
        if transferred and not verified and node_cleanup not in ("removed", "absent"):
            raise InstallError(f"Node cleanup must be verified. Run marshal node abandon {name} again.", 78)
        if phase != "abandon-cleaned":
            files = self.abandoned_files(request, journal)
            journal.save(phase="abandon-cleanup", node_cleanup=journal.data.get("node_cleanup") or node_cleanup)
            self.apply_qualification(journal, rollback=True)
            for installed_path in files:
                write_file(installed_path, None, 0o600)
            journal.save(phase="abandon-cleaned")
        for child in path.iterdir():
            if child.name != "state.json":
                if stat.S_ISDIR(child.lstat().st_mode):
                    shutil.rmtree(child)
                else:
                    child.unlink()
        (path / "state.json").unlink()
        path.rmdir()
        sync_directory(self.state)
        return {"status": "abandoned"}

    def active_units(self):
        active = []
        for unit in UNITS:
            result = self.run(["systemctl", "is-active", unit], input=None)
            state = result.stdout.strip()
            if result.returncode == 0 and state == b"active":
                active.append(unit)
            elif (unit == TELEGRAM_OWNER and result.returncode == 4
                  and state in (b"unknown", b"not-found")):
                continue
            elif state not in (b"inactive", b"failed"):
                raise InstallError(f"Cannot establish stable service state for {unit}. Retry once settled.", 78)
        return active

    def stop_units(self):
        # The installed runner uses KillMode=mixed and SIGTERM to wait for its
        # worker threads. Keep the control authority online until it exits.
        self.call(["systemctl", "stop", RUNNER])
        self.call(["systemctl", "stop", OWNER_SOCKET, OWNER])
        self.call(["systemctl", "stop", CONTROL])

    def restore_units(self, journal):
        failures = []
        for unit in journal.data["active_units"]:
            action = "start"
            try:
                self.call(["systemctl", action, unit])
                action = "is-active"
                self.call(["systemctl", action, "--quiet", unit])
            except (InstallError, OSError) as error:
                detail = " ".join(str(error).splitlines())
                failures.append(f"{unit} ({action}) failed with {detail}")
        if failures:
            raise InstallError("Could not restore all previously active units. " + " | ".join(failures), 70)

    def apply_qualification(self, journal, *, rollback=False, check_only=False):
        row = journal.data.get("qualification")
        if row:
            path, old, new = row
            self.replace_publication_file(path, old, new, rollback, check_only=check_only)

    @staticmethod
    def replace_publication_file(name, old, new, rollback, *, check_only=False):
        path = Path(name)
        before, after = (decode(new), decode(old)) if rollback else (decode(old), decode(new))
        current = read_file(path, missing=True)
        if current == after:
            return
        if current != before:
            raise InstallError(f"{path} changed during publication. Review the journal before retrying.", 78)
        if not check_only:
            write_file(path, after, 0o644)

    def apply_files(self, journal, *, rollback=False, check_only=False):
        rows = list(journal.data["publication"].items())
        for name, (old, new) in reversed(rows) if rollback else rows:
            self.replace_publication_file(name, old, new, rollback, check_only=check_only)
        if rollback:
            self.apply_qualification(journal, rollback=True, check_only=check_only)

    def cutover(self, journal):
        live = load_inventory(SYSTEM_INVENTORY_PATH).generation_id
        before = journal.data["source_generation"]
        after = journal.data["generation_id"]
        if live == after and not os.path.lexists(SYSTEM_ACTIVATION_JOURNAL_PATH):
            journal.save(phase="activated")
            return
        if live not in (before, after):
            if not os.path.lexists(SYSTEM_ACTIVATION_JOURNAL_PATH):
                self.apply_qualification(journal, rollback=True)
            raise InstallError("Live inventory changed since staging. Review the current generation before retrying.", 78)
        self.apply_files(journal, check_only=True)
        self.apply_qualification(journal, check_only=True)
        try:
            self.apply_qualification(journal)
            self.stop_units()
            current = load_inventory(SYSTEM_INVENTORY_PATH).generation_id
            if current not in (before, after):
                raise InstallError("Live inventory changed during service drain.", 78)
            self.apply_files(journal)
            self.stage_command("activate", journal.data["candidate"], "--expect-live", before)
            if load_inventory(SYSTEM_INVENTORY_PATH).generation_id != after:
                raise InstallError("Could not verify the newly activated inventory generation.", 78)
        except (OSError, AiLinkError, InstallError, KeyboardInterrupt):
            current = load_inventory(SYSTEM_INVENTORY_PATH).generation_id
            if not os.path.lexists(SYSTEM_ACTIVATION_JOURNAL_PATH):
                if current == after:
                    journal.save(phase="activated")
                    return
                try:
                    self.apply_files(journal, rollback=True)
                finally:
                    self.restore_units(journal)
                journal.save(phase="receipt-recorded")
            raise
        journal.save(phase="activated")

    def publish(self, request, journal, receipt):
        if journal.data["phase"] == "completed":
            self.verify_completed(request, journal)
            return {"status": "already-connected" if "entry" in journal.data else "enrolled-closed"}
        if "enrollment_sha" not in journal.data:
            raise InstallError("Prepare the coordinator journal before publishing a receipt.", 78)
        read_receipt(receipt, request["host"], request["port"], node_name=request["name"],
                     release_sha=request["release_sha"], enrollment_sha=journal.data["enrollment_sha"],
                     expected_pin=request["known_hosts"].encode(), platform=request.get("platform", "linux"),
                     agent=request.get("agent", "codex"))
        if journal.data.get("receipt") is None:
            journal.save(receipt=encode(receipt), phase="receipt-recorded")
        elif journal.data["receipt"] != encode(receipt):
            raise InstallError("The receipt differs from the one recorded for this enrollment.", 78)
        node = self.route(request)
        if journal.data["phase"] == "receipt-recorded":
            self.credentials(request, node, journal)
            if request.get("agent") == "antigravity":
                # Only the catalog is visible on step A. Inventory, served lanes and
                # running services retain their current generation.
                journal.save(publication={str(CATALOG_PATH): [
                    encode(read_file(CATALOG_PATH, missing=True)),
                    encode(json_bytes(self.candidate_catalog(node, request["known_hosts"]))),
                ]}, phase="publishing-closed")
            else:
                # A previous process may have exited between staging the
                # qualification and recording the publication phase.
                self.apply_qualification(journal, rollback=True)
                health_options = {k: request[k] for k in ("share_login", FAKE_API_KEY) if k in request}
                mark = self.health(node, **health_options)
                if mark is not None and request.get("agent") == "claude":
                    path = QUALIFICATIONS / (node.route("claude").endpoint_id + ".json")
                    journal.save(qualification=[str(path), encode(read_file(path, missing=True)), encode(mark)])
                    self.apply_qualification(journal)
                try:
                    self.plan_publication(request, node, journal)
                    journal.save(phase="publishing", active_units=self.active_units())
                except (OSError, AiLinkError, InstallError, KeyboardInterrupt):
                    self.apply_qualification(journal, rollback=True)
                    raise
        if journal.data["phase"] == "publishing-closed":
            self.apply_files(journal)
            journal.save(phase="completed")
            return {"status": "enrolled-closed"}
        if journal.data["phase"] == "publishing":
            self.cutover(journal)
        if journal.data["phase"] == "activated":
            self.restore_units(journal)
            journal.save(phase="completed")
        return {"status": "connected", "generation_id": journal.data["generation_id"]}

    def edit_agent_grant(self, name, *, allow, write, reason, profile=None):
        if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name) or type(write) is not bool:
            raise InstallError("Invalid Claude node grant request.", 64)
        if profile is not None and profile != "strict":
            from .node_execution_profiles import _record

            try:
                approval = _record(name, "claude", profile)["approval"]
            except (AiLinkError, OSError, ValueError) as error:
                raise InstallError(f"Cannot grant profile {profile}. {error}", 78) from error
            if approval != "standing":
                # Agent tasks are not approved one by one.
                raise InstallError(f"Profile {profile} needs standing owner approval for agent tasks.", 78)
        try:
            reason = grant_reason(reason)
            policy = load_policy()
        except (AiLinkError, OSError, ValueError) as error:
            raise InstallError(f"Cannot edit agent node grants. {error}", 78) from error
        if not allow:
            if name not in policy:
                return {"status": "denied"}
            del policy[name]
        else:
            policy[name] = {"agent": "claude", "node_id": self.active_claude_node_id(name, write=write),
                            "allow": True, "write": write, "reason": reason,
                            **({"profile": profile} if profile not in (None, "strict") else {})}
        document = {"schema_version": SCHEMA_VERSION, "nodes": policy}
        # Keep revocation within the byte limit even for an already compact UTF-8 policy.
        data = json_bytes(document) if allow else canonical_json(document)
        if len(data) > POLICY_LIMIT:
            raise InstallError("Agent node grants exceed the policy size limit.", 78)
        write_file(POLICY_PATH, data, 0o644, uid=0, gid=0)
        return {"status": "allowed" if allow else "denied"}

    def require_finished_publications(self, own=None):
        """An interrupted publication is resumed against the exact files it recorded."""
        for other in self.state.iterdir():
            if other != own and other.is_dir() and NODE_NAME_RE.fullmatch(other.name.split(".")[0]):
                directory(other, 0o700)
                phase = Journal(other).data.get("phase")
                if phase in ("publishing", "publishing-closed", "activated"):
                    raise InstallError(f"Finish enrollment of {other.name} before changing another node.", 78)

    def add_repository(self, name, remote, path, nodes):
        """Open one project of this coordinator to enrolled Linux nodes.

        A node creates the checkout itself, under the name its endpoint derives
        from the repository identity, and receives the commits from here.
        """
        if (not isinstance(name, str) or not NAME_RE.fullmatch(name)
                or not isinstance(remote, str) or not isinstance(path, str)
                or not isinstance(nodes, list) or not nodes or len(set(map(str, nodes))) != len(nodes)):
            raise InstallError("Invalid project registration request.", 64)
        coordinator = coordinator_profile().get("hosts", {}).get("coordinator_host", COORDINATOR)
        self.require_finished_publications()
        catalog = project_nodes(load_linux_nodes())
        for node in nodes:
            if not isinstance(node, str) or node not in catalog:
                raise InstallError(f"{node} is not an enrolled Linux node that can receive projects.", 78)
        current = load_registry(REGISTRY, require_authority=True).raw
        try:
            identity = canonical_remote(remote, "project")
            known = [other for other, value in current["repositories"].items()
                     if canonical_remote(next(iter(value["hosts"].values()))["remote"], other) == identity]
        except AiLinkError as error:
            raise InstallError(str(error), 78) from error
        if known:
            name, = known[:1]
        elif name in current["repositories"] or name in current.get("aliases", {}):
            raise InstallError(f"The name {name} belongs to another repository. Pass --name.", 78)
        hosts = current["repositories"].setdefault(name, {"hosts": {}})["hosts"]
        remote = "https://" + identity + ".git"
        # A registered source checkout stays where the owner put it.
        hosts.setdefault(coordinator, {"path": path, "remote": remote})
        for node in nodes:
            agents = sorted({"claude", "codex"} & set(catalog[node].agents))
            home = "/var/lib/ai-link-claude" if "claude" in agents else "/var/lib/ai-link-codex"
            entry = hosts.setdefault(node, {"path": f"{home}/projects/{Registry._lazy_name(identity)}", "remote": remote})
            entry["source_pack_agents"] = sorted(set(entry.get("source_pack_agents", [])) | set(agents))
        try:
            parse_registry(current, REGISTRY)
        except AiLinkError as error:
            raise InstallError(f"The project would make the registry invalid. {error}", 78) from error
        data = json_bytes(current)
        if len(data) > MAX_PROMPT_BYTES:  # what read_json_file accepts in every service
            raise InstallError("The registry would exceed its size limit. Remove unused projects first.", 78)
        before = read_file(REGISTRY)
        if data != before:
            write_file(REGISTRY.with_name(REGISTRY.name + ".previous"), before, 0o644, uid=0, gid=0)
            write_file(REGISTRY, data, 0o644, uid=0, gid=0)
        return {"status": "registered", "name": name, "source": hosts[coordinator]["path"], "nodes": nodes}

    def active_claude_node_id(self, name, *, write):
        from .lanes import lane_for
        from .nodes import NodeLog, effective_nodes

        node = load_linux_nodes().get(name)
        lane = lane_for("claude", name)
        if node is None or "claude" not in node.routes:
            raise InstallError(f"Claude node {name} must be enrolled and active.", 78)
        inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        accounts = coordinator_profile().get("accounts", {})
        uid = pwd.getpwnam(accounts.get("service_user", "ai-link-control")).pw_uid
        gid = grp.getgrnam(accounts.get("client_group", "ai-link-control-client")).gr_gid
        log = NodeLog(Path("/var/lib/ai-link"), expected_owner_uid=uid, expected_group_gid=gid)
        endpoint_id = node.route("claude").endpoint_id
        active = [entry for entry in effective_nodes(inventory, log.lifecycles()).values()
                  if entry.authorized and entry.lane == lane]
        if (len(active) != 1 or active[0].target_agent != "claude"
                or active[0].route().endpoint != endpoint_id):
            raise InstallError(f"Claude node {name} must have one enrolled, active lane.", 78)
        if write:
            response = self.routed_health(node)
            if (not isinstance(response, dict) or response.get("agent") != "claude"
                    or response.get("host") != name or response.get("endpoint") != endpoint_id):
                raise InstallError("Claude health differs from the enrolled node.", 78)
            if not supports_node_write_scope(response):
                raise InstallError(CLAUDE_WRITE_SCOPE_UPGRADE, 78)
        return active[0].node_id

    def dispatch(self, frame):
        if not isinstance(frame, dict):
            raise InstallError("Expected one coordinator enrollment frame.", 64)
        action = frame.get("action")
        if action == "abandon-prepare" and set(frame) == {"action", "name"}:
            return self.abandon(frame["name"])
        if action == "abandon-finish" and set(frame) == {"action", "name", "ticket", "node_cleanup"}:
            if not isinstance(frame["ticket"], str):
                raise InstallError("Invalid enrollment cancellation ticket.", 64)
            return self.abandon(frame["name"], ticket=frame["ticket"], node_cleanup=frame["node_cleanup"])
        if action == "allow-agents" and set(frame) - {"profile"} == {"action", "name", "write", "reason"}:
            return self.edit_agent_grant(frame["name"], allow=True, write=frame["write"],
                                         reason=frame["reason"], profile=frame.get("profile"))
        if action == "deny-agents" and set(frame) == {"action", "name", "reason"}:
            return self.edit_agent_grant(frame["name"], allow=False, write=False, reason=frame["reason"])
        if action == "repo-add" and set(frame) == {"action", "name", "remote", "path", "nodes"}:
            return self.add_repository(frame["name"], frame["remote"], frame["path"], frame["nodes"])
        if action == "sweep-status" and set(frame) == {"action", "name"}:
            name = frame["name"]
            if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
                raise InstallError("Invalid node name.", 64)
            node = load_linux_nodes().get(name)
            if node is None:
                raise InstallError("Unknown installed node.", 78)
            agents = {}
            for agent in node.agents:
                route = node.route(agent)
                status = {"lane": route.lane_id, "last_sweep": None}
                if node.platform == "linux" and agent in ("claude", "codex"):
                    try:
                        single = LinuxNode(name, platform=node.platform, host=node.host, routes={agent: route})
                        health = self.routed_health(single)
                        if (not isinstance(health, dict) or health.get("host") != name
                                or health.get("endpoint") != route.endpoint_id):
                            raise InstallError("Node health identity differs from the enrolled route.")
                        status["last_sweep"] = health.get("last_sweep")
                    except InstallError as error:
                        status["error"] = str(error)
                agents[agent] = status
            return {"name": name, "agents": agents}
        if action in ("claude-admin", "claude-health", "codex-admin") and set(frame) == {"action", "name"}:
            name = frame["name"]
            if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
                raise InstallError("Invalid node name.", 64)
            agent = action.split("-")[0]
            path = self.state / journal_name(name, agent)
            if not path.exists():
                raise InstallError(f"Run marshal node add NODE --agent {agent} first.", 78)
            directory(path, 0o700)
            journal = Journal(path)
            request = validate_request(journal.data["request"])
            if (request.get("agent", "codex") != agent or request["name"] != name
                    or request.get("platform", "linux") != "linux"):
                raise InstallError(f"Expected a Linux {agent.title()} enrollment journal.", 78)
            if action == "claude-health":
                fake_api = request.get(FAKE_API_KEY, False)
                self.health(self.route(request), share_login=request.get("share_login"), fake_api=fake_api)
                return {"status": "healthy", FAKE_API_KEY: fake_api}
            return {key: request.get(key) for key in ("host", "port", "login", "known_hosts", "share_login")}
        if action == "address" and set(frame) == {"action", "name"}:
            name = frame["name"]
            if not isinstance(name, str) or not NODE_NAME_RE.fullmatch(name):
                raise InstallError("Invalid node name.", 64)
            node = load_linux_nodes().get(name)
            if node is None or node.platform != "linux":
                raise InstallError("Unknown installed Linux node.", 78)
            ports = {route.ssh["port"] for route in node.routes.values()}
            if len(ports) != 1:
                raise InstallError("Node catalog does not specify a unique SSH port.", 78)
            return {"host": node.host, "port": ports.pop()}
        if action == "lookup" and set(frame) - {"agent"} == {"action", "name", "host", "port"}:
            validate_address(frame["name"], frame["host"], frame["port"])
            agent = frame.get("agent", "codex")
            if agent not in LINUX_AGENTS:
                raise InstallError("Unsupported node agent.", 64)
            if agent != "codex" or not (self.state / journal_name(frame["name"], agent)).exists():
                node = load_linux_nodes().get(frame["name"])
                if node:
                    route = next(iter(node.routes.values()))
                    if (node.platform != "linux" or (frame["host"], frame["port"]) !=
                            (node.host, route.ssh["port"])):
                        raise InstallError("Node SSH address differs from the installed route.", 78)
                    pin = read_file(Path(route.ssh["known_hosts"]), mode=0o600)
                    if pin != host_pin(node.host, frame["port"], pin.partition(b" ")[2]):
                        raise InstallError("Invalid pinned host key in the existing node catalog.", 78)
                    return {"status": "recorded", "known_hosts": pin.decode("ascii")}
            path = self.state / journal_name(frame["name"], agent)
            if not path.exists():
                return {"status": "unknown"}
            directory(path, 0o700)
            previous = Journal(path).data.get("request")
            if previous is None:
                return {"status": "unknown"}
            if (frame["host"], frame["port"]) != (previous["host"], previous["port"]):
                remedy = f" Or run marshal node abandon {frame['name']}." if agent == "claude" else ""
                raise InstallError(f"Node SSH address differs from the enrollment journal. Use the original address.{remedy}", 78)
            return {"status": "recorded", "known_hosts": previous["known_hosts"]}
        if not (action == "prepare" and set(frame) in (
                {"action", "request"}, {"action", "request", "admin_identity"})
                or action == "publish" and set(frame) == {"action", "request", "receipt"}):
            raise InstallError("Unrecognized coordinator enrollment action.", 64)
        request = validate_request(frame["request"])
        identity = frame.get("admin_identity")
        if "admin_identity" in frame and (request.get("agent") != "claude"
                or not isinstance(identity, str) or not identity.startswith("/")
                or not identity.isprintable()):
            raise InstallError("Invalid administrator SSH identity path.", 64)
        settings = json.loads(read_file(DESCRIPTOR))
        if request["release_sha"] != settings["release_sha"]:
            raise InstallError("Release differs from the installed coordinator. Use its pinned release.", 78)
        name = request["name"]
        path = self.state / journal_name(name, request.get("agent", "codex"))
        directory(path, 0o700, create=action == "prepare")
        journal = Journal(path)
        if journal.data:
            previous = journal.data["request"]
            if journal.data["phase"] in ("abandoning", "abandon-cleanup", "abandon-cleaned"):
                raise InstallError(f"Enrollment cancellation is in progress. Run marshal node abandon {name}.", 78)
            if journal.data["phase"] == "completed":
                # A completed enrollment does not run bootstrap on a newer coordinator release.
                previous = {**previous, "release_sha": request["release_sha"]}
            if (action == "prepare" and journal.data["phase"] == "prepared"
                    and journal.data.get("receipt") is None and not previous.get("install_cli")
                    and request == {**previous, "install_cli": True}):
                journal.save(request=request, enrollment_sha=None,
                             retain_keys=bool(journal.data.get("enrollment_sha") or journal.data.get("retain_keys")))
                previous = request
            if previous != request:
                remedy = (f" Or run marshal node abandon {name}."
                          if request.get("agent") == "claude"
                          and journal.data["phase"] in ("prepared", "receipt-recorded") else "")
                raise InstallError("Enrollment inputs differ from the recorded request. "
                                   f"Use the original platform, address, key, login, release and repository.{remedy}", 78)
        self.require_finished_publications(path)
        if action == "prepare":
            response = self.prepare(request, journal)
            if identity and response["status"] in ("prepared", "receipt-recorded"):
                journal.save(admin_identity=identity)
            return response
        receipt = decode(frame["receipt"])
        if receipt is None:
            raise InstallError("Pass the node's enrollment receipt.", 64)
        return self.publish(request, journal, receipt)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        print("Fleet Marshal: invoke the installed coordinator helper through sudo with no arguments.", file=sys.stderr)
        return 77
    try:
        data = sys.stdin.buffer.read(MAX_FRAME + 1)
        if len(data) > MAX_FRAME:
            raise InstallError("Coordinator enrollment frame exceeds the limit.", 65)
        frame = json.loads(data)
        if read_file(DESCRIPTOR, missing=True) is None:
            raise InstallError("Install the Fleet Marshal coordinator on this host first.", 78)
        with coordinator_lock():
            directory(STATE.parent, 0o700)
            if isinstance(frame, dict) and frame.get("action") == "lookup":
                if os.path.lexists(STATE):
                    directory(STATE, 0o700)
                result = Coordinator().dispatch(frame)
            else:
                directory(STATE, 0o700, create=True)
                with locked(STATE):
                    result = Coordinator().dispatch(frame)
        print(json.dumps(result))
        return 0
    except InstallError as error:
        print(f"Fleet Marshal: {error}", file=sys.stderr)
        return error.code
    except (ValueError, KeyError, TypeError, AiLinkError) as error:
        print(f"Fleet Marshal: invalid coordinator enrollment data ({type(error).__name__}).", file=sys.stderr)
        return 65
    except (OSError, KeyboardInterrupt) as error:
        print(f"Fleet Marshal: coordinator enrollment interrupted ({error}). Rerun the same command.", file=sys.stderr)
        return 70


if __name__ == "__main__":
    raise SystemExit(main())
