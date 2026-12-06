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

from .errors import AiLinkError
from .host_lanes import SYSTEM_SERVED_LANES_PATH, host_served_lanes, parse_served_lanes
from .identity_floor import SYSTEM_ACTIVATION_JOURNAL_PATH
from .inventory import SYSTEM_INVENTORY_PATH, load_inventory, parse_inventory
from .inventory_source import add_node, agent_entry
from .linux_node_catalog import (
    CATALOG_PATH, LEGACY_HOST, LINUX_HELPER, LOGIN_RE, MACOS_EXECUTOR, MACOS_EXECUTOR_HOME,
    NODE_NAME_RE, PENDING_CATALOG_PATH,
    SIGNERS_DIR, LinuxNode, catalog_document, load_linux_nodes, parse_linux_nodes,
)
from .node_add_protocol import InstallError, ed25519, endpoint, enrollment_bytes, host_pin, read_receipt
from .registry import NAME_RE, canonical_remote, load_registry, parse_registry
from .util import sha256

STATE = PENDING_CATALOG_PATH.parent
DESCRIPTOR = Path("/etc/marshal/node-add.json")
PROFILE = Path("/etc/marshal/coordinator-install.json")
REGISTRY = Path("/etc/ai-link/registry.json")
KEYS = Path("/etc/ai-link/remote-signing-keys")
SSH_DIR = Path("/etc/ai-link/ssh")
RUNNER = "ai-link-runner.service"
CONTROL = "ai-link-control.service"
OWNER_SOCKET = "ai-link-owner.socket"
OWNER = "ai-link-owner.service"
UNITS = (CONTROL, OWNER_SOCKET, OWNER, RUNNER)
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


def validate_request(request):
    if not isinstance(request, dict) or set(request) - {"platform"} != {
        "name", "host", "port", "login", "release_sha", "repo", "known_hosts",
    }:
        raise InstallError("Malformed coordinator enrollment request.", 64)
    platform = request.get("platform", "linux")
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
        user = MACOS_EXECUTOR if platform == "macos" else "ai-link-codex"
        return LinuxNode(name, {
            "host": request["host"], "port": request["port"], "user": user,
            "identity": str(SSH_DIR / f"{name}.key"),
            "known_hosts": str(SSH_DIR / f"{name}.known_hosts"),
        }, platform=platform)

    def candidate_catalog(self, node):
        profile = json.loads(read_file(PROFILE))
        hosts = profile.get("hosts", {})
        reserved = {hosts.get("coordinator_host", "coordinator"), hosts.get("mac_host", "mac-node")}
        legacy = hosts.get("linux_host", LEGACY_HOST)
        if legacy != LEGACY_HOST:
            reserved.add(legacy)
        nodes = load_linux_nodes(reserved_hosts=reserved)
        if node.host_id in nodes:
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

    def candidate_registry(self, node, repo):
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
        if node.host_id in locations:
            raise InstallError(f"Registry already defines a checkout for {node.host_id}. "
                               "Review it before retrying.", 78)
        locations[node.host_id] = expected
        try:
            return parse_registry(current, REGISTRY).raw
        except AiLinkError as error:
            raise InstallError(f"The node checkout would make the registry invalid. {error}", 78) from error

    def enrollment(self, journal, request):
        previous = journal.data.get("enrollment_sha")
        transport = self.keypair(journal.path / "transport", required=previous is not None,
                                 principal=f"marshal-transport:{request['name']}")
        principal = f"ai-link-control:{request['name']}"
        signer = self.keypair(journal.path / "signing", required=previous is not None,
                              principal=principal)
        signers = principal.encode() + b" " + signer + b"\n"
        data = enrollment_bytes(request["host"], request["port"], signers, transport + b"\n",
                                node_name=request["name"], release_sha=request["release_sha"],
                                platform=request.get("platform", "linux"))
        enrollment_sha = sha256(data)
        if previous is not None and previous != enrollment_sha:
            raise InstallError("Enrollment keys differ from the recorded keys. Restore the original journal.", 78)
        journal.save(enrollment_sha=enrollment_sha, signers=encode(signers))
        return data

    def prepare(self, request, journal):
        if not journal.data:
            node = self.route(request)
            self.candidate_catalog(node)
            self.candidate_registry(node, request["repo"])
            source = self.stage_command("source")
            if node.host_id in source["nodes"]:
                raise InstallError(f"Inventory already describes {node.host_id}. "
                                   "Choose a new name or review that node.", 78)
            entry = agent_entry(route="primary", transport="ssh", endpoint=node.endpoint_id,
                                description=f"Codex CLI on {node.host_id}")
            entry["state"] = "active"
            add_node(source, node.host_id, node.inventory_platform, "codex", entry)
            journal.save(request=request, entry=entry, phase="prepared")
        if journal.data["phase"] == "completed":
            self.verify_completed(request, journal)
            return {"status": "already-connected"}
        if "receipt" in journal.data:
            return {"status": "receipt-recorded", "receipt": journal.data["receipt"]}
        data = self.enrollment(journal, request)
        return {"status": "prepared", "enrollment": encode(data), "enrollment_sha": sha256(data)}

    def verify_completed(self, request, journal):
        node = self.route(request)
        installed = load_linux_nodes().get(node.host_id)
        if (installed is None or installed.platform != node.platform or "codex" not in installed.routes
                or installed.route("codex") != node.route("codex")
                or read_file(Path(node.ssh["known_hosts"]), mode=0o600) != request["known_hosts"].encode()):
            raise InstallError("The installed node address or key changed. Inspect the coordinator catalog.", 78)
        inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        if journal.data["entry"]["node_id"] not in inventory.nodes:
            raise InstallError("The enrolled node was removed from inventory. Review its lifecycle before reusing the name.", 78)

    def credentials(self, request, node, journal):
        directory(SSH_DIR, 0o755, create=True)
        directory(SIGNERS_DIR, 0o755)
        for path, content, mode in (
            (Path(node.ssh["identity"]), read_file(journal.path / "transport", mode=0o600), 0o600),
            (Path(node.ssh["known_hosts"]), request["known_hosts"].encode(), 0o600),
            (node.allowed_signers, decode(journal.data["signers"]), 0o644),
        ):
            self.ensure_file(path, content, mode)
        account = json.loads(read_file(PROFILE)).get("accounts", {}).get("service_user", "ai-link-control")
        authority = pwd.getpwnam(account)
        group = grp.getgrnam(account)
        keys = KEYS.lstat()
        if (not stat.S_ISDIR(keys.st_mode) or keys.st_uid != authority.pw_uid
                or keys.st_gid != group.gr_gid or stat.S_IMODE(keys.st_mode) != 0o700):
            raise InstallError("Unsafe remote signing key directory.", 78)
        path = KEYS / f"{node.host_id}.ed25519"
        self.ensure_file(path, read_file(journal.path / "signing", mode=0o600), 0o600,
                         uid=authority.pw_uid, gid=group.gr_gid)

    @staticmethod
    def ensure_file(path, data, mode, *, uid=None, gid=None):
        before = read_file(path, mode=mode, uid=uid, missing=True)
        if before is None:
            write_file(path, data, mode, uid=uid, gid=gid)
        elif before != data:
            raise InstallError(f"{path} already exists with different content. Inspect it before retrying.", 78)

    def health(self, node):
        pending = catalog_document({node.host_id: node})
        write_file(PENDING_CATALOG_PATH, json_bytes(pending), 0o644)
        try:
            frame = {
                "provider": "codex", "endpoint": node.endpoint_id, "host": node.host_id,
                "verb": "health", "capability": None, "operands": [],
                "payload_bytes": 0, "payload_sha256": sha256(b""),
                "pending_health": True,
            }
            try:
                response = json.loads(self.call(
                    ["runuser", "-u", "ai-link-runner", "--", "/usr/bin/sudo", "-n", "--",
                     f"/usr/local/libexec/ai-link/{LINUX_HELPER}"],
                    input=json.dumps(frame).encode() + b"\n",
                ))
            except ValueError as error:
                raise InstallError("Node health check through the runner's pinned SSH gate failed. "
                                   "Check the node's endpoint and retry the same command.", 78) from error
            if (not isinstance(response, dict) or response.get("host") != node.host_id
                    or response.get("endpoint") != node.endpoint_id
                    or type(response.get("codex_rc")) is not int or response["codex_rc"] != 0):
                raise InstallError("Node health response does not identify the expected Codex executor.", 78)
        finally:
            PENDING_CATALOG_PATH.unlink(missing_ok=True)

    def plan_publication(self, request, node, journal):
        catalog = self.candidate_catalog(node)
        registry = self.candidate_registry(node, request["repo"])
        lanes = [*host_served_lanes(SYSTEM_SERVED_LANES_PATH), node.lane_id]
        served = {"schema_version": 1, "lanes": list(dict.fromkeys(lanes))}
        parse_served_lanes(served, str(SYSTEM_SERVED_LANES_PATH))
        live = self.stage_command("source")
        old_inventory = parse_inventory(live, source="current inventory")
        updated = add_node(live, node.host_id, node.inventory_platform, "codex", journal.data["entry"])
        updated["generation"] += 1
        inventory_file = journal.path / "inventory.json"
        catalog_file = journal.path / "catalog.json"
        write_file(inventory_file, json_bytes(updated), 0o600)
        write_file(catalog_file, json_bytes(catalog), 0o644)
        staged = self.stage_command("--candidate-catalog", catalog_file, "stage", inventory_file)
        self.stage_command("--candidate-catalog", catalog_file, "validate", staged["staged"])
        publication = {}
        for path, value in ((CATALOG_PATH, catalog), (REGISTRY, registry), (SYSTEM_SERVED_LANES_PATH, served)):
            publication[str(path)] = [encode(read_file(path, missing=True)), encode(json_bytes(value))]
        journal.save(candidate=staged["staged"], generation_id=staged["generation_id"],
                     source_generation=old_inventory.generation_id, publication=publication)

    def active_units(self):
        active = []
        for unit in UNITS:
            result = self.run(["systemctl", "is-active", unit], input=None)
            state = result.stdout.strip()
            if result.returncode == 0 and state == b"active":
                active.append(unit)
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
        for unit in journal.data["active_units"]:
            self.call(["systemctl", "start", unit])
            self.call(["systemctl", "is-active", "--quiet", unit])

    def apply_files(self, journal, *, rollback=False):
        rows = list(journal.data["publication"].items())
        for name, (old, new) in reversed(rows) if rollback else rows:
            path = Path(name)
            before, after = (decode(new), decode(old)) if rollback else (decode(old), decode(new))
            current = read_file(path, missing=True)
            if current == after:
                continue
            if current != before:
                raise InstallError(f"{path} changed during publication. Review the journal before retrying.", 78)
            write_file(path, after, 0o644)

    def cutover(self, journal):
        live = load_inventory(SYSTEM_INVENTORY_PATH).generation_id
        before = journal.data["source_generation"]
        after = journal.data["generation_id"]
        if live == after and not os.path.lexists(SYSTEM_ACTIVATION_JOURNAL_PATH):
            journal.save(phase="activated")
            return
        if live not in (before, after):
            raise InstallError("Live inventory changed since staging. Review the current generation before retrying.", 78)
        try:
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
                self.apply_files(journal, rollback=True)
                self.restore_units(journal)
                journal.save(phase="receipt-recorded")
            raise
        journal.save(phase="activated")

    def publish(self, request, journal, receipt):
        if journal.data["phase"] == "completed":
            self.verify_completed(request, journal)
            return {"status": "already-connected"}
        if "enrollment_sha" not in journal.data:
            raise InstallError("Prepare the coordinator journal before publishing a receipt.", 78)
        read_receipt(receipt, request["host"], request["port"], node_name=request["name"],
                     release_sha=request["release_sha"], enrollment_sha=journal.data["enrollment_sha"],
                     expected_pin=request["known_hosts"].encode(), platform=request.get("platform", "linux"))
        if "receipt" not in journal.data:
            journal.save(receipt=encode(receipt), phase="receipt-recorded")
        elif journal.data["receipt"] != encode(receipt):
            raise InstallError("The receipt differs from the one recorded for this enrollment.", 78)
        node = self.route(request)
        if journal.data["phase"] == "receipt-recorded":
            self.credentials(request, node, journal)
            self.health(node)
            self.plan_publication(request, node, journal)
            journal.save(phase="publishing", active_units=self.active_units())
        if journal.data["phase"] == "publishing":
            self.cutover(journal)
        if journal.data["phase"] == "activated":
            self.restore_units(journal)
            journal.save(phase="completed")
        return {"status": "connected", "generation_id": journal.data["generation_id"]}

    def dispatch(self, frame):
        if not isinstance(frame, dict):
            raise InstallError("Expected one coordinator enrollment frame.", 64)
        action = frame.get("action")
        if action == "lookup" and set(frame) == {"action", "name", "host", "port"}:
            validate_address(frame["name"], frame["host"], frame["port"])
            path = self.state / frame["name"]
            if not path.exists():
                return {"status": "unknown"}
            directory(path, 0o700)
            previous = Journal(path).data.get("request")
            if previous is None:
                return {"status": "unknown"}
            if (frame["host"], frame["port"]) != (previous["host"], previous["port"]):
                raise InstallError("Node SSH address differs from the enrollment journal. Use the original address.", 78)
            return {"status": "recorded", "known_hosts": previous["known_hosts"]}
        if action not in ("prepare", "publish") or set(frame) != (
            {"action", "request"} if action == "prepare" else {"action", "request", "receipt"}
        ):
            raise InstallError("Unrecognized coordinator enrollment action.", 64)
        request = validate_request(frame["request"])
        settings = json.loads(read_file(DESCRIPTOR))
        if request["release_sha"] != settings["release_sha"]:
            raise InstallError("Release differs from the installed coordinator. Use its pinned release.", 78)
        name = request["name"]
        path = self.state / name
        directory(path, 0o700, create=action == "prepare")
        journal = Journal(path)
        if journal.data:
            previous = journal.data["request"]
            if journal.data["phase"] == "completed":
                # A completed enrollment does not run bootstrap on a newer coordinator release.
                previous = {**previous, "release_sha": request["release_sha"]}
            if previous != request:
                raise InstallError("Enrollment inputs differ from the recorded request. "
                                   "Use the original platform, address, key, login, release and repository.", 78)
        for other in self.state.iterdir():
            if other != path and NODE_NAME_RE.fullmatch(other.name) and other.is_dir():
                directory(other, 0o700)
                phase = Journal(other).data.get("phase")
                if phase in ("publishing", "activated"):
                    raise InstallError(f"Finish enrollment of {other.name} before changing another node.", 78)
        if action == "prepare":
            return self.prepare(request, journal)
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
