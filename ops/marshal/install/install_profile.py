"""Read deployment profiles from an administrator-controlled namespace."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat


PACKAGE_NAMES = ("ai_link", "fleet_marshal")
# Public modules required by a complete release. Private extension inventories
# can add their own modules without making them a public installer dependency.
PUBLIC_PACKAGE_FILES = frozenset("""
__init__.py adapters/__init__.py adapters/base.py adapters/codex_pro.py adapters/grok.py
adapters/heavy_worker.py adapters/kzc_claude.py adapters/read_agent.py agent_capability.py
agent_client.py agent_protocol.py app_server.py authority.py base_import.py blobstore.py broker.py
cli.py codex_records.py config.py core_profile.py delegation.py engine.py errors.py events.py
evidence.py execution_routes.py gates.py gitpreflight.py group_refresh.py handoff.py host_lanes.py
identity_floor.py implement_brief.py ingress.py install_trust.py inventory.py inventory_source.py
investigator.py kz_capability.py lanes.py ledger.py linux_node_catalog.py live_supervisor.py
marshal_output.py memory.py memory_index.py naming.py node_add.py node_add_protocol.py
node_add_release.py nodes.py owner_backend.py owner_client.py owner_protocol.py pg_test.py
placement.py pro_codex_capacity.py pro_retention.py profiles/__init__.py profiles/public.py
prompts.py provider_watchdog.py providers.py provision.py receipts.py registry.py
remote_capability.py result_transfer.py resultfile.py results.py retention.py roles.py
scan_values.py scheduler.py state.py task_inputs.py topology.py util.py verify.py
""".split())


def single_directory(root, names):
    candidates = [root / name for name in names if os.path.lexists(root / name)]
    if len(candidates) != 1 or candidates[0].is_symlink() or not candidates[0].is_dir():
        raise ValueError(f"expected exactly one regular {' or '.join(names)} directory in {root}")
    return candidates[0]


def source_package(root):
    return single_directory(root, PACKAGE_NAMES)


def source_release(repo):
    return single_directory(repo / "ops", ("ai-link", "marshal"))


def package_files(package):
    files = {}
    for path in package.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"symlink in package: {path}")
        if "__pycache__" in path.relative_to(package).parts or path.is_dir():
            continue
        if path.suffix != ".py" or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_nlink != 1:
            raise ValueError(f"unexpected package member: {path}")
        files[path.relative_to(package).as_posix()] = path
    missing = PUBLIC_PACKAGE_FILES - files.keys()
    if missing:
        raise ValueError(f"incomplete candidate package, missing {sorted(missing)}")
    return files


def verify_retained_package(path, receipt, logical):
    """Only the previous receipt can establish ownership of a retained tree."""
    expected = {name[len(logical) + 1:]: sha for name, sha in receipt.get("files", {}).items()
                if name.startswith(logical + "/")}
    if not os.path.lexists(path) and not expected and logical not in receipt.get("trees", []):
        return False
    if path.is_symlink() or not path.is_dir() or logical not in receipt.get("trees", []):
        raise ValueError(f"missing or unreceipted retained package: {path}")
    observed = {}
    allowed_dirs = {parent for name in expected for parent in Path(name).parents}
    for member in path.rglob("*"):
        if member.is_symlink():
            raise ValueError(f"symlink in retained package: {member}")
        relative = member.relative_to(path)
        if "__pycache__" in relative.parts:
            continue
        if member.is_dir():
            if relative not in allowed_dirs:
                raise ValueError(f"unexpected retained package directory: {member}")
            continue
        if not stat.S_ISREG(member.lstat().st_mode) or member.stat().st_nlink != 1:
            raise ValueError(f"unexpected retained package member: {member}")
        observed[relative.as_posix()] = hashlib.sha256(member.read_bytes()).hexdigest()
    if not expected or observed != expected:
        raise ValueError(f"retained package differs from previous receipt: {path}")
    return True


PYTHON_WRAPPERS = (
    "ai-link", "bin/alink", "bin/marshal", "bin/ai-link-family-mcp", "bin/ai-link-remote",
    "bin/ai-link-node-transport", "bin/ai-link-linux-node-ssh", "bin/ai-link-pro-transport",
    "install/backup-export.py", "install/control-backup.py", "install/dr-receive.py",
    "install/dr-sync.py", "install/dr-archive.py",
    "bin/ai-link-agent-gateway", "bin/ai-link-owner-ingress", "bin/ai-link-owner-keygen",
    "bin/ai-link-owner-gateway", "install/marshal_node_add.py",
    "bin/ai-link-session", "bin/marshal-local-session", "bin/ai-link-agent-relay", "install/pro-agent-relayd.py",
)


def stamp_python_package(data, name):
    if name not in PACKAGE_NAMES:
        raise ValueError(f"unsupported Python package: {name}")
    bindings = [line for line in data.splitlines(True) if line.startswith(b"PACKAGE_NAME = ")]
    if not bindings and name == "ai_link":
        return data  # Historical CLI or relay with literal package imports.
    if len(bindings) != 1 or bindings[0] not in [f'PACKAGE_NAME = "{n}"\n'.encode() for n in PACKAGE_NAMES]:
        raise ValueError("Python package binding is missing or ambiguous")
    return data.replace(bindings[0], f'PACKAGE_NAME = "{name}"\n'.encode())


def stamp_worker_package(data, name):
    if name not in PACKAGE_NAMES:
        raise ValueError(f"unsupported worker package: {name}")
    bindings = [line for line in data.splitlines(True) if line.startswith(b"ai_link_package_name=")]
    if not bindings and name == "ai_link":
        return data  # Historical wrapper with the original literal paths.
    if len(bindings) != 1 or bindings[0] not in [f"ai_link_package_name={n}\n".encode() for n in PACKAGE_NAMES]:
        raise ValueError("worker package binding is missing or ambiguous")
    return data.replace(bindings[0], f"ai_link_package_name={name}\n".encode())


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate installation profile field: {key}")
        value[key] = item
    return value


def read_protected(path, *, test_mode=False):
    """Open each component without following links and validate the opened file."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise ValueError("installation profile must have an absolute canonical path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", directory_flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            if not test_mode and (info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError("installation profile parent must be root-owned and protected")
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
        )
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            expected_uid = os.getuid() if test_mode else 0
            if (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) not in (0o600, 0o640, 0o644)
                or info.st_size > 128 * 1024
            ):
                raise ValueError("unsafe installation profile owner, mode, type or size")
            data = stream.read(128 * 1024 + 1)
        if len(data) > 128 * 1024:
            raise ValueError("installation profile exceeds 128 KiB")
    finally:
        os.close(parent)
    return data


def _parse_profile(data, role):
    value = json.loads(data, object_pairs_hook=_object)
    if (
        not isinstance(value, dict) or type(value.get("schema_version")) is not int
        or value["schema_version"] != 1 or value.get("role") != role
    ):
        raise ValueError(f"invalid installation profile for role {role}")
    return value


def load_profile(path, role, *, test_mode=False):
    return _parse_profile(read_protected(path, test_mode=test_mode), role)


def checkout_profile(role):
    """Read optional defaults shipped in the same checkout as the installer."""
    path = Path(__file__).resolve().parent / "private" / f"{role}.json"
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return {}
    return _parse_profile(data, role)


def mac_client_profile_dir(profile):
    directory = profile.get("client_profile_dir")
    if directory is None and profile.get("legacy_runtime") is True:
        directory = checkout_profile("mac-node").get("client_profile_dir")
        if directory is None:
            raise ValueError("legacy mac-node profile requires client_profile_dir")
    if directory is not None and (
        not isinstance(directory, str) or directory.startswith("/")
        or any(part in ("", ".", "..") for part in directory.split("/"))
    ):
        raise ValueError("client_profile_dir must be a checkout-relative directory")
    return directory
