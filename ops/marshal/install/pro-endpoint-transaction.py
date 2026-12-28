#!/usr/bin/env python3
"""Fail-closed, rollback-capable installer for the macOS endpoint.

This helper installs one macOS endpoint. It validates the profile before
resolving destinations. Every source is opened without following the final symlink,
and the SSH key is activated last.  Test roots require two independent marker
files and can never select production paths.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import plistlib
import pwd
import re
import runpy
import shutil
import stat
import sqlite3
import struct
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path


# This helper also runs directly from a checkout and is loaded by tests.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from install_profile import (PACKAGE_NAMES, load_profile, lsof_diagnostic, mac_client_profile_dir, package_files, package_use_reason,
                             source_package, source_release, stamp_python_package, stamp_worker_package)
from linux_install_profile import PROFILE_READER_MARKER, canonical_path

class Refusal(RuntimeError):
    pass


def release_dir(repo: Path) -> Path:
    try:
        return source_release(repo)
    except ValueError as error:
        raise Refusal(str(error)) from error


def package_source(repo: Path) -> Path:
    try:
        return source_package(release_dir(repo))
    except ValueError as error:
        raise Refusal(str(error)) from error


def profile_source(repo: Path, relative: Path) -> Path:
    relative = Path(relative)
    if relative.parts[:2] in (("ops", "ai-link"), ("ops", "marshal")):
        return release_dir(repo).joinpath(*relative.parts[2:])
    return repo / relative


# Load the shared policy from this installer's source tree.
_source_package = source_package(Path(__file__).resolve().parents[1])
run_trusted_git = runpy.run_path(str(_source_package / "host_git.py"))["run_trusted_git"]
trusted_shared_parent = runpy.run_path(str(_source_package / "install_trust.py"))["trusted_shared_parent"]
expire_managed_reservations = runpy.run_path(str(_source_package / "codex_records.py"))["expire_managed_reservations"]


ENDPOINT = Path("/usr/local/libexec/ai-link/ai-link-codex-task")
LEGACY_CANDIDATE_HELPER = ENDPOINT.with_name("ai-link-deploy-candidate")
LEGACY_CANDIDATE_SUDOERS = Path("/etc/sudoers.d/ai-link-pro-candidate-deploy")
AGENT_RELAY = Path("/usr/local/libexec/ai-link/ai-link-agent-relay")
AGENT_RELAY_CONFIG = Path("/usr/local/etc/ai-link/agent-relay.json")
AGENT_ROOT_IDENTITY = Path("/usr/local/etc/ai-link/agent-gateway.identity")
AGENT_ROOT_KNOWN_HOSTS = Path("/usr/local/etc/ai-link/agent-gateway.known_hosts")
AGENT_RELAY_PLIST = Path("/Library/LaunchDaemons/com.ai-link.agent-relay.plist")
AGENT_RELAY_STORE = Path("/usr/local/var/db/ai-link/agent-relay.sqlite3")
AGENT_RELAY_RUN = Path("/usr/local/var/run/ai-link-agent")
MANUAL_AGENT_SOCKET = AGENT_RELAY_RUN / "agent.sock"
REGISTER_AGENT_SOCKET = AGENT_RELAY_RUN / "register.sock"
MANAGED_AGENT_SOCKET_ROOT = AGENT_RELAY_RUN / "tasks"
# An installation may publish the reviewed worker profile beside the forced
# command; the endpoint and its optional helpers read it through the shared reader.
ENDPOINT_PROFILE = ENDPOINT.with_suffix(".json")
PROFILE_READER = ENDPOINT.parent / "worker-profile.py"
# An optional helper sandbox profile lives in the executor's home.
SANDBOX_PROFILE_RELATIVE = Path(".local/etc/claude-worker/worker.sb")
VERIFIER = Path("/usr/local/libexec/ai-link/ai-link-verify-capability")
VERIFIER_PROFILE = VERIFIER.with_suffix(".json")
# Keep the verifier beside the forced command in a root-controlled directory
# so the executor cannot replace either path.
SIGNERS = Path("/usr/local/libexec/ai-link/remote-authority.allowed_signers")
INSTALL_RECEIPT = SIGNERS.parent / "install-receipt.json"
AUTHORITY_FLOOR = Path("/usr/local/libexec/ai-link/ai-link-authority-floor")
ASTRA_ADMISSION = Path("/usr/local/libexec/ai-link/ai-link-astra-admission")
AI_LINK_PACKAGE = Path("/usr/local/lib/ai-link/ai_link")
AI_LINK_REGISTRY = Path("/usr/local/lib/ai-link/registry.json")
MAX_SOURCE = 2 * 1024 * 1024
MAX_AUTHORIZED_KEYS = 1024 * 1024
AGENT_RELAY_LABEL = "com.ai-link.agent-relay"
TRANSACTION_TAG = "ai-link-mac-node"


@dataclass(frozen=True)
class Identity:
    uid: int
    gid: int
    home: Path
    group_ids: frozenset[int]


@dataclass
class Activation:
    destination: Path
    backup: Path | None
    staged: Path | None = None
    had_old: bool = False
    phase: str = "planned"
    kind: str = "file"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def physical(root: Path, logical: Path) -> Path:
    if not logical.is_absolute() or ".." in logical.parts:
        raise Refusal(f"non-canonical destination: {logical}")
    return root.joinpath(*logical.parts[1:])


def lstat_optional(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        try:
            os.fsync(descriptor)
        except OSError as error:
            if error.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
    finally:
        os.close(descriptor)


def assert_path_chain(root: Path, target: Path, include_leaf: bool = False) -> None:
    """Reject a symlink or non-directory in every existing parent component."""
    try:
        relative = target.relative_to(root)
    except ValueError as error:
        raise Refusal(f"path escapes selected root: {target}") from error
    current = root
    root_device = root.lstat().st_dev
    limit = len(relative.parts) if include_leaf else max(0, len(relative.parts) - 1)
    for part in relative.parts[:limit]:
        current /= part
        info = lstat_optional(current)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise Refusal(f"unsafe path component: {current}")
        if info.st_dev != root_device:
            raise Refusal(f"refusing mount boundary in managed path: {current}")


def validate_source(path: Path, invoking_uid: int, maximum: int = MAX_SOURCE) -> bytes:
    if not path.is_absolute():
        path = Path.cwd() / path
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Refusal(f"cannot safely open source {path}: {error}") from error
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid not in {0, invoking_uid}
            or before.st_mode & 0o022
            or before.st_size <= 0
            or before.st_size > maximum
        ):
            raise Refusal(f"unsafe source file: {path}")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_mode,
            item.st_uid,
            item.st_gid,
            item.st_nlink,
        )
        if identity(before) != identity(after):
            raise Refusal(f"source changed while being read: {path}")
        data = b"".join(chunks)
        if len(data) != before.st_size:
            raise Refusal(f"short read from source: {path}")
        return data
    finally:
        os.close(descriptor)


def parse_allowed_signers(data: bytes, principal: str) -> None:
    if b"\x00" in data or b"\r" in data:
        raise Refusal("allowed_signers contains forbidden bytes")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise Refusal("allowed_signers is not ASCII") from error
    # A steady-state endpoint has one signer.  A fenced authority rotation may
    # briefly admit old and new public identities while its monotonic floor is
    # moved to the new key.  Never accept an unbounded CA bundle here.
    if len(lines) not in {1, 2}:
        raise Refusal("allowed_signers must contain one or two identities")
    keys: set[str] = set()
    for line in lines:
        fields = line.split()
        # OpenSSH allowed_signers may carry a trailing comment; ssh-keygen -y
        # emits one. Only principals, type and key are authoritative.
        if (
            len(fields) not in {3, 4}
            or fields[0] != principal
            or fields[1] != "ssh-ed25519"
        ):
            raise Refusal("allowed_signers must be exact macOS Ed25519 identities")
        validate_key_blob(fields[2])
        if fields[2] in keys:
            raise Refusal("allowed_signers contains a duplicate identity")
        keys.add(fields[2])


def validate_key_blob(value: str) -> None:
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as error:
        raise Refusal("malformed Ed25519 public key") from error
    if len(decoded) != 51:
        raise Refusal("public key is not Ed25519")
    algorithm_size = struct.unpack(">I", decoded[:4])[0]
    algorithm = decoded[4 : 4 + algorithm_size]
    offset = 4 + algorithm_size
    if offset + 4 > len(decoded):
        raise Refusal("public key is not Ed25519")
    key_size = struct.unpack(">I", decoded[offset : offset + 4])[0]
    key = decoded[offset + 4 :]
    if algorithm != b"ssh-ed25519" or key_size != 32 or len(key) != 32:
        raise Refusal("public key is not Ed25519")


def parse_transport_key(data: bytes) -> tuple[str, str]:
    if b"\x00" in data or b"\r" in data:
        raise Refusal("transport public key contains forbidden bytes")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise Refusal("transport public key is not ASCII") from error
    if len(lines) != 1:
        raise Refusal("transport public key must contain exactly one key")
    fields = lines[0].split()
    if len(fields) not in (2, 3) or fields[0] != "ssh-ed25519":
        raise Refusal("transport public key must be one Ed25519 public key")
    validate_key_blob(fields[1])
    return fields[0], fields[1]


def forced_entry(key_type: str, blob: str, marker: str) -> bytes:
    options = (
        f'command="{ENDPOINT}",no-agent-forwarding,no-port-forwarding,'
        "no-pty,no-user-rc,restrict"
    )
    return f"{options} {key_type} {blob} {marker}".encode("ascii")


def inspect_authorized(data: bytes, desired: bytes, blob: str) -> tuple[int, list[bytes]]:
    if len(data) > MAX_AUTHORIZED_KEYS or b"\x00" in data:
        raise Refusal("unsafe authorized_keys contents")
    desired_count = 0
    lines = data.splitlines(keepends=True)
    blob_bytes = blob.encode("ascii")
    for raw in lines:
        line = raw.rstrip(b"\r\n")
        if line == desired:
            desired_count += 1
            continue
        if (
            blob_bytes in line.split()
            or str(ENDPOINT).encode("ascii") in line
            or desired.rsplit(b" ", 1)[-1] in line
        ):
            raise Refusal("conflicting AI-Link transport entry in authorized_keys")
    if desired_count > 1:
        raise Refusal("duplicate AI-Link transport entries in authorized_keys")
    return desired_count, lines


def add_authorized(data: bytes, desired: bytes, blob: str) -> bytes:
    count, _ = inspect_authorized(data, desired, blob)
    if count == 1:
        return data
    # Prepending lets uninstall remove our complete first line and reproduce
    # the old byte stream exactly, including a missing final newline.
    return desired + b"\n" + data


def remove_authorized(data: bytes, desired: bytes, blob: str) -> bytes:
    count, lines = inspect_authorized(data, desired, blob)
    if count == 0:
        return data
    return b"".join(raw for raw in lines if raw.rstrip(b"\r\n") != desired)


def safe_existing_file(path: Path, uid: int, gid: int, mode: int) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Refusal(f"cannot safely open managed file {path}: {error}") from error
    try:
        before = os.fstat(descriptor)
        parent_info = os.stat(path.parent, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_dev != parent_info.st_dev
            or before.st_uid != uid
            or before.st_gid != gid
            or stat.S_IMODE(before.st_mode) != mode
            or before.st_size > MAX_SOURCE
        ):
            raise Refusal(f"unsafe existing managed file: {path}")
        chunks: list[bytes] = []
        remaining = MAX_SOURCE + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns,
            item.st_mode, item.st_uid, item.st_gid, item.st_nlink,
        )
        if identity(before) != identity(after):
            raise Refusal(f"managed file changed while being read: {path}")
        data = b"".join(chunks)
        if len(data) != before.st_size:
            raise Refusal(f"short read from managed file: {path}")
        return data
    finally:
        os.close(descriptor)


def safe_existing_package(
    path: Path, uid: int, gid: int, *, require_complete: bool = True,
    private_stage: bool = False,
) -> dict[str, bytes] | None:
    """Read one exact, root-owned Python package generation without links."""
    info = lstat_optional(path)
    if info is None:
        return None
    parent_info = os.stat(path.parent, follow_symlinks=False)
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_dev != parent_info.st_dev
        or info.st_uid != uid
        or info.st_gid != gid
        or stat.S_IMODE(info.st_mode) not in ((0o755, 0o700) if private_stage else (0o755,))
    ):
        raise Refusal(f"unsafe existing managed package: {path}")
    result: dict[str, bytes] = {}
    device = info.st_dev
    for current, directories, files in os.walk(path, topdown=True, followlinks=False):
        current_path = Path(current)
        current_info = current_path.lstat()
        if (
            not stat.S_ISDIR(current_info.st_mode)
            or stat.S_ISLNK(current_info.st_mode)
            or current_info.st_dev != device
            or current_info.st_uid != uid
            or current_info.st_gid != gid
            or stat.S_IMODE(current_info.st_mode) not in ((0o755, 0o700) if private_stage else (0o755,))
        ):
            raise Refusal(f"unsafe managed package directory: {current_path}")
        for name in directories:
            child = current_path / name
            child_info = child.lstat()
            relative = child.relative_to(path).as_posix()
            if (
                stat.S_ISLNK(child_info.st_mode)
                or not stat.S_ISDIR(child_info.st_mode)
                or not re.fullmatch(r"(?:[a-z][a-z0-9_]*/)*[a-z][a-z0-9_]*", relative)
            ):
                raise Refusal(f"unsafe managed package entry: {child}")
        for name in files:
            child = current_path / name
            relative = child.relative_to(path).as_posix()
            if not re.fullmatch(r"(?:[a-z][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", relative):
                raise Refusal(f"unexpected managed package member: {child}")
            mode = 0o600 if private_stage and stat.S_IMODE(child.lstat().st_mode) == 0o600 else 0o644
            data = safe_existing_file(child, uid, gid, mode)
            assert data is not None
            result[relative] = data
    if require_complete and (
        not result or "__init__.py" not in result or "cli.py" not in result
    ):
        raise Refusal(f"incomplete managed package generation: {path}")
    return result


def previous_receipt(data):
    try:
        record = json.loads(data or b"{}")
    except (UnicodeDecodeError, ValueError) as error:
        raise Refusal("malformed previous macOS installation receipt") from error
    if not isinstance(record, dict) or not isinstance(record.get("files", {}), dict):
        raise Refusal("malformed previous macOS installation receipt")
    return record


def allow_historical_members(root, allowed, directories, receipt, uid, gid):
    # Schema 1 staged individual modules. Validate a previously installed member
    # against the root-owned receipt even when the candidate has dropped it.
    receipt_data = safe_existing_file(receipt, uid, gid, 0o644)
    previous = previous_receipt(receipt_data)
    source = source_package(Path(__file__).resolve().parents[1])
    for directory in directories:
        allowed.update(directory / path.relative_to(source) for path in source.rglob("*.py"))
        prefix = "/" + directory.relative_to(root).as_posix() + "/"
        for key in previous.get("files", {}):
            if key.startswith(prefix):
                name = key[len(prefix):]
                if not re.fullmatch(r"(?:[a-z][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", name):
                    raise Refusal("invalid historical package member in previous receipt")
                allowed.add(directory / name)


def verified_previous_packages(root, directories, receipt, uid, gid, *, legacy_package=None, candidate=None):
    """Compare complete installed member sets with the preceding root-owned receipt."""
    packages = {}
    for directory in directories:
        prefix = "/" + directory.relative_to(root).as_posix() + "/"
        expected = {key[len(prefix):]: value for key, value in receipt.get("files", {}).items()
                    if key.startswith(prefix)}
        members = safe_existing_package(directory, uid, gid)
        # Installations predating receipts may adopt an exact, verified candidate
        # at its own name. A retained sibling always needs a preceding receipt.
        if not receipt and directory == legacy_package and members == candidate:
            packages[directory] = members
            continue
        if {name: digest(data) for name, data in (members or {}).items()} != expected:
            raise Refusal(f"installed package differs from the previous receipt: {directory}")
        if members is not None:
            packages[directory] = members
    return packages


def remove_safe_package(
    path: Path, uid: int, gid: int, *, require_complete: bool = True,
    private_stage: bool = False,
) -> None:
    if safe_existing_package(
        path, uid, gid, require_complete=require_complete, private_stage=private_stage
    ) is None:
        return
    shutil.rmtree(path)
    fsync_directory(path.parent)


def ensure_directory(
    path: Path, root: Path, uid: int, gid: int, mode: int, created: list[Path]
) -> None:
    assert_path_chain(root, path)
    info = lstat_optional(path)
    if info is None:
        path.mkdir()
        os.chown(path, uid, gid)
        path.chmod(mode)
        created.append(path)
        fsync_directory(path.parent)
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != uid
        or info.st_gid != gid
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise Refusal(f"unsafe managed directory: {path}")


def ensure_user_directory(
    path: Path, root: Path, uid: int, gid: int, created: list[Path]
) -> None:
    """Create a conventional user bin parent without loosening an existing one."""
    assert_path_chain(root, path)
    info = lstat_optional(path)
    if info is None:
        path.mkdir()
        os.chown(path, uid, gid)
        path.chmod(0o755)
        created.append(path)
        fsync_directory(path.parent)
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != uid
        or info.st_gid != gid
        or info.st_mode & 0o022
    ):
        raise Refusal(f"unsafe executor directory: {path}")


def ensure_shared_parent(
    path: Path,
    root: Path,
    root_uid: int,
    wheel_gid: int,
    owner: Identity,
    created: list[Path],
) -> None:
    """Accept a conventional Homebrew parent without making it authority."""
    assert_path_chain(root, path)
    info = lstat_optional(path)
    if info is None:
        path.mkdir()
        os.chown(path, root_uid, wheel_gid)
        path.chmod(0o755)
        created.append(path)
        fsync_directory(path.parent)
        return
    if not trusted_shared_parent(
        info, root_uid=root_uid, wheel_gid=wheel_gid,
        executor_uid=owner.uid, executor_groups=owner.group_ids,
    ):
        raise Refusal(f"unsafe shared installation parent: {path}")


class Transaction:
    """One durable filesystem transaction.

    The journal is written before each rename.  ``active`` journals roll back
    on the next invocation; ``committed`` journals only finish deleting old
    backups.  Thus a crash either leaves SSH admission closed or a complete,
    already-verified generation -- never a live mixed endpoint.
    """

    def __init__(
        self,
        journal: Path,
        allowed_destinations: set[Path],
        directory_destinations: set[Path] | None = None,
        inject_after: int | None = None,
        crash_after: int | None = None,
        transaction_tag: str = TRANSACTION_TAG,
    ) -> None:
        self.journal = journal
        self.allowed_destinations = allowed_destinations
        self.directory_destinations = directory_destinations or set()
        self.records: list[Activation] = []
        self.staged: list[tuple[Path, str]] = []
        self.inject_after = inject_after
        self.crash_after = crash_after
        self.transaction_tag = transaction_tag
        self.count = 0
        self.started = False

    def _artifact_name(self, destination: Path, kind: str) -> Path:
        return destination.parent / (
            f".{destination.name}.{self.transaction_tag}-{kind}.{uuid.uuid4().hex}"
        )

    def _serializable(self, status: str = "active") -> dict[str, object]:
        return {
            "schema_version": 2,
            "status": status,
            "records": [
                {
                    "destination": str(record.destination),
                    "backup": None if record.backup is None else str(record.backup),
                    "staged": None if record.staged is None else str(record.staged),
                    "had_old": record.had_old,
                    "phase": record.phase,
                    "kind": record.kind,
                }
                for record in self.records
            ],
        }

    def _write(self, status: str = "active", *, create: bool = False) -> None:
        data = (json.dumps(self._serializable(status), sort_keys=True) + "\n").encode()
        def write_all(descriptor: int) -> None:
            offset = 0
            while offset < len(data):
                written = os.write(descriptor, data[offset:])
                if written <= 0:
                    raise OSError("short journal write")
                offset += written
        if create:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(self.journal, flags, 0o600)
            try:
                write_all(descriptor)
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        else:
            temporary = self._artifact_name(self.journal, "journal")
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                write_all(descriptor)
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, self.journal)
        fsync_directory(self.journal.parent)

    def start(self) -> None:
        if self.started:
            return
        self._write(create=True)
        self.started = True

    def _checkpoint(self) -> None:
        self._write()

    def _after_mutation(self) -> None:
        self.count += 1
        if self.crash_after == self.count:
            # Test-only hard exit: no Python finally/rollback runs.
            os._exit(99)
        if self.inject_after == self.count:
            raise Refusal("injected activation failure")

    def stage(self, destination: Path, data: bytes, uid: int, gid: int, mode: int,
              *, name: Path | None = None) -> Path:
        if destination not in self.allowed_destinations:
            raise Refusal(f"destination is outside macOS transaction allowlist: {destination}")
        name = name or self._artifact_name(destination, "stage")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(name, flags, 0o600)
        try:
            offset = 0
            while offset < len(data):
                written = os.write(descriptor, data[offset:])
                if written <= 0:
                    raise OSError("short write")
                offset += written
            os.fchmod(descriptor, mode)
            os.fchown(descriptor, uid, gid)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        self.staged.append((name, "file"))
        return name

    def stage_package(
        self, destination: Path, package: dict[str, bytes], uid: int, gid: int,
        *, name: Path | None = None,
    ) -> Path:
        if destination not in self.directory_destinations:
            raise Refusal(f"destination is outside macOS directory transaction allowlist: {destination}")
        name = name or self._artifact_name(destination, "stage")
        name.mkdir(mode=0o755)
        os.chown(name, uid, gid)
        os.chmod(name, 0o755)
        try:
            created_directories = {name}
            for relative, data in sorted(package.items()):
                target = name.joinpath(*Path(relative).parts)
                missing: list[Path] = []
                current = target.parent
                while current != name and not current.exists():
                    missing.append(current)
                    current = current.parent
                for directory in reversed(missing):
                    directory.mkdir(mode=0o755)
                    os.chown(directory, uid, gid)
                    os.chmod(directory, 0o755)
                    created_directories.add(directory)
                descriptor = os.open(
                    target,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o644,
                )
                try:
                    offset = 0
                    while offset < len(data):
                        written = os.write(descriptor, data[offset:])
                        if written <= 0:
                            raise OSError("short package write")
                        offset += written
                    os.fchmod(descriptor, 0o644)
                    os.fchown(descriptor, uid, gid)
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            for directory in sorted(created_directories, key=lambda item: len(item.parts), reverse=True):
                fsync_directory(directory)
            actual = safe_existing_package(name, uid, gid)
            if actual != package:
                raise Refusal("staged AI-Link package generation differs from source")
            fsync_directory(name.parent)
        except BaseException:
            if name.exists():
                remove_safe_package(name, uid, gid, require_complete=False)
            raise
        self.staged.append((name, "directory"))
        return name

    def activate(self, staged: Path, destination: Path, *, kind: str = "file") -> None:
        if kind not in {"file", "directory"}:
            raise Refusal("unknown macOS transaction artifact kind")
        if (destination in self.directory_destinations) != (kind == "directory"):
            raise Refusal("macOS transaction destination kind mismatch")
        self.start()
        backup = self._artifact_name(destination, "backup")
        prior = lstat_optional(destination)
        record = Activation(
            destination,
            backup if prior is not None else None,
            staged=staged,
            had_old=prior is not None,
            kind=kind,
        )
        self.records.append(record)
        self._checkpoint()
        if prior is not None:
            os.replace(destination, backup)
            fsync_directory(destination.parent)
            record.phase = "old_moved"
            self._checkpoint()
        os.replace(staged, destination)
        self.staged.remove((staged, kind))
        fsync_directory(destination.parent)
        record.phase = "active"
        record.staged = None
        self._checkpoint()
        self._after_mutation()

    def remove(self, destination: Path, *, kind: str = "file") -> None:
        if destination not in self.allowed_destinations:
            raise Refusal(f"destination is outside macOS transaction allowlist: {destination}")
        prior = lstat_optional(destination)
        if prior is None:
            return
        if kind == "directory":
            if destination not in self.directory_destinations:
                raise Refusal(f"destination is outside macOS directory transaction allowlist: {destination}")
            safe_existing_package(destination, os.getuid(), os.getgid())
        elif not stat.S_ISREG(prior.st_mode) or prior.st_nlink != 1:
            raise Refusal(f"unsafe removal target: {destination}")
        self.start()
        backup = self._artifact_name(destination, "backup")
        record = Activation(destination, backup, had_old=True, kind=kind)
        self.records.append(record)
        self._checkpoint()
        os.replace(destination, backup)
        fsync_directory(destination.parent)
        record.phase = "old_moved"
        self._checkpoint()
        self._after_mutation()

    def retire_package(self, destination: Path, activation_us: int) -> str | None:
        self.remove(destination, kind="directory")
        record = self.records[-1]
        assert record.destination == destination and record.backup is not None
        # Once renamed, no new opener of the published path can join. Recheck
        # the very same inodes for holders that raced the pre-removal census.
        reason = package_use_reason(record.backup, activation_us)
        if reason:
            # A crash either side of rename is recoverable in the planned phase:
            # the journal admits both an existing backup and an untouched target.
            record.phase = "planned"
            self._checkpoint()
            os.replace(record.backup, destination)
            fsync_directory(destination.parent)
        return reason

    @classmethod
    def _read_journal(
        cls,
        journal: Path,
        allowed_destinations: set[Path],
        directory_destinations: set[Path] | None = None,
        transaction_tag: str = TRANSACTION_TAG,
    ) -> tuple[str, list[Activation]]:
        data = safe_existing_file(journal, os.getuid(), os.getgid(), 0o600)
        if data is None:
            return "absent", []
        try:
            payload = json.loads(data)
        except (UnicodeDecodeError, ValueError) as error:
            raise Refusal("malformed macOS transaction journal") from error
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") not in {1, 2}
            or payload.get("status") not in {"active", "committed"}
            or not isinstance(payload.get("records"), list)
        ):
            raise Refusal("malformed macOS transaction journal")
        records: list[Activation] = []
        for item in payload["records"]:
            if not isinstance(item, dict):
                raise Refusal("malformed macOS transaction record")
            try:
                destination = Path(item["destination"])
                backup = None if item["backup"] is None else Path(item["backup"])
                staged = None if item["staged"] is None else Path(item["staged"])
                had_old = item["had_old"]
                phase = item["phase"]
                kind = item.get("kind", "file")
            except (KeyError, TypeError) as error:
                raise Refusal("malformed macOS transaction record") from error
            if destination not in allowed_destinations:
                raise Refusal("journal destination is outside exact allowlist")
            directory_destinations = directory_destinations or set()
            if kind not in {"file", "directory"} or (
                (destination in directory_destinations) != (kind == "directory")
            ):
                raise Refusal("journal destination kind is outside exact allowlist")
            if not isinstance(had_old, bool) or phase not in {"planned", "old_moved", "active"}:
                raise Refusal("malformed macOS transaction phase")
            for artifact, artifact_kind in ((backup, "backup"), (staged, "stage")):
                if artifact is None:
                    continue
                prefix = f".{destination.name}.{transaction_tag}-{artifact_kind}."
                if (
                    artifact.parent != destination.parent
                    or not artifact.name.startswith(prefix)
                    or len(artifact.name.removeprefix(prefix)) != 32
                    or any(c not in "0123456789abcdef" for c in artifact.name.removeprefix(prefix))
                ):
                    raise Refusal("journal artifact path is outside exact transaction namespace")
            if had_old != (backup is not None):
                raise Refusal("journal backup invariant failed")
            records.append(Activation(destination, backup, staged, had_old, phase, kind))
        return payload["status"], records

    @staticmethod
    def _safe_remove_artifact(path: Path, kind: str = "file", *, require_complete: bool = True,
                              private_stage: bool = False) -> None:
        info = lstat_optional(path)
        if info is None:
            fsync_directory(path.parent)
            return
        if kind == "directory":
            remove_safe_package(path, os.getuid(), os.getgid(), require_complete=require_complete,
                                private_stage=private_stage)
            return
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Refusal(f"unsafe transaction artifact: {path}")
        path.unlink()
        fsync_directory(path.parent)

    @classmethod
    def recover(
        cls,
        journal: Path,
        allowed_destinations: set[Path],
        directory_destinations: set[Path] | None = None,
        transaction_tag: str = TRANSACTION_TAG,
    ) -> bool:
        status, records = cls._read_journal(
            journal, allowed_destinations, directory_destinations, transaction_tag
        )
        if status == "absent":
            cls._cleanup_journal_temps(journal, transaction_tag)
            return False
        if status == "committed":
            for record in records:
                if record.backup is not None:
                    cls._safe_remove_artifact(record.backup, record.kind, require_complete=False)
                if record.staged is not None:
                    cls._safe_remove_artifact(record.staged, record.kind, require_complete=False, private_stage=True)
            journal.unlink()
            fsync_directory(journal.parent)
            cls._cleanup_journal_temps(journal, transaction_tag)
            return True

        # Roll back in reverse.  Because admission is both the first and final
        # record, this removes a possibly-live new key first, restores all
        # executables, and restores the old key last.
        recovery = cls(journal, allowed_destinations, directory_destinations,
                       transaction_tag=transaction_tag)
        recovery.records = records
        for record in reversed(records):
            backup_info = None if record.backup is None else lstat_optional(record.backup)
            backup_exists = backup_info is not None
            if backup_exists:
                assert record.backup is not None and backup_info is not None
                parent_info = os.stat(record.destination.parent, follow_symlinks=False)
                if (
                    (
                        not stat.S_ISDIR(backup_info.st_mode)
                        if record.kind == "directory"
                        else not stat.S_ISREG(backup_info.st_mode) or backup_info.st_nlink != 1
                    )
                    or backup_info.st_dev != parent_info.st_dev
                ):
                    raise Refusal(f"unsafe recovery backup: {record.backup}")
                # Keep the original backup until ALL destinations are durable.
                # A retry after rename/fsync failure copies it again, rather
                # than finding that the previous rollback consumed its source.
                if record.staged is None:
                    record.staged = recovery._artifact_name(record.destination, "stage")
                    recovery._write()
                cls._safe_remove_artifact(record.staged, record.kind, require_complete=False, private_stage=True)
                if record.kind == "directory":
                    package = safe_existing_package(record.backup, backup_info.st_uid, backup_info.st_gid)
                    recovery.stage_package(record.destination, package, backup_info.st_uid,
                                           backup_info.st_gid, name=record.staged)
                else:
                    data = safe_existing_file(record.backup, backup_info.st_uid,
                                              backup_info.st_gid, stat.S_IMODE(backup_info.st_mode))
                    recovery.stage(record.destination, data, backup_info.st_uid,
                                   backup_info.st_gid, stat.S_IMODE(backup_info.st_mode), name=record.staged)
                cls._safe_remove_artifact(record.destination, record.kind, require_complete=False)
                os.replace(record.staged, record.destination)
                fsync_directory(record.destination.parent)
            elif record.had_old:
                if record.phase != "planned" or not record.destination.exists():
                    raise Refusal(f"cannot safely recover missing backup: {record.destination}")
                # Rename never started; the original destination remains.
            else:
                cls._safe_remove_artifact(record.destination, record.kind, require_complete=False)
            if record.staged is not None:
                cls._safe_remove_artifact(record.staged, record.kind, require_complete=False, private_stage=True)
        for parent in {p.parent for record in records
                       for p in (record.destination, record.staged, record.backup) if p is not None}:
            fsync_directory(parent)
        # The existing committed state means only artifact cleanup remains.
        # Persist it before discarding any backup, including duplicate paths.
        recovery._write("committed")
        return cls.recover(journal, allowed_destinations, directory_destinations, transaction_tag)

    @classmethod
    def _cleanup_journal_temps(cls, journal: Path, transaction_tag: str) -> None:
        prefix = f".{journal.name}.{transaction_tag}-journal."
        for candidate in journal.parent.glob(f"{prefix}*"):
            suffix = candidate.name.removeprefix(prefix)
            if len(suffix) != 32 or any(c not in "0123456789abcdef" for c in suffix):
                continue
            cls._safe_remove_artifact(candidate)

    def rollback(self) -> None:
        if self.started:
            self.recover(
                self.journal, self.allowed_destinations, self.directory_destinations, self.transaction_tag
            )
        else:
            for staged, kind in self.staged:
                self._safe_remove_artifact(staged, kind)
        self.records.clear()
        self.staged.clear()
        self.started = False

    def commit(self) -> None:
        if not self.started:
            return
        self._write("committed")
        for record in self.records:
            if record.backup is not None:
                self._safe_remove_artifact(record.backup, record.kind)
            if record.staged is not None:
                self._safe_remove_artifact(record.staged, record.kind)
        self.journal.unlink()
        fsync_directory(self.journal.parent)
        self.records.clear()
        self.staged.clear()
        self.started = False


def profile_path(value: object, field: str, *, absolute: bool) -> Path:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_/.+-]+", value):
        raise Refusal(f"unsafe installation profile path: {field}")
    path = Path(value)
    if path.is_absolute() != absolute or str(path) != value or ".." in path.parts or not path.name:
        raise Refusal(f"non-canonical installation profile path: {field}")
    return path


def read_install_profile(arguments: argparse.Namespace) -> None:
    arguments.legacy_test_config = arguments.profile is None and arguments.test_mode
    if arguments.legacy_test_config:
        # Compatibility fixture for the marked transaction harness.
        path = Path(__file__).parent / "private/mac-node.json"
    elif arguments.profile is None:
        raise Refusal("--profile is required")
    else:
        path = Path(arguments.profile)
    try:
        value = load_profile(path, "mac-node", test_mode=arguments.test_mode)
    except (OSError, ValueError) as error:
        raise Refusal(f"invalid mac-node installation profile: {error}") from error
    if set(value) - {
        "schema_version", "role", "executor_user", "executor_group", "executor_home",
        "state_dir", "projects_dir", "host_id", "endpoint_id", "signer_principal",
        "forced_key_tag", "gateway_target", "relay_daemon", "family_principal",
        "manual_session_domain", "worker_source_dir", "registry_source",
        "transaction_journal", "optional_artifacts", "optional_source_dir",
        "rollback_store", "relay_plist_source", "transaction_tag", "legacy_runtime",
        "client_profile_dir",
    }:
        raise Refusal("unknown mac-node installation profile fields")
    for key in (
        "executor_user", "host_id", "endpoint_id", "signer_principal", "forced_key_tag",
        "gateway_target", "relay_daemon", "family_principal", "manual_session_domain",
        "transaction_journal", "transaction_tag",
    ):
        field = value.get(key)
        if not isinstance(field, str) or not re.fullmatch(r"[A-Za-z0-9_@.:+-]{1,255}", field):
            raise Refusal(f"unsafe installation profile field: {key}")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value["executor_user"]):
        raise Refusal("invalid executor account")
    group = value.get("executor_group")
    if type(group) is not int or group <= 0:
        raise Refusal("invalid executor primary group")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.-]*", value["gateway_target"]):
        raise Refusal("invalid SSH gateway target")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.py", value["relay_daemon"]):
        raise Refusal("invalid relay daemon name")
    if not re.fullmatch(r"ai-link-[a-z0-9-]{1,48}", value["transaction_tag"]):
        raise Refusal("invalid transaction tag")
    if not re.fullmatch(r"\.[a-zA-Z0-9][a-zA-Z0-9_.-]*\.json", value["transaction_journal"]):
        raise Refusal("invalid transaction journal name")
    for key in ("executor_home", "state_dir", "projects_dir", "rollback_store"):
        value[key] = profile_path(value.get(key), key, absolute=True)
    for key in ("worker_source_dir", "registry_source", "relay_plist_source"):
        value[key] = profile_path(value.get(key), key, absolute=False)
    if type(value.get("legacy_runtime", False)) is not bool:
        raise Refusal("legacy_runtime must be a boolean")
    if not value.get("legacy_runtime"):
        for field in ("host_id", "endpoint_id"):
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,127}", value[field]):
                raise Refusal(f"invalid executor command profile ID: {field}")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", value["signer_principal"]):
            raise Refusal("invalid executor command profile signer")
        if value["executor_user"] == "root":
            raise Refusal("executor command profile requires a non-root account")
        for field in ("state_dir", "projects_dir"):
            if not canonical_path(str(value[field])):
                raise Refusal(f"invalid executor command profile path: {field}")
        if value["state_dir"] == value["projects_dir"]:
            raise Refusal("executor state and project directories must differ")
    if arguments.executor is not None and arguments.executor != value["executor_user"]:
        raise Refusal("requested executor differs from the pinned profile account")
    if not value["state_dir"].is_relative_to(value["executor_home"] / ".local/share"):
        raise Refusal("state_dir must be inside the executor's private data directory")
    if value["state_dir"] == value["executor_home"] / ".local/share":
        raise Refusal("state_dir must be a dedicated executor data directory")
    artifacts = value.get("optional_artifacts", [])
    if not isinstance(artifacts, list) or len(artifacts) > 32:
        raise Refusal("invalid optional artifact list")
    destinations: set[Path] = set()
    normalized: list[tuple[Path, Path, str, str]] = []
    for item in artifacts:
        if (
            not isinstance(item, dict)
            or not {"source", "destination", "syntax"} <= set(item)
            or set(item) - {"source", "destination", "syntax", "syntax_error"}
        ):
            raise Refusal("invalid optional artifact record")
        source = profile_path(item["source"], "source", absolute=False)
        destination = profile_path(item["destination"], "destination", absolute=True)
        if (
            destination.parent not in {value["executor_home"] / ".local/bin",
                                       value["executor_home"] / ".local/libexec"}
            or destination.name in {"ai-link", "alink", "ai-link-restore-bundle"}
            or destination in destinations
            or item["syntax"] not in ("python", "bash")
        ):
            raise Refusal("unsafe optional artifact destination or syntax")
        destinations.add(destination)
        syntax_error = item.get("syntax_error", f"private module syntax validation failed: {source}")
        if not isinstance(syntax_error, str) or not re.fullmatch(r"[A-Za-z0-9_/ .:+-]{1,200}", syntax_error):
            raise Refusal("invalid optional artifact error message")
        normalized.append((source, destination, item["syntax"], syntax_error))
    value["optional_artifacts"] = normalized
    if normalized:
        value["optional_source_dir"] = profile_path(
            value.get("optional_source_dir"), "optional_source_dir", absolute=False
        )
    arguments.install_profile = value


def identity(arguments: argparse.Namespace) -> Identity:
    profile = arguments.install_profile
    expected = profile["executor_home"]
    executor = profile["executor_user"]
    if arguments.test_mode:
        primary_gid = os.getgid()
        if primary_gid != profile["executor_group"]:
            raise Refusal("the test executor must use the pinned primary group")
        return Identity(os.getuid(), primary_gid, expected, frozenset({primary_gid, *os.getgroups()}))
    try:
        record = pwd.getpwnam(executor)
    except KeyError as error:
        raise Refusal(f"no such executor account: {executor}") from error
    if Path(record.pw_dir) != expected:
        raise Refusal(f"unexpected executor home: {record.pw_dir}")
    if record.pw_uid == 0 or record.pw_gid != profile["executor_group"]:
        raise Refusal("the executor must be unprivileged with the pinned primary group")
    return Identity(
        record.pw_uid,
        record.pw_gid,
        expected,
        frozenset(os.getgrouplist(executor, record.pw_gid)),
    )


def validate_root(arguments: argparse.Namespace) -> Path:
    root = Path(arguments.root)
    if not root.is_absolute():
        raise Refusal("root must be absolute")
    root = Path(os.path.realpath(root))
    if arguments.test_mode:
        if root == Path("/"):
            raise Refusal("test mode cannot select production root")
        marker = root / ".ai-link-pro-install-test-root"
        if marker.is_symlink() or marker.read_text() != "AI-LINK-PRO-INSTALL-TEST-ROOT\n":
            raise Refusal("invalid test root marker")
    elif root != Path("/") or os.geteuid() != 0:
        raise Refusal("production install requires root and / destination")
    return root


def invoking_uid(arguments: argparse.Namespace) -> int:
    if arguments.test_mode:
        return os.getuid()
    value = os.environ.get("SUDO_UID", "0")
    if not value.isdigit():
        raise Refusal("invalid SUDO_UID")
    return int(value)


def source_set(
    arguments: argparse.Namespace, read_source=validate_source,
) -> tuple[bytes, bytes, bytes, bytes, bytes, bytes, bytes, bytes, bytes, bytes, str]:
    repo = Path(arguments.repo_root)
    profile = arguments.install_profile
    worker = repo / profile["worker_source_dir"]
    endpoint = read_source(
        worker / "ai-link-codex-task", invoking_uid(arguments)
    )
    package_name = package_source(repo).name
    try:
        endpoint = stamp_worker_package(endpoint, package_name)
    except ValueError as error:
        raise Refusal(str(error)) from error
    verifier = read_source(
        worker / "ai-link-verify-capability", invoking_uid(arguments)
    )
    if (
        arguments.operation == "install"
        and not profile.get("legacy_runtime")
        and endpoint.splitlines().count(PROFILE_READER_MARKER) != 1
    ):
        raise Refusal("mac-node worker is missing adjacent command profile support")
    if profile.get("legacy_runtime"):
        # Both commands select private behavior only in a stamped installation.
        try:
            stamps = runpy.run_path(str(Path(__file__).with_name("private_endpoint.py")))
            endpoint = stamps["stamp_endpoint"](endpoint)
            verifier = stamps["stamp_verifier"](verifier)
        except ValueError as error:
            raise Refusal("invalid Codex runtime installation marker") from error
    restore = read_source(
        worker / "ai-link-restore-bundle", invoking_uid(arguments)
    )
    authority_floor = read_source(
        worker / "ai-link-authority-floor", invoking_uid(arguments)
    )
    astra_admission = read_source(
        worker / "ai-link-astra-admission", invoking_uid(arguments)
    )
    agent_relay = read_source(
        release_dir(repo) / "bin/ai-link-agent-relay", invoking_uid(arguments)
    )
    agent_relayd = read_source(
        release_dir(repo) / "install/pro-agent-relayd.py", invoking_uid(arguments)
    )
    try:
        agent_relay = stamp_python_package(agent_relay, package_name)
        agent_relayd = stamp_python_package(agent_relayd, package_name)
    except ValueError as error:
        raise Refusal(str(error)) from error
    agent_relay_plist = read_source(
        profile_source(repo, profile["relay_plist_source"]),
        invoking_uid(arguments),
    )
    signers = validate_source(Path(arguments.allowed_signers), invoking_uid(arguments), 16384)
    public = validate_source(Path(arguments.transport_public_key), invoking_uid(arguments), 16384)
    parse_allowed_signers(signers, profile["signer_principal"])
    key_type, blob = parse_transport_key(public)
    shell_check = subprocess.run(
        ["/bin/bash", "-n"], input=endpoint, capture_output=True, check=False
    )
    if shell_check.returncode != 0:
        raise Refusal("Codex endpoint failed staged shell syntax validation")
    admission_check = subprocess.run(
        ["/bin/bash", "-n"], input=astra_admission, capture_output=True, check=False
    )
    if admission_check.returncode != 0:
        raise Refusal("Astra admission helper failed staged shell syntax validation")
    try:
        plist = plistlib.loads(agent_relay_plist)
    except Exception as error:
        raise Refusal("macOS relay launchd plist is malformed") from error
    expected_arguments = [
        "/usr/bin/python3",
        str(relay_daemon_path(arguments)),
        "--config", str(AGENT_RELAY_CONFIG),
        "--store", str(AGENT_RELAY_STORE),
        "--manual-socket", str(MANUAL_AGENT_SOCKET),
        "--registration-socket", str(REGISTER_AGENT_SOCKET),
        "--socket-gid", str(profile["executor_group"]),
    ]
    if (
        not isinstance(plist, dict)
        or plist.get("Label") != AGENT_RELAY_LABEL
        or plist.get("ProgramArguments") not in (
            expected_arguments,
            [*expected_arguments[:1], str(ENDPOINT.with_name("agent-relayd.py")),
             *expected_arguments[2:-1], "20"],
        )
        or plist.get("RunAtLoad") is not True
        or plist.get("KeepAlive") is not True
        or set(plist) - {"Label", "ProgramArguments", "RunAtLoad", "KeepAlive", "ProcessType"}
    ):
        raise Refusal("macOS relay launchd plist differs from the fixed service contract")
    if plist["ProgramArguments"] != expected_arguments:
        plist["ProgramArguments"] = expected_arguments
        agent_relay_plist = plistlib.dumps(plist, sort_keys=False)
    try:
        compile(verifier, "ai-link-verify-capability", "exec")
        compile(restore, "ai-link-restore-bundle", "exec")
        compile(authority_floor, "ai-link-authority-floor", "exec")
        compile(agent_relay, "ai-link-agent-relay", "exec")
        compile(agent_relayd, "pro-agent-relayd.py", "exec")
    except SyntaxError as error:
        raise Refusal(f"macOS Python endpoint failed staged syntax validation: {error}") from error
    return (
        endpoint,
        verifier,
        restore,
        authority_floor,
        astra_admission,
        agent_relay,
        agent_relayd,
        agent_relay_plist,
        signers,
        forced_entry(key_type, blob, profile["forced_key_tag"]),
        blob,
    )


def agent_client_sources(arguments: argparse.Namespace, read_source=validate_source) -> tuple[
    bytes, bytes, bytes, bytes, bytes, bytes, bytes, dict[str, bytes]
]:
    """Read the bounded client generation without following source links."""
    repo = Path(arguments.repo_root)
    uid = invoking_uid(arguments)
    release = release_dir(repo)
    alink = read_source(release / "bin/alink", uid)
    try:
        client_dir = mac_client_profile_dir(arguments.install_profile)
    except (OSError, ValueError) as error:
        raise Refusal(str(error)) from error
    marker = client_profile = None
    if client_dir is not None:
        marker = read_source(profile_source(repo, client_dir) / "installation-marker", uid)
        client_profile = read_source(profile_source(repo, client_dir) / "client.json", uid)
        try:
            json.loads(client_profile)
        except ValueError as error:
            raise Refusal("invalid alink client profile JSON") from error
    cli = read_source(release / "ai-link", uid)
    marshal = read_source(release / "bin/marshal", uid)
    skill = read_source(release / "skills" / release.name / "SKILL.md", uid)
    registry = read_source(profile_source(repo, arguments.install_profile["registry_source"]), uid)
    package_root = package_source(repo)
    package: dict[str, bytes] = {}
    try:
        alink = stamp_python_package(alink, package_root.name)
        cli = stamp_python_package(cli, package_root.name)
        marshal = stamp_python_package(marshal, package_root.name)
        inventory = package_files(package_root)
    except ValueError as error:
        raise Refusal(str(error)) from error
    for relative, source in sorted(inventory.items()):
        if not re.fullmatch(r"(?:[a-z][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", relative):
            raise Refusal(f"unsafe AI-Link package member: {relative}")
        package[relative] = read_source(source, uid)
    if not package or "__init__.py" not in package or "cli.py" not in package:
        raise Refusal("AI-Link client package is incomplete")
    try:
        compile(alink, "alink", "exec")
        compile(cli, "ai-link", "exec")
        compile(marshal, "marshal", "exec")
        for relative, data in package.items():
            compile(data, relative, "exec")
    except SyntaxError as error:
        raise Refusal(f"AI-Link agent client failed staged syntax validation: {error}") from error
    return alink, marker, client_profile, cli, marshal, skill, registry, package


def validate_root_agent_reference(
    logical: Path,
    *,
    root: Path,
    expected_uid: int,
    expected_gid: int,
) -> None:
    """Validate one fixed root-only SSH input without reading or copying it."""
    path = physical(root, logical)
    assert_path_chain(root, path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise Refusal(f"cannot safely open pre-existing agent SSH reference {path}: {error}") from error
    try:
        info = os.fstat(descriptor)
        mode = stat.S_IMODE(info.st_mode)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != expected_uid
            or info.st_gid != expected_gid
            or info.st_size <= 0
            or info.st_size > MAX_SOURCE
            or mode != 0o600
        ):
            raise Refusal(f"unsafe root-only agent SSH input: {path}")
    finally:
        os.close(descriptor)


def agent_gateway_command(
    arguments: argparse.Namespace,
    root: Path,
    *,
    validate_references: bool = True,
) -> list[str]:
    if validate_references:
        root_uid, wheel_gid = (
            (os.getuid(), os.getgid()) if arguments.test_mode else (0, 0)
        )
        for logical in (AGENT_ROOT_IDENTITY, AGENT_ROOT_KNOWN_HOSTS):
            validate_root_agent_reference(
                logical,
                root=root,
                expected_uid=root_uid,
                expected_gid=wheel_gid,
            )
    # The root relay accepts a short fixed argv only. OpenSSH's joined option
    # forms preserve the transport gates without a shell or mutable ssh config.
    # Both referenced files are separately provisioned root-only inputs. They
    # are never copied from, or placed below, the executor/provider account.
    return [
        "/usr/bin/ssh",
        "-F/dev/null",
        "-T",
        "-oBatchMode=yes",
        "-oIdentitiesOnly=yes",
        "-oClearAllForwardings=yes",
        "-oStrictHostKeyChecking=yes",
        f"-oUserKnownHostsFile={AGENT_ROOT_KNOWN_HOSTS}",
        "-oConnectTimeout=10",
        "-oConnectionAttempts=1",
        "-oServerAliveInterval=15",
        "-oServerAliveCountMax=2",
        "-oIPQoS=none",
        "-oLogLevel=ERROR",
        f"-i{AGENT_ROOT_IDENTITY}",
        arguments.install_profile["gateway_target"],
    ]


def agent_relay_config_data(
    arguments: argparse.Namespace,
    root: Path,
    owner: Identity,
    *,
    validate_references: bool = True,
) -> bytes:
    value = {
        "schema_version": 2,
        "gateway_command": agent_gateway_command(
            arguments,
            root,
            validate_references=validate_references,
        ),
        "endpoint_verifier": str(VERIFIER),
        "endpoint_tasks_root": str(arguments.install_profile["state_dir"] / "tasks"),
        "endpoint_uid": owner.uid,
        "manual_uid": owner.uid,
        "host_id": arguments.install_profile["host_id"],
        "family_principal": arguments.install_profile["family_principal"],
        "manual_session_domain": arguments.install_profile["manual_session_domain"],
    }
    if arguments.legacy_test_config:
        # Keep older fixture assertions runnable in the marked harness. Every
        # deployment with an explicit profile writes the new relay schema.
        value["schema_version"] = 1
        for key in ("host_id", "family_principal", "manual_session_domain"):
            del value[key]
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def agent_config_data(owner: Identity) -> bytes:
    value = {
        "schema_version": 1,
        "state_dir": str(owner.home / ".local/share/ai-link-agent"),
        "client_role": "codex",
        "registry": str(AI_LINK_REGISTRY),
        # Family commands bypass the general control backend. Keeping this
        # deliberately unimplemented makes every owner/global CLI verb fail
        # closed instead of opening or creating a node-local ledger.
        "control": {"backend": "agent-only"},
        # Managed sessions override this with their derived, kernel-bound task
        # socket. Ordinary sessions use the stable root relay endpoint.
        "agent": {
            "transport": "unix",
            "socket": str(MANUAL_AGENT_SOCKET),
            "server_bound": True,
        },
        "trust_environment": False,
    }
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def agent_client_paths(
    root: Path, owner: Identity
) -> tuple[Path, Path, Path, Path, Path, Path, Path]:
    # Derive client paths from the configured owner identity and fixed suffixes.
    return (
        physical(root, owner.home / ".local/bin/alink"),
        physical(root, owner.home / ".local/bin/ai-link"),
        physical(root, owner.home / ".local/bin/marshal"),
        physical(root, AI_LINK_PACKAGE),
        physical(root, AI_LINK_REGISTRY),
        physical(root, owner.home / ".agents/skills/ai-link/SKILL.md"),
        physical(root, owner.home / ".config/ai-link/config.json"),
    )


def relay_daemon_path(arguments: argparse.Namespace) -> Path:
    return ENDPOINT.with_name(arguments.install_profile["relay_daemon"])


def agent_relay_paths(
    root: Path, arguments: argparse.Namespace,
) -> tuple[Path, Path, Path, Path, Path, Path, Path, Path]:
    return (
        physical(root, AGENT_RELAY),
        physical(root, relay_daemon_path(arguments)),
        physical(root, AGENT_RELAY_CONFIG),
        physical(root, AGENT_RELAY_PLIST),
        physical(root, AGENT_RELAY_STORE),
        physical(root, MANUAL_AGENT_SOCKET),
        physical(root, REGISTER_AGENT_SOCKET),
        physical(root, MANAGED_AGENT_SOCKET_ROOT),
    )


def package_destinations_for(arguments: argparse.Namespace, destination: Path) -> dict[str, Path]:
    source_root = package_source(Path(arguments.repo_root))
    names = sorted(
        source.relative_to(source_root).as_posix()
        for source in source_root.rglob("*.py")
        if "__pycache__" not in source.relative_to(source_root).parts
    )
    return {
        relative: destination.joinpath(*Path(relative).parts)
        for relative in names
    }


def managed_paths(
    root: Path, owner: Identity, arguments: argparse.Namespace,
) -> tuple[Path, Path, Path, Path, Path, Path, Path, Path]:
    endpoint = physical(root, ENDPOINT)
    verifier = physical(root, VERIFIER)
    signers = physical(root, SIGNERS)
    home = physical(root, owner.home)
    authorized = home / ".ssh/authorized_keys"
    state = physical(root, arguments.install_profile["state_dir"])
    restore = physical(root, owner.home / ".local/bin/ai-link-restore-bundle")
    authority_floor = physical(root, AUTHORITY_FLOOR)
    astra_admission = physical(root, ASTRA_ADMISSION)
    return endpoint, verifier, restore, authority_floor, astra_admission, signers, authorized, state


def preflight_parents(root: Path, owner: Identity, paths: tuple[Path, ...]) -> None:
    for path in paths:
        assert_path_chain(root, path)
    home = physical(root, owner.home)
    info = lstat_optional(home)
    if (
        info is None
        or not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != owner.uid
        or info.st_gid != owner.gid
        or info.st_mode & 0o022
    ):
        raise Refusal(f"unsafe executor home: {home}")


def prepare_directories(
    root: Path, owner: Identity, created: list[Path], private: bool = False,
) -> None:
    root_uid, wheel_gid = (os.getuid(), os.getgid()) if root != Path("/") else (0, 0)
    logical = (
        Path("/usr"),
        Path("/usr/local"),
        Path("/usr/local/libexec"),
        Path("/Library"),
        Path("/Library/LaunchDaemons"),
    )
    for item in logical:
        path = physical(root, item)
        ensure_directory(path, root, root_uid, wheel_gid, 0o755, created)
    for item in (
        Path("/usr/local/lib"),
        Path("/usr/local/etc"),
        Path("/usr/local/var"),
        Path("/usr/local/var/db"),
        Path("/usr/local/var/run"),
    ):
        ensure_shared_parent(
            physical(root, item), root, root_uid, wheel_gid, owner, created
        )
    for item in (
        Path("/usr/local/lib/ai-link"),
        Path("/usr/local/libexec/ai-link"),
    ):
        ensure_directory(
            physical(root, item), root, root_uid, wheel_gid, 0o755, created
        )
    ensure_directory(
        physical(root, AGENT_RELAY_CONFIG.parent),
        root,
        root_uid,
        wheel_gid,
        0o755,
        created,
    )
    ensure_directory(
        physical(root, AGENT_RELAY_STORE.parent),
        root,
        root_uid,
        wheel_gid,
        0o700,
        created,
    )
    ensure_directory(
        physical(root, AGENT_RELAY_RUN),
        root,
        root_uid,
        owner.gid,
        0o750,
        created,
    )
    ssh = physical(root, owner.home) / ".ssh"
    ensure_directory(ssh, root, owner.uid, owner.gid, 0o700, created)
    local = physical(root, owner.home) / ".local"
    ensure_user_directory(local, root, owner.uid, owner.gid, created)
    ensure_user_directory(local / "bin", root, owner.uid, owner.gid, created)
    ensure_user_directory(local / "bin/private", root, owner.uid, owner.gid, created)
    ensure_user_directory(local / "libexec", root, owner.uid, owner.gid, created)
    if private:
        # The shared Heavy sandbox profile of a private installation.
        ensure_user_directory(local / "etc", root, owner.uid, owner.gid, created)
        ensure_user_directory(
            physical(root, owner.home / SANDBOX_PROFILE_RELATIVE.parent),
            root, owner.uid, owner.gid, created,
        )
    agents = physical(root, owner.home) / ".agents"
    ensure_user_directory(agents, root, owner.uid, owner.gid, created)
    ensure_user_directory(agents / "skills", root, owner.uid, owner.gid, created)
    ensure_user_directory(agents / "skills/ai-link", root, owner.uid, owner.gid, created)
    config = physical(root, owner.home) / ".config"
    ensure_user_directory(config, root, owner.uid, owner.gid, created)
    ensure_user_directory(config / "ai-link", root, owner.uid, owner.gid, created)


@contextlib.contextmanager
def transaction_lock(directory: Path):
    descriptor = os.open(
        directory,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def injection(arguments: argparse.Namespace) -> int | None:
    if not arguments.test_mode:
        return None
    raw = os.environ.get("AI_LINK_PRO_INSTALL_TEST_FAIL_AFTER")
    if raw is None:
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise Refusal("invalid injected failure point")
    return int(raw)


def crash_injection(arguments: argparse.Namespace) -> int | None:
    if not arguments.test_mode:
        return None
    raw = os.environ.get("AI_LINK_PRO_INSTALL_TEST_CRASH_AFTER")
    if raw is None:
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise Refusal("invalid injected crash point")
    return int(raw)


def cleanup_created(created: list[Path]) -> None:
    for directory in reversed(created):
        try:
            directory.rmdir()
        except OSError:
            pass


def relay_service_loaded(arguments: argparse.Namespace) -> bool:
    if arguments.test_mode:
        return False
    completed = subprocess.run(
        ["/bin/launchctl", "print", f"system/{AGENT_RELAY_LABEL}"],
        capture_output=True,
        check=False,
        timeout=10,
    )
    if completed.returncode not in (0, 113):
        raise Refusal("cannot determine whether the macOS family relay is loaded")
    return completed.returncode == 0


def relay_service_bootout(arguments: argparse.Namespace) -> None:
    if arguments.test_mode or not relay_service_loaded(arguments):
        return
    completed = subprocess.run(
        ["/bin/launchctl", "bootout", f"system/{AGENT_RELAY_LABEL}"],
        capture_output=True,
        check=False,
        timeout=20,
    )
    if completed.returncode != 0:
        raise Refusal("cannot stop the macOS family relay launchd service")
    # `launchctl bootout` may return while launchd is still terminating and
    # removing the job.  An immediate bootstrap then fails with errno 37
    # (Operation already in progress), even though the old job disappears a
    # fraction of a second later.  Do not cross into the new generation until
    # the system domain proves the old label is actually absent.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not relay_service_loaded(arguments):
            return
        time.sleep(0.05)
    raise Refusal("cannot stop the macOS family relay launchd service")


def stop_idle_relay(arguments, store: Path) -> None:
    """SSH admission is closed. Fence in-flight reservations through launchd bootout."""
    try:
        with contextlib.closing(sqlite3.connect(store.as_uri() + "?mode=rw", uri=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            expire_managed_reservations(conn, now)
            blockers = conn.execute(
                "SELECT task_id, state, created_at FROM managed_bindings ORDER BY created_at, task_id"
            ).fetchall()
            if blockers:
                detail = ", ".join(
                    f"task_id={task_id} state={state} age={now - created_at}s"
                    for task_id, state, created_at in blockers
                )
                raise Refusal(f"relay upgrade deferred: {detail}")
            relay_service_bootout(arguments)
            conn.commit()
    except sqlite3.Error as error:
        raise Refusal("cannot prove relay idle for upgrade") from error


def old_endpoint_process_reason(endpoint: Path) -> str | None:
    # Bash can keep executing a retired script after its pathname is replaced.
    # Check the actual open script inode, including inherited descriptors of
    # subshells forked after activation. A PID's age alone cannot prove its stamp.
    try:
        output = subprocess.run(
            ["/bin/ps", "-axww", "-o", "pid=,command="],
            capture_output=True, timeout=15, check=True,
        )
        if not output.stdout.strip() or output.stderr.strip():
            return "incomplete ai-link-codex-task process census"
        for line in os.fsdecode(output.stdout).splitlines():
            fields = line.split(None, 1)
            if len(fields) != 2 or not fields[0].isdigit():
                return "unreadable ai-link-codex-task process census"
            pid, args = fields
            command = args.split()
            if Path(command[0]).name in {"sh", "bash", "zsh"}:
                command = command[1:]
                while command and command[0].startswith("-"):
                    command = command[1:]
            if not command or Path(command[0]).name != endpoint.name:
                continue
            # The installed wrapper uses Bash. fd 255 is its saved script
            # descriptor. lsof's file selector compares device and inode.
            script = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-a", "-p", pid, "-d", "255", "-Fpf", str(endpoint)],
                capture_output=True, timeout=10, check=False,
            )
            if (script.returncode or lsof_diagnostic(script.stderr)
                    or script.stdout.splitlines() != [f"p{pid}".encode(), b"f255"]):
                return f"ai-link-codex-task PID {pid} may still use the old package stamp"
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        return f"cannot inspect ai-link-codex-task processes ({type(error).__name__})"
    return None


def retirement_evidence(directory, previous, existing_endpoint, endpoint, store, cutoff):
    active = str(AI_LINK_PACKAGE.with_name("fleet_marshal"))
    trees = previous.get("trees")
    # The current wrappers are already installed. On migration or an old
    # receipt, record this upper bound and defer retirement until a later run.
    now_us = time.time_ns() // 1_000
    if not isinstance(trees, list) or trees[:1] != [active]:
        return now_us, "fleet_marshal was not the active package in the preceding receipt"
    if str(AI_LINK_PACKAGE) not in trees:
        return now_us, "legacy package tree was not listed in the preceding receipt"
    if (b"ai_link_package_name=fleet_marshal" not in (existing_endpoint or b"").splitlines()
            or previous["files"].get(str(ENDPOINT)) != digest(existing_endpoint)):
        return now_us, "the preceding endpoint fleet_marshal stamp cannot be verified"
    if cutoff is None:
        return now_us, "preceding receipt lacks a valid fleet_marshal activation time"
    try:
        with contextlib.closing(sqlite3.connect(store.as_uri() + "?mode=ro", uri=True)) as conn:
            for task_id, state, created_at in conn.execute(
                "SELECT task_id, state, created_at FROM managed_bindings ORDER BY created_at"
            ):
                if type(created_at) is not int or created_at <= cutoff // 1_000_000:
                    return cutoff, f"relay task_id={task_id} state={state} may predate fleet_marshal activation"
    except sqlite3.Error as error:
        return cutoff, f"cannot inspect relay managed_bindings ({error})"
    return cutoff, old_endpoint_process_reason(endpoint) or package_use_reason(directory, cutoff)


def recover_stopped_relay(arguments, journal, allowed, directories, *, authorized=None):
    transaction_tag = getattr(arguments, "install_profile", {}).get("transaction_tag", TRANSACTION_TAG)
    status, records = Transaction._read_journal(journal, allowed, directories, transaction_tag)
    # Immediately after closing SSH admission no executable has changed. Restore
    # just the key even if a busy old relay prevented us from entering bootout.
    admission_only = (len(records) == 1 and records[0].kind == "file"
                      and records[0].destination == authorized)
    # Cleanup of the previously inactive tree and its receipt can be undone
    # while the fleet_marshal relay keeps serving its current generation.
    retirement_only = (bool(records) and records[0].destination in directories
                       and records[0].destination.name == "ai_link"
                       and records[0].had_old and records[0].staged is None
                       and records[0].phase in {"planned", "old_moved"}
                       and (len(records) == 1 or
                            (len(records) == 2 and records[1].destination == journal.parent / INSTALL_RECEIPT.name)))
    if (status not in {"absent", "committed"} and not admission_only and not retirement_only
            and relay_service_loaded(arguments)):
        # A previous failed bootout may have left the new relay alive. Never
        # replace its files on retry, or stop somebody's live task implicitly.
        raise Refusal("unfinished macOS install requires a stopped relay before recovery")
    return Transaction.recover(journal, allowed, directories, transaction_tag)


def relay_runtime_ready(
    arguments: argparse.Namespace,
    store: Path,
    manual_socket: Path,
    register_socket: Path,
    root_uid: int,
    wheel_gid: int,
    staff_gid: int,
) -> bool:
    if arguments.test_mode:
        return False
    store_info = lstat_optional(store)
    if (
        store_info is None
        or not stat.S_ISREG(store_info.st_mode)
        or stat.S_ISLNK(store_info.st_mode)
        or store_info.st_nlink != 1
        or store_info.st_uid != root_uid
        or store_info.st_gid != wheel_gid
        or stat.S_IMODE(store_info.st_mode) != 0o600
    ):
        return False
    for path in (manual_socket, register_socket):
        info = lstat_optional(path)
        if (
            info is None
            or not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != root_uid
            or info.st_gid != staff_gid
            or stat.S_IMODE(info.st_mode) != 0o660
        ):
            return False
    return relay_service_loaded(arguments)


def relay_service_bootstrap(
    arguments: argparse.Namespace,
    plist: Path,
    store: Path,
    manual_socket: Path,
    register_socket: Path,
    root_uid: int,
    wheel_gid: int,
    staff_gid: int,
) -> None:
    if arguments.test_mode:
        return
    completed = subprocess.run(
        ["/bin/launchctl", "bootstrap", "system", str(plist)],
        capture_output=True,
        check=False,
        timeout=20,
    )
    if completed.returncode != 0:
        raise Refusal("cannot start the macOS family relay launchd service")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if relay_runtime_ready(
            arguments,
            store,
            manual_socket,
            register_socket,
            root_uid,
            wheel_gid,
            staff_gid,
        ):
            return
        time.sleep(0.05)
    raise Refusal("macOS family relay did not publish its exact sockets and store")


def validate_relay_runtime(
    paths: tuple[Path, ...], root_uid: int, wheel_gid: int, staff_gid: int,
    node_name: str = "macOS",
) -> None:
    for path in paths:
        info = lstat_optional(path)
        if info is None:
            continue
        is_socket = path.name.endswith(".sock")
        expected_gid = staff_gid if is_socket else wheel_gid
        expected_mode = 0o660 if is_socket else 0o600
        if (
            (not stat.S_ISSOCK(info.st_mode) if is_socket else not stat.S_ISREG(info.st_mode))
            or (not is_socket and info.st_nlink != 1)
            or info.st_uid != root_uid
            or info.st_gid != expected_gid
            or stat.S_IMODE(info.st_mode) != expected_mode
        ):
            raise Refusal(f"unsafe {node_name} relay runtime artifact: {path}")


def remove_relay_runtime(
    paths: tuple[Path, ...], root_uid: int, wheel_gid: int, staff_gid: int
) -> None:
    validate_relay_runtime(paths, root_uid, wheel_gid, staff_gid)
    for path in paths:
        if lstat_optional(path) is None:
            continue
        path.unlink()
        fsync_directory(path.parent)


def validate_optional_directory(path: Path, uid: int, gid: int, mode: int) -> None:
    info = lstat_optional(path)
    if info is None:
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != uid
        or info.st_gid != gid
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise Refusal(f"unsafe managed relay directory: {path}")


def validate_managed_socket_tree(
    path: Path,
    root_uid: int,
    directory_gid: int,
    socket_gid: int,
    endpoint_uid: int,
    *,
    remove: bool = False,
) -> None:
    # Darwin assigns a newly bound UNIX socket the containing directory's
    # group. The relay subsequently changes only the socket's uid, so validate
    # the directory and socket groups explicitly.
    info = lstat_optional(path)
    if info is None:
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != root_uid
        or info.st_gid != directory_gid
        or stat.S_IMODE(info.st_mode) != 0o711
    ):
        raise Refusal(f"unsafe managed relay socket directory: {path}")
    children = list(path.iterdir())
    for child in children:
        child_info = child.lstat()
        if (
            not re.fullmatch(r"[0-9a-f]{32}\.[1-5]\.sock", child.name)
            or not stat.S_ISSOCK(child_info.st_mode)
            or child_info.st_uid != endpoint_uid
            or child_info.st_gid != socket_gid
            or stat.S_IMODE(child_info.st_mode) != 0o600
        ):
            raise Refusal(f"unsafe managed relay socket artifact: {child}")
    if remove:
        for child in children:
            child.unlink()
        fsync_directory(path)
        path.rmdir()
        fsync_directory(path.parent)


def install_source_identity(arguments):
    repo = Path(arguments.repo_root)
    def git(*args):
        return run_trusted_git(repo, *args, capture_output=True, check=True,
                            text=True, timeout=15).stdout.strip()
    try:
        commit = git('rev-parse', 'HEAD')
        tree = git('rev-parse', commit + '^{tree}')
        committed_at = git('show', '-s', '--format=%cI', commit)
        dirty = bool(git('status', '--porcelain', '--untracked-files=normal', '--',
                         'ops/ai-link', 'ops/marshal', str(arguments.install_profile['worker_source_dir'])))
    except (OSError, subprocess.SubprocessError):
        if not arguments.test_mode:
            raise Refusal('install source must have verifiable Git history')
        commit, tree, committed_at, dirty = None, None, None, None
    if dirty and not arguments.test_mode:
        raise Refusal('install source contains uncommitted AI-Link/worker changes')
    return dict(schema_version=1, source_commit=commit, source_tree=tree,
                source_commit_time=committed_at, source_dirty=dirty,
                history_available=commit is not None,
                installed_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'))


def command_profile_data(arguments: argparse.Namespace) -> bytes:
    profile = arguments.install_profile
    value = {"schema_version": 1, "allowed_signers": str(SIGNERS)}
    for field in ("endpoint_id", "host_id", "executor_user", "state_dir",
                  "projects_dir", "signer_principal"):
        value[field] = str(profile[field])
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


class ReleaseSources:
    """Bind all staged repository bytes and the package inventory to one Git tree."""

    def __init__(self, repo, identity, worker_source_dir="ops/codex-worker"):
        self.repo = repo
        self.blobs = None
        # Test roots also support copied source fixtures without a clean Git tree.
        if identity["source_dirty"] is not False or not identity["source_tree"]:
            return
        try:
            listing = run_trusted_git(
                repo, "ls-tree", "-rz", identity["source_tree"], "--",
                "ops/ai-link", "ops/marshal", str(worker_source_dir),
                capture_output=True, check=True, timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError) as error:
            raise Refusal("cannot read the pinned Git source tree") from error
        self.blobs = {}
        for row in listing.split(b"\0"):
            if row:
                meta, path = row.split(b"\t", 1)
                mode, kind, oid = meta.split()
                if mode in (b"100644", b"100755") and kind == b"blob":
                    self.blobs[repo / os.fsdecode(path)] = oid.decode("ascii")

    def read(self, path, uid, maximum=MAX_SOURCE):
        data = validate_source(path, uid, maximum)
        if self.blobs is not None:
            expected = self.blobs.get(path)
            if expected is None:
                raise Refusal(f"source is missing from the pinned Git tree: {path}")
            algorithm = "sha256" if len(expected) == 64 else "sha1"
            blob = hashlib.new(algorithm, f"blob {len(data)}\0".encode() + data)
            if blob.hexdigest() != expected:
                raise Refusal(f"source differs from the pinned Git tree: {path}")
        return data

    def verify_package(self, package):
        if self.blobs is None:
            return
        root = package_source(self.repo)
        expected = {path.relative_to(root).as_posix() for path in self.blobs
                    if root in path.parents and path.suffix == ".py"}
        if set(package) != expected:
            raise Refusal("AI-Link package inventory differs from the pinned Git tree")


def private_runtime(arguments: argparse.Namespace) -> bool:
    """Return whether the profile selects the legacy endpoint runtime."""
    return bool(arguments.install_profile.get("legacy_runtime"))


def private_runtime_paths(root: Path, owner: Identity, arguments: argparse.Namespace) -> tuple[Path, ...]:
    if not private_runtime(arguments):
        return ()
    return (physical(root, PROFILE_READER), physical(root, owner.home / SANDBOX_PROFILE_RELATIVE))


@dataclass
class PrivateArtifacts:
    profile: bytes | None = None
    leading: tuple = ()
    trailing: tuple = ()


# Worker profile fields bound to the optional Heavy kit sources of the profile.
PRIVATE_KIT_BINDINGS = {
    "capacity_helper": "codex-provider-capacity", "cache_helper": "worker-cache",
    "exec_helper": "worker-exec", "dispatch": "worker-dispatch",
    "runner": "worker-runner.py", "review_helper": "codex-review-exec",
}


def private_runtime_artifacts(
    arguments: argparse.Namespace, root: Path, owner: Identity, read_source,
    private_paths: tuple[Path, ...], root_uid: int, wheel_gid: int,
) -> PrivateArtifacts:
    """Read and bind the private worker profile, its reader and the sandbox profile."""
    if not private_runtime(arguments):
        return PrivateArtifacts()
    profile_reader, sandbox_profile = private_paths
    repo = Path(arguments.repo_root)
    worker = repo / arguments.install_profile["worker_source_dir"]
    uid = invoking_uid(arguments)
    sandbox_data = read_source(worker / "pro-worker.sb", uid)
    # Preserve the existing inode for rollback while normalizing the mode of
    # a safe legacy profile to 0644.
    sandbox_info = lstat_optional(sandbox_profile)
    sandbox_mode = stat.S_IMODE(sandbox_info.st_mode) if sandbox_info else 0o644
    if not sandbox_mode & 0o400 or sandbox_mode & ~0o755:
        raise Refusal("unsafe legacy sandbox profile mode")
    old_sandbox = safe_existing_file(sandbox_profile, owner.uid, owner.gid, sandbox_mode)
    if sandbox_mode != 0o644:
        old_sandbox = None  # force replacement even if only metadata changed
    profile_data = read_source(worker / "private" / ENDPOINT_PROFILE.name, uid, 16384)
    reader_data = read_source(release_dir(repo) / "install" / PROFILE_READER.name, uid)
    try:
        # Only the schema shipped with this installer can approve a candidate.
        schema_path = Path(__file__).with_name(PROFILE_READER.name)
        trusted_reader = validate_source(schema_path, uid)
        if reader_data != trusted_reader:
            raise Refusal("worker profile reader differs from the installer generation")
        schema = {"__name__": "worker_profile"}
        exec(compile(trusted_reader, str(schema_path), "exec"), schema)
        values = schema["validate_profile"](json.loads(profile_data), "pro")
        kit = {
            source: destination
            for source, destination, _, _ in arguments.install_profile["optional_artifacts"]
        }
        bindings = {
            "worker_profile": owner.home / SANDBOX_PROFILE_RELATIVE,
            "capability_signers": SIGNERS, "repository_registry": AI_LINK_REGISTRY,
            "projects_root": arguments.install_profile["projects_dir"],
            "state_root": arguments.install_profile["state_dir"],
        }
        for field, source in PRIVATE_KIT_BINDINGS.items():
            if Path(source) not in kit:
                raise ValueError(f"{field} has no Heavy kit artifact in the profile")
            bindings[field] = kit[Path(source)]
        for field, target in bindings.items():
            if values[field] != str(target):
                raise ValueError(f"{field} differs from the installation target")
    except (ValueError, SyntaxError) as error:
        raise Refusal("invalid worker profile or reader") from error
    existing_reader = safe_existing_file(profile_reader, root_uid, wheel_gid, 0o644)
    return PrivateArtifacts(
        profile=profile_data,
        leading=((profile_reader, reader_data, existing_reader, root_uid, wheel_gid, 0o644),),
        trailing=((sandbox_profile, sandbox_data, old_sandbox, owner.uid, owner.gid, 0o644),),
    )


def endpoint_profile_data(arguments: argparse.Namespace, private: PrivateArtifacts) -> bytes:
    """The private worker profile, or the schema-1 command profile of a public node."""
    if private.profile is not None:
        return private.profile
    return command_profile_data(arguments)


def install(arguments: argparse.Namespace) -> None:
    root = validate_root(arguments)
    read_install_profile(arguments)
    legacy_paths = [
        str(path) for path in (LEGACY_CANDIDATE_SUDOERS, LEGACY_CANDIDATE_HELPER)
        if lstat_optional(physical(root, path)) is not None
    ]
    if legacy_paths:
        raise Refusal(
            f"legacy Pro candidate deployer artifacts present: {', '.join(legacy_paths)}. "
            "Have an administrator remove the sudoers rule and helper, wait for any "
            "running legacy deployment to finish, then rerun install-ai-link-pro."
        )
    owner = identity(arguments)
    receipt = physical(root, INSTALL_RECEIPT)
    optional_paths = tuple(
        physical(root, destination)
        for _, destination, _, _ in arguments.install_profile["optional_artifacts"]
    )
    endpoint_profile = physical(root, ENDPOINT_PROFILE)
    verifier_profile = physical(root, VERIFIER_PROFILE)
    endpoint, verifier, restore, authority_floor, astra_admission, signers, authorized, _ = managed_paths(root, owner, arguments)
    private_paths = private_runtime_paths(root, owner, arguments)
    alink, ai_link_cli, marshal, ai_link_package, ai_link_registry, ai_link_skill, ai_link_config = (
        agent_client_paths(root, owner)
    )
    package_dirs = {ai_link_package.with_name(name) for name in PACKAGE_NAMES}
    # The private client routing profile lives beside the owner's wrapper.
    marker, client_profile = alink.parent / ".ai-link-private", alink.parent / "private/client.json"
    (
        agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
        agent_relay_store, manual_agent_socket, register_agent_socket,
        managed_agent_socket_root,
    ) = agent_relay_paths(root, arguments)
    preflight_parents(
        root,
        owner,
        (
            receipt, *optional_paths, *private_paths, endpoint_profile, verifier_profile, endpoint, verifier, restore, authority_floor,
            astra_admission, signers, authorized, alink, marker, client_profile, ai_link_cli, marshal, ai_link_package,
            ai_link_registry, ai_link_skill, ai_link_config,
            agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
            agent_relay_store, manual_agent_socket, register_agent_socket,
            managed_agent_socket_root,
            physical(root, AGENT_ROOT_IDENTITY),
            physical(root, AGENT_ROOT_KNOWN_HOSTS),
        ),
    )
    created: list[Path] = []
    root_uid, wheel_gid = (os.getuid(), os.getgid()) if arguments.test_mode else (0, 0)
    try:
        prepare_directories(root, owner, created, private_runtime(arguments))
        journal = signers.parent / arguments.install_profile["transaction_journal"]
        allowed = {
            receipt, *optional_paths, *private_paths, endpoint_profile, verifier_profile, endpoint, verifier, restore,
            authority_floor, astra_admission, signers, authorized, alink, marker, client_profile, ai_link_cli, marshal,
            ai_link_package, ai_link_registry, ai_link_skill, ai_link_config,
            agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
            *package_dirs,
        }
        with transaction_lock(signers.parent):
            if lstat_optional(journal) is not None:
                allow_historical_members(root, allowed, package_dirs, receipt, root_uid, wheel_gid)
            recover_stopped_relay(arguments, journal, allowed, package_dirs, authorized=authorized)
            # Recovery deliberately precedes source validation: an interrupted
            # previous upgrade can restore its known old generation even if a
            # removable checkout or copied public source disappeared meanwhile.
            ai_link_package = ai_link_package.with_name(package_source(Path(arguments.repo_root)).name)
            package_destinations = package_destinations_for(arguments, ai_link_package)
            source_identity = install_source_identity(arguments)
            sources = ReleaseSources(Path(arguments.repo_root), source_identity,
                                     arguments.install_profile["worker_source_dir"])
            (
                endpoint_data,
                verifier_data,
                restore_data,
                authority_floor_data,
                astra_admission_data,
                agent_relay_data,
                agent_relayd_data,
                agent_relay_plist_data,
                signer_data,
                desired,
                blob,
            ) = source_set(arguments, sources.read)
            optional_artifacts = []
            for (source, _, syntax, syntax_error), target in zip(
                arguments.install_profile["optional_artifacts"], optional_paths
            ):
                module = Path(arguments.repo_root) / arguments.install_profile["optional_source_dir"]
                try:
                    data = sources.read(module / source, invoking_uid(arguments))
                except Refusal as error:
                    raise Refusal(f"requested private module artifact is unavailable: {source}") from error
                if syntax == "python":
                    try:
                        compile(data, str(source), "exec")
                    except SyntaxError as error:
                        raise Refusal(syntax_error) from error
                elif subprocess.run(["/bin/bash", "-n"], input=data, capture_output=True).returncode:
                    raise Refusal(syntax_error)
                old = safe_existing_file(target, owner.uid, owner.gid, 0o755)
                optional_artifacts.append((target, data, old, owner.uid, owner.gid, 0o755))
            private_artifacts = private_runtime_artifacts(
                arguments, root, owner, sources.read, private_paths, root_uid, wheel_gid,
            )
            existing_receipt = safe_existing_file(receipt, root_uid, wheel_gid, 0o644)
            previous = previous_receipt(existing_receipt)
            (
                alink_data,
                marker_data,
                client_profile_data,
                ai_link_cli_data,
                marshal_data,
                ai_link_skill_data,
                ai_link_registry_data,
                package_data,
            ) = agent_client_sources(arguments, sources.read)
            sources.verify_package(package_data)
            ai_link_config_data = agent_config_data(owner)
            relay_config_data = agent_relay_config_data(
                arguments, root, owner
            )
            if set(package_data) != set(package_destinations):
                raise Refusal("AI-Link package changed while the install was prepared")
            existing_endpoint = safe_existing_file(endpoint, root_uid, wheel_gid, 0o755)
            existing_verifier = safe_existing_file(verifier, root_uid, wheel_gid, 0o755)
            existing_restore = safe_existing_file(restore, owner.uid, owner.gid, 0o755)
            existing_authority_floor = safe_existing_file(
                authority_floor, root_uid, wheel_gid, 0o755
            )
            existing_astra_admission = safe_existing_file(
                astra_admission, root_uid, wheel_gid, 0o755
            )
            existing_agent_relay = safe_existing_file(
                agent_relay, root_uid, wheel_gid, 0o755
            )
            existing_agent_relayd = safe_existing_file(
                agent_relayd, root_uid, wheel_gid, 0o755
            )
            existing_agent_relay_config = safe_existing_file(
                agent_relay_config, root_uid, wheel_gid, 0o600
            )
            existing_agent_relay_plist = safe_existing_file(
                agent_relay_plist, root_uid, wheel_gid, 0o644
            )
            existing_signers = safe_existing_file(signers, root_uid, wheel_gid, 0o644)
            existing_alink = safe_existing_file(alink, owner.uid, owner.gid, 0o755)
            existing_marker = safe_existing_file(marker, owner.uid, owner.gid, 0o644)
            existing_client_profile = safe_existing_file(client_profile, owner.uid, owner.gid, 0o644)
            existing_ai_link_cli = safe_existing_file(
                ai_link_cli, owner.uid, owner.gid, 0o755
            )
            existing_marshal = safe_existing_file(marshal, owner.uid, owner.gid, 0o755)
            if existing_marshal is not None and existing_marshal != marshal_data and (
                not isinstance(previous, dict)
                or previous.get("files", {}).get("/" + str(marshal.relative_to(root))) != digest(existing_marshal)
            ):
                raise Refusal(f"refusing to replace unowned Marshal command: {marshal}")
            existing_ai_link_registry = safe_existing_file(
                ai_link_registry, root_uid, wheel_gid, 0o644
            )
            existing_ai_link_skill = safe_existing_file(
                ai_link_skill, owner.uid, owner.gid, 0o644
            )
            existing_ai_link_config = safe_existing_file(
                ai_link_config, owner.uid, owner.gid, 0o600
            )
            previous_packages = verified_previous_packages(
                root, package_dirs, previous, root_uid, wheel_gid,
                legacy_package=ai_link_package, candidate=package_data,
            )
            existing_ai_link_package = previous_packages.get(ai_link_package)
            existing_authorized = safe_existing_file(authorized, owner.uid, owner.gid, 0o600)
            authorized_data = b"" if existing_authorized is None else existing_authorized
            authorized_count, _ = inspect_authorized(authorized_data, desired, blob)
            new_authorized = add_authorized(authorized_data, desired, blob)
            profile_data = endpoint_profile_data(arguments, private_artifacts)
            old_verifier_profile = safe_existing_file(verifier_profile, root_uid, wheel_gid, 0o644)
            if private_runtime(arguments) and old_verifier_profile is not None:
                raise Refusal("private runtime cannot replace an installed public verifier profile")
            verifier_artifacts = () if private_runtime(arguments) else (
                (verifier_profile, profile_data, old_verifier_profile, root_uid, wheel_gid, 0o644),
            )
            artifacts = (
                # Heavy can already be serving jobs during endpoint cutover.
                # Publish its bindings before the first helper that consumes them.
                (endpoint_profile, profile_data,
                 safe_existing_file(endpoint_profile, root_uid, wheel_gid, 0o644),
                 root_uid, wheel_gid, 0o644),
                *verifier_artifacts,
                *private_artifacts.leading,
                (endpoint, endpoint_data, existing_endpoint, root_uid, wheel_gid, 0o755),
                (verifier, verifier_data, existing_verifier, root_uid, wheel_gid, 0o755),
                (restore, restore_data, existing_restore, owner.uid, owner.gid, 0o755),
                (
                    authority_floor,
                    authority_floor_data,
                    existing_authority_floor,
                    root_uid,
                    wheel_gid,
                    0o755,
                ),
                (
                    astra_admission,
                    astra_admission_data,
                    existing_astra_admission,
                    root_uid,
                    wheel_gid,
                    0o755,
                ),
                (
                    agent_relay, agent_relay_data, existing_agent_relay,
                    root_uid, wheel_gid, 0o755,
                ),
                (
                    agent_relayd, agent_relayd_data, existing_agent_relayd,
                    root_uid, wheel_gid, 0o755,
                ),
                (
                    agent_relay_config, relay_config_data,
                    existing_agent_relay_config, root_uid, wheel_gid, 0o600,
                ),
                (
                    agent_relay_plist, agent_relay_plist_data,
                    existing_agent_relay_plist, root_uid, wheel_gid, 0o644,
                ),
                (signers, signer_data, existing_signers, root_uid, wheel_gid, 0o644),
                *(
                    (path, data, existing, owner.uid, owner.gid, 0o644)
                    for path, data, existing in (
                        (marker, marker_data, existing_marker),
                        (client_profile, client_profile_data, existing_client_profile),
                    )
                    if data is not None
                ),
                (alink, alink_data, existing_alink, owner.uid, owner.gid, 0o755),
                (
                    ai_link_cli, ai_link_cli_data, existing_ai_link_cli,
                    owner.uid, owner.gid, 0o755,
                ),
                (marshal, marshal_data, existing_marshal, owner.uid, owner.gid, 0o755),
                (
                    ai_link_registry, ai_link_registry_data,
                    existing_ai_link_registry, root_uid, wheel_gid, 0o644,
                ),
                (
                    ai_link_skill, ai_link_skill_data, existing_ai_link_skill,
                    owner.uid, owner.gid, 0o644,
                ),
                (
                    ai_link_config, ai_link_config_data, existing_ai_link_config,
                    owner.uid, owner.gid, 0o600,
                ),
                # The shared Heavy sandbox profile precedes the helpers that load it.
                *private_artifacts.trailing,
                *optional_artifacts,
            )
            # The daemon loads profiles at startup, so a shared package update
            # must refresh the daemon even if its other files stay the same.
            relay_changed = existing_ai_link_package != package_data or any(
                old != data
                for path, data, old, *_ in artifacts
                if path in {
                    agent_relay, agent_relayd, agent_relay_config,
                    agent_relay_plist,
                }
            )
            relay_runtime_paths = (
                manual_agent_socket,
                register_agent_socket,
                agent_relay_store,
                agent_relay_store.with_name(agent_relay_store.name + "-wal"),
                agent_relay_store.with_name(agent_relay_store.name + "-shm"),
            )
            validate_relay_runtime(
                relay_runtime_paths, root_uid, wheel_gid, owner.gid,
                arguments.install_profile["host_id"].capitalize(),
            )
            validate_managed_socket_tree(
                managed_agent_socket_root,
                root_uid,
                owner.gid,
                owner.gid,
                owner.uid,
            )
            runtime_existed = {
                path: lstat_optional(path) is not None for path in relay_runtime_paths
            }
            managed_socket_root_existed = (
                lstat_optional(managed_agent_socket_root) is not None
            )
            service_was_loaded = relay_service_loaded(arguments)
            service_was_ready = relay_runtime_ready(
                arguments,
                agent_relay_store,
                manual_agent_socket,
                register_agent_socket,
                root_uid,
                wheel_gid,
                owner.gid,
            )
            upgrading = authorized_count == 1 and (
                any(old != data for _, data, old, *_ in artifacts)
                or existing_ai_link_package != package_data
                or (not arguments.test_mode and not service_was_ready)
            )
            transaction = Transaction(
                journal,
                allowed,
                package_dirs,
                inject_after=injection(arguments),
                crash_after=crash_injection(arguments),
                transaction_tag=arguments.install_profile["transaction_tag"],
            )
            service_stopped = False
            service_started = False
            try:
                if upgrading:
                    # Close admission before touching an already-live generation.
                    closed = remove_authorized(authorized_data, desired, blob)
                    staged = transaction.stage(authorized, closed, owner.uid, owner.gid, 0o600)
                    transaction.activate(staged, authorized)

                if service_was_loaded and (relay_changed or not service_was_ready):
                    stop_idle_relay(arguments, agent_relay_store)
                    service_stopped = True

                if existing_ai_link_package != package_data:
                    staged_package = transaction.stage_package(
                        ai_link_package, package_data, root_uid, wheel_gid
                    )
                    transaction.activate(
                        staged_package, ai_link_package, kind="directory"
                    )

                for destination, data, old, uid, gid, mode in artifacts:
                    if old == data:
                        continue
                    staged = transaction.stage(destination, data, uid, gid, mode)
                    transaction.activate(staged, destination)

                # Verify the entire executable generation while admission is
                # still absent.  A bad copy never becomes remotely reachable.
                for path, data, _old, uid, gid, mode in artifacts:
                    actual = safe_existing_file(path, uid, gid, mode)
                    if actual != data:
                        raise Refusal(f"pre-admission verification failed: {path}")
                if safe_existing_package(
                    ai_link_package, root_uid, wheel_gid
                ) != package_data:
                    raise Refusal("pre-admission package verification failed")

                if not arguments.test_mode and (
                    relay_changed or not service_was_ready
                ):
                    service_started = True
                    relay_service_bootstrap(
                        arguments,
                        agent_relay_plist,
                        agent_relay_store,
                        manual_agent_socket,
                        register_agent_socket,
                        root_uid,
                        wheel_gid,
                        owner.gid,
                    )
                elif not arguments.test_mode and not relay_runtime_ready(
                    arguments,
                    agent_relay_store,
                    manual_agent_socket,
                    register_agent_socket,
                    root_uid,
                    wheel_gid,
                    owner.gid,
                ):
                    raise Refusal("macOS family relay is not ready before admission")

                retained = sorted(previous_packages.keys() - {ai_link_package})
                activation_bound = previous.get("package_activation_us")
                trees = previous.get("trees")
                if (not isinstance(trees, list) or trees[:1] != [str(AI_LINK_PACKAGE.with_name("fleet_marshal"))]
                        or type(activation_bound) is not int or not 0 < activation_bound <= time.time_ns() // 1_000):
                    activation_bound = None
                if ai_link_package.name == "fleet_marshal" and retained:
                    legacy = ai_link_package.with_name("ai_link")
                    activation_bound, reason = retirement_evidence(
                        legacy, previous, existing_endpoint, endpoint, agent_relay_store, activation_bound,
                    )
                    if not reason:
                        reason = transaction.retire_package(legacy, activation_bound)
                    if reason:
                        print(f"retaining {legacy}: {reason}", file=sys.stderr)
                    else:
                        retained.remove(legacy)

                # Whether first install or upgrade, externally usable admission
                # is installed only after every artifact is complete.
                current_authorized = safe_existing_file(
                    authorized, owner.uid, owner.gid, 0o600
                )
                current_data = b"" if current_authorized is None else current_authorized
                if current_data != new_authorized:
                    staged = transaction.stage(
                        authorized, new_authorized, owner.uid, owner.gid, 0o600
                    )
                    transaction.activate(staged, authorized)

                expected = tuple((path, data, uid, gid, mode)
                                 for path, data, _old, uid, gid, mode in artifacts)
                expected += ((authorized, new_authorized, owner.uid, owner.gid, 0o600),)
                for path, data, uid, gid, mode in expected:
                    actual = safe_existing_file(path, uid, gid, mode)
                    if actual != data:
                        raise Refusal(f"post-install verification failed: {path}")
                if safe_existing_package(
                    ai_link_package, root_uid, wheel_gid
                ) != package_data:
                    raise Refusal("post-install package verification failed")
                count, _ = inspect_authorized(new_authorized, desired, blob)
                if count != 1:
                    raise Refusal("forced entry was not installed exactly once")
                # authorized_keys is shared, mutable configuration, not a
                # release artifact. Its exact owned entry was checked above;
                # hashing unrelated owner keys causes false release drift.
                files = {'/' + str(path.relative_to(root)): hashlib.sha256(data).hexdigest()
                         for path, data, *_ in expected if path != authorized}
                files.update({'/' + str(package_destinations[name].relative_to(root)):
                              hashlib.sha256(data).hexdigest() for name, data in package_data.items()})
                for directory in retained:
                    files.update({"/" + (directory / name).relative_to(root).as_posix(): digest(data)
                                  for name, data in previous_packages[directory].items()})
                record = {**source_identity, 'files': files,
                          'trees': ['/' + str(path.relative_to(root)) for path in [ai_link_package, *retained]]}
                if ai_link_package.name == "fleet_marshal":
                    record["package_activation_us"] = activation_bound or time.time_ns() // 1_000
                if isinstance(previous, dict) and all(previous.get(k) == v for k, v in record.items()
                                                      if k != 'installed_at'):
                    receipt_data = existing_receipt
                else:
                    receipt_data = (json.dumps(record, sort_keys=True) + '\n').encode()
                    staged = transaction.stage(receipt, receipt_data, root_uid, wheel_gid, 0o644)
                    transaction.activate(staged, receipt)
                if safe_existing_file(receipt, root_uid, wheel_gid, 0o644) != receipt_data:
                    raise Refusal('post-install receipt verification failed')
                if transaction.records:
                    archive = [sys.executable, str(Path(__file__).with_name('retain-install-rollback.py')),
                               "--root", str(root), "--store", str(arguments.install_profile["rollback_store"])]
                    for record in transaction.records:
                        if record.backup is not None:
                            archive += ['--pair', str(record.destination), str(record.backup)]
                    if subprocess.run(archive, timeout=120).returncode != 0:
                        raise Refusal('could not retain the previous install generation')
                transaction.commit()
            except BaseException as error:
                try:
                    if service_started and relay_service_loaded(arguments):
                        stop_idle_relay(arguments, agent_relay_store)
                    # Do not restore files under a new relay whose stop failed.
                    # Once stopped, runtime cleanup errors must not strand the
                    # executable generation. They still prevent bootstrap below.
                    try:
                        if not service_was_loaded or service_stopped or service_started:
                            remove_relay_runtime(
                                tuple(
                                    path for path in relay_runtime_paths
                                    if not runtime_existed[path]
                                ),
                                root_uid,
                                wheel_gid,
                                owner.gid,
                            )
                        if (
                            not managed_socket_root_existed
                            and (not service_was_loaded or service_stopped or service_started)
                        ):
                            validate_managed_socket_tree(
                                managed_agent_socket_root,
                                root_uid,
                                owner.gid,
                                owner.gid,
                                owner.uid,
                                remove=True,
                            )
                    finally:
                        transaction.rollback()
                    if service_was_loaded and service_stopped:
                        relay_service_bootstrap(
                            arguments,
                            agent_relay_plist,
                            agent_relay_store,
                            manual_agent_socket,
                            register_agent_socket,
                            root_uid,
                            wheel_gid,
                            owner.gid,
                        )
                except BaseException as rollback_error:
                    raise Refusal(
                        "macOS relay install rollback could not restore the prior service"
                    ) from rollback_error
                raise error
    except BaseException:
        cleanup_created(created)
        raise

    print("Fleet Marshal mac-node endpoint installed and verified")
    for path, data, *_ in artifacts:
        print(f"  sha256 {digest(data)}  /{path.relative_to(root)}")
    print("  forced transport key: exactly one")


def preflight_state(path: Path, owner: Identity) -> None:
    info = lstat_optional(path)
    if info is None:
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_dev != path.parent.lstat().st_dev
        or info.st_uid != owner.uid
        or info.st_gid != owner.gid
    ):
        raise Refusal(f"unsafe task-state root: {path}")
    device = info.st_dev
    for current, directories, files in os.walk(path, topdown=True, followlinks=False):
        current_path = Path(current)
        current_info = current_path.lstat()
        if not stat.S_ISDIR(current_info.st_mode) or current_info.st_dev != device:
            raise Refusal(f"mount or type boundary inside task state: {current_path}")
        for name in directories + files:
            child = current_path / name
            child_info = child.lstat()
            if stat.S_ISLNK(child_info.st_mode) or child_info.st_dev != device:
                raise Refusal(f"symlink or mount inside task state: {child}")
            if stat.S_ISREG(child_info.st_mode) and child_info.st_nlink != 1:
                raise Refusal(f"hard-linked file inside task state: {child}")
            if not (stat.S_ISDIR(child_info.st_mode) or stat.S_ISREG(child_info.st_mode)):
                raise Refusal(f"special file inside task state: {child}")


def uninstall(arguments: argparse.Namespace) -> None:
    root = validate_root(arguments)
    read_install_profile(arguments)
    owner = identity(arguments)
    receipt = physical(root, INSTALL_RECEIPT)
    # Shared Heavy/review kit (including capacity and its profile): recover interrupted installs
    # but preserve the kit when removing the Codex endpoint.
    optional_paths = tuple(
        physical(root, destination)
        for _, destination, _, _ in arguments.install_profile["optional_artifacts"]
    )
    endpoint_profile = physical(root, ENDPOINT_PROFILE)
    verifier_profile = physical(root, VERIFIER_PROFILE)
    private_paths = private_runtime_paths(root, owner, arguments)
    (
        endpoint, verifier, restore, authority_floor,
        astra_admission, signers, authorized, state,
    ) = managed_paths(root, owner, arguments)
    alink, ai_link_cli, marshal, ai_link_package, ai_link_registry, ai_link_skill, ai_link_config = (
        agent_client_paths(root, owner)
    )
    package_dirs = {ai_link_package.with_name(name) for name in PACKAGE_NAMES}
    # The private client routing profile lives beside the owner's wrapper.
    marker, client_profile = alink.parent / ".ai-link-private", alink.parent / "private/client.json"
    (
        agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
        agent_relay_store, manual_agent_socket, register_agent_socket,
        managed_agent_socket_root,
    ) = agent_relay_paths(root, arguments)
    preflight_parents(
        root,
        owner,
        (
            *optional_paths, *private_paths, endpoint_profile, verifier_profile, endpoint, verifier, restore, authority_floor,
            astra_admission, signers, authorized, state, alink, marker, client_profile, ai_link_cli, marshal, ai_link_package,
            ai_link_registry, ai_link_skill, ai_link_config,
            agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
            agent_relay_store, manual_agent_socket, register_agent_socket,
            managed_agent_socket_root,
        ),
    )
    root_uid, wheel_gid = (os.getuid(), os.getgid()) if arguments.test_mode else (0, 0)
    validate_optional_directory(
        agent_relay_config.parent, root_uid, wheel_gid, 0o755
    )
    validate_optional_directory(
        agent_relay_store.parent, root_uid, wheel_gid, 0o700
    )
    validate_optional_directory(
        manual_agent_socket.parent, root_uid, owner.gid, 0o750
    )
    journal = signers.parent / arguments.install_profile["transaction_journal"]
    allowed = {
        receipt, *optional_paths, *private_paths, endpoint_profile, verifier_profile, endpoint, verifier, restore,
        authority_floor, astra_admission, signers, authorized, alink, marker, client_profile, ai_link_cli, marshal,
        ai_link_package, ai_link_registry, ai_link_skill, ai_link_config,
        agent_relay, agent_relayd, agent_relay_config, agent_relay_plist,
        *package_dirs,
    }
    quarantine: Path | None = None
    config_exists = signers.parent.exists()
    if config_exists:
        config_info = signers.parent.lstat()
        if (
            not stat.S_ISDIR(config_info.st_mode)
            or stat.S_ISLNK(config_info.st_mode)
            or config_info.st_uid != root_uid
            or config_info.st_gid != wheel_gid
            or stat.S_IMODE(config_info.st_mode) != 0o755
        ):
            raise Refusal("unsafe macOS transaction directory")

    @contextlib.contextmanager
    def maybe_locked():
        if config_exists:
            with transaction_lock(signers.parent):
                yield
        else:
            yield

    with maybe_locked():
        if config_exists:
            if lstat_optional(journal) is not None:
                allow_historical_members(root, allowed, package_dirs, receipt, root_uid, wheel_gid)
            recover_stopped_relay(arguments, journal, allowed, package_dirs, authorized=authorized)
        ai_link_package = ai_link_package.with_name(package_source(Path(arguments.repo_root)).name)
        package_destinations = package_destinations_for(arguments, ai_link_package)
        (
            endpoint_data,
            verifier_data,
            restore_data,
            authority_floor_data,
            astra_admission_data,
            agent_relay_data,
            agent_relayd_data,
            agent_relay_plist_data,
            signer_data,
            desired,
            blob,
        ) = source_set(arguments)
        (
            alink_data,
            marker_data,
            client_profile_data,
            ai_link_cli_data,
            marshal_data,
            ai_link_skill_data,
            ai_link_registry_data,
            package_data,
        ) = agent_client_sources(arguments)
        ai_link_config_data = agent_config_data(owner)
        relay_config_data = agent_relay_config_data(
            arguments, root, owner, validate_references=False
        )
        if set(package_data) != set(package_destinations):
            raise Refusal("AI-Link package changed while uninstall was prepared")
        existing_receipt = safe_existing_file(receipt, root_uid, wheel_gid, 0o644)
        installed = [(receipt, existing_receipt)]
        previous = previous_receipt(existing_receipt)
        if isinstance(previous, dict) and "/" + str(marshal.relative_to(root)) in previous.get("files", {}):
            old = safe_existing_file(marshal, owner.uid, owner.gid, 0o755)
            if old is not None and old != marshal_data:
                raise Refusal(f"refusing to remove modified managed file: {marshal}")
            installed.append((marshal, old))
        # A private installation keeps the worker profile and its reader with
        # the shared Heavy kit, which continues to serve jobs.
        command_profiles = () if private_runtime(arguments) else tuple(
            (path, command_profile_data(arguments), root_uid, wheel_gid, 0o644)
            for path in (endpoint_profile, verifier_profile)
        )
        for path, data, uid, gid, mode in (
            (endpoint, endpoint_data, root_uid, wheel_gid, 0o755),
            *command_profiles,
            (verifier, verifier_data, root_uid, wheel_gid, 0o755),
            (restore, restore_data, owner.uid, owner.gid, 0o755),
            (authority_floor, authority_floor_data, root_uid, wheel_gid, 0o755),
            (astra_admission, astra_admission_data, root_uid, wheel_gid, 0o755),
            (agent_relay, agent_relay_data, root_uid, wheel_gid, 0o755),
            (agent_relayd, agent_relayd_data, root_uid, wheel_gid, 0o755),
            (agent_relay_config, relay_config_data, root_uid, wheel_gid, 0o600),
            (agent_relay_plist, agent_relay_plist_data, root_uid, wheel_gid, 0o644),
            (signers, signer_data, root_uid, wheel_gid, 0o644),
            *(
                (path, data, owner.uid, owner.gid, 0o644)
                for path, data in ((marker, marker_data), (client_profile, client_profile_data))
                if data is not None
            ),
            (alink, alink_data, owner.uid, owner.gid, 0o755),
            (ai_link_cli, ai_link_cli_data, owner.uid, owner.gid, 0o755),
            (ai_link_registry, ai_link_registry_data, root_uid, wheel_gid, 0o644),
            (ai_link_skill, ai_link_skill_data, owner.uid, owner.gid, 0o644),
            (ai_link_config, ai_link_config_data, owner.uid, owner.gid, 0o600),
        ):
            old = safe_existing_file(path, uid, gid, mode)
            if old is not None and old != data:
                raise Refusal(f"refusing to remove modified managed file: {path}")
            installed.append((path, old))
        installed_packages = verified_previous_packages(root, package_dirs, previous, root_uid, wheel_gid)
        authorized_data = safe_existing_file(authorized, owner.uid, owner.gid, 0o600)
        new_authorized = None
        if authorized_data is not None:
            new_authorized = remove_authorized(authorized_data, desired, blob)
        if arguments.purge_state:
            preflight_state(state, owner)

        mutations = (
            any(old is not None for _, old in installed)
            or bool(installed_packages)
            or (authorized_data is not None and new_authorized != authorized_data)
        )
        if mutations and not config_exists:
            raise Refusal("partial endpoint lacks durable transaction directory")
        transaction = Transaction(
            journal,
            allowed,
            package_dirs,
            inject_after=injection(arguments),
            crash_after=crash_injection(arguments),
            transaction_tag=arguments.install_profile["transaction_tag"],
        )
        relay_runtime_paths = (
            manual_agent_socket,
            register_agent_socket,
            agent_relay_store,
            agent_relay_store.with_name(agent_relay_store.name + "-wal"),
            agent_relay_store.with_name(agent_relay_store.name + "-shm"),
        )
        service_was_loaded = relay_service_loaded(arguments)
        service_stopped = False
        try:
            # Close SSH admission first.  Removing a root-owned executable first
            # would leave an externally reachable broken forced command.
            if authorized_data is not None and new_authorized != authorized_data:
                staged = transaction.stage(
                    authorized, new_authorized, owner.uid, owner.gid, 0o600
                )
                transaction.activate(staged, authorized)
            validate_relay_runtime(
                relay_runtime_paths, root_uid, wheel_gid, owner.gid,
                arguments.install_profile["host_id"].capitalize(),
            )
            validate_managed_socket_tree(
                managed_agent_socket_root,
                root_uid,
                owner.gid,
                owner.gid,
                owner.uid,
            )
            if service_was_loaded:
                stop_idle_relay(arguments, agent_relay_store)
                service_stopped = True
            for path, old in installed:
                if old is not None:
                    transaction.remove(path)
            for directory in installed_packages:
                transaction.remove(directory, kind="directory")

            if authorized.exists():
                current = safe_existing_file(authorized, owner.uid, owner.gid, 0o600)
                assert current is not None
                count, _ = inspect_authorized(current, desired, blob)
                if count != 0:
                    raise Refusal("forced entry survived uninstall")
            if any(path.exists() or path.is_symlink() for path, _ in installed):
                raise Refusal("managed executable survived uninstall")
            if ai_link_package.exists() or ai_link_package.is_symlink():
                raise Refusal("managed package survived uninstall")
            transaction.commit()
        except BaseException as error:
            try:
                transaction.rollback()
                if service_was_loaded and service_stopped:
                    relay_service_bootstrap(
                        arguments,
                        agent_relay_plist,
                        agent_relay_store,
                        manual_agent_socket,
                        register_agent_socket,
                        root_uid,
                        wheel_gid,
                        owner.gid,
                    )
            except BaseException as rollback_error:
                raise Refusal(
                    "macOS relay uninstall rollback could not restore the prior service"
                ) from rollback_error
            raise error

        remove_relay_runtime(
            relay_runtime_paths,
            root_uid,
            wheel_gid,
            owner.gid,
        )
        validate_managed_socket_tree(
            managed_agent_socket_root,
            root_uid,
            owner.gid,
            owner.gid,
            owner.uid,
            remove=True,
        )

        if arguments.purge_state and state.exists():
            # Task-state deletion begins only after the endpoint transaction is
            # durably committed and admission is closed.
            quarantine = state.parent / f".{state.name}.ai-link-purge.{uuid.uuid4().hex}"
            os.replace(state, quarantine)
            fsync_directory(state.parent)

    if quarantine is not None:
        # Purge was explicit and preflight rejected every symlink, hard link,
        # special file and mount boundary.  shutil never follows symlinks, but
        # a final preflight after the atomic rename also catches a racing writer.
        preflight_state(quarantine, owner)
        shutil.rmtree(quarantine)
        fsync_directory(quarantine.parent)

    for directory in (
        ai_link_package,
        ai_link_package.parent,
        ai_link_skill.parent,
        ai_link_config.parent,
        agent_relay_config.parent,
        agent_relay_store.parent,
        manual_agent_socket.parent,
        endpoint.parent,
        signers.parent,
    ):
        try:
            directory.rmdir()
        except OSError:
            pass
    print("Fleet Marshal mac-node endpoint removed; unrelated authorized_keys lines preserved")
    if arguments.purge_state:
        print("  task state purged by explicit request")
    else:
        print(f"  task state preserved: {arguments.install_profile['state_dir']}")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    result.add_argument("operation", choices=("install", "uninstall"))
    result.add_argument("--root", required=True)
    result.add_argument("--repo-root", required=True)
    result.add_argument("--executor")
    result.add_argument("--profile")
    result.add_argument("--allowed-signers", required=True)
    result.add_argument("--transport-public-key", required=True)
    result.add_argument("--test-mode", action="store_true")
    result.add_argument("--purge-state", action="store_true")
    return result


def main(argv: list[str]) -> int:
    arguments = parser().parse_args(argv)
    try:
        if arguments.operation == "install":
            if arguments.purge_state:
                raise Refusal("--purge-state is uninstall-only")
            install(arguments)
        else:
            uninstall(arguments)
    except (OSError, Refusal, subprocess.TimeoutExpired) as error:
        causes = []
        seen = set()
        current = error
        while current is not None and id(current) not in seen and len(causes) < 8:
            seen.add(id(current))
            if isinstance(current, subprocess.TimeoutExpired):
                causes.append(f"subprocess timed out after {current.timeout}s")
            else:
                causes.append(f"{type(current).__name__}: {current}")
            current = (current.__cause__ if current.__cause__ is not None else
                       None if current.__suppress_context__ else current.__context__)
        print("pro-endpoint-transaction: " + "; caused by: ".join(causes), file=sys.stderr)
        return 70
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
