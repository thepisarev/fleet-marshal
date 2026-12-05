"""Read deployment profiles from an administrator-controlled namespace."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat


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
