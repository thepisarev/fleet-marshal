"""Read administrator-installed transport profiles and pins on the coordinator."""
import json
import os
import re
import stat
from pathlib import Path

CONFIG = Path("/etc/ai-link/transports")
LIBEXEC = Path("/usr/local/libexec/ai-link")


def trusted_file(path, *, mode=None, owner=0):
    """Check every directory from / down. Refuse indirect or writable paths."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("transport file needs a fixed absolute path")
    for directory in reversed(path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError(f"unsafe transport directory: {directory}")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or info.st_mode & 0o022 or mode is not None and stat.S_IMODE(info.st_mode) != mode):
        raise ValueError(f"unsafe transport file: {path}")
    return path


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", value):
        raise ValueError("invalid transport identifier")
    return value


def profile(program, fields):
    path = trusted_file(CONFIG / (identifier(program) + ".json"))
    with path.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("oversized transport profile")
    row = json.loads(data)
    if not isinstance(row, dict) or set(row) != set(fields):
        raise ValueError(f"unexpected fields in transport profile {program}")
    return row


def endpoint_path(name):
    if name not in ("ai-link-codex-task", "ai-link-codex-linux-task"):
        raise ValueError("unrecognized forced endpoint command")
    return str(LIBEXEC / name)
