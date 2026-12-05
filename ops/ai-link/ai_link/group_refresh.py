"""Re-enter an installed agent CLI with its root-assigned Unix group.

Long-running Claude/tmux processes keep the supplementary-group vector they
had at session start.  If the root installer later adds that account to the
purpose-specific AI-Link client group, a new login works but the durable old
session cannot reach its assigned control or family socket.  The account
already has that bounded authority in ``/etc/group``; this module asks the
system ``sg`` helper to materialize the existing assignment for one CLI
process.  The dispatch verb crosses the shell with shlex quoting so the entry
point selects the same group again. The full argv crosses in a private,
bounded file and is decoded only after the requested group is active.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import shlex
import stat
import sys
import tempfile
from pathlib import Path
from typing import Sequence


_MARKER = "AI_LINK_GROUP_REEXEC_FILE"
_MAX_ARGV_BYTES = 1024 * 1024


def _group_is_active(gid: int) -> bool:
    return os.getegid() == gid or gid in os.getgroups()


def _account_has_group(user: pwd.struct_passwd, group: grp.struct_group) -> bool:
    return user.pw_gid == group.gr_gid or user.pw_name in group.gr_mem


def _read_reexec(path: Path, *, gid: int) -> list[str]:
    if not _group_is_active(gid):
        raise PermissionError("requested AI-Link group is still not active after sg")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise PermissionError("unsafe AI-Link group re-exec file")
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > _MAX_ARGV_BYTES:
            raise PermissionError("invalid AI-Link group re-exec file metadata")
        payload = os.read(descriptor, _MAX_ARGV_BYTES + 1)
    finally:
        os.close(descriptor)
        path.unlink(missing_ok=True)
    decoded = json.loads(payload.decode("utf-8"))
    if not isinstance(decoded, list) or not decoded or not all(isinstance(v, str) for v in decoded):
        raise ValueError("invalid AI-Link group re-exec argv")
    return decoded


def refresh_assigned_group(
    group_name: str,
    script: Path,
    argv: Sequence[str] | None = None,
) -> None:
    """Re-exec ``script`` with ``group_name`` when the account has stale groups.

    Return normally when the group is already active or the account was never
    assigned to it.  The latter deliberately falls through to the ordinary
    filesystem/RBAC refusal instead of turning this helper into a grant.
    """

    try:
        group = grp.getgrnam(group_name)
        user = pwd.getpwuid(os.geteuid())
    except KeyError:
        return

    marker = os.environ.pop(_MARKER, None)
    if marker is not None:
        sys.argv[:] = _read_reexec(Path(marker), gid=group.gr_gid)
        return
    if _group_is_active(group.gr_gid) or not _account_has_group(user, group):
        return

    sg_path = Path("/usr/bin/sg")
    try:
        resolved = sg_path.resolve(strict=True)
        info = resolved.stat()
    except OSError:
        return
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or not info.st_mode & stat.S_ISUID
    ):
        raise PermissionError("system sg helper is not a trusted setuid-root file")

    cache = Path(user.pw_dir) / ".cache" / "ai-link-group-reexec"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    cache_info = cache.stat()
    if (
        not stat.S_ISDIR(cache_info.st_mode)
        or cache_info.st_uid != os.geteuid()
        or cache_info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        raise PermissionError("unsafe AI-Link group re-exec directory")

    arguments = list(argv or sys.argv)
    payload = json.dumps(arguments, ensure_ascii=False).encode("utf-8")
    if len(payload) > _MAX_ARGV_BYTES:
        raise ValueError("AI-Link argv is too large for group re-exec")
    descriptor, raw_path = tempfile.mkstemp(prefix="argv-", dir=cache)
    transfer = Path(raw_path)
    try:
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

    environment = dict(os.environ)
    environment[_MARKER] = str(transfer)
    command = f"exec {shlex.quote(sys.executable)} {shlex.quote(str(script.resolve()))}"
    if len(arguments) > 1 and re.fullmatch(r"[a-z][a-z0-9-]*", arguments[1]):
        command += " " + shlex.quote(arguments[1])
    try:
        os.execve(str(sg_path), [str(sg_path), group_name, "-c", command], environment)
    except BaseException:
        transfer.unlink(missing_ok=True)
        raise
