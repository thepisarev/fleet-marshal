"""Remove an endpoint-owned, retired attempt while its prepare locks are held."""
from __future__ import annotations

import contextlib
import os
import re
import stat
from pathlib import Path

from .events import MAX_ATTEMPTS_LIMIT
from .util import TASK_ID_RE


DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


@contextlib.contextmanager
def directory_fd(path, parent=None):
    fd = os.open(path, DIR_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _empty(fd: int, device: int) -> None:
    if os.fstat(fd).st_dev != device:
        raise ValueError("refusing retention across a mounted filesystem")
    # A frozen terminal-N generation is intentionally 0500.
    os.fchmod(fd, 0o700)
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            with directory_fd(name, fd) as child:
                _empty(child, device)
            os.rmdir(name, dir_fd=fd)
        else:
            os.unlink(name, dir_fd=fd)


def check_transfers(parent: Path, attempt: int, generations: dict) -> None:
    """Called under all five attempt locks before changing any attempt."""
    if not parent.exists():
        return
    for entry in parent.iterdir():
        match = re.fullmatch(r"attempt-([1-5])", entry.name)
        if not match:
            continue
        index = match.group(1)
        if int(index) > attempt or entry.is_symlink():
            raise ValueError("attempt list changed before expiry")
        known = generations.get(index, [])
        files = {item.name for item in entry.iterdir()}
        if not known and files.intersection({
            "meta.json", "result.patch", "recovery.patch", "agent-result.json", "final.txt",
        }):
            raise ValueError("local result has no recorded delivery")
        for name in files:
            if name.startswith("terminal-") and (
                not re.fullmatch(r"terminal-[1-9][0-9]?", name)
                or int(name[9:]) not in known
                or (entry / name).is_symlink()
            ):
                raise ValueError("terminal generation has no recorded delivery")


def expire_attempts(tasks: Path, task: str, attempt: int) -> None:
    if not TASK_ID_RE.fullmatch(task) or not 1 <= attempt <= MAX_ATTEMPTS_LIMIT:
        raise ValueError("invalid retention binding")
    with directory_fd(tasks) as root:
        try:
            os.stat(task, dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            return
        device = os.fstat(root).st_dev
        with directory_fd(task, root) as parent:
            if os.fstat(parent).st_dev != device:
                raise ValueError("refusing mounted task directory")
            for index in range(attempt, 0, -1):
                name = f"attempt-{index}"
                retired = f".expiring-{name}"
                entries = os.listdir(parent)
                if name in entries:
                    if retired in entries:
                        raise ValueError("conflicting retention directories")
                    with directory_fd(name, parent) as source:
                        marker = os.stat("cleaned.json", dir_fd=source, follow_symlinks=False)
                        if not stat.S_ISREG(marker.st_mode) or os.fstat(source).st_dev != device:
                            raise ValueError("attempt has no terminal cleanup marker")
                    os.rename(name, retired, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
                elif retired not in entries:
                    continue
                # A crash during deletion leaves only the reserved name. An
                # exact repeat can resume without the original identity file.
                with directory_fd(retired, parent) as fd:
                    _empty(fd, device)
                os.rmdir(retired, dir_fd=parent)
            if os.listdir(parent):
                return
        os.rmdir(task, dir_fd=root)
