"""Remove an endpoint-owned, retired attempt while its prepare locks are held."""
from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Collection
from pathlib import Path

from .events import MAX_ATTEMPTS_LIMIT
from .util import TASK_ID_RE


DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
RESULT_FILES = {"meta.json", "result.patch", "recovery.patch", "agent-result.json", "final.txt"}
DISCARD_RESULT_FILES = RESULT_FILES | {"final.txt.verified"}
TERMINAL_NAME = re.compile(r"terminal-([1-9][0-9]?)")
# A staging directory left by an interrupted publication never held a
# delivered generation; discard removes it with the rest of the attempt.
TERMINAL_STAGING = re.compile(r"terminal-[1-9][0-9]?\.tmp")


def _terminal_dir_name(name: str) -> bool:
    return bool(TERMINAL_NAME.fullmatch(name) or TERMINAL_STAGING.fullmatch(name))


def _restore_owner_access(path, info, device, permissions, parent=None):
    if (stat.S_ISDIR(info.st_mode) and info.st_dev == device
            and info.st_uid == os.geteuid() and info.st_mode & permissions != permissions):
        try:
            os.chmod(path, stat.S_IMODE(info.st_mode) | permissions,
                     dir_fd=parent, follow_symlinks=False)
        except PermissionError as error:
            raise PermissionError(f"cannot restore owner access to retention directory {path}: {error}") from error


@contextlib.contextmanager
def directory_fd(path, parent=None, *, retention_device=None):
    if retention_device is not None:
        info = os.stat(path, dir_fd=parent, follow_symlinks=False)
        _restore_owner_access(path, info, retention_device, stat.S_IRWXU, parent)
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
            with directory_fd(name, fd, retention_device=device) as child:
                _empty(child, device)
            os.rmdir(name, dir_fd=fd)
        else:
            os.unlink(name, dir_fd=fd)


def _undelivered_results(directory: Path, known: Collection[int]) -> list[Path]:
    results = []
    for path in directory.iterdir():
        if path.name.startswith("terminal-"):
            if TERMINAL_STAGING.fullmatch(path.name) and stat.S_ISDIR(path.lstat().st_mode):
                results.append(path)
                continue
            match = TERMINAL_NAME.fullmatch(path.name)
            if not match or not stat.S_ISDIR(path.lstat().st_mode):
                raise ValueError("unsafe terminal generation")
            if int(match[1]) not in known:
                results.append(path)
        # The loose result files are shared with the delivery path. Preserve
        # them when any generation of this attempt was recorded as delivered.
        elif not known and path.name in DISCARD_RESULT_FILES:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError("unsafe undelivered result file")
            results.append(path)
    return results


def check_transfers(parent: Path, attempt: int, generations: dict, *, discard=False, only=None) -> list[str]:
    """Validate attempts under the prepare locks and identify undelivered work for discard."""
    undelivered = []
    if not parent.exists():
        return undelivered
    if discard:
        device = parent.parent.lstat().st_dev
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_dev != device:
            raise ValueError("unsafe task directory for work discard")
    for entry in parent.iterdir():
        match = re.fullmatch(r"attempt-([1-5])", entry.name)
        if not match:
            continue
        index = match.group(1)
        if int(index) > attempt or entry.is_symlink():
            raise ValueError("attempt list changed before expiry")
        if only is not None and entry != only:
            continue
        known = generations.get(index, [])
        if discard:
            if entry.lstat().st_dev != device:
                raise ValueError("refusing work discard across a mounted filesystem")
            if _undelivered_results(entry, known):
                undelivered.append(index)
            continue
        files = {item.name for item in entry.iterdir()}
        if not known and files.intersection(RESULT_FILES):
            raise ValueError("local result has no recorded delivery")
        for name in files:
            if name.startswith("terminal-") and (
                not TERMINAL_NAME.fullmatch(name)
                or int(name[9:]) not in known
                or (entry / name).is_symlink()
            ):
                raise ValueError("terminal generation has no recorded delivery")
    return undelivered


def _work_bytes(path: Path, device: int) -> int:
    info = path.lstat()
    if info.st_dev != device:
        raise ValueError("refusing work discard across a mounted filesystem")
    if stat.S_ISDIR(info.st_mode):
        _restore_owner_access(path, info, device, stat.S_IRUSR | stat.S_IXUSR)
        return sum(_work_bytes(child, device) for child in path.iterdir())
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        raise ValueError("special file in expired attempt work")
    return info.st_size


def discarded_drafts(directory: Path) -> list[Path]:
    names = ["needs-finalize.json", "recovery.patch", "finalizer.packet",
             "finalizer.final.txt", "finalizer.final.txt.verified", "finalizer.stdout.raw",
             "finalizer.stderr.raw", "finalizer.stdout.log", "finalizer.stderr.log"]
    if not os.path.lexists(directory / "meta.json"):
        names += ["result.patch", "agent-result.json", "final.txt", "final.txt.verified"]
    drafts = [directory / name for name in names if os.path.lexists(directory / name)]
    if any(not stat.S_ISREG(path.lstat().st_mode) for path in drafts):
        raise ValueError("unsafe expired draft file")
    return drafts


def _read_discard_inventory(directory: Path, attempt: int, payload: str) -> tuple[int, list[str]] | None:
    marker = directory / "discarded-work.json"
    if not os.path.lexists(marker):
        return None
    if not stat.S_ISREG(marker.lstat().st_mode):
        raise ValueError("unsafe work discard marker")
    saved = json.loads(marker.read_bytes())
    if not isinstance(saved, dict):
        raise ValueError("invalid work discard marker")
    size = saved.pop("bytes", None)
    results = saved.pop("undelivered", [])
    if saved != {"attempt": attempt, "payload_sha256": payload} or type(size) is not int or not 0 <= size < 2**63:
        raise ValueError("invalid work discard marker")
    if not isinstance(results, list) or any(
        not isinstance(name, str) or (name not in DISCARD_RESULT_FILES and not _terminal_dir_name(name))
        for name in results
    ):
        raise ValueError("invalid undelivered files in work discard marker")
    return size, results


def discard_roots(directory: Path, tree: Path) -> tuple[Path, ...]:
    roots = (tree, directory / "review-repo")
    return roots + tuple(path.with_name(path.name + ".deleting") for path in roots)


def discarded_work_gone(directory: Path, tree: Path, attempt: int, payload: str) -> bool:
    inventory = _read_discard_inventory(directory, attempt, payload)
    if inventory is None:
        return False
    paths = (*discard_roots(directory, tree), *(directory / name for name in inventory[1]))
    for path in paths:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return False
    return not discarded_drafts(directory)


def discard_inventory(directory: Path, tree: Path, attempt: int, payload: str, known: Collection[int] = ()) -> int:
    """Keep a byte count across an interrupted deletion or a lost reply."""
    inventory = _read_discard_inventory(directory, attempt, payload)
    if inventory is not None:
        return inventory[0]
    results = _undelivered_results(directory, known)
    paths = set(discard_roots(directory, tree)) | set(discarded_drafts(directory)) | set(results)
    size = sum(_work_bytes(path, path.parent.lstat().st_dev) for path in paths if os.path.lexists(path))
    saved = {"attempt": attempt, "payload_sha256": payload, "bytes": size}
    if results:
        # A cleanup without discard authority must detect a partial deletion
        # even if both working copies have already been removed.
        saved["undelivered"] = sorted(path.name for path in results)
    marker = directory / "discarded-work.json"
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".discarded-work-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(json.dumps(saved).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, marker)
            with directory_fd(directory) as fd:
                os.fsync(fd)
        finally:
            temporary.unlink(missing_ok=True)
    return size


def remove_discarded_files(directory: Path, attempt: int, payload: str, known: Collection[int]) -> None:
    inventory = _read_discard_inventory(directory, attempt, payload)
    if inventory is None:
        raise ValueError("missing work discard inventory")
    results = {path.name for path in _undelivered_results(directory, known)}
    remaining = {name for name in inventory[1] if os.path.lexists(directory / name)}
    if results != remaining:
        raise ValueError("undelivered files changed after work discard inventory")
    drafts = {path.name for path in discarded_drafts(directory)}
    with directory_fd(directory) as fd:
        device = os.fstat(fd).st_dev
        for name in sorted(drafts | results):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if info.st_dev != device:
                raise ValueError("refusing work discard across a mounted filesystem")
            if _terminal_dir_name(name):
                with directory_fd(name, fd, retention_device=device) as child:
                    _empty(child, device)
                os.rmdir(name, dir_fd=fd)
            elif stat.S_ISREG(info.st_mode):
                os.unlink(name, dir_fd=fd)
            else:
                raise ValueError("unsafe expired draft or result file")
        os.fsync(fd)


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
                    with directory_fd(name, parent, retention_device=device) as source:
                        marker = os.stat("cleaned.json", dir_fd=source, follow_symlinks=False)
                        if not stat.S_ISREG(marker.st_mode) or os.fstat(source).st_dev != device:
                            raise ValueError("attempt has no terminal cleanup marker")
                    os.rename(name, retired, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
                elif retired not in entries:
                    continue
                # A crash during deletion leaves only the reserved name. An
                # exact repeat can resume without the original identity file.
                with directory_fd(retired, parent, retention_device=device) as fd:
                    _empty(fd, device)
                os.rmdir(retired, dir_fd=parent)
            if os.listdir(parent):
                return
        os.rmdir(task, dir_fd=root)
