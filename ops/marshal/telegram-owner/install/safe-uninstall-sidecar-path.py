#!/usr/bin/env python3
"""Inspect/remove one exact Telegram-owner path without namespace escape.

Every component is opened relative to a pinned directory descriptor with
``O_NOFOLLOW``.  Directory trees are validated before their first unlink and
may not cross a mount boundary.  This is deliberately not a general rm tool.
"""

from __future__ import annotations

import argparse
import errno
import os
import stat
import sys
from pathlib import PurePosixPath


TREE_TARGETS = {
    "/usr/local/lib/ai-link-telegram-owner",
    "/var/lib/ai-link-owner-telegram",
}
FILE_TARGETS = {
    "/etc/systemd/system/ai-link-telegram-owner.service",
    "/usr/lib/tmpfiles.d/ai-link-telegram-owner.conf",
    "/etc/ai-link/telegram-owner.json",
    "/etc/ai-link/telegram-owner.token",
}


class Refusal(RuntimeError):
    pass


def _flags(*, directory: bool = False) -> int:
    value = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    if directory:
        value |= os.O_DIRECTORY
    return value


def _mount_identity(descriptor: int) -> tuple[str, int]:
    """Return Linux mount ID; only non-Linux test hosts may use st_dev."""
    try:
        with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("mnt_id:"):
                    return ("mount", int(line.split(":", 1)[1]))
    except (FileNotFoundError, OSError, ValueError):
        pass
    if sys.platform.startswith("linux"):
        raise Refusal("cannot prove Linux mount identity for uninstall path")
    return ("device", os.fstat(descriptor).st_dev)


def _assert_same_mount(parent_fd: int, child_fd: int, name: str) -> None:
    if _mount_identity(parent_fd) != _mount_identity(child_fd):
        raise Refusal(f"refusing mount boundary at uninstall component: {name}")


def _open_directory(name: str, *, dir_fd: int) -> int:
    try:
        descriptor = os.open(name, _flags(directory=True), dir_fd=dir_fd)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refusal(f"refusing symlink/non-directory component: {name}") from error
        raise
    try:
        _assert_same_mount(dir_fd, descriptor, name)
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _open_regular(name: str, metadata: os.stat_result, *, dir_fd: int) -> int:
    if not stat.S_ISREG(metadata.st_mode):
        raise Refusal(f"refusing special uninstall object: {name}")
    descriptor = os.open(name, _flags(), dir_fd=dir_fd)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise Refusal(f"uninstall object changed while being opened: {name}")
        _assert_same_mount(dir_fd, descriptor, name)
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _validate_tree(directory_fd: int) -> None:
    with os.scandir(directory_fd) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        try:
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(metadata.st_mode):
            continue  # unlinking the entry cannot follow its target
        if stat.S_ISDIR(metadata.st_mode):
            child_fd = _open_directory(name, dir_fd=directory_fd)
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                    raise Refusal(f"uninstall directory changed while opening: {name}")
                _validate_tree(child_fd)
            finally:
                os.close(child_fd)
        else:
            child_fd = _open_regular(name, metadata, dir_fd=directory_fd)
            os.close(child_fd)


def _remove_contents(directory_fd: int) -> None:
    with os.scandir(directory_fd) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        try:
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(metadata.st_mode):
            child_fd = _open_directory(name, dir_fd=directory_fd)
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                    raise Refusal(f"uninstall directory changed before removal: {name}")
                _remove_contents(child_fd)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=directory_fd)
        else:
            # Symlinks are unlinked as entries. Regular files were mount-checked
            # during the full-tree validation performed before the first unlink.
            os.unlink(name, dir_fd=directory_fd)


def _open_parent(root: str, logical: str) -> tuple[list[int], int, str]:
    if logical not in TREE_TARGETS | FILE_TARGETS:
        raise Refusal(f"path is not an exact Telegram-owner uninstall target: {logical}")
    parsed = PurePosixPath(logical)
    if not parsed.is_absolute() or any(part in ("", ".", "..") for part in parsed.parts[1:]):
        raise Refusal(f"path is not canonical and absolute: {logical}")
    try:
        root_fd = os.open(root, _flags(directory=True))
    except OSError as error:
        raise Refusal(f"cannot pin uninstall root {root}: {error}") from error
    opened = [root_fd]
    parent_fd = root_fd
    try:
        for component in parsed.parts[1:-1]:
            parent_fd = _open_directory(component, dir_fd=parent_fd)
            opened.append(parent_fd)
    except Exception:
        for descriptor in reversed(opened):
            os.close(descriptor)
        raise
    return opened, parent_fd, parsed.name


def inspect(root: str, logical: str) -> str:
    try:
        opened, parent_fd, name = _open_parent(root, logical)
    except FileNotFoundError:
        return "absent"
    target_fd: int | None = None
    try:
        try:
            metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return "absent"
        if stat.S_ISLNK(metadata.st_mode):
            raise Refusal(f"refusing symlink uninstall target: {logical}")
        if logical in FILE_TARGETS:
            target_fd = _open_regular(name, metadata, dir_fd=parent_fd)
            return "file"
        if not stat.S_ISDIR(metadata.st_mode):
            raise Refusal(f"expected a directory uninstall target: {logical}")
        target_fd = _open_directory(name, dir_fd=parent_fd)
        opened_target = os.fstat(target_fd)
        if (opened_target.st_dev, opened_target.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise Refusal(f"uninstall directory changed while opening: {logical}")
        _validate_tree(target_fd)
        return "tree"
    finally:
        if target_fd is not None:
            os.close(target_fd)
        for descriptor in reversed(opened):
            os.close(descriptor)


def remove(root: str, logical: str) -> str:
    # Complete a fresh whole-target validation immediately before mutation.
    state = inspect(root, logical)
    if state == "absent":
        return "absent"
    opened, parent_fd, name = _open_parent(root, logical)
    target_fd: int | None = None
    try:
        metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISLNK(metadata.st_mode):
            raise Refusal(f"refusing replaced symlink uninstall target: {logical}")
        if logical in FILE_TARGETS:
            target_fd = _open_regular(name, metadata, dir_fd=parent_fd)
            os.close(target_fd)
            target_fd = None
            os.unlink(name, dir_fd=parent_fd)
        else:
            target_fd = _open_directory(name, dir_fd=parent_fd)
            opened_target = os.fstat(target_fd)
            if (opened_target.st_dev, opened_target.st_ino) != (
                metadata.st_dev,
                metadata.st_ino,
            ):
                raise Refusal(f"uninstall directory changed before removal: {logical}")
            _validate_tree(target_fd)
            _remove_contents(target_fd)
            os.close(target_fd)
            target_fd = None
            os.rmdir(name, dir_fd=parent_fd)
        try:
            os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return "removed"
        raise Refusal(f"uninstall target remains after removal: {logical}")
    finally:
        if target_fd is not None:
            os.close(target_fd)
        for descriptor in reversed(opened):
            os.close(descriptor)


def main() -> int:
    parser = argparse.ArgumentParser(prog="safe-uninstall-sidecar-path.py")
    parser.add_argument("--root", default="/")
    parser.add_argument("command", choices=("check", "remove", "absent"))
    parser.add_argument("path")
    arguments = parser.parse_args()
    try:
        if arguments.command == "remove":
            outcome = remove(arguments.root, arguments.path)
        else:
            outcome = inspect(arguments.root, arguments.path)
            if arguments.command == "absent" and outcome != "absent":
                raise Refusal(f"uninstall target remains: {arguments.path}")
    except (OSError, Refusal) as error:
        print(f"safe-uninstall-sidecar-path: {error}", file=sys.stderr)
        return 70
    print(f"{outcome}: {arguments.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
