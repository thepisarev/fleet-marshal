#!/usr/bin/env python3
"""Remove one exact AI-Link install path without following filesystem escapes.

This is deliberately not a general-purpose ``rm`` wrapper.  The uninstaller
may name only the paths below, and every parent is opened relative to a pinned
directory descriptor with ``O_NOFOLLOW``.  A replaced/symlinked component is a
refusal, not a different deletion target.

Linux production additionally requires ``/proc/self/fdinfo``: its ``mnt_id``
is checked for the root and every opened directory before recursion, catching
bind mounts even when they share ``st_dev`` with the approved tree.  Non-Linux
test/development hosts fall back to the weaker ``st_dev`` boundary; deployment
verification and real uninstalls are Linux-only.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import stat
import sys
from pathlib import Path, PurePosixPath


sys.path.insert(0, str(Path(__file__).resolve().parent))
from coordinator_profile import project_path, settings


TREE_TARGETS = {
    "/usr/local/lib/ai-link",
    "/usr/local/libexec/ai-link",
    "/var/lib/ai-link",
    "/var/lib/ai-link-runner",
    "/var/lib/ai-link-owner",
    "/var/lib/ai-link-agent",
    "/var/lib/ai-link-memory-publications",
    "/var/lib/ai-link-base-spool",
    "/var/lib/ai-link-review-contexts",
    "/run/ai-link",
    "/etc/ai-link",
    "/home/marshal-agent/.local/share/ai-link-agent",
    "/home/marshal-grok",
    "/home/marshal-managed-claude",
}

# Runtime directories live on their own filesystem (`/run` is a tmpfs on
# systemd hosts). Traversal may enter exactly these mounts, and only at the
# declared directory; everything beneath stays fenced to that mount.
RUNTIME_MOUNTS = {"/run"}

MARSHAL_TARGETS = {"/usr/local/bin/marshal", "/home/marshal-agent/.local/bin/marshal"}

FILE_TARGETS = MARSHAL_TARGETS | {
    "/etc/sudoers.d/ai-link-runner",
    "/usr/local/bin/ai-link",
    "/usr/local/bin/ai-link-remote",
    "/usr/local/libexec/ai-link/ai-link-family-mcp",
    "/usr/lib/tmpfiles.d/ai-link.conf",
    "/home/marshal-agent/.local/bin/ai-link-remote",
    "/home/marshal-agent/.local/bin/ai-link",
    "/home/marshal-agent/.local/bin/alink",
    "/home/marshal-agent/.agents/skills/ai-link/SKILL.md",
    "/etc/ai-link/config.json",
    "/etc/ai-link/runner.json",
    "/etc/ai-link/roles.json",
    "/etc/ai-link/registry.json",
    "/etc/ai-link/deployment.json",
    "/etc/ai-link/served-lanes.json",
    "/etc/marshal/node-add.json",
    "/usr/local/lib/ai-link/marshal-release.tar",
    *{
        f"/etc/systemd/system/{unit}"
        for unit in (
            "ai-link-control.service",
            "ai-link-model-report.service",
            "ai-link-model-report.timer",
            "ai-link-control-compaction.timer",
            "ai-link-control-compaction.service",
            "ai-link-runner.service",
            "ai-link-blob.service",
            "ai-link-blob.socket",
            "ai-link-owner.service",
            "ai-link-owner.socket",
        )
    },
}


class Refusal(RuntimeError):
    """The requested path was not the exact, pinned install object."""


def _flags(*, directory: bool = False) -> int:
    value = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    if directory:
        value |= os.O_DIRECTORY
    return value


def _mount_identity(descriptor: int) -> tuple[str, int]:
    """Return a mount identity suitable for fail-closed traversal fencing."""
    if sys.platform.startswith("linux"):
        fdinfo = f"/proc/self/fdinfo/{descriptor}"
        try:
            with open(fdinfo, encoding="ascii") as stream:
                for line in stream:
                    field, separator, value = line.partition(":")
                    if field == "mnt_id" and separator:
                        try:
                            return ("mnt_id", int(value.strip()))
                        except ValueError as error:
                            raise Refusal(f"invalid mnt_id in {fdinfo}") from error
        except OSError as error:
            raise Refusal(
                f"Linux uninstall requires readable {fdinfo}; cannot prove mount boundary"
            ) from error
        raise Refusal(f"Linux uninstall requires mnt_id in {fdinfo}")
    return ("st_dev", os.fstat(descriptor).st_dev)


def _same_mount(
    descriptor: int, expected: tuple[str, int], *, component: str
) -> None:
    actual = _mount_identity(descriptor)
    if actual != expected:
        raise Refusal(
            f"refusing mount transition at {component}: {actual[0]}={actual[1]}, "
            f"expected {expected[0]}={expected[1]}"
        )


def _open_directory(
    name: str,
    *,
    dir_fd: int,
    expected_mount: tuple[str, int] | None,
    component: str,
) -> int:
    try:
        descriptor = os.open(name, _flags(directory=True), dir_fd=dir_fd)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refusal(f"refusing symlink/non-directory component: {name}") from error
        raise
    if expected_mount is None:
        return descriptor
    try:
        _same_mount(descriptor, expected_mount, component=component)
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _remove_contents(
    directory_fd: int, mount_identity: tuple[str, int], *, logical: str
) -> None:
    # scandir(fd) and every mutation below are relative to the same pinned
    # descriptor.  A concurrent rename can leave a loud residual; it cannot
    # redirect traversal outside this tree.
    with os.scandir(directory_fd) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        try:
            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(metadata.st_mode):
            child_logical = f"{logical.rstrip('/')}/{name}"
            child_fd = _open_directory(
                name,
                dir_fd=directory_fd,
                expected_mount=mount_identity,
                component=child_logical,
            )
            try:
                _remove_contents(child_fd, mount_identity, logical=child_logical)
            finally:
                os.close(child_fd)
            try:
                os.rmdir(name, dir_fd=directory_fd)
            except FileNotFoundError:
                continue
        else:
            # Includes symlinks: unlink the directory entry itself.  Never read
            # or follow its target.
            try:
                os.unlink(name, dir_fd=directory_fd)
            except FileNotFoundError:
                continue


def _recorded_marshal_hash(root_fd: int, logical: str) -> str | None:
    opened = []
    try:
        parent_fd = root_fd
        for component in ("var", "lib", "ai-link"):
            parent_fd = os.open(component, _flags(directory=True), dir_fd=parent_fd)
            opened.append(parent_fd)
        descriptor = os.open(
            "install-receipt.json", _flags() | os.O_NONBLOCK, dir_fd=parent_fd
        )
        with os.fdopen(descriptor, encoding="utf-8") as stream:
            metadata = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            ):
                return None
            return json.load(stream)["files"].get(logical)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return None
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def remove(
    root: str, logical: str, *, values=None, test_mode=False, check_owned: bool = False
) -> str:
    tree_targets, file_targets = TREE_TARGETS, FILE_TARGETS
    marshal_targets = MARSHAL_TARGETS
    if values is not None:
        tree_targets = {project_path(path, values) for path in TREE_TARGETS}
        file_targets = {project_path(path, values) for path in FILE_TARGETS}
        marshal_targets = {project_path(path, values) for path in MARSHAL_TARGETS}
        if values["private_module"]:
            manifest = Path(values["private_module"]).with_name("coordinator-extension.manifest.tsv")
            from install_profile import read_protected
            # Only the declared key, admin command and unit leaves may be
            # removed by the extension. Directory trees remain core-only.
            raw = read_protected(manifest, test_mode=test_mode)
            for line in raw.decode().splitlines():
                kind, path, *_ = line.split("\t")
                if kind in ("file", "optional-file"):
                    file_targets.add(path)
            endpoint_manifest = manifest.with_name("coordinator-extension.endpoints.tsv")
            raw = read_protected(endpoint_manifest, test_mode=test_mode)
            for line in raw.decode().splitlines():
                _, _, path, *_ = line.split("\t")
                file_targets.add(path)
    if logical not in tree_targets | file_targets:
        raise Refusal(f"path is not an exact AI-Link uninstall target: {logical}")
    if check_owned and logical not in marshal_targets:
        raise Refusal(f"ownership check is limited to Marshal commands: {logical}")
    parsed = PurePosixPath(logical)
    if not parsed.is_absolute() or any(part in ("", ".", "..") for part in parsed.parts[1:]):
        raise Refusal(f"path is not canonical and absolute: {logical}")

    try:
        root_fd = os.open(root, _flags(directory=True))
    except OSError as error:
        raise Refusal(f"cannot pin uninstall root {root}: {error}") from error
    opened = [root_fd]
    try:
        mount_identity = _mount_identity(root_fd)
        parent_fd = root_fd
        walked = ""
        for component in parsed.parts[1:-1]:
            walked = f"{walked}/{component}"
            runtime_mount = walked in RUNTIME_MOUNTS
            try:
                parent_fd = _open_directory(
                    component,
                    dir_fd=parent_fd,
                    expected_mount=None if runtime_mount else mount_identity,
                    component=walked,
                )
            except FileNotFoundError:
                return "absent"
            opened.append(parent_fd)
            if runtime_mount:
                mount_identity = _mount_identity(parent_fd)

        name = parsed.name
        try:
            metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return "absent"
        if logical in marshal_targets:
            # A legacy install may coexist with a standalone or unrelated
            # command of this name. Only a receipt can claim the existing file.
            expected = _recorded_marshal_hash(root_fd, logical)
            actual = None
            if expected and stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 64 * 1024:
                descriptor = os.open(name, _flags() | os.O_NONBLOCK, dir_fd=parent_fd)
                with os.fdopen(descriptor, "rb") as stream:
                    opened_file = os.fstat(stream.fileno())
                    if os.path.samestat(metadata, opened_file):
                        _same_mount(stream.fileno(), mount_identity, component=logical)
                        actual = hashlib.sha256(stream.read(64 * 1024 + 1)).hexdigest()
            if not expected or actual != expected:
                if check_owned:
                    raise Refusal(f"refusing to replace unowned Marshal command: {logical}")
                return "preserved"
            if check_owned:
                return "owned"
        if stat.S_ISLNK(metadata.st_mode):
            raise Refusal(f"refusing symlink uninstall target: {logical}")

        if logical in file_targets:
            if stat.S_ISDIR(metadata.st_mode):
                raise Refusal(f"expected a file but found a directory: {logical}")
            os.unlink(name, dir_fd=parent_fd)
        else:
            if not stat.S_ISDIR(metadata.st_mode):
                raise Refusal(f"expected a directory but found another object: {logical}")
            target_fd = _open_directory(
                name,
                dir_fd=parent_fd,
                expected_mount=mount_identity,
                component=logical,
            )
            try:
                _remove_contents(target_fd, mount_identity, logical=logical)
            finally:
                os.close(target_fd)
            os.rmdir(name, dir_fd=parent_fd)

        try:
            os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return "removed"
        raise Refusal(f"uninstall target remains after removal: {logical}")
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def main() -> int:
    parser = argparse.ArgumentParser(prog="safe-uninstall-path.py")
    parser.add_argument("--root", default="/")
    parser.add_argument("--profile")
    parser.add_argument("--test-mode", action="store_true")
    parser.add_argument("--check-owned", action="store_true")
    parser.add_argument("path")
    arguments = parser.parse_args()
    try:
        if arguments.test_mode:
            root = Path(arguments.root)
            markers = {
                ".ai-link-uninstall-test-root": "AI-LINK-UNINSTALL-TEST-ROOT",
                ".ai-link-control-install-test-root": "AI-LINK-CONTROL-INSTALL-TEST-ROOT",
            }
            if root == Path("/") or root.resolve() != root or not any(
                marker.is_file() and not marker.is_symlink() and marker.read_text().rstrip("\n") == token
                for name, token in markers.items() for marker in (root / name,)
            ):
                raise Refusal("test profile requires a marked fixture root")
        values = settings(arguments.profile, test_mode=arguments.test_mode)
        outcome = remove(
            arguments.root, arguments.path, values=values,
            test_mode=arguments.test_mode, check_owned=arguments.check_owned,
        )
    except (OSError, Refusal, ValueError, KeyError) as error:
        print(f"safe-uninstall-path: {error}", file=sys.stderr)
        return 70
    print(f"{outcome}: {arguments.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
