#!/usr/bin/env python3
"""Atomic same-filesystem deployment primitive with an explicit rollback copy.

The installer prepares and validates a complete generation before calling this
helper.  Linux ``renameat2(RENAME_EXCHANGE)`` makes replacement of an existing
tree a single namespace operation; if the kernel cannot provide that guarantee
we fail before touching the live path rather than falling back to a two-rename
gap.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
import shutil
import sys
from pathlib import Path


AT_FDCWD = -100
RENAME_EXCHANGE = 2
ABSENT_MARKER = b"AI-LINK-ABSENT-v1\n"


class AtomicInstallError(RuntimeError):
    pass


def _rename_exchange(left: Path, right: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    if function is not None:
        function.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        function.restype = ctypes.c_int
        result = function(
            AT_FDCWD,
            os.fsencode(left),
            AT_FDCWD,
            os.fsencode(right),
            RENAME_EXCHANGE,
        )
    else:
        # macOS exposes the same all-or-nothing directory swap as renameatx_np.
        function = getattr(libc, "renameatx_np", None)
        if function is None:
            raise AtomicInstallError(
                "kernel exposes neither renameat2 nor renameatx_np; "
                "refusing non-atomic deployment"
            )
        function.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        function.restype = ctypes.c_int
        result = function(
            AT_FDCWD,
            os.fsencode(left),
            AT_FDCWD,
            os.fsencode(right),
            RENAME_EXCHANGE,
        )
    if result != 0:
        code = ctypes.get_errno()
        raise AtomicInstallError(
            f"atomic exchange {left} <-> {right} failed: {os.strerror(code)}"
        )


def _same_filesystem(source: Path, destination_parent: Path) -> None:
    if source.stat().st_dev != destination_parent.stat().st_dev:
        raise AtomicInstallError("staged and live paths are on different filesystems")


def swap(staged: Path, destination: Path, backup: Path) -> None:
    staged, destination, backup = map(Path, (staged, destination, backup))
    if not staged.exists() or staged.is_symlink():
        raise AtomicInstallError(f"staged path is absent or a symlink: {staged}")
    if backup.exists() or backup.is_symlink():
        raise AtomicInstallError(f"rollback path already exists: {backup}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _same_filesystem(staged, destination.parent)
    if destination.exists() or destination.is_symlink():
        if destination.is_symlink():
            raise AtomicInstallError(f"live path is a symlink: {destination}")
        _rename_exchange(staged, destination)
        # After the exchange, staged names the complete old generation.
        os.replace(staged, backup)
    else:
        os.replace(staged, destination)
        backup.write_bytes(ABSENT_MARKER)
        os.chmod(backup, 0o600)


def rollback(backup: Path, destination: Path) -> None:
    backup, destination = Path(backup), Path(destination)
    if not backup.exists() or backup.is_symlink():
        raise AtomicInstallError(f"rollback path is absent or unsafe: {backup}")
    if backup.is_file() and backup.read_bytes() == ABSENT_MARKER:
        if destination.is_dir():
            shutil.rmtree(destination)
        else:
            destination.unlink(missing_ok=True)
        backup.unlink()
        return
    if not destination.exists() or destination.is_symlink():
        raise AtomicInstallError(f"live path is absent or unsafe: {destination}")
    _rename_exchange(backup, destination)
    # backup now holds the rejected generation.
    if backup.is_dir():
        shutil.rmtree(backup)
    else:
        backup.unlink()


def discard(backup: Path) -> None:
    target = Path(backup)
    if target.is_symlink():
        raise AtomicInstallError(f"rollback path is a symlink: {target}")
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    swap_parser = subparsers.add_parser("swap")
    swap_parser.add_argument("staged")
    swap_parser.add_argument("destination")
    swap_parser.add_argument("backup")
    rollback_parser = subparsers.add_parser("rollback")
    rollback_parser.add_argument("backup")
    rollback_parser.add_argument("destination")
    discard_parser = subparsers.add_parser("discard")
    discard_parser.add_argument("backup")
    args = parser.parse_args(argv)
    try:
        if args.command == "swap":
            swap(Path(args.staged), Path(args.destination), Path(args.backup))
        elif args.command == "rollback":
            rollback(Path(args.backup), Path(args.destination))
        else:
            discard(Path(args.backup))
    except (AtomicInstallError, OSError) as error:
        print(f"atomic-install: {error}", file=sys.stderr)
        return 70
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
