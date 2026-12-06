#!/usr/bin/env python3
"""Archive an installer's existing rollback files before it discards them."""
import argparse
import datetime as dt
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import time

KEEP_DAYS = 7
KEEP_COUNT = 3
ARCHIVE = re.compile(r'install-\d{8}T\d{12}Z\.tar\.gz')


def retain(root, store, pairs):
    root = root.resolve()
    if not store.is_absolute() or '..' in store.parts:
        raise ValueError('rollback store must be an absolute path')
    directory = root / store.relative_to('/')
    for parent in reversed((directory, *directory.parents)):
        if parent == root or root not in parent.parents:
            continue
        if parent.is_symlink():
            raise ValueError('symlink in rollback store')
        if parent.exists() and not parent.is_dir():
            raise ValueError('non-directory rollback store')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = directory.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('rollback store must be private and owned by installer')
    members = []
    for destination, backup in pairs:
        if any(not p.is_absolute() or '..' in p.parts for p in (destination, backup)):
            raise ValueError('rollback paths must be absolute and confined')
        destination.relative_to(root)
        backup.relative_to(root)
        for path in (destination, backup):
            for parent in path.parents:
                if parent == root:
                    break
                if parent.is_symlink():
                    raise ValueError('symlink in rollback artifact parent')
        if not os.path.lexists(backup):
            continue  # First installation has no prior generation.
        paths = [backup, *backup.rglob('*')] if backup.is_dir() else [backup]
        for path in paths:
            mode = path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError('nonregular rollback artifact')
            if path.stat().st_dev != backup.stat().st_dev:
                raise ValueError('mount boundary inside rollback artifact')
        members.append((destination, backup))
    if members:
        stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        target = directory / ('install-' + stamp + '.tar.gz')
        fd, temporary = tempfile.mkstemp(prefix='.staging-', dir=directory)
        try:
            with os.fdopen(fd, 'wb') as output:
                with tarfile.open(fileobj=output, mode='w:gz', dereference=False) as archive:
                    for destination, backup in members:
                        archive.add(backup, arcname=str(destination.relative_to(root)))
                output.flush()
                os.fsync(output.fileno())
            os.link(temporary, target)  # Never overwrite an earlier archive.
            os.unlink(temporary)
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    # Only our exact archive names; unrelated files and links are never removed.
    archives = sorted((p for p in directory.iterdir() if ARCHIVE.fullmatch(p.name)
                       and stat.S_ISREG(p.lstat().st_mode)), key=lambda p: p.name, reverse=True)
    for index, archive in enumerate(archives):
        if index >= KEEP_COUNT or (index > 0 and time.time() - archive.stat().st_mtime > KEEP_DAYS * 86400):
            archive.unlink()
    return directory


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('/'))
    parser.add_argument('--store', type=Path, required=True)
    parser.add_argument('--pair', nargs=2, type=Path, action='append', default=[])
    args = parser.parse_args()
    print(retain(args.root, args.store, args.pair))
