#!/usr/bin/env python3
"""Read-only verification of an install receipt's source SHA and file hashes."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys


def verify(receipt, root=Path('/'), commit=None):
    value = json.loads(receipt.read_text())
    if commit is not None and value.get('source_commit') != commit:
        raise ValueError('installed source commit differs from requested commit')
    if commit is not None and (value.get('history_available') is not True
                               or value.get('source_dirty') is not False):
        raise ValueError('receipt does not attest a clean Git source commit')
    files = value.get('files')
    if not isinstance(files, dict) or not files:
        raise ValueError('receipt has no installed file hashes')

    def physical(name):
        path = Path(name)
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('invalid installed path')
        target = root / path.relative_to('/')
        for parent in (target, *target.parents):
            if parent == root:
                break
            if parent.is_symlink():
                raise ValueError('symlink in installed path: ' + name)
        return target

    for name, expected in files.items():
        target = physical(name)
        if not stat.S_ISREG(target.stat().st_mode):
            raise ValueError('nonregular installed file: ' + name)
        if hashlib.sha256(target.read_bytes()).hexdigest() != expected:
            raise ValueError('installed file differs: ' + name)
    for name in value.get('trees', []):
        target = physical(name)
        actual = set()
        for child in target.rglob('*'):
            if child.is_symlink():
                raise ValueError('symlink in installed tree: ' + name)
            if '__pycache__' in child.parts:
                continue
            if child.is_file():
                actual.add('/' + str(child.relative_to(root)))
        expected = {path for path in files if path.startswith(name.rstrip('/') + '/')}
        if actual != expected:
            raise ValueError('installed tree has added or missing files: ' + name)
    return value.get('source_commit'), len(files)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', type=Path)
    parser.add_argument('--root', type=Path, default=Path('/'))
    parser.add_argument('--commit')
    args = parser.parse_args()
    try:
        commit, count = verify(args.receipt, args.root.resolve(), args.commit)
        print(f'OK: {count} installed files; source_commit={commit}')
    except (OSError, ValueError, TypeError) as error:
        print(f'install verification failed: {error}', file=sys.stderr)
        raise SystemExit(1)
