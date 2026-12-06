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
    trees = value.get('trees', [])
    library_name = '/usr/local/lib/ai-link'
    library = physical(library_name)
    if library.is_dir():
        supported = {'ai_link', 'fleet_marshal'}
        present = set()
        for child in library.iterdir():
            if child.name in supported:
                if child.is_symlink() or not child.is_dir():
                    raise ValueError('unsafe installed package: ' + child.name)
                present.add(library_name + '/' + child.name)
            elif (child / '__init__.py').is_file():
                raise ValueError('unsupported installed package: ' + child.name)
        recorded = {name for name in trees if Path(name).parent == Path(library_name)}
        if present != recorded:
            raise ValueError('installed packages differ from the receipt trees')
    for name in trees:
        target = physical(name)
        if not target.is_dir():
            raise ValueError('missing installed tree: ' + name)
        actual = set()
        for child in target.rglob('*'):
            if child.is_symlink():
                raise ValueError('symlink in installed tree: ' + name)
            if '__pycache__' in child.parts:
                continue
            if child.is_dir():
                continue
            if not stat.S_ISREG(child.stat().st_mode):
                raise ValueError('nonregular installed tree entry: ' + str(child))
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
