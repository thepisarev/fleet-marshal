#!/usr/bin/env python3
"""Reproduce the frozen candidate's snapshot hash.

A candidate is only frozen if you can tell whether the tree in front of you is
still it. This hashes every tracked file under `ops/`, name and content, in a
fixed order, so the same tree gives the same value on any machine and a one-byte
change gives a different one.

    python3 ops/marshal/install/snapshot.py
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path


def repo_root() -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
    )
    if result.returncode:
        print("snapshot: not a git repository", file=sys.stderr)
        raise SystemExit(69)
    return Path(result.stdout.strip())


def snapshot(root: Path, prefix: str = "ops") -> tuple[int, str]:
    listed = subprocess.run(
        ["git", "ls-files", prefix], cwd=str(root), capture_output=True, text=True, check=False
    ).stdout.split()
    digest = hashlib.sha256()
    for name in sorted(listed):
        content = hashlib.sha256((root / name).read_bytes()).hexdigest()
        digest.update(name.encode("utf-8") + b"\0" + content.encode("ascii") + b"\n")
    return len(listed), digest.hexdigest()


def main() -> int:
    root = repo_root()
    count, value = snapshot(root)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(root), capture_output=True, text=True, check=False
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "status", "--porcelain", "ops"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    print(f"head            {head}")
    print(f"tracked files   {count}")
    print(f"snapshot        {value}")
    if dirty:
        print("WARNING         the working tree has uncommitted changes under ops/")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
