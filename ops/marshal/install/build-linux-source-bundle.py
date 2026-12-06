#!/usr/bin/env python3
"""Build the deterministic, hash-manifested Linux node endpoint source bundle.

This runs as the release user and creates no live state.  The ceremony copies
the completed archive into a root-owned staging directory, records its SHA-256
out of band, and only then invokes the root installer with that exact digest.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
from pathlib import Path

sys.dont_write_bytecode = True


from linux_install_profile import (
    CAPABILITY, CAPACITY, CATALOG, DEFAULT_PROFILE, ENDPOINT, LIBEXEC,
    LOGIN_SHELL, RESTORE, SLICE_PATH, extension_for, settings,
)


from install_profile import package_files, source_package, stamp_worker_package

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def source_rows(args, config):
    worker = args.worker_source
    # The capacity helper source name is fixed until the neutral worker layout
    # is published; until then require its exact source.
    return (
        ("endpoint", worker / "ai-link-codex-task", ENDPOINT, 0o755),
        ("file", worker / "ai-link-verify-capability", CAPABILITY, 0o755),
        ("file", worker / "ai-link-codex-catalog", CATALOG, 0o755),
        ("file", worker / "ai-link-restore-bundle", RESTORE, 0o755),
        ("file", args.capacity_source, CAPACITY, 0o755),
        ("shell", worker / "ai-link-codex-login-shell", LOGIN_SHELL, 0o755),
        ("file", HERE / "ai-link-codex.slice", SLICE_PATH, 0o644),
        ("file", HERE / "verify-ai-link-linux-node.py", config["verify_command"], 0o755),
        ("file", HERE / "install_profile.py", f"{LIBEXEC}/install_profile.py", 0o644),
        ("file", HERE / "linux_install_profile.py", f"{LIBEXEC}/linux_install_profile.py", 0o644),
    )



def checked_file(path: Path) -> bytes:
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SystemExit(f"unsafe bundle source: {path}")
    if info.st_mode & 0o022:
        raise SystemExit(f"writable bundle source: {path}")
    return path.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--worker-source", type=Path, required=True)
    parser.add_argument("--capacity-source", type=Path, required=True)
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--test-profile", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        config = settings(args.profile, test_mode=args.test_profile)
        extension = extension_for(config, test_mode=args.test_profile)
        rows = (source_rows(args, config) if extension is None else
                extension.source_rows(REPO, args.worker_source, args.capacity_source, config))
    except (ValueError, OSError) as error:
        parser.exit(78, f"Linux node profile: {error}\n")
    members: list[dict[str, object]] = []
    payloads: dict[str, bytes] = {}
    package = source_package(HERE.parent)
    for kind, source, target, mode in rows:
        data = checked_file(source)
        bundle_name = f"payload/{Path(target).name}"
        if extension is not None:
            try:
                bundle_name, data = extension.bundle_payload(
                    target, data, repo=REPO, read_source=checked_file, config=config,
                )
            except (ValueError, OSError) as error:
                parser.exit(78, f"Linux node bundle: {error}\n")
        if kind == "endpoint":
            data = stamp_worker_package(data, package.name)
        payloads[bundle_name] = data
        members.append({"kind": kind, "source": bundle_name, "target": target, "mode": mode, "sha256": hashlib.sha256(data).hexdigest()})
    for relative, path in sorted(package_files(package).items()):
        data = checked_file(path)
        bundle_name = f"package/{relative}"
        payloads[bundle_name] = data
        members.append({"kind": "package", "source": bundle_name, "target": f"/usr/local/lib/ai-link/{package.name}/{relative}", "mode": 0o644, "sha256": hashlib.sha256(data).hexdigest()})
    if extension is not None:
        try:
            extension.check_inventory({row["target"] for row in members})
        except ValueError as error:
            parser.exit(78, f"Linux node bundle: {error}\n")
    manifest = json.dumps({"schema_version": 1, "endpoint": config["endpoint_id"], "members": members}, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    payloads["manifest.json"] = manifest
    args.output.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(args.output, flags, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream, tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in ["manifest.json", *sorted(item for item in payloads if item != "manifest.json")]:
                data = payloads[name]
                info = tarfile.TarInfo(name)
                info.size = len(data); info.mode = 0o444; info.uid = 0; info.gid = 0
                info.uname = "root"; info.gname = "root"; info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
        os.fsync(fd)
    finally:
        os.close(fd)
    print(hashlib.sha256(args.output.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
