#!/usr/bin/env python3
"""Handle the user side of a coordinator install transaction after dropping root."""
import argparse
import contextlib
import errno
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import stat
import sys

ABSENT = b"AI-LINK-ABSENT-v1\n"


def drop_privileges(user, group):
    account = pwd.getpwnam(user)
    gid = grp.getgrnam(group).gr_gid
    if not account.pw_uid or not gid:
        raise ValueError("executor must be unprivileged")
    os.setgroups([])
    os.setgid(gid)
    os.setuid(account.pw_uid)


@contextlib.contextmanager
def directory(home, parts, create, created):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with contextlib.ExitStack() as stack:
        fd = os.open(home, flags)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("unsafe executor home")
        for index, part in enumerate(parts):
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    created.append(index)
            fd = os.open(part, flags, dir_fd=fd)
            stack.callback(os.close, fd)
            # Older root installations may own intermediate directories. The
            # executor can traverse those, but cannot change their metadata.
            info = os.fstat(fd)
            owners = (os.getuid(),) if index == len(parts) - 1 else (0, os.getuid())
            if info.st_uid not in owners or info.st_mode & 0o022:
                raise ValueError("unsafe executor directory: " + part)
            if index in created:
                os.fchown(fd, -1, os.getgid())
                os.fchmod(fd, 0o755)
        yield fd


def contents(fd, name):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as src:
        info = os.fstat(src.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & (stat.S_ISUID | stat.S_ISGID)):
            raise ValueError("unsafe installed file: " + name)
        data = src.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError("oversized installed file: " + name)
        return data, stat.S_IMODE(info.st_mode), info.st_gid


def replace(fd, name, data, mode, gid):
    tmp = ".ai-link-install-" + secrets.token_hex(16)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                           dir_fd=fd), "wb") as out:
        try:
            out.write(data)
            out.flush()
            if os.fstat(out.fileno()).st_gid != gid:
                os.fchown(out.fileno(), -1, gid)
            os.fchmod(out.fileno(), mode)
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass


def remove_created(home, parts, created):
    for index in reversed(created):
        with directory(home, parts[:index], False, []) as fd:
            try:
                os.rmdir(parts[index], dir_fd=fd)
            except OSError as error:
                if error.errno != errno.ENOTEMPTY:
                    raise


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["install", "rollback", "verify"])
    p.add_argument("user")
    p.add_argument("group")
    p.add_argument("home", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("backup", type=Path)
    p.add_argument("source", nargs="?", type=Path)
    p.add_argument("mode", nargs="?", type=lambda mode: int(mode, 8))
    p.add_argument("validation", nargs="?")
    p.add_argument("--test-root", action="store_true")
    p.add_argument("--expected-mode", type=lambda mode: int(mode, 8))
    args = p.parse_args()
    relative = args.destination.relative_to(args.home)
    if ".." in relative.parts:
        raise ValueError("unexpected destination")
    parts = relative.parts[:-1]
    name = relative.name
    metadata = args.backup.with_suffix(".json")

    # Sources and rollback slots belong to the installer and may be inaccessible
    # to the executor. Open only these trusted paths before changing identity.
    with contextlib.ExitStack() as stack:
        if args.action == "install":
            data = args.source.read_bytes()
            if args.validation == "json":
                json.loads(data)
            if args.validation == "python":
                compile(data, str(args.source), "exec")
            backup = stack.enter_context(args.backup.open("xb"))
            journal = stack.enter_context(metadata.open("x"))
        elif args.action == "rollback":
            old = args.backup.read_bytes()
            mode, gid, created = json.loads(metadata.read_text())

        if args.test_root:
            args.home.mkdir(parents=True, exist_ok=True)
        else:
            drop_privileges(args.user, args.group)

        if args.action == "install":
            created = []
            try:
                with directory(args.home, parts, True, created) as fd:
                    try:
                        old, mode, gid = contents(fd, name)
                    except FileNotFoundError:
                        old, mode, gid = ABSENT, None, None
                    backup.write(old)
                    backup.flush()
                    json.dump([mode, gid, created], journal)
                    journal.flush()
                    replace(fd, name, data, args.mode, os.getgid())
            except Exception:
                remove_created(args.home, parts, created)
                raise
            print(hashlib.sha256(data).hexdigest())
        elif args.action == "verify":
            with directory(args.home, parts, False, []) as fd:
                data, mode, gid = contents(fd, name)
                if args.expected_mode is not None and mode != args.expected_mode:
                    raise ValueError("unexpected installed file mode: " + name)
                if gid != os.getgid():
                    raise ValueError("unexpected installed file group: " + name)
            print(hashlib.sha256(data).hexdigest())
        else:
            with directory(args.home, parts, False, []) as fd:
                if mode is None:
                    os.unlink(name, dir_fd=fd)
                else:
                    replace(fd, name, old, mode, gid)
            remove_created(args.home, parts, created)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit("user file installation failed: " + str(error))
