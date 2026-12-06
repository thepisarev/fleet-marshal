#!/usr/bin/env python3
"""Transfer a legacy Telegram bot identity to the AI-Link owner sidecar.

Export refuses a terminal stdout so the token cannot be printed by accident.
Import validates the real Bot API identity before atomically installing files.
"""

from __future__ import annotations

import argparse
import fcntl
import http.client
import json
import os
import pwd
import stat
import sys
import tempfile
import urllib.request
from pathlib import Path


PLACEHOLDERS = {"", "your_bot_token_here"}


def parse_env(path: Path) -> dict[str, str]:
    if path.is_symlink():
        raise SystemExit(f"refusing symlink env: {path}")
    info = path.stat()
    # Production export runs as root, making this root-only there.  Accepting
    # the invoking UID also keeps the parser testable without a production
    # backdoor or a caller-supplied UID override.
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in (0, os.getuid()):
        raise SystemExit(f"untrusted source env: {path}")
    if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SystemExit(f"source env is not private: {path}")
    result: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip("'\"")
    return result


def export_old(project_env: Path, global_env: Path) -> int:
    if os.isatty(1):
        raise SystemExit("refusing to print a bot token to a terminal; pipe this command directly to import-owner")
    project = parse_env(project_env) if project_env.exists() else {}
    global_values = parse_env(global_env)
    token = project.get("TELEGRAM_BOT_TOKEN", "")
    if token in PLACEHOLDERS:
        token = global_values.get("TELEGRAM_BOT_TOKEN", "")
    allowed = project.get("ALLOWED_USER_IDS") or global_values.get("ALLOWED_USER_IDS", "")
    ids = [int(item.strip()) for item in allowed.split(",") if item.strip()]
    if not token or ":" not in token or not ids:
        raise SystemExit("old bot token/allowlist is incomplete")
    os.write(1, json.dumps({"token": token, "allowed_user_ids": ids}, separators=(",", ":")).encode())
    return 0


def telegram_identity(token: str) -> dict:
    try:
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/getMe",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise SystemExit("Telegram identity response is oversized")
        value = json.loads(raw)
    except SystemExit:
        raise
    except (http.client.InvalidURL, OSError, ValueError):
        # urllib exceptions include their URL, and the token is part of the Bot
        # API URL.  Never chain or print that exception.
        raise SystemExit("cannot validate Telegram bot identity") from None
    if not value.get("ok") or not isinstance(value.get("result"), dict):
        raise SystemExit("Telegram rejected the transferred bot token")
    return value["result"]


def open_destination_directory(parent: Path) -> int:
    parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise SystemExit(f"cannot safely open destination directory: {parent}") from None
    parent_info = os.fstat(fd)
    if (
        parent_info.st_uid != 0
        or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        os.close(fd)
        raise SystemExit(f"untrusted destination directory: {parent}")
    return fd


def destination_exists(path: Path) -> bool:
    try:
        existing = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1:
        raise SystemExit(f"refusing linked/non-regular destination: {path}")
    return True


def atomic_private(path: Path, data: bytes, uid: int, gid: int, directory: int) -> None:
    destination_exists(path)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o400)
        os.fchown(fd, uid, gid)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise SystemExit("private configuration write ended early")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
        os.fsync(directory)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def check_config_destination(path: Path, replace_existing: bool) -> None:
    if destination_exists(path) and not replace_existing:
        raise SystemExit(f"owner config already exists at {path}. Pass --replace-existing to reimport.")


def import_owner(
    config_path: Path, token_path: Path, expected_username: str, *, replace_existing: bool = False
) -> int:
    if os.geteuid() != 0:
        raise SystemExit("import-owner must run as root")
    if any(not path.is_absolute() or ".." in path.parts for path in (config_path, token_path)):
        raise SystemExit("config and token destinations must be absolute normalized paths")
    if config_path == token_path:
        raise SystemExit("config and token destinations must be distinct")
    check_config_destination(config_path, replace_existing)
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise SystemExit("migration payload is oversized")
    try:
        value = json.loads(raw)
        token = value["token"]
        ids = value["allowed_user_ids"]
    except (ValueError, KeyError, TypeError) as error:
        raise SystemExit("migration payload is malformed") from error
    if not isinstance(token, str) or not isinstance(ids, list) or not ids or any(not isinstance(item, int) or item <= 0 for item in ids):
        raise SystemExit("migration payload fields are invalid")
    identity = telegram_identity(token)
    if (
        not isinstance(identity.get("id"), int)
        or identity["id"] <= 0
        or not isinstance(identity.get("username"), str)
        or identity["username"].casefold() != expected_username.lstrip("@").casefold()
    ):
        raise SystemExit("token belongs to a different Telegram username")
    account = pwd.getpwnam("ai-link-owner")
    config = {
        "token_file": str(token_path),
        "expected_bot_id": identity["id"],
        "expected_username": identity["username"],
        "allowed_user_ids": sorted(set(ids)),
        "allowed_chat_ids": sorted(set(ids)),
        "state_path": "/var/lib/ai-link-owner-telegram/state.sqlite3",
        "owner_key": "/var/lib/ai-link-owner/ingress.key",
        "owner_gateway": "/usr/local/libexec/ai-link/ai-link-owner-gateway",
        "owner_outbox": "/var/lib/ai-link-owner-telegram/owner-rpc",
        "poll_timeout": 30,
        "request_timeout": 45,
        "watch_interval": 5,
        "max_updates_per_poll": 20,
        "max_outbound_per_tick": 8,
    }
    token_data = token.encode("ascii") + b"\n"
    config_data = json.dumps(config, ensure_ascii=False, indent=2).encode() + b"\n"
    config_dir = open_destination_directory(config_path.parent)
    try:
        # Serialize the check and both writes with other imports to this directory.
        fcntl.flock(config_dir, fcntl.LOCK_EX)
        check_config_destination(config_path, replace_existing)
        token_dir = open_destination_directory(token_path.parent)
        try:
            atomic_private(token_path, token_data, account.pw_uid, account.pw_gid, token_dir)
        finally:
            os.close(token_dir)
        atomic_private(config_path, config_data, account.pw_uid, account.pw_gid, config_dir)
    finally:
        os.close(config_dir)
    print(f"validated @{identity['username']} ({identity['id']}); installed private owner config")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    export = sub.add_parser("export-old")
    export.add_argument("--project-env", required=True)
    export.add_argument("--global-env", required=True)
    install = sub.add_parser("import-owner")
    install.add_argument("--config", default="/etc/ai-link/telegram-owner.json")
    install.add_argument("--token", default="/etc/ai-link/telegram-owner.token")
    install.add_argument("--expected-username", required=True)
    install.add_argument("--replace-existing", action="store_true", help="replace the existing owner config and token")
    args = parser.parse_args()
    if args.command == "export-old":
        return export_old(Path(args.project_env), Path(args.global_env))
    return import_owner(
        Path(args.config), Path(args.token), args.expected_username, replace_existing=args.replace_existing
    )


if __name__ == "__main__":
    raise SystemExit(main())
