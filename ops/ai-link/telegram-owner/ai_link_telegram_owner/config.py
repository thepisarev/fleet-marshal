"""Strict, file-only configuration for the Telegram owner principal."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Config:
    token_file: Path
    expected_bot_id: int
    expected_username: str
    allowed_user_ids: frozenset[int]
    allowed_chat_ids: frozenset[int]
    state_path: Path
    owner_key: Path
    owner_gateway: Path
    owner_outbox: Path
    poll_timeout: int = 30
    request_timeout: int = 45
    watch_interval: int = 5
    max_updates_per_poll: int = 20
    max_outbound_per_tick: int = 8


_FIELDS = {
    "token_file",
    "expected_bot_id",
    "expected_username",
    "allowed_user_ids",
    "allowed_chat_ids",
    "state_path",
    "owner_key",
    "owner_gateway",
    "owner_outbox",
    "poll_timeout",
    "request_timeout",
    "watch_interval",
    "max_updates_per_poll",
    "max_outbound_per_tick",
}


def check_private_metadata(
    path: Path, info: os.stat_result, *, owner: tuple[int, int] | None = None
) -> None:
    """Require exact UID/GID and mode 0400 when an owner is specified."""
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ConfigError(f"configuration must be a single-link regular file: {path}")
    if owner is not None:
        if (info.st_uid, info.st_gid) != owner or stat.S_IMODE(info.st_mode) != 0o400:
            raise ConfigError(f"wrong private prerequisite metadata: {path}")
    else:
        if info.st_uid not in (0, os.getuid()):
            raise ConfigError(f"configuration has an untrusted owner: {path}")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigError(f"configuration must be mode 0400/0600: {path}")


def _read_private(
    path: Path, *, limit: int, owner: tuple[int, int] | None = None
) -> bytes:
    if path.is_symlink():
        raise ConfigError(f"refusing symlink: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ConfigError(f"cannot safely read {path}: {error}") from error
    try:
        before = os.fstat(fd)
        check_private_metadata(path, before, owner=owner)
        if before.st_size > limit:
            raise ConfigError(f"configuration is oversized: {path}")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ConfigError(f"configuration changed while being read: {path}")
    finally:
        os.close(fd)
    if len(data) != before.st_size:
        raise ConfigError(f"configuration ended early: {path}")
    return bytes(data)


def load_token(path: Path, *, owner: tuple[int, int] | None = None) -> str:
    token = _read_private(path, limit=256, owner=owner).decode("ascii", "strict").strip()
    if not token or ":" not in token or any(ch.isspace() for ch in token):
        raise ConfigError("Telegram token file is malformed")
    return token


def _positive_int(value: Any, name: str, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ConfigError(f"{name} must be an integer in {low}..{high}")
    return value


def _ids(value: Any, name: str) -> frozenset[int]:
    if not isinstance(value, list) or not value or len(value) > 8:
        raise ConfigError(f"{name} must be a non-empty list of at most 8 numeric IDs")
    result = frozenset(_positive_int(item, name, 1, 2**63 - 1) for item in value)
    if len(result) != len(value):
        raise ConfigError(f"{name} contains duplicates")
    return result


def load_config(
    path: Path | str, *, validate_token: bool = True, owner: tuple[int, int] | None = None
) -> Config:
    source = Path(path)
    try:
        value = json.loads(_read_private(source, limit=64 * 1024, owner=owner).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ConfigError("owner bot config is not UTF-8 JSON") from error
    if not isinstance(value, dict) or set(value) - _FIELDS:
        raise ConfigError("owner bot config has unknown fields")
    required = _FIELDS - {
        "poll_timeout",
        "request_timeout",
        "watch_interval",
        "max_updates_per_poll",
        "max_outbound_per_tick",
    }
    missing = required - set(value)
    if missing:
        raise ConfigError("owner bot config is missing: " + ", ".join(sorted(missing)))
    username = value["expected_username"]
    if not isinstance(username, str) or not username or len(username.encode()) > 64:
        raise ConfigError("expected_username is malformed")
    paths: dict[str, Path] = {}
    for field in ("token_file", "state_path", "owner_key", "owner_gateway", "owner_outbox"):
        if not isinstance(value[field], str):
            raise ConfigError(f"{field} must be an absolute path")
        candidate = Path(value[field])
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise ConfigError(f"{field} must be an absolute normalized path")
        paths[field] = candidate
    config = Config(
        token_file=paths["token_file"],
        expected_bot_id=_positive_int(value["expected_bot_id"], "expected_bot_id", 1, 2**63 - 1),
        expected_username=username.lstrip("@"),
        allowed_user_ids=_ids(value["allowed_user_ids"], "allowed_user_ids"),
        allowed_chat_ids=_ids(value["allowed_chat_ids"], "allowed_chat_ids"),
        state_path=paths["state_path"],
        owner_key=paths["owner_key"],
        owner_gateway=paths["owner_gateway"],
        owner_outbox=paths["owner_outbox"],
        poll_timeout=_positive_int(value.get("poll_timeout", 30), "poll_timeout", 1, 50),
        request_timeout=_positive_int(value.get("request_timeout", 45), "request_timeout", 5, 120),
        watch_interval=_positive_int(value.get("watch_interval", 5), "watch_interval", 2, 60),
        max_updates_per_poll=_positive_int(value.get("max_updates_per_poll", 20), "max_updates_per_poll", 1, 100),
        max_outbound_per_tick=_positive_int(value.get("max_outbound_per_tick", 8), "max_outbound_per_tick", 1, 32),
    )
    if validate_token:
        load_token(config.token_file, owner=owner)
    return config
