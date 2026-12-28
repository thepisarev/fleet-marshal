"""The runner's bounded view of accepted node reports."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path

from .authority import _atomic_write
from .errors import AiLinkError
from .events import MAX_ATTEMPTS_LIMIT
from .node_books import DIR_FLAGS, read_record
from .pushed_results import (
    DIR_MODE, FILE_MODE, control_owner, in_share, open_shared_directory, read_share, shared_owned,
)
from .result_transfer import PushedResultError
from .util import NAME_RE, TASK_ID_RE, canonical_json

CONFIG = Path("/etc/ai-link/node-reports.json")
DIRECTORY = "node-reports"
MAX_BYTES = 256 * 1024
MAX_AGE = 60


class NodeReportPublisher:
    def __init__(self, directory, logger):
        self.directory = directory
        self.logger = logger
        self.warned = set()

    def publish(self, principal, received_at, running):
        # ShadowReports calls this under its existing lock, in report order.
        if not read_share(CONFIG):
            return
        try:
            raw = canonical_json({"received_at": received_at, "running": list(running)}) + b"\n"
            if len(raw) > MAX_BYTES:
                raise PushedResultError("oversized")
            owner = control_owner()
            with open_shared_directory(self.directory, owner):
                _atomic_write(self.directory / (principal + ".json"), raw, mode=FILE_MODE, group=owner[1])
        except (OSError, KeyError, ValueError, AiLinkError) as error:
            kind = (type(error).__name__, getattr(error, "errno", None))
            if isinstance(error, PushedResultError):
                kind = (type(error).__name__, str(error))
            if kind not in self.warned:
                self.warned.add(kind)
                self.logger.warning("node report publication failed: %s %s", *kind)


def _object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate node report fields")
    return value


def _attempt_key(key):
    if not isinstance(key, str):
        return False
    task, _, attempt = key.rpartition(".")
    return (TASK_ID_RE.fullmatch(task) is not None and attempt.isascii() and attempt.isdecimal()
            and len(attempt) <= 2 and not attempt.startswith("0") and int(attempt) <= MAX_ATTEMPTS_LIMIT)


class NodeReportTick:
    def __init__(self, directory):
        self.directory = directory
        self.share = read_share(CONFIG)
        self.views = {}
        self.real_reasons = {}

    def includes(self, task):
        return in_share(task, self.share)

    def _read(self, principal):
        identity = principal.split("@")
        if len(identity) != 2 or not all(NAME_RE.fullmatch(part) for part in identity):
            return "unreadable", None
        name = principal + ".json"
        try:
            # Open the directory in one step: its parent grants search only.
            parent = os.open(self.directory, DIR_FLAGS)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "unreadable", None
        try:
            owner = control_owner()
            if not shared_owned(parent, DIR_MODE, owner):
                return "unreadable", None
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return "absent", None
            raw = read_record(parent, name, MAX_BYTES, mode=FILE_MODE, owner=owner)
            if raw is not None:
                view = json.loads(raw, object_pairs_hook=_object)
                if isinstance(view, dict) and set(view) == {"received_at", "running"}:
                    stamp, running = view["received_at"], view["running"]
                    if (type(stamp) in (int, float) and math.isfinite(stamp) and stamp >= 0
                            and isinstance(running, list) and all(map(_attempt_key, running))
                            and len(set(running)) == len(running)):
                        return None, (stamp, set(running))
        except (OSError, KeyError, ValueError, OverflowError, RecursionError):
            pass  # The caller counts the unreadable view and polls normally.
        finally:
            os.close(parent)
        return "unreadable", None

    def reason(self, principal, task, attempt, now):
        if principal not in self.views:
            self.views[principal] = self._read(principal)
        reason, view = self.views[principal]
        if reason is not None:
            return reason
        stamp, running = view
        if not 0 <= now - stamp <= MAX_AGE:
            return "stale"
        return None if f"{task}.{attempt}" in running else "absent"
