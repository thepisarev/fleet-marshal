"""Best-effort delivery of a frozen result. The ledger remains authoritative."""

from __future__ import annotations

import base64
import grp
import json
import os
import pwd
import shutil
import stat
import tempfile
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .authority import _atomic_write
from .errors import AiLinkError
from .node_books import directory, read_record, root_directory
from .result_transfer import (
    MAX_MANIFEST_BYTES,
    PushedResultError,
    check_pushed_file,
    parse_pushed_manifest,
)
from .util import TASK_ID_RE, parse_iso, require_storage_space, sha256

CONFIG = Path("/etc/ai-link/pushed-results.json")
DIRECTORY = "pushed-results"
DIR_MODE, FILE_MODE = 0o750, 0o640
MAX_ENTRIES, MAX_BYTES, MAX_AGE = 200, 200 * 1024 * 1024, 3600
#: The node needs 11 to 18 s after the reported end to write and seal the result; asking earlier finds nothing.
RESULT_WAIT_SECONDS = 30


def control_owner():
    return pwd.getpwnam("ai-link-control").pw_uid, grp.getgrnam("ai-link-control-client").gr_gid


def read_share(path):
    try:
        with root_directory(path.parent) as parent:
            if parent is None:
                return 0
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if info.st_uid != 0 or info.st_mode & 0o022:
                return 0
            raw = read_record(parent, path.name, 256, mode=stat.S_IMODE(info.st_mode),
                              owner=(0, info.st_gid))
        pairs = json.loads(raw, object_pairs_hook=tuple) if raw is not None else None
    except (OSError, ValueError, RecursionError):
        return 0
    if type(pairs) is tuple and len(pairs) == 1:
        key, share = pairs[0]
        if key == "share" and type(share) is int and 0 <= share <= 100:
            return share
    return 0


def in_share(task, share):
    return share > 0 and int(sha256(task.encode())[:8], 16) % 100 < share


def _decode(value, maximum):
    if not isinstance(value, str) or len(value) > 4 * ((maximum + 2) // 3):
        raise PushedResultError("invalid-base64-size")
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise PushedResultError("invalid-base64") from error
    if len(data) > maximum:
        raise PushedResultError("wrong-size")
    return data


def decode_delivery(request):
    if not isinstance(request, dict) or set(request) != {"task", "attempt", "manifest", "files"}:
        raise PushedResultError("invalid-result-fields")
    task, attempt = request["task"], request["attempt"]
    if not isinstance(task, str) or not TASK_ID_RE.fullmatch(task) or type(attempt) is not int or attempt != 1:
        raise PushedResultError("invalid-result-identity")
    raw = _decode(request["manifest"], MAX_MANIFEST_BYTES)
    proof = parse_pushed_manifest(raw, task, attempt)
    files = request["files"]
    if not isinstance(files, dict) or set(files) != {item.name for item in proof.files}:
        raise PushedResultError("wrong-file-set")
    data = {item.name: check_pushed_file(item, _decode(files[item.name], item.bytes)) for item in proof.files}
    return task, {**data, "manifest.json": raw}


def shared_owned(fd, mode, owner):
    info = os.fstat(fd)
    return stat.S_IMODE(info.st_mode) == mode and (info.st_uid, info.st_gid) == owner


@contextmanager
def open_shared_directory(path, owner):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    with directory(path) as parent:
        if parent is None:
            raise PushedResultError("unsafe-inbox")
        # Recover a first initialization interrupted before it was shared.
        info = os.fstat(parent)
        if info.st_uid == owner[0] and stat.S_IMODE(info.st_mode) == 0o700:
            os.fchown(parent, -1, owner[1])
            os.fchmod(parent, DIR_MODE)
            os.fsync(parent)
            with directory(path.parent) as ancestor:
                if ancestor is None:
                    raise PushedResultError("unsafe-inbox-parent")
                os.fsync(ancestor)
        if not shared_owned(parent, DIR_MODE, owner):
            raise PushedResultError("unsafe-inbox")
        yield parent


def _lease_live(state, now):
    try:
        return bool(state.lease and parse_iso(state.lease["expires_at"]).timestamp() > now)
    except (AiLinkError, KeyError, TypeError, ValueError):
        return False


class PushedResultInbox:
    def __init__(self, directory, store, logger, *, config=CONFIG, clock=time.time, owner=control_owner):
        self.directory = directory
        self.store = store
        self.logger = logger
        self.config = config
        self.clock = clock
        self.owner = owner
        self.lock = threading.Lock()

    def enabled(self):
        return read_share(self.config) > 0

    def _running(self, task, principal):
        state = self.store._projection_unlocked().get(task)
        return (state is not None and state.status == "running" and state.attempt == 1
                and "@".join(state.active_provider_identity()) == principal
                and _lease_live(state, self.clock())
                and not any(result["attempt"] == 1 for result in state.results.values()))

    def _prune(self):
        cutoff = self.clock() - MAX_AGE
        entries, total = 0, 0
        for path in self.directory.iterdir():
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise PushedResultError("unsafe-inbox-entry")
            task, suffix = path.name.rsplit(".", 1) if "." in path.name else ("", "")
            if path.name.startswith(".tmp-") or (
                suffix == "1" and TASK_ID_RE.fullmatch(task) and info.st_mtime < cutoff
            ):
                shutil.rmtree(path)
                continue
            if suffix != "1" or not TASK_ID_RE.fullmatch(task):
                raise PushedResultError("unsafe-inbox-entry")
            entries += 1
            for file in path.iterdir():
                info = file.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise PushedResultError("unsafe-inbox-entry")
                total += info.st_size
        return entries, total

    def receive(self, principal, request):
        skipped = {"ok": True, "stored": False}
        if not self.enabled():
            return skipped
        task, data = decode_delivery(request)
        with self.lock:
            with self.store.lock:
                running = self._running(task, principal)
            if running:
                return self._store(task, principal, self.owner(), data)
            if self.directory.exists():
                try:
                    with open_shared_directory(self.directory, self.owner()):
                        self._prune()
                except (PushedResultError, OSError, KeyError) as error:
                    self.logger.warning("pushed result pruning failed: %s", type(error).__name__)
            return skipped

    def _store(self, task, principal, owner, data):
        skipped = {"ok": True, "stored": False}
        with open_shared_directory(self.directory, owner) as parent:
            entries, total = self._prune()
            key = task + ".1"
            with directory(key, parent) as existing:
                if existing is not None:
                    same = (shared_owned(existing, DIR_MODE, owner)
                            and set(os.listdir(existing)) == set(data)
                            and all(read_record(existing, name, len(body), mode=FILE_MODE, owner=owner) == body
                                    for name, body in data.items()))
                    if same:
                        os.fsync(parent)
                        with self.store.lock:
                            return {"ok": True, "stored": bool(self._running(task, principal))}
                    self.logger.warning("conflicting pushed result: task=%s principal=%s", task, principal)
                    raise PushedResultError("conflicting-result")
            size = sum(map(len, data.values()))
            if entries >= MAX_ENTRIES or total + size > MAX_BYTES:
                raise PushedResultError("inbox-capacity")
            require_storage_space(self.directory, size)
            with tempfile.TemporaryDirectory(prefix=".tmp-", dir=self.directory) as temporary:
                staged = Path(temporary)
                for name, body in data.items():  # manifest last
                    _atomic_write(staged / name, body, mode=FILE_MODE, group=owner[1])
                with directory(staged) as fd:
                    os.fchown(fd, -1, owner[1])
                    os.fchmod(fd, DIR_MODE)
                    os.fsync(fd)
                # Stage outside the ledger lock, then fence publication against
                # lease expiry, reassignment and a concurrently recorded result.
                with self.store.lock:
                    if not self._running(task, principal):
                        return skipped
                    os.rename(staged.name, key, src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
        return {"ok": True, "stored": True}


class PushedResult:
    def __init__(self, fd, owner, raw, proof):
        self.fd, self.owner, self.raw = fd, owner, raw
        self.files = {item.name: item for item in proof.files}
        self.bytes = {}

    def validate_layout(self):
        if set(os.listdir(self.fd)) != {"manifest.json", *self.files}:
            raise PushedResultError("wrong-file-set")
        # Empty files are verified by the engine's digest check without a
        # range request, so also verify that their inodes are present and safe.
        for item in self.files.values():
            if not item.bytes:
                self.fetch(item.name, 0, 0)

    def fetch(self, name, offset, length):
        item = self.files[name]
        if name not in self.bytes:
            self.bytes[name] = check_pushed_file(
                item, read_record(self.fd, name, item.bytes, mode=FILE_MODE, owner=self.owner)
            )
        return self.bytes[name][offset:offset + length]


@dataclass
class ResultDelivery:
    source: str | None = None
    recorded_at: str | None = None


class PushedResultReader:
    def __init__(self, directory, logger, *, config=CONFIG, owner=control_owner):
        self.directory = directory
        self.logger = logger
        self.config = config
        self.owner = owner
        self.lock = threading.Lock()
        self.unusable = {}
        self.ignored = Counter()
        self.counts = Counter()
        self.delays = {source: deque(maxlen=200) for source in ("pushed", "ssh")}

    def includes(self, task):
        return in_share(task, read_share(self.config))

    def should_wait(self, task):
        if self._unusable(task):
            return False
        try:
            (self.directory / (task + ".1")).lstat()
        except FileNotFoundError:
            return True
        except OSError:
            pass
        return False

    def _unusable(self, task):
        with self.lock:
            return self.unusable.get(task, 0) > time.monotonic()

    def ignore(self, task, reason):
        with self.lock:
            now = time.monotonic()
            if self.unusable.get(task, 0) > now:
                return
            self.unusable = {key: until for key, until in self.unusable.items() if until > now}
            self.unusable[task] = now + MAX_AGE
            self.ignored[reason] += 1
        self.logger.warning("ignored pushed result: task=%s reason=%s", task, reason)

    def open(self, stack, task, expected_packet):
        if self._unusable(task):
            return None
        reason = "unsafe-entry"
        try:
            # The runner may pass through the coordinator's directory but not list it, so the path is
            # opened as one. Its ancestors belong to root and the coordinator; the inbox is checked below.
            with directory(self.directory) as parent:
                if parent is None:
                    if self.directory.exists():
                        raise PushedResultError("unreadable-inbox")
                    return None
                try:
                    info = os.stat(task + ".1", dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    return None
                if time.time() - info.st_mtime > MAX_AGE:
                    raise PushedResultError("expired-entry")
                owner = self.owner()
                if not shared_owned(parent, DIR_MODE, owner):
                    raise PushedResultError(reason)
                fd = stack.enter_context(directory(task + ".1", parent))
                if fd is None or not shared_owned(fd, DIR_MODE, owner):
                    raise PushedResultError(reason)
                raw = read_record(fd, "manifest.json", MAX_MANIFEST_BYTES, mode=FILE_MODE, owner=owner)
                if raw is None:
                    raise PushedResultError("unreadable-manifest")
                proof = parse_pushed_manifest(raw, task, 1)
                if proof.packet_sha256 != expected_packet:
                    raise PushedResultError("wrong-packet")
                return PushedResult(fd, owner, raw, proof)
        except PushedResultError as error:
            reason = str(error)
        except (OSError, KeyError):
            pass
        self.ignore(task, reason)
        return None

    def recorded(self, source, state, recorded_at):
        try:
            ended = reported_end(state)
            recorded = parse_iso(recorded_at)
            delay = (recorded - ended).total_seconds() if ended is not None else None
        except (AiLinkError, KeyError, TypeError, ValueError):
            delay = None
        with self.lock:
            self.counts[source] += 1
            if delay is not None and delay >= 0:
                self.delays[source].append(delay)

    def status(self):
        with self.lock:
            return {
                "pushed": self.counts["pushed"], "ssh_in_share": self.counts["ssh"],
                "ignored": dict(self.ignored),
                "end_to_recorded_seconds": {key: list(values) for key, values in self.delays.items()},
            }


def reported_end(state):
    live = state.live
    if (isinstance(live, dict) and live.get("attempt") == state.attempt
            and live.get("phase") in {"completed", "failed", "interrupted"}):
        return parse_iso(live["updated_at"], "live.updated_at")
    return None
