"""Passive Pro attempt inventory and its best-effort shadow publisher."""

from __future__ import annotations

import base64
import ctypes
import errno
import json
import os
import re
import sqlite3
import stat
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .agent_protocol import ATTEMPT_RESULT, ATTEMPTS_SHADOW, MAX_SHADOW_BYTES, build_request, parse_response
from .errors import AiLinkError
from .events import MAX_ATTEMPTS_LIMIT
from .pro_retention import TERMINAL_NAME
from .result_transfer import (
    FROZEN_RESULT_FILES, MAX_MANIFEST_BYTES, PushedResultError, TerminalManifest,
    check_pushed_file, parse_pushed_manifest,
)
from .util import HEX64_RE, TASK_ID_RE, canonical_json, sha256

DAY = 86400
FINISHED = ("cleaned", "removed")
#: Attempts that can still move without the center. An old one never cleaned must not keep the fast pace.
MOVING = ("starting", "accepted", "running", "lost")
PHASES = frozenset((*FINISHED, "starting", "accepted", "running", "lost", "ended", "sealed", "conflict"))
ROW_FIELDS = ("task", "attempt", "payload_sha256", "phase", "result_sha256", "first_seen", "last_change")
ATTEMPT = re.compile(r"attempt-([1-9][0-9]?)")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_LIMIT = 1024 * 1024
UNSAFE = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EACCES, errno.EPERM}


class ProcessInfo(ctypes.Structure):
    # Darwin struct proc_bsdinfo (PROC_PIDTBSDINFO).
    _fields_ = [(name, ctypes.c_uint32) for name in (
        "flags", "status", "xstatus", "pid", "ppid", "uid", "gid", "ruid",
        "rgid", "svuid", "svgid", "reserved")]
    _fields_ += [("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32)]
    _fields_ += [(name, ctypes.c_uint32) for name in ("nfiles", "pgid", "jobc", "tdev", "tpgid")]
    _fields_ += [("nice", ctypes.c_int32), ("seconds", ctypes.c_uint64), ("microseconds", ctypes.c_uint64)]


def endpoint_boot():
    if sys.platform != "darwin":
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    sysctl = ctypes.CDLL(None, use_errno=True).sysctlbyname
    value = ctypes.create_string_buffer(64)
    size = ctypes.c_size_t(len(value))
    if sysctl(b"kern.bootsessionuuid", value, ctypes.byref(size), None, 0):
        raise OSError(ctypes.get_errno(), "cannot read boot UUID")
    # The endpoint hashes the original sysctl output, including its LF.
    uuid.UUID(value.value.decode("ascii"))
    return sha256(value.value + b"\n")


def passive_process_start(pid):
    if sys.platform != "darwin":
        return None  # Only Darwin is a producer. A live PID elsewhere is ambiguous.
    proc_pidinfo = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo
    info = ProcessInfo()
    size = ctypes.sizeof(info)
    proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    if proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) != size or info.pid != pid or not info.seconds:
        return None
    return sha256(time.asctime(time.localtime(info.seconds)).encode("ascii"))


@contextmanager
def directory(path, parent=None):
    try:
        fd = os.open(path, DIR_FLAGS, dir_fd=parent)
    except OSError as error:
        if error.errno not in UNSAFE:
            raise
        yield None
        return
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def root_directory(path):
    # O_NOFOLLOW applies to the final component of an open. Walk the ancestors
    # with descriptors too, since the task tree is writable by the executor.
    with directory(path.anchor) as root:
        fd = os.dup(root)
        try:
            for part in path.parts[1:]:
                try:
                    child = os.open(part, DIR_FLAGS, dir_fd=fd)
                except OSError as error:
                    if error.errno not in UNSAFE:
                        raise
                    yield None
                    return
                os.close(fd)
                fd = child
            yield fd
        finally:
            os.close(fd)


def read_record(parent, name, limit=READ_LIMIT, *, mode=None, owner=None):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as error:
        if error.errno not in UNSAFE | {errno.ENXIO}:
            raise
        return None
    # Only a regular file may become a stream: opening one on a directory fails and leaves the descriptor.
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit
                or (mode is not None and stat.S_IMODE(before.st_mode) != mode)
                or (owner is not None and (before.st_uid, before.st_gid) != owner)):
            return None
        data = stream.read(limit + 1)
        after = os.fstat(fd)
        if (len(data) == before.st_size
                and (before.st_mtime_ns, before.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns)):
            return data
    return None


def object_record(raw):
    try:
        value = json.loads(raw) if raw else None
        return value if isinstance(value, dict) else {}
    except (ValueError, RecursionError):
        return {}


def digest_field(value):
    return value if isinstance(value, str) and HEX64_RE.fullmatch(value) else None


def terminal_names(fd):
    return sorted(name for name in os.listdir(fd)
                  if name.startswith("terminal-") and not name.endswith(".tmp"))


class NodeBooks:
    def __init__(self, database, tasks_root, *, clock=time.time, process_start=passive_process_start):
        self.root = Path(tasks_root).absolute()
        if ".." in self.root.parts:
            raise ValueError("attempt root must be a lexical path")
        self.clock = clock
        self.process_start = process_start
        self.boot = None
        self.complete = False
        self.scan_since = self.clock()
        self.missing_pids = set()
        # SQLite sidecars inherit the private database's mode.
        fd = os.open(database, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise OSError("unsafe node books database")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        self.db = sqlite3.connect(database)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS instance (id TEXT NOT NULL, counter INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts (
                    task TEXT NOT NULL, attempt INTEGER NOT NULL, payload_sha256 TEXT,
                    phase TEXT NOT NULL, result_sha256 TEXT, first_seen INTEGER NOT NULL,
                    last_change INTEGER NOT NULL, PRIMARY KEY (task, attempt)
                );
            """)
            # NULL is untracked, 0 is pending, 1 is acknowledged, -1 uses SSH.
            if "result_delivery" not in {row[1] for row in self.db.execute("PRAGMA table_info(attempts)")}:
                with self.db:
                    self.db.execute("BEGIN")
                    self.db.execute("ALTER TABLE attempts ADD COLUMN result_delivery INTEGER")
                    self.db.execute("""
                        UPDATE attempts SET result_delivery = 0 WHERE attempt = 1
                        AND phase IN ('starting', 'accepted', 'running', 'lost')
                    """)
            self.db.execute("""
                CREATE INDEX IF NOT EXISTS pending_result_delivery ON attempts(task)
                WHERE result_delivery = 0
                AND phase IN ('starting', 'accepted', 'running', 'lost', 'ended', 'sealed')
            """)
            with self.db:
                self.db.execute("INSERT INTO instance SELECT ?, 0 WHERE NOT EXISTS (SELECT 1 FROM instance)",
                                (str(uuid.uuid4()),))
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def _pid_live(self, fd, prefix):
        pid_file = read_record(fd, prefix + ".pid", 32)
        if pid_file is None:
            # A vanished file is ordinary. An unsafe file is indeterminate.
            try:
                os.stat(prefix + ".pid", dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            return None
        pid_text = pid_file.strip()
        if not pid_text.isdigit() or not 0 < int(pid_text) < 2**31:
            return None
        pid = int(pid_text)
        boot = read_record(fd, prefix + ".boot", 128)
        start = read_record(fd, prefix + ".start", 128)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return None
        if not boot or not start:
            return None
        if not re.fullmatch(rb"[0-9a-f]{64}", start.strip()):
            return None
        if self.boot is None:
            self.boot = endpoint_boot()
        boot_id = self.boot.encode("ascii")
        if boot.strip() != boot_id:
            # A partial write of the boot witness cannot prove a dead PID.
            return False if len(boot.strip()) == len(boot_id) else None
        observed = self.process_start(pid)
        return None if observed is None else observed.encode("ascii") == start.strip()

    def _sealed(self, fd, key, payload):
        names = terminal_names(fd)
        # The endpoint refuses multiple published generations. A shadow scan
        # cannot validate artifacts or repair modes, so report no seal here.
        if len(names) != 1 or not (match := TERMINAL_NAME.fullmatch(names[0])):
            return None
        generation, name = int(match[1]), names[0]
        with directory(name, fd) as snapshot:
            if snapshot is None or stat.S_IMODE(os.fstat(snapshot).st_mode) != 0o500:
                return None
            raw = read_record(snapshot, "manifest.json", MAX_MANIFEST_BYTES, mode=0o400)
            manifest = object_record(raw)
            identity = payload or digest_field(manifest.get("packet_sha256"))
            if identity is None or manifest.get("remote_state") != "done":
                return None
            try:
                proof = TerminalManifest.parse(raw, task_id=key[0], attempt=key[1],
                                               generation=generation, packet_sha256=identity)
            except (AiLinkError, RecursionError, TypeError):
                return None
            if (len(proof.files) >= 2 and proof.files[1].name == "final" and proof.bytes() == raw
                    and stat.S_IMODE(os.fstat(snapshot).st_mode) == 0o500):
                return sha256(raw)
        return None

    def _observe(self, fd, key, missing, last_missing):
        accepted = object_record(read_record(fd, "acceptance.json"))
        if accepted.get("task_id", key[0]) != key[0] or accepted.get("attempt", key[1]) != key[1]:
            accepted = {}
        # The only digest a live attempt carries is that of its launch payload. The
        # ledger holds the packet digest instead, so the center cannot compare them.
        meta = object_record(read_record(fd, "meta.json"))
        if meta.get("task_id") != key[0] or meta.get("attempt") != key[1]:
            meta = {}
        payload = digest_field(accepted.get("payload_sha256")) or digest_field(meta.get("payload_sha256"))
        packet = payload
        sealed = self._sealed(fd, key, payload)
        if object_record(read_record(fd, "cleaned.json")).get("state") == "cleaned":
            return packet, "cleaned", sealed
        if sealed is not None:
            return packet, "sealed", sealed
        if meta:
            return packet, "ended", None
        if accepted:
            if read_record(fd, "provider-started", 128) is not None:
                pids = [self._pid_live(fd, prefix) for prefix in ("child", "runner")]
                if True in pids:
                    return packet, "running", None
                if pids == [False, False]:
                    missing.add(key)
                    if key in last_missing:
                        return packet, "lost", None
            return packet, "accepted", None
        started = object_record(read_record(fd, "start.attempted"))
        if started and started.get("task_id", key[0]) == key[0] and started.get("attempt", key[1]) == key[1]:
            return packet, "starting", None
        return packet, None, None

    def scan(self, *, stop=None):
        """Observe a census in bounded write batches, yielding between slices."""
        seen, uncertain, missing, changes = set(), set(), set(), []
        last_missing, self.missing_pids = self.missing_pids, set()
        previous = {(task, attempt): (packet, phase, result)
                    for task, attempt, packet, phase, result in self.db.execute(
                        "SELECT task, attempt, payload_sha256, phase, result_sha256 FROM attempts")}
        started = self.clock()
        now = int(started)

        def flush():
            with self.db:
                self.db.executemany("""
                    INSERT INTO attempts (task, attempt, payload_sha256, phase, result_sha256,
                                          first_seen, last_change, result_delivery)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(task, attempt) DO UPDATE SET payload_sha256=excluded.payload_sha256,
                        phase=excluded.phase, result_sha256=excluded.result_sha256,
                        last_change=MAX(attempts.last_change, excluded.last_change),
                        result_delivery=CASE
                            WHEN attempts.result_delivery = 0 AND excluded.phase IN ('conflict', 'cleaned', 'removed')
                            THEN -1 ELSE COALESCE(attempts.result_delivery, excluded.result_delivery)
                        END
                """, changes)
            changes.clear()

        with root_directory(self.root) as root:
            if root is None:
                # A temporarily unavailable root is no evidence of removal.
                return False
            for index, (key, parent, name) in enumerate(self._names(root, uncertain), 1):
                seen.add(key)
                old = previous.get(key)
                if old is None or old[1] not in FINISHED:
                    with directory(name, parent) as fd:
                        if fd is not None:
                            try:
                                packet, phase, result = self._observe(fd, key, missing, last_missing)
                            except OSError:
                                uncertain.add(key[0])      # one unreadable attempt is not the others' trouble
                                continue
                            if old is not None:
                                if old[1] == "conflict" or (old[0] and packet and packet != old[0]):
                                    phase, result = "conflict", old[2]
                                packet, phase, result = old[0] or packet, phase or old[1], result or old[2]
                                if old[1] in {"sealed", "ended"} and phase in {"starting", "accepted", "running", "lost"}:
                                    phase = old[1]
                            if phase is not None and (packet, phase, result) != old:
                                # Work finished before these books existed keeps its own date,
                                # or thousands of old rows would count as news for a day.
                                stamp = (min(now, max(0, int(os.fstat(fd).st_mtime)))
                                         if old is None and phase in FINISHED else now)
                                follow = key[1] == 1 and (
                                    phase in MOVING or (phase in {"ended", "sealed"}
                                                        and os.fstat(fd).st_mtime >= self.scan_since))
                                changes.append((*key, packet, phase, result, stamp, stamp, 0 if follow else None))
                if index % 64 == 0:
                    flush()
                    if stop is not None:
                        if stop.wait(0.01):
                            return False
                    else:
                        time.sleep(0.01)
            for key in previous.keys() - seen:
                packet, phase, result = previous[key]
                if phase != "removed" and key[0] not in uncertain:
                    changes.append((*key, packet, "removed", result, now, now, None))
            flush()
        self.complete = True
        self.missing_pids = missing
        self.scan_since = started
        return True

    @staticmethod
    def _names(root, uncertain):
        with os.scandir(root) as tasks:
            for task in tasks:
                if not TASK_ID_RE.fullmatch(task.name):
                    continue
                with directory(task.name, root) as parent:
                    if parent is None:
                        if task.is_dir(follow_symlinks=False):
                            uncertain.add(task.name)
                        continue
                    with os.scandir(parent) as attempts:
                        for attempt in attempts:
                            match = ATTEMPT.fullmatch(attempt.name)
                            if match and int(match[1]) <= MAX_ATTEMPTS_LIMIT and attempt.is_dir(follow_symlinks=False):
                                yield (task.name, int(match[1])), parent, attempt.name

    def report(self):
        with self.db:
            self.db.execute("UPDATE instance SET counter=counter+1")
            instance, counter = self.db.execute("SELECT id, counter FROM instance").fetchone()
        report = {"instance": instance, "counter": counter, "complete": self.complete, "attempts": []}
        size = len(canonical_json(report))
        for row in self.db.execute("""
            SELECT task, attempt, payload_sha256, phase, result_sha256, first_seen, last_change
            FROM attempts WHERE phase NOT IN ('cleaned','removed') OR last_change >= ?
            ORDER BY task, attempt
        """, (int(self.clock()) - DAY,)):
            item = dict(zip(ROW_FIELDS, row))
            size += len(canonical_json(item)) + bool(report["attempts"])
            if size > MAX_SHADOW_BYTES:
                return None
            report["attempts"].append(item)
        return report

    def finish_delivery(self, task, *, delivered):
        with self.db:
            self.db.execute("UPDATE attempts SET result_delivery = ? WHERE task = ? AND attempt = 1",
                            (1 if delivered else -1, task))

    def pending_deliveries(self):
        return self.db.execute("""
            SELECT task, payload_sha256 FROM attempts WHERE result_delivery = 0
            AND phase IN ('starting', 'accepted', 'running', 'lost', 'ended', 'sealed')
            AND attempt = 1 AND payload_sha256 IS NOT NULL ORDER BY task
        """).fetchall()

    def result_delivery(self, task, payload):
        with root_directory(self.root) as root:
            if root is not None:
                with directory(task, root) as parent:
                    if parent is not None:
                        with directory("attempt-1", parent) as attempt:
                            if attempt is not None:
                                return self._result_delivery(attempt, task, payload)
        return None

    @staticmethod
    def _result_delivery(attempt, task, payload):
        with directory("terminal-1", attempt) as snapshot:
            if snapshot is None:
                try:
                    os.stat("terminal-1", dir_fd=attempt, follow_symlinks=False)
                except FileNotFoundError:
                    return None
                raise PushedResultError("unreadable-snapshot")
            try:
                os.stat("cleaned.json", dir_fd=attempt, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise PushedResultError("cleaned-result")
            before = os.fstat(snapshot)
            # The publisher renames at 0700 and hardens the directory before
            # publication is complete. A later manifest RPC handles recovery.
            if stat.S_IMODE(before.st_mode) == 0o700:
                return None
            if terminal_names(attempt) != ["terminal-1"] or stat.S_IMODE(before.st_mode) != 0o500:
                raise PushedResultError("unsafe-snapshot")
            raw = read_record(snapshot, "manifest.json", MAX_MANIFEST_BYTES, mode=0o400)
            if raw is None:
                raise PushedResultError("unreadable-manifest")
            proof = parse_pushed_manifest(raw, task, 1)
            if proof.packet_sha256 != payload:
                raise PushedResultError("wrong-packet")
            # What the manifest verb proves before it answers: the attempt is bound to this project and payload.
            meta = object_record(read_record(attempt, "meta.json"))
            bound = read_record(attempt, "identity", 1024)
            if (meta.get("task_id"), meta.get("attempt")) != (task, 1) or bound is None \
                    or bound.rstrip(b"\n") != f"{meta.get('project')}|{payload}".encode("utf-8"):
                raise PushedResultError("wrong-identity")
            names = {item.name: FROZEN_RESULT_FILES[item.name] for item in proof.files}
            if set(os.listdir(snapshot)) != {"manifest.json", *names.values()}:
                raise PushedResultError("wrong-file-set")
            files = {item.name: base64.b64encode(check_pushed_file(
                item, read_record(snapshot, names[item.name], item.bytes, mode=0o400)
            )).decode("ascii") for item in proof.files}
            after = os.fstat(snapshot)
            if (before.st_ctime_ns != after.st_ctime_ns or before.st_mtime_ns != after.st_mtime_ns
                    or terminal_names(attempt) != ["terminal-1"]):
                raise PushedResultError("unsafe-snapshot")
            return build_request(ATTEMPT_RESULT, {
                "task": task, "attempt": 1, "manifest": base64.b64encode(raw).decode("ascii"), "files": files,
            })


def publish(books, exchange, stop, log, *, monotonic=time.monotonic):
    """One synchronous exchange at a time, isolated from all relay requests."""
    offered = False
    next_ping = next_scan = next_report = idle_deadline = 0
    retry = 15
    retry_at = 0
    logged = set()
    accepted = None
    results_offered = False
    next_result_check = 0
    result_retries = {}

    def once(kind):
        if kind not in logged:
            logged.add(kind)
            log(kind)

    while not stop.is_set():
        now = monotonic()
        stage = "scan"
        try:
            if now >= next_scan:
                next_scan = now + 15
                scanned = books.scan(stop=stop)
                next_scan = monotonic() + 15
                if not scanned and not stop.is_set():
                    # Old rows would pass for fresh ones. The age of the last report shows the gap.
                    next_report = next_scan
                    raise AiLinkError("attempt directory is unavailable")
            if stop.is_set():
                break
            now = monotonic()
            if now >= retry_at and now >= next_ping:
                stage = "ping"
                response = parse_response(exchange(build_request("ping")))
                if not response["ok"]:
                    raise AiLinkError("shadow ping refused")
                operations = response.get("operations")
                offered = isinstance(operations, list) and ATTEMPTS_SHADOW in operations
                results_offered = isinstance(operations, list) and ATTEMPT_RESULT in operations
                next_ping = monotonic() + 600
            if now >= retry_at and offered and now >= next_report:
                stage = "report"
                report = books.report()
                if report is None:
                    once("report exceeds 2 MiB")
                    next_report = monotonic() + 15
                else:
                    fingerprint = sha256(canonical_json([report["complete"], report["attempts"]]))
                    active = any(row["phase"] in MOVING for row in report["attempts"])
                    # Keep scanning every 15 seconds even between idle reports.
                    if active or fingerprint != accepted or now >= idle_deadline:
                        response = parse_response(exchange(build_request(ATTEMPTS_SHADOW, report)))
                        if not response["ok"]:
                            raise AiLinkError("shadow report refused")
                        accepted = fingerprint
                        idle_deadline = monotonic() + (15 if active else 300)
                    next_report = monotonic() + 15
            if now >= retry_at:
                retry = 15
        except Exception as error:
            once(stage + ": " + type(error).__name__)
            retry_at = monotonic() + retry
            retry = min(retry * 2, 300)
        now = monotonic()
        check_results = now >= next_result_check
        if (results_offered and not stop.is_set()
                and (check_results or any(now >= due for _, due in result_retries.values()))):
            pending = books.pending_deliveries()
            result_retries = {task: result_retries[task] for task, _ in pending if task in result_retries}
            for task, payload in pending:
                if stop.is_set():
                    break
                count, due = result_retries.get(task, (0, 0))
                if monotonic() < due or (not check_results and not count):
                    continue
                try:
                    frame = books.result_delivery(task, payload)
                except (OSError, PushedResultError) as error:
                    once("result: " + (str(error) if isinstance(error, PushedResultError) else "unreadable-snapshot"))
                    books.finish_delivery(task, delivered=False)
                    result_retries.pop(task, None)
                    continue
                if frame is None:
                    if count:
                        books.finish_delivery(task, delivered=False)
                        result_retries.pop(task, None)
                    continue
                try:
                    response = parse_response(exchange(frame))
                    if not response["ok"] or type(response.get("stored")) is not bool:
                        raise AiLinkError("result delivery refused")
                except Exception as error:
                    once("result delivery: " + type(error).__name__)
                    if count == 2:
                        books.finish_delivery(task, delivered=False)
                        result_retries.pop(task, None)
                    else:
                        result_retries[task] = count + 1, monotonic() + 5
                else:
                    books.finish_delivery(task, delivered=True)
                    result_retries.pop(task, None)
            if check_results:
                next_result_check = now + 2
        next_exchange = min(next_ping, next_report if offered else next_ping)
        wake = min(next_scan, max(retry_at, next_exchange))
        if results_offered:
            wake = min(wake, next_result_check, *(due for _, due in result_retries.values()))
        stop.wait(max(0, wake - monotonic()))
