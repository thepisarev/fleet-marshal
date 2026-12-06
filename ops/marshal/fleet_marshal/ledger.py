"""Locked, hash-chained, append-only event ledger.

Properties preserved from the MVP and extended here:

* every record is one canonical JSON line terminated by a newline;
* `previous_record_sha256` chains the whole file from a zero hash;
* `record_sha256` covers every other field of its own record;
* reads verify the entire chain, the sequence numbers, the event schemas and
  the state machine before returning anything;
* writes take a cross-process `flock`, re-verify, append with `O_APPEND` and
  `fsync`, and never rewrite an earlier byte;
* a duplicate idempotency key is a no-op, so a crashed executor can resume.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import stat
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Iterator

from .errors import AiLinkError, ConflictError
from .delegation import overlapping_implementations, remote_quota_full
from .events import EVENT_SPECS
from .state import TaskState, project
from .util import (
    EVENT_ID_RE,
    LEGACY_SCHEMA_VERSION,
    SCHEMA_VERSION,
    TASK_ID_RE,
    TOKEN_RE,
    ZERO_HASH,
    canonical_json,
    check_keys,
    hash_object,
    new_event_id,
    now_iso,
    parse_iso,
    secure_dir,
    sha256,
)


RECORD_FIELDS = {
    "schema_version",
    "seq",
    "event",
    "event_id",
    "recorded_at",
    "task_id",
    "idempotency_key",
    "previous_record_sha256",
    "payload",
}

MAX_RECORD_BYTES = 2 * 1024 * 1024
MAX_LEDGER_BYTES = 256 * 1024 * 1024


def default_state_dir() -> Path:
    """Where durable state lives.

    Precedence is deliberate: an explicit argument, then the on-disk config file,
    then the built-in default. The environment is consulted **last** and only
    when it is explicitly trusted, because an inherited variable is attacker
    input in exactly the situation this system is meant to survive.
    """
    from .config import configured_state_dir

    return configured_state_dir()


class Store:
    """The confined state directory.

    Integrity properties that are actually enforced here:

    * every durable path resolves beneath the state directory and is never a
      symlink (`O_NOFOLLOW` on every open, plus an explicit check on read);
    * a durable file must have exactly one link. A second hard link to the
      ledger is an escape hatch out of the confined directory, so `st_nlink > 1`
      fails closed;
    * the lock is fenced by identity: after `flock` succeeds, the descriptor's
      inode is compared with the path's inode. If they differ, the lock file was
      replaced while we waited and two writers would each believe they hold it.

    What is **not** claimed: this store is owned by the same UID that runs
    executors, so a process running as that UID can rewrite the whole file and
    recompute every hash. The chain detects accident, crash and third-party
    corruption; it is not an authority against the executor itself. See
    `ops/marshal/SECURITY.md` and `ai-link doctor`, which report this in plain
    language rather than implying a boundary that does not exist.
    """

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root).expanduser().resolve() if root else default_state_dir()
        secure_dir(self.root)
        self.ledger = self._child("ledger.jsonl")
        self.lock = self._child("ledger.lock")
        self.runlocks = secure_dir(self._child("runlocks"))
        # The one directory the agent account may also read: see
        # `secure_dir`, and `install/ai-link-runner.service` which creates it
        # 0750 with the agent's group in the split deployment.
        self.snapshots = secure_dir(
            self._child("memory-snapshots"), preserve_group_read=True
        )
        self.receipt_key = self._child("receipt.key")

    def _child(self, name: str) -> Path:
        candidate = self.root / name
        resolved = candidate.resolve() if not candidate.is_symlink() else None
        if resolved is None:
            raise AiLinkError(f"refusing symlink data path: {candidate}")
        try:
            resolved.relative_to(self.root)
        except ValueError as error:
            raise AiLinkError(f"data path escapes state directory: {candidate}") from error
        return candidate

    @staticmethod
    def assert_single_link(path: Path, info: os.stat_result | None = None) -> None:
        """A second hard link is a way out of the confined directory."""
        stat_result = info or path.stat()
        if stat_result.st_nlink != 1:
            raise AiLinkError(
                f"{path} has {stat_result.st_nlink} hard links; a durable ai-link file "
                "must have exactly one, otherwise its contents are reachable and "
                "writable from outside the state directory"
            )

    @staticmethod
    def assert_owned(path: Path, info: os.stat_result | None = None) -> None:
        stat_result = info or path.stat()
        if stat_result.st_uid != os.getuid():
            raise AiLinkError(f"{path} is not owned by the invoking user")

    @staticmethod
    def assert_same_inode(descriptor: int, path: Path) -> None:
        """Fence against a lock file replaced while we were blocked on it."""
        held = os.fstat(descriptor)
        try:
            current = os.stat(path)
        except FileNotFoundError as error:
            raise ConflictError(
                f"{path} was deleted while the lock was held; refusing to continue "
                "because another writer may believe it holds the same lock"
            ) from error
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise ConflictError(
                f"{path} was replaced while the lock was held; two writers would each "
                "believe they hold it, so this one steps back"
            )

    def run_lock_path(self, task_id: str) -> Path:
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        return self.runlocks / f"{task_id}.lock"

    @contextmanager
    def run_lock(self, task_id: str) -> Iterator[None]:
        """A live-process lock, separate from the ledger lock.

        The ledger lock is held for milliseconds around an append. This lock is
        held for the whole execution, so a second concurrent `run` fails fast
        while a crashed executor's lock is released by the kernel and the run is
        resumable.
        """
        path = self.run_lock_path(task_id)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                raise ConflictError(
                    f"another ai-link executor is already running {task_id}"
                ) from error
            self.assert_same_inode(descriptor, path)
            os.ftruncate(descriptor, 0)
            os.write(descriptor, f"pid={os.getpid()} since={now_iso()}\n".encode())
            os.fsync(descriptor)
            yield
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)


class Transaction:
    def __init__(
        self,
        ledger: "Ledger",
        records: list[dict[str, Any]],
        states: dict[str, TaskState],
        exclusive: bool,
    ) -> None:
        self.ledger = ledger
        self.records = records
        self.exclusive = exclusive
        self.states = states
        self._previous = records[-1]["record_sha256"] if records else ZERO_HASH
        self._seq = records[-1]["seq"] if records else 0

    def task(self, task_id: str) -> TaskState:
        state = self.states.get(task_id)
        if state is None:
            raise AiLinkError(f"unknown task: {task_id}")
        return state

    def has_key(self, task_id: str, idempotency_key: str) -> bool:
        state = self.states.get(task_id)
        return bool(state and idempotency_key in state.idempotency_keys)

    def append(
        self,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        *,
        recorded_at: str | None = None,
    ) -> dict[str, Any] | None:
        """Append one event. Returns None when the key was already applied."""
        if not self.exclusive:
            raise AiLinkError("append requires an exclusive ledger transaction")
        if event not in EVENT_SPECS:
            raise AiLinkError(f"unknown event: {event}")
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        if not TOKEN_RE.fullmatch(idempotency_key):
            raise AiLinkError("idempotency key must match " + TOKEN_RE.pattern)
        if self.has_key(task_id, idempotency_key):
            return None
        if event in ("task_claimed", "task_reclaimed"):
            if remote_quota_full(self.states, self.states.get(task_id), getattr(self.ledger, "remote_agent_policies", {})):
                raise ConflictError("remote agent quota is already occupied")
            conflicts = overlapping_implementations(
                self.states.values(), self.states.get(task_id),
                getattr(self.ledger, "remote_agent_policies", {}))
            if conflicts:
                raise ConflictError("write scope overlaps active implementation(s): "
                                    + ", ".join(sorted(state.task_id for state in conflicts)))
        # Placement is decided here, under the same exclusive lock that will
        # append the record, and never by the caller. A claim that arrives with
        # a route in it is refused; one that arrives without gets the binding
        # the authority derived from the live lifecycle log. See
        # `fleet_marshal/placement.py` for why this is not the client's business.
        authority = getattr(self.ledger, "claim_authority", None)
        serialization = (
            authority.serialized(event) if authority is not None else nullcontext()
        )
        # The ledger flock was acquired by ``Ledger.transaction`` before this
        # lifecycle lock. ``write_record`` fsyncs before the latter is released.
        with serialization:
            if authority is not None:
                payload = authority.authorise(
                    event=event, task_id=task_id, payload=payload, states=self.states
                )
            timestamp = recorded_at or now_iso()
            if self.records:
                last = parse_iso(self.records[-1]["recorded_at"], "recorded_at")
                if parse_iso(timestamp, "recorded_at") < last:
                    # Never let a clock step backwards corrupt the audit order.
                    timestamp = self.records[-1]["recorded_at"]
            unsigned = {
                "schema_version": SCHEMA_VERSION,
                "seq": self._seq + 1,
                "event": event,
                "event_id": new_event_id(),
                "recorded_at": timestamp,
                "task_id": task_id,
                "idempotency_key": idempotency_key,
                "previous_record_sha256": self._previous,
                "payload": payload,
            }
            validate_record_shape(unsigned)
            record = {**unsigned, "record_sha256": hash_object(unsigned)}
            # Reject before writing: replay the whole history plus this candidate on
            # a fresh projection, so an illegal transition never reaches the file
            # and never half-mutates the live projection.
            trial = project(self.records + [record])
            self.ledger.write_record(record)
            self.records.append(record)
            self._previous = record["record_sha256"]
            self._seq = record["seq"]
            self.states = trial
            return record


def validate_record_shape(unsigned: dict[str, Any]) -> None:
    check_keys(unsigned, "record", RECORD_FIELDS)
    if unsigned["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"record schema_version must be {SCHEMA_VERSION}")
    if not isinstance(unsigned["seq"], int) or isinstance(unsigned["seq"], bool) or unsigned["seq"] < 1:
        raise AiLinkError("record seq must be a positive integer")
    event = unsigned["event"]
    spec = EVENT_SPECS.get(event)
    if spec is None:
        raise AiLinkError(f"unknown event: {event}")
    if not isinstance(unsigned["event_id"], str) or not EVENT_ID_RE.fullmatch(unsigned["event_id"]):
        raise AiLinkError("record event_id is malformed")
    parse_iso(unsigned["recorded_at"], "record.recorded_at")
    if not isinstance(unsigned["task_id"], str) or not TASK_ID_RE.fullmatch(unsigned["task_id"]):
        raise AiLinkError("record task_id is malformed")
    if not isinstance(unsigned["idempotency_key"], str) or not TOKEN_RE.fullmatch(
        unsigned["idempotency_key"]
    ):
        raise AiLinkError("record idempotency_key is malformed")
    if not isinstance(unsigned["previous_record_sha256"], str):
        raise AiLinkError("record previous_record_sha256 is malformed")
    payload = unsigned["payload"]
    if not isinstance(payload, dict):
        raise AiLinkError("record payload must be an object")
    spec.validate(payload)


class Ledger:
    def __init__(self, store: Store) -> None:
        self.store = store
        #: Set by whoever constructs the contour (`Engine`, or the control
        #: service for the broker deployment). `None` means no inventory
        #: generation is installed and placement is the legacy lane table.
        self.claim_authority: Any | None = None

    @contextmanager
    def transaction(self, exclusive: bool = False) -> Iterator[Transaction]:
        path = self.store.lock
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            # Fence: if the lock file was swapped while we waited, a second
            # writer holds a lock on the old inode and both would proceed.
            self.store.assert_same_inode(descriptor, path)
            records, states = self.load()
            yield Transaction(self, records, states, exclusive)
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    def read_verified(self) -> list[dict[str, Any]]:
        """Full verification: chain, record shapes *and* the state machine."""
        return self.load()[0]

    def load(self) -> tuple[list[dict[str, Any]], dict[str, TaskState]]:
        """Verify the file and project it.

        Chain integrity alone is not verification: an attacker with write access
        can reseal a whole file. Replaying the transition table is what catches a
        removed approval, a replayed event or an impossible order.
        """
        records = self._read_chain()
        return records, project(records)

    def _read_chain(self) -> list[dict[str, Any]]:
        ledger = self.store.ledger
        if not ledger.exists():
            return []
        if ledger.is_symlink() or not ledger.is_file():
            raise AiLinkError("ledger must be a regular non-symlink file")
        info = ledger.stat()
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise AiLinkError("ledger permissions must be 0600")
        self.store.assert_owned(ledger, info)
        self.store.assert_single_link(ledger, info)
        if info.st_size > MAX_LEDGER_BYTES:
            raise AiLinkError("ledger exceeds the supported size")
        try:
            data = ledger.read_bytes()
        except OSError as error:
            raise AiLinkError(f"cannot read ledger: {error}") from error
        if data and not data.endswith(b"\n"):
            raise AiLinkError("malformed ledger: truncated final record")

        records: list[dict[str, Any]] = []
        previous = ZERO_HASH
        for number, raw in enumerate(data.splitlines(), 1):
            records.append(self._verify_line(raw, number, previous))
            previous = records[-1]["record_sha256"]
        return records

    def _verify_line(self, raw: bytes, number: int, previous: str) -> dict[str, Any]:
        if not raw:
            raise AiLinkError(f"malformed ledger: empty record at line {number}")
        if len(raw) > MAX_RECORD_BYTES:
            raise AiLinkError(f"malformed ledger: record at line {number} is too large")
        try:
            record = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise AiLinkError(f"malformed ledger at line {number}: {error}") from error
        if not isinstance(record, dict):
            raise AiLinkError(f"malformed ledger: line {number} is not an object")
        if record.get("schema_version") == LEGACY_SCHEMA_VERSION:
            raise AiLinkError(
                f"line {number} uses the retired schema_version 1 ledger; "
                "start a new state directory instead of rewriting history"
            )
        if "record_sha256" not in record:
            raise AiLinkError(f"unsigned ledger record at line {number}")
        unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
        if record["previous_record_sha256"] != previous:
            raise AiLinkError(f"tampered ledger chain at line {number}")
        if record["record_sha256"] != hash_object(unsigned):
            raise AiLinkError(f"tampered ledger record at line {number}")
        if record["seq"] != number:
            raise AiLinkError(f"ledger sequence gap at line {number}")
        try:
            validate_record_shape(unsigned)
        except AiLinkError as error:
            raise AiLinkError(f"invalid ledger record at line {number}: {error}") from error
        return record

    def write_record(self, record: dict[str, Any]) -> None:
        payload = canonical_json(record) + b"\n"
        if len(payload) > MAX_RECORD_BYTES:
            raise AiLinkError("record exceeds the maximum ledger record size")
        descriptor = os.open(
            self.store.ledger,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.fchmod(descriptor, 0o600)
            written = 0
            while written < len(payload):
                count = os.write(descriptor, payload[written:])
                if count <= 0:  # pragma: no cover - os.write raises instead
                    raise AiLinkError("short write to ledger")
                written += count
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def digest(self) -> dict[str, Any]:
        records = self.read_verified()
        return {
            "records": len(records),
            "head_sha256": records[-1]["record_sha256"] if records else ZERO_HASH,
            "tasks": len({record["task_id"] for record in records}),
        }


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


__all__ = ["Ledger", "Store", "Transaction", "utcnow", "sha256"]
