"""Atomic segment publication for the coordinator's SQLite event store."""

import base64
import datetime as dt
import itertools
import json
import os
import sqlite3
import stat
from contextlib import ExitStack
from pathlib import Path

from .compaction import CHECKPOINT, RETAINED, RETENTION_ROLE, TailReplay, build_segment, original_record
from .errors import AiLinkError
from .retention import retention_enabled
from .state import project
from .util import CONTROL_PROJECTION_VERSION, ZERO_HASH, canonical_json, hash_object, sha256


# Raw append retries compare the client-controlled payload, except acceptance
# retries which intentionally compare only the result ID. Keep fingerprints
# instead of retaining prompts, results or other discarded event contents.
def retry_digest(event, payload):
    if event == "result_accepted":
        return hash_object(payload["result_id"])
    return hash_object({key: value for key, value in payload.items() if key != "route"})


RETRY_SCHEMA = """
CREATE TABLE IF NOT EXISTS compacted_event_keys (
    task_id TEXT NOT NULL, idempotency_key TEXT NOT NULL,
    event TEXT NOT NULL, payload_digest TEXT NOT NULL,
    PRIMARY KEY (task_id, idempotency_key)
) WITHOUT ROWID
"""

ADMISSION_SCHEMA = """
CREATE TABLE IF NOT EXISTS retained_admissions (
    task_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, event TEXT NOT NULL,
    peer_uid INTEGER NOT NULL, peer_role TEXT NOT NULL, request_id TEXT,
    PRIMARY KEY (task_id, idempotency_key)
) WITHOUT ROWID
"""

FIELDS = ("seq", "event", "event_id", "task_id", "idempotency_key", "recorded_at",
          "previous_record_sha256", "record_sha256", "payload", "peer_uid", "peer_role")


def verified_records(records, *, expected=None, previous=ZERO_HASH):
    """Verify SQLite envelopes incrementally, excluding SQLite actor metadata."""
    from .ledger import segment_start, validate_record_shape

    for record in records:
        unsigned = {key: value for key, value in record.items()
                    if key not in ("peer_uid", "peer_role", "record_sha256")}
        validate_record_shape(unsigned, historical=True)
        if expected is None:
            expected = segment_start(record)
        elif record["event"] == CHECKPOINT:
            raise AiLinkError("checkpoint must start the control ledger segment")
        if (record["seq"] != expected or record["previous_record_sha256"] != previous
                or hash_object(unsigned) != record["record_sha256"]):
            raise AiLinkError("invalid control ledger sequence or hash chain")
        previous = record["record_sha256"]
        expected += 1
        yield record


def _sqlite_records(db, order="ORDER BY seq", parameters=()):
    for row in db.execute("SELECT " + ",".join(FIELDS) + " FROM events " + order, parameters):
        record = dict(zip(FIELDS, row))
        record["payload"] = json.loads(record["payload"])
        record["schema_version"] = 2
        yield record


def _prepare_summary(db, state):
    from .compact_task import cleanup_digest, needs_cleanup_digest

    if not needs_cleanup_digest(state) or state.cleanup_launch_sha256:
        return True
    capability = None
    if state.packet.get("delegation_authority") is not None:
        # Match the authority's original managed Codex launch. Its token is
        # scoped to this task, packet, principal and attempt, and is never
        # written into the checkpoint. A missing identity keeps the history.
        _, host = state.active_provider_identity()
        row = db.execute(
            "SELECT token, token_sha256 FROM agent_capabilities "
            "WHERE task_id=? AND attempt=? AND purpose='managed-provider' "
            "AND principal=? AND packet_sha256=?",
            (state.task_id, state.attempt, f"codex@{host}", state.packet_sha256),
        ).fetchone()
        if row is None:
            return False
        try:
            capability = base64.b64decode(row[0], validate=True)
        except (TypeError, ValueError) as error:
            raise AiLinkError("stored managed agent capability is malformed") from error
        if sha256(capability) != row[1]:
            raise AiLinkError("stored managed agent capability hash is stale")
    state.cleanup_launch_sha256 = cleanup_digest(state, capability)
    return True


class _Snapshot:
    """Re-iterable event source pinned by the caller's SQLite read transaction."""

    def __init__(self, db):
        self.db = db
        self.head = next(_sqlite_records(db, "ORDER BY seq DESC LIMIT 1"), None)

    def __iter__(self):
        return _sqlite_records(self.db)

    def __getitem__(self, index):
        if index == -1 and self.head is not None:
            return self.head
        raise IndexError(index)


def compact_control(path: Path, *, execute=False, scheduled=False, now=None):
    """Build from a read snapshot, then verify and carry forward concurrent appends."""
    if not retention_enabled():
        return {"enabled": False, "executed": False}
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise AiLinkError("ledger compaction requires a regular control database")
    if execute and info.st_uid != os.geteuid():
        raise AiLinkError("run ledger compaction as the owner of the existing control database")
    mode = "rw" if execute else "ro"
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=" + mode, uri=True, timeout=30)
    scratch = ExitStack()
    try:
        if execute:
            db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA temp_store=FILE")
        db.execute("BEGIN")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if not 3 <= version <= CONTROL_PROJECTION_VERSION:
            raise AiLinkError(f"unsupported control projection version {version}")
        if scheduled:
            first = db.execute("SELECT event FROM events ORDER BY seq LIMIT 1").fetchone()
            if version != CONTROL_PROJECTION_VERSION or first != (CHECKPOINT,):
                return {"enabled": True, "executed": False, "reason": "manual_first_compaction_required"}
        records = _Snapshot(db)
        # Verify the original chain once. All subsequent passes use the same
        # read snapshot, including retry fingerprints and the source commitment.
        states = project(verified_records(records))
        replay = TailReplay() if execute else None
        segment, stats = build_segment(records, states, now or dt.datetime.now(dt.timezone.utc),
                                       control_uid=os.geteuid(), scratch=scratch, tail_replay=replay,
                                       prepare_summary=lambda state: _prepare_summary(db, state))
        del states
        if not execute or not stats["compacted_tasks"]:
            return {"enabled": True, "executed": False, **stats}

        # Pre-serialize the candidate in connection-private tables. An
        # unchanged head needs only bulk SQL copies inside the write lock.
        columns = ",".join(FIELDS)
        placeholders = ",".join("?" for _ in FIELDS)
        db.execute(f"CREATE TEMP TABLE staged_events ({columns})")
        db.execute("CREATE TEMP TABLE staged_retries (task_id, key, event, digest)")
        db.execute("CREATE TEMP TABLE staged_admissions (task_id, key, event, uid, role, request_id)")

        retained_ids = set()

        def physical_row(row):
            physical = {**row, "payload": canonical_json(row["payload"]).decode("utf-8"),
                        "peer_uid": row.get("peer_uid", os.geteuid()),
                        "peer_role": row.get("peer_role", RETENTION_ROLE)}
            return tuple(physical[k] for k in FIELDS)

        def stage_admission(event, raw):
            if event["event"] in ("task_prepared", "task_inherited_authorized"):
                db.execute("INSERT INTO staged_admissions VALUES (?,?,?,?,?,?)",
                           (event["task_id"], event["idempotency_key"], event["event"],
                            raw["peer_uid"], raw["peer_role"], event["payload"].get("request_id")))

        def staged_rows():
            for row in segment:
                if row["event"] == RETAINED:
                    retained_ids.add(row["event_id"])
                yield physical_row(row)

        insert = f"INSERT INTO staged_events VALUES ({placeholders})"
        staged_count = db.executemany(insert, staged_rows()).rowcount
        for raw in records:
            event = original_record(raw)
            if event is None:
                continue
            name = event["event"]
            identity = event["task_id"], event["idempotency_key"], name
            if event["event_id"] not in retained_ids:
                db.execute("INSERT INTO staged_retries VALUES (?,?,?,?)",
                           (*identity, retry_digest(name, event["payload"])))
            stage_admission(event, raw)
        # Drop the snapshot before acquiring the main database writer lock.
        db.commit()
        if not retention_enabled():
            return {"enabled": False, "executed": False, **stats}
        db.execute("BEGIN IMMEDIATE")
        old = records.head
        anchor = db.execute("SELECT record_sha256 FROM events WHERE seq=?", (old["seq"],)).fetchone()
        if (anchor != (old["record_sha256"],)
                or db.execute("PRAGMA user_version").fetchone()[0] != version):
            raise AiLinkError("ledger head changed during compaction; retry")

        def verified_tail():
            tail = _sqlite_records(db, "WHERE seq > ? ORDER BY seq", (old["seq"],))
            for row in verified_records(tail, expected=old["seq"] + 1, previous=old["record_sha256"]):
                stage_admission(row, row)
                yield row

        tail = verified_tail()
        first = next(tail, None)
        if first is not None:
            replacement = iter(replay.reseal(itertools.chain((first,), tail), segment))
            header = next(replacement)
            db.execute("UPDATE staged_events SET seq=?, record_sha256=?, payload=? WHERE rowid=1",
                       (header["seq"], header["record_sha256"], canonical_json(header["payload"]).decode()))
            # Staging rowids follow segment order. The immutable body payloads
            # are already serialized; resealing changes only their envelopes.
            prefix = itertools.islice(replacement, staged_count - 1)
            envelopes = ((row["seq"], row["previous_record_sha256"], row["record_sha256"], i)
                         for i, row in enumerate(prefix, 2))
            db.executemany("UPDATE staged_events SET seq=?, previous_record_sha256=?, record_sha256=? "
                           "WHERE rowid=?", envelopes)
            db.executemany(insert, (physical_row(row) for row in replacement))
        db.execute(RETRY_SCHEMA)
        db.execute(ADMISSION_SCHEMA)
        db.execute("INSERT INTO compacted_event_keys SELECT * FROM staged_retries")
        db.execute("INSERT OR IGNORE INTO retained_admissions SELECT * FROM staged_admissions")
        db.execute("DELETE FROM events")
        db.execute(f"INSERT INTO events ({columns}) SELECT {columns} FROM staged_events")
        if version != CONTROL_PROJECTION_VERSION:
            db.execute(f"PRAGMA user_version={CONTROL_PROJECTION_VERSION}")
        if not retention_enabled():
            return {"enabled": False, "executed": False, **stats}
        db.commit()
        return {"enabled": True, "executed": True, **stats}
    finally:
        try:
            db.close()
        finally:
            scratch.close()
