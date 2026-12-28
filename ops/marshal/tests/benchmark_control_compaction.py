"""Run with python3 -m tests.benchmark_control_compaction from ops/marshal.

Generate a disposable SQLite journal with the task/event counts of the owner
sample. Cold reads and compaction run in fresh processes for independent RSS.
"""
import datetime as dt
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from fleet_marshal.control_compaction import FIELDS, compact_control
from fleet_marshal.events import packet_sha256
from fleet_marshal.util import ZERO_HASH, canonical_json, hash_object, new_event_id, new_task_id

from .harness import TempCase
from .test_control_plane import load_controld


NOW = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)


def populate(path):
    case = TempCase()
    case.setUp()
    try:
        engine = case.engine()
        case.submit(engine, prompt="Source task. " + "instruction " * 400)
        prepared = engine.ledger.read_verified()[0]["payload"]
    finally:
        case.doCleanups()
    store = load_controld().ControlStore(path)
    db = store.connection
    seq, previous = 0, ZERO_HASH
    columns = ",".join(FIELDS)
    insert = f"INSERT INTO events ({columns}) VALUES ({','.join('?' for _ in FIELDS)})"
    db.execute("BEGIN")
    try:
        for index in range(4699):
            task = new_task_id()
            recent = index < 365
            stamp = (NOW - dt.timedelta(days=2 if recent else 14)).isoformat()
            packet = {**prepared["packet"], "task_id": task, "created_at": stamp}
            events = [("task_prepared", {**prepared, "packet": packet, "packet_sha256": packet_sha256(packet)})]
            for number in range(18 if index < 64 else 19):
                events.append(("task_input_recorded", {
                    "attempt": 1, "author": "owner", "request_id": f"areq-{number:032x}",
                    "text": "A clarification. " * 27,
                }))
            events.append(("task_cancelled", {"cancelled_by": "owner", "reason": "finished"}))
            for event, payload in events:
                seq += 1
                row = dict(schema_version=2, seq=seq, event=event, event_id=new_event_id(),
                           task_id=task, idempotency_key=f"{event}:{seq}", recorded_at=stamp,
                           previous_record_sha256=previous, payload=payload)
                previous = row["record_sha256"] = hash_object(row)
                row.update(peer_role="owner", peer_uid=501, payload=canonical_json(payload).decode())
                db.execute(insert, tuple(row[field] for field in FIELDS))
        db.commit()
    finally:
        store.close()


def measure(action, path):
    start = time.monotonic()
    if action == "read":
        store = load_controld().ControlStore(path)
        try:
            result = {"tasks": len(store._projection_unlocked())}
        finally:
            store.close()
    elif action in ("preview", "compact"):
        result = compact_control(path, execute=action == "compact", now=NOW)
    else:
        raise ValueError(f"unknown benchmark operation {action!r}")
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {**result, "seconds": round(time.monotonic() - start, 3),
            "peak_mib": round(rss / (1024**2 if sys.platform == "darwin" else 1024), 1)}


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(json.dumps(measure(sys.argv[1], Path(sys.argv[2]))))
    else:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "control.sqlite3"
            populate(path)
            for action in ("read", "compact", "read"):
                subprocess.run([sys.executable, "-m", "tests.benchmark_control_compaction",
                                action, str(path)], check=True)
