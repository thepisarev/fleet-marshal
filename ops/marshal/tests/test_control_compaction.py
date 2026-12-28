"""SQLite segment publication, hard process exit, and a restored online backup."""

import datetime as dt
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock

from fleet_marshal.control_compaction import compact_control

from .harness import TempCase
from .test_control_plane import load_controld


class ControlCompactionTests(TempCase):
    def setUp(self):
        super().setUp()
        self.control = load_controld()
        self.path = self.root / "control.sqlite3"
        self.store = self.control.ControlStore(self.path)
        self.addCleanup(self.store.close)
        engine = self.engine()
        self.old = self.submit(engine).task.task_id
        self.live = self.submit(engine).task.task_id
        for record in engine.ledger.read_verified():
            self.store.append(**{key: record[key] for key in
                                 ("event", "task_id", "idempotency_key", "payload")},
                              role="unrestricted", peer_uid=501)
        self.cancel = dict(event="task_cancelled", task_id=self.old, idempotency_key="test:cancel",
                           peer_uid=501, payload={"cancelled_by": "owner", "reason": "fixture"})
        self.store.append(**self.cancel)
        self.later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)

    def test_publish_and_retry(self):
        before = self.store.records()
        live = self.store.agent_state(self.live)
        preview = compact_control(self.path, now=self.later)
        self.assertEqual(preview["compacted_tasks"], 1)
        self.assertFalse(preview["executed"])
        self.assertEqual(self.store.records(), before)
        result = compact_control(self.path, execute=True, now=self.later)
        self.assertTrue(result["executed"])
        self.assertEqual(self.store.records()[0]["peer_role"], "retention")
        self.assertEqual(self.store.records()[0]["peer_uid"], os.geteuid())
        self.assertEqual(result["bytes_after"], preview["bytes_after"])
        actual_payload = self.store.connection.execute(
            "SELECT SUM(length(CAST(payload AS BLOB))) FROM events"
        ).fetchone()[0]
        self.assertEqual(actual_payload, preview["payload_bytes_after"])
        self.assertEqual(preview["retained_events"], sum(row["task_id"] == self.live for row in before))
        self.assertEqual(preview["retained_tasks_by_reason"], {"live": 1})
        self.assertEqual(self.store.head()["segment_sha256"], self.store.records()[0]["record_sha256"])
        self.assertEqual(live, self.store.agent_state(self.live))
        self.assertTrue(self.store.append(**self.cancel)["duplicate"])
        with self.assertRaisesRegex(ValueError, "different event or payload"):
            self.store.append(**{**self.cancel, "payload": {**self.cancel["payload"], "reason": "changed"}})
        self.assertFalse(compact_control(self.path, execute=True, now=self.later)["executed"])

    def test_restore_compacted_backup(self):
        if not (Path(__file__).resolve().parents[1] / "fleet_marshal/private/backup").is_dir():
            self.skipTest("the optional coordinator backup extension is absent")
        from fleet_marshal.private.backup.control_backup import backup

        compact_control(self.path, execute=True, now=self.later)
        copy = backup(self.path, self.root / "backups", now=self.later)
        restored = self.control.ControlStore(Path(copy["destination"]))
        self.addCleanup(restored.close)
        self.assertEqual(restored.records(), self.store.records())
        self.assertEqual(restored.agent_state(self.old).status, "cancelled")
        self.assertTrue(restored.append(**self.cancel)["duplicate"])

    def test_second_cut_keeps_keys_and_a_tampered_summary_fails_cold_projection(self):
        compact_control(self.path, now=self.later, execute=True)
        second_cancel = {**self.cancel, "task_id": self.live}
        self.store.append(**second_cancel)
        self.assertTrue(compact_control(self.path, now=self.later, execute=True)["executed"])
        for args in (self.cancel, second_cancel):
            self.assertTrue(self.store.append(**args)["duplicate"])
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE events SET record_sha256=? WHERE task_id=? AND event='ledger_task_summary'",
                ("f" * 64, self.old),
            )
        self.store._projection_cache = None
        with self.assertRaisesRegex(self.control.AiLinkError, "invalid control ledger"):
            self.store.agent_states()

    def test_switch_blocks_and_killed_writer_rolls_back(self):
        before = self.store.records()
        with mock.patch("fleet_marshal.control_compaction.retention_enabled", return_value=False):
            self.assertFalse(compact_control(self.path, execute=True, now=self.later)["enabled"])
        script = """
import datetime as dt, os, sqlite3, sys
from pathlib import Path
from fleet_marshal.control_compaction import compact_control
connect = sqlite3.connect
def interrupt(*args, **kwargs):
    con = connect(*args, **kwargs)
    def trace(sql):
        if sql.startswith("INSERT INTO events "):
            os._exit(87)
    con.set_trace_callback(trace)
    return con
sqlite3.connect = interrupt
compact_control(Path(sys.argv[1]), execute=True, now=dt.datetime.fromisoformat(sys.argv[2]))
"""
        run = subprocess.run([sys.executable, "-c", script, str(self.path), self.later.isoformat()],
                             cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
                             env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(run.returncode, 87, run.stderr)
        self.assertEqual(self.store.records(), before)
        self.assertEqual(self.store.connection.execute("PRAGMA user_version").fetchone(), (3,))
        self.assertTrue(compact_control(self.path, execute=True, now=self.later)["executed"])
