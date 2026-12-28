"""Lock boundaries, explicit migration and operator previews for both stores."""

import contextlib
import datetime as dt
import io
import json
import sqlite3
from unittest import mock

from fleet_marshal import compaction, control_compaction, util
from fleet_marshal.broker import ControlLedger
from fleet_marshal.errors import AiLinkError
from fleet_marshal.events import packet_sha256

from .harness import TempCase
from .test_control_plane import load_controld
from .test_install_verification import VERIFY_JOURNAL


class CompactionLockingTests(TempCase):
    def setUp(self):
        super().setUp()
        self.control = load_controld()
        self.path = self.root / "control.sqlite3"
        self.store = self.control.ControlStore(self.path)
        self.addCleanup(self.store.close)
        self.local = self.engine()
        self.live = self.submit(self.local, prompt="open task").task.task_id
        self.old = self.submit(self.local, prompt="terminal task").task.task_id
        self.local._append(self.old, "task_failed", {
            "stage": "prepare", "reason": "done", "exit_code": 1, "result_id": None, "attempt": 0,
        }, "test:failure")
        for record in self.local.ledger.read_verified():
            self.store.append(**{k: record[k] for k in ("event", "task_id", "idempotency_key", "payload")},
                              role="unrestricted", peer_uid=501)
        self.future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)

    def test_disable_precedes_any_lock(self):
        with mock.patch.object(control_compaction, "retention_enabled", return_value=False), \
                mock.patch.object(sqlite3, "connect", side_effect=AssertionError("opened database")):
            self.assertFalse(control_compaction.compact_control(self.path, execute=True)["enabled"])
        with mock.patch("fleet_marshal.ledger.retention_enabled", return_value=False), \
                mock.patch.object(self.local.ledger, "_lock", side_effect=AssertionError("locked file")):
            self.assertFalse(self.local.ledger.compact(execute=True)["enabled"])

    def test_no_writer_lock_for_preview_or_empty_cut(self):
        self.assertGreaterEqual(self.store.connection.execute("PRAGMA busy_timeout").fetchone()[0], 10000)
        self.store.connection.execute("BEGIN IMMEDIATE")
        try:
            self.assertEqual(control_compaction.compact_control(self.path, execute=True)["compacted_tasks"], 0)
            self.assertEqual(control_compaction.compact_control(self.path, now=self.future)["compacted_tasks"], 1)
        finally:
            self.store.connection.rollback()
        ledger = self.local.ledger
        with mock.patch.object(ledger, "_lock", wraps=ledger._lock) as lock:
            self.assertEqual(ledger.compact(execute=True)["compacted_tasks"], 0)
            self.assertEqual(ledger.compact(now=self.future)["compacted_tasks"], 1)
            self.assertEqual(lock.call_args_list, [mock.call(exclusive=False)] * 2)

    def compact_while(self, backend, writer):
        build = backend.build_segment

        def concurrent(*args, **kwargs):
            segment = build(*args, **kwargs)
            writer()
            return segment

        with mock.patch.object(backend, "build_segment", side_effect=concurrent):
            if backend is control_compaction:
                return control_compaction.compact_control(self.path, now=self.future, execute=True)
            return self.local.ledger.compact(now=self.future, execute=True)

    def append(self, backend, task, event, payload, key):
        if backend is control_compaction:
            return self.store.append(event=event, task_id=task, idempotency_key=key,
                                     peer_uid=501, role="unrestricted", payload=payload)
        with self.local.ledger.transaction(True) as txn:
            return txn.append(event, task, payload, key)

    def add_inputs(self, backend, count):
        for number in range(count):
            self.append(backend, self.live, "task_input_recorded", {
                "request_id": f"areq-{number:032x}", "author": "owner", "attempt": 1,
                "text": f"Concurrent input {number}",
            }, f"tail:{number}")

    def records(self, backend):
        if backend is control_compaction:
            return self.store.records()
        return self.local.ledger.read_verified()

    def test_concurrent_inputs_preserve_projection_and_logical_cursors(self):
        for backend in (control_compaction, compaction):
            with self.subTest(backend=backend.__name__):
                client = ControlLedger(self.store)
                expected = {}
                records = self.records(backend)
                cursor = records[-1]["seq"]
                source = records[0]["payload"]
                new_task = util.new_task_id()
                packet = {**source["packet"], "task_id": new_task}
                prepared = {**source, "packet": packet, "packet_sha256": packet_sha256(packet)}

                def writer():
                    self.add_inputs(backend, 24)
                    self.append(backend, new_task, "task_prepared", prepared, "tail:prepare")
                    if backend is control_compaction:
                        expected["task"] = self.store.agent_state(self.live)
                        expected["new"] = self.store.agent_state(new_task)
                        expected["events"] = client.task_events(self.live, cursor, 100)
                    else:
                        expected["task"] = self.local.task(self.live)
                        expected["new"] = self.local.task(new_task)
                    self.assertEqual(len(expected["task"].inputs), 24)

                result = self.compact_while(backend, writer)
                self.assertTrue(result["executed"])
                published = self.records(backend)
                self.assertEqual(result["retained_events"], 26)
                self.assertEqual(result["bytes_after"], sum(len(util.canonical_json(r)) + 1 for r in published))
                self.assertEqual(result["payload_bytes_after"],
                                 sum(len(util.canonical_json(r["payload"])) for r in published))
                if backend is control_compaction:
                    states = client._read_snapshot()[1]
                    actual = states[self.live]
                    self.assertEqual(states[new_task], expected["new"])
                    self.assertTrue(self.append(backend, new_task, "task_prepared", prepared, "tail:prepare")["duplicate"])
                    admission = self.store.connection.execute(
                        "SELECT peer_uid, peer_role FROM retained_admissions WHERE task_id=?", (new_task,),
                    ).fetchone()
                    self.assertEqual(admission, (501, "unrestricted"))
                    self.assertEqual(client.task_events(self.live, cursor, 100), expected["events"])
                    copy = self.root / "copy.sqlite3"
                    with contextlib.closing(sqlite3.connect(copy)) as db:
                        self.store.connection.backup(db)
                    self.assertEqual(VERIFY_JOURNAL(copy), (len(self.store.records()), 3))
                    with contextlib.closing(self.control.ControlStore(copy)) as restored:
                        self.assertEqual(restored.agent_state(self.live), expected["task"])
                else:
                    actual = self.local.task(self.live)
                    self.assertEqual(self.local.task(new_task), expected["new"])
                self.assertEqual(actual, expected["task"])
                self.assertEqual(actual.summary(), expected["task"].summary())

    def test_tail_projection_mismatch_aborts_before_publish(self):
        retained_body = compaction._retained_body

        def alter_tail_input(record, peers):
            body = retained_body(record, peers)
            if record["idempotency_key"] == "tail:0":
                body = {**body, "payload": {**body["payload"], "text": "Different input"}}
            return body

        for backend in (control_compaction, compaction):
            with self.subTest(backend=backend.__name__):
                before = self.records(backend)
                with mock.patch.object(compaction, "_retained_body", side_effect=alter_tail_input):
                    with self.assertRaisesRegex(AiLinkError, "changed the verified task projection"):
                        self.compact_while(backend, lambda: self.add_inputs(backend, 1))
                after = self.records(backend)
                self.assertEqual(after[:-1], before)
                self.assertEqual(after[-1]["payload"]["text"], "Concurrent input 0")

    def test_concurrent_retry_of_selected_task_aborts(self):
        task = self.local.task(self.old)
        retry = {"attempt": task.attempt + 1, "requested_by": "owner", "reason": "retry",
                 "lane": task.lane, "priority": 1}
        for backend in (control_compaction, compaction):
            with self.subTest(backend=backend.__name__):
                before = self.records(backend)

                def writer():
                    self.add_inputs(backend, 1)
                    self.append(backend, self.old, "task_retry_requested", retry, "retry:old")

                with self.assertRaisesRegex(AiLinkError, "retry"):
                    self.compact_while(backend, writer)
                after = self.records(backend)
                self.assertEqual(after[:-2], before)
                self.assertEqual([r["idempotency_key"] for r in after[-2:]], ["tail:0", "retry:old"])

    def test_concurrent_child_of_selected_task_aborts(self):
        source = self.local.ledger.read_verified()[0]["payload"]
        child = util.new_task_id()
        packet = {**source["packet"], "task_id": child, "parent_task_id": self.old, "delegation_depth": 1}
        payload = {**source, "packet": packet, "packet_sha256": packet_sha256(packet)}
        for backend in (control_compaction, compaction):
            with self.subTest(backend=backend.__name__):
                before = self.records(backend)
                with self.assertRaisesRegex(AiLinkError, "retry"):
                    self.compact_while(backend, lambda: self.append(
                        backend, child, "task_prepared", payload, "prepare:child"))
                after = self.records(backend)
                self.assertEqual(after[:-1], before)
                self.assertEqual(after[-1]["task_id"], child)

    def test_sqlite_interrupt_during_tail_insert_keeps_old_segment_and_all_writes(self):
        self.store.connection.execute("""
            CREATE TRIGGER interrupt_tail BEFORE INSERT ON events
            WHEN NEW.idempotency_key='tail:3' AND NEW.event='ledger_retained'
            BEGIN SELECT RAISE(ABORT, 'tail interrupted'); END
        """)
        before = self.store.records()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "tail interrupted"):
            self.compact_while(control_compaction, lambda: self.add_inputs(control_compaction, 8))
        after = self.store.records()
        self.assertEqual(after[:-8], before)
        self.assertEqual([r["idempotency_key"] for r in after[-8:]], [f"tail:{n}" for n in range(8)])
        self.assertEqual(self.store.connection.execute("PRAGMA user_version").fetchone(), (3,))

    def test_file_interrupt_during_tail_insert_keeps_old_segment_and_all_writes(self):
        before = self.records(compaction)
        reseal = compaction.TailReplay.reseal

        def interrupt(*args, **kwargs):
            for record in reseal(*args, **kwargs):
                yield record
                if record["idempotency_key"] == "tail:3":
                    raise OSError("tail interrupted")

        with mock.patch.object(compaction.TailReplay, "reseal", interrupt):
            with self.assertRaisesRegex(OSError, "tail interrupted"):
                self.compact_while(compaction, lambda: self.add_inputs(compaction, 8))
        after = self.records(compaction)
        self.assertEqual(after[:-8], before)
        self.assertEqual([r["idempotency_key"] for r in after[-8:]], [f"tail:{n}" for n in range(8)])
        self.assertEqual(list(self.local.ledger.store.root.glob(".ledger-compaction-*")), [])

    def test_first_cut_requires_manual_publication_on_both_stores(self):
        for compact in (lambda **kw: control_compaction.compact_control(self.path, **kw), self.local.ledger.compact):
            scheduled = compact(now=self.future, scheduled=True, execute=True)
            self.assertFalse(scheduled["executed"])
            self.assertEqual(scheduled["reason"], "manual_first_compaction_required")
            self.assertTrue(compact(now=self.future, execute=True)["executed"])
            self.assertNotIn("reason", compact(now=self.future, scheduled=True, execute=True))

    def test_enabled_timer_requires_manual_cut_after_format_upgrade(self):
        # The previous release already published a checkpoint and enabled the timer.
        with mock.patch.object(control_compaction, "CONTROL_PROJECTION_VERSION", 4), \
                mock.patch.object(compaction, "CONTROL_PROJECTION_VERSION", 4):
            self.assertTrue(control_compaction.compact_control(self.path, now=self.future, execute=True)["executed"])
            self.assertTrue(self.local.ledger.compact(now=self.future, execute=True)["executed"])

        self.local.cancel(self.live, "newly eligible")
        record = self.local.ledger.read_verified()[-1]
        self.store.append(**{k: record[k] for k in ("event", "task_id", "idempotency_key", "payload")},
                          role="unrestricted", peer_uid=501)
        db_head = self.store.head()
        file_head = self.local.ledger.read_verified()[-1]

        for compact in (lambda **kw: control_compaction.compact_control(self.path, **kw), self.local.ledger.compact):
            result = compact(now=self.future, scheduled=True, execute=True)
            self.assertFalse(result["executed"])
            self.assertEqual(result["reason"], "manual_first_compaction_required")
            self.assertEqual(compact(now=self.future)["compacted_tasks"], 1)
        self.assertEqual(self.store.head(), db_head)
        self.assertEqual(self.store.connection.execute("PRAGMA user_version").fetchone(), (4,))
        self.assertEqual(self.local.ledger.read_verified()[-1], file_head)

        for compact in (lambda **kw: control_compaction.compact_control(self.path, **kw), self.local.ledger.compact):
            self.assertTrue(compact(now=self.future, execute=True)["executed"])
            self.assertNotIn("reason", compact(now=self.future, scheduled=True, execute=True))
        self.assertEqual(self.store.connection.execute("PRAGMA user_version").fetchone(),
                         (util.CONTROL_PROJECTION_VERSION,))
        self.assertEqual(self.local.ledger.read_verified()[0]["payload"]["format_version"],
                         util.CONTROL_PROJECTION_VERSION)

    def test_operator_preview_of_named_backup(self):
        copy = self.root / "offline.sqlite3"
        with contextlib.closing(sqlite3.connect(copy)) as db:
            self.store.connection.backup(db)
            db.execute("BEGIN IMMEDIATE")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(self.control.main(["--compact-ledger", "--dry-run", "--store", str(copy)]), 0)
            stats = json.loads(output.getvalue())
            self.assertEqual((stats["compacted_tasks"], stats["compacted_records"]), (0, 0))
            self.assertEqual(stats["legacy_idempotency_keys"], 0)
            self.assertEqual(stats["recovery_tasks"], {})
            self.assertEqual(stats["retained_tasks_by_reason"], {"live": 1, "recent": 1})
            self.assertEqual(stats["retained_events"], sum(stats["retained_events_by_reason"].values()))
            expected = db.execute("SELECT SUM(length(CAST(payload AS BLOB))) FROM events").fetchone()[0]
            self.assertEqual(stats["payload_bytes_before"], expected)
            self.assertEqual(stats["payload_bytes_after"], expected)
            self.assertGreater(stats["bytes_before"], 0)
            self.assertEqual(stats["bytes_before"], stats["bytes_after"])
            self.assertFalse(stats["executed"])
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (3,))

    def test_operator_failure_logs_store_and_cause(self):
        missing = self.root / "missing.sqlite3"
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = self.control.main(["--compact-ledger", "--execute", "--store", str(missing)])
        self.assertNotEqual(status, 0)
        self.assertIn(str(missing), errors.getvalue())
        self.assertIn("FileNotFoundError", errors.getvalue())

    def test_previous_writer_refuses_new_version_under_append_lock(self):
        self.assertTrue(control_compaction.compact_control(self.path, now=self.future, execute=True)["executed"])
        before = self.store.head()
        with mock.patch.object(self.control, "CONTROL_PROJECTION_VERSION", 4):
            with self.assertRaisesRegex(ValueError, "unsupported control projection version 5"):
                self.store.append(event="task_cancelled", task_id=self.live, idempotency_key="stale",
                                  peer_uid=501, payload={"cancelled_by": "owner", "reason": "stale writer"})
        self.assertEqual(self.store.head(), before)

    def test_version_number_alone_cannot_authorize_the_first_checkpoint(self):
        with self.store.connection:
            self.store.connection.execute(f"PRAGMA user_version={util.CONTROL_PROJECTION_VERSION}")
        result = control_compaction.compact_control(self.path, now=self.future, scheduled=True, execute=True)
        self.assertEqual(result["reason"], "manual_first_compaction_required")
        self.assertFalse(result["executed"])
