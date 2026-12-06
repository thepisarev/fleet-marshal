"""Plans and cache invalidation for the coordinator's event queries."""

import sqlite3
from unittest import mock

from .harness import TempCase
from .test_control_plane import load_controld


class EventQueryTests(TempCase):
    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.path = self.root / "control.sqlite3"
        self.store = self.module.ControlStore(self.path)
        self.addCleanup(self.store.close)

    @staticmethod
    def insert_event(connection, seq):
        connection.execute(
            "INSERT INTO events (seq,event,event_id,task_id,idempotency_key,"
            " recorded_at,peer_uid,previous_record_sha256,record_sha256,payload)"
            " VALUES (?,'fixture',?,'task-fixture',?,'fixture',501,?,?, '{}')",
            (seq, str(seq), str(seq), f"{seq - 1:064x}", f"{seq:064x}"),
        )

    def test_manual_discovery_searches_covering_event_index(self):
        queries = []
        binding = (1, "start", "/sample.scope")
        with mock.patch.object(self.store, "_manual_process_binding", return_value=binding), \
             mock.patch.object(self.store, "_assert_manual_cgroup_not_managed"):
            self.store.connection.set_trace_callback(queries.append)
            try:
                response = self.store.manual_family_list(
                    10, 501, principal=self.store.deployment.standing_principal, request={},
                )
            finally:
                self.store.connection.set_trace_callback(None)
        self.assertEqual(response, {"ok": True, "children": []})
        [lookup] = [sql for sql in queries if "FROM events WHERE event=" in sql]
        plan = [
            row[3] for row in
            self.store.connection.execute("EXPLAIN QUERY PLAN " + lookup)
        ]
        self.assertTrue(any("SEARCH events USING COVERING INDEX" in line for line in plan), plan)
        self.assertFalse(any("SCAN events" in line for line in plan), plan)

    def test_store_upgrade_adds_lookup_index_after_peer_role(self):
        with self.store.connection:
            self.insert_event(self.store.connection, 1)
        self.store.connection.executescript(
            "DROP INDEX events_by_actor; ALTER TABLE events DROP COLUMN peer_role;"
        )
        upgraded = self.module.ControlStore(self.path)
        self.addCleanup(upgraded.close)
        columns = [
            row[2] for row in upgraded.connection.execute("PRAGMA index_info(events_by_actor)")
        ]
        self.assertEqual(columns, ["event", "peer_uid", "peer_role", "task_id"])
        self.assertEqual(upgraded.connection.execute("SELECT peer_role FROM events").fetchone(),
                         ("owner",))

    def test_head_recounts_on_changed_head_or_external_data_version(self):
        queries = []
        self.store.connection.set_trace_callback(queries.append)
        self.addCleanup(self.store.connection.set_trace_callback, None)

        def count(expected):
            for _ in range(2):
                self.assertEqual(self.store.head()["records"], expected)
            return sum("COUNT(*) FROM events" in sql for sql in queries)

        self.assertEqual(count(0), 1)
        with self.store.connection:
            self.insert_event(self.store.connection, 1)
            self.insert_event(self.store.connection, 3)
        self.assertEqual(count(2), 2)
        other = sqlite3.connect(self.path)
        self.addCleanup(other.close)
        with other:
            other.execute("DELETE FROM events WHERE seq=1")
        self.assertEqual(count(1), 3)
        self.assertEqual(self.store.head(), {
            "records": 1, "seq": 3, "head_sha256": f"{3:064x}",
        })

    def test_head_cache_does_not_keep_tentative_count_after_rollback(self):
        self.assertEqual(self.store.head()["records"], 0)
        with self.assertRaisesRegex(ValueError, "rollback"):
            with self.store._write_transaction():
                self.insert_event(self.store.connection, 1)
                self.assertEqual(self.store.head()["records"], 1)
                raise ValueError("rollback")
        self.assertEqual(self.store.head()["records"], 0)

    def test_head_cache_miss_reads_count_and_head_in_one_snapshot(self):
        other = sqlite3.connect(self.path)
        self.addCleanup(other.close)
        read_key = self.store._projection_key_unlocked

        def insert_after_first_probe():
            key = read_key()
            if key[1] is None:
                with other:
                    self.insert_event(other, 1)
            return key

        with mock.patch.object(self.store, "_projection_key_unlocked",
                               side_effect=insert_after_first_probe):
            self.assertEqual(self.store.head(), {
                "records": 1, "seq": 1, "head_sha256": f"{1:064x}",
            })
        self.assertIsNone(self.store._head_count_cache)
