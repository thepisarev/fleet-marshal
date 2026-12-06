"""The broker's derived projection remains fenced to its SQLite ledger."""

from __future__ import annotations

import copy
import gc
from unittest import mock
import weakref

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.state import project

from .harness import TempCase
from .test_control_plane import load_controld


class ControlProjectionCacheTests(TempCase):
    def test_failed_projection_closes_snapshot_even_with_saved_traceback(self):
        for _ in range(3):
            self.append(self.store, self.prepared())
        self.store._projection_cache = None
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        self.assertEqual(other.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        def fail(records):
            next(records)
            raise ValueError("projection failed")
        saved = None
        with mock.patch.object(self.module, "project", side_effect=fail):
            try:
                self.store.agent_states()
            except ValueError as error:
                saved = error
        self.assertIsNotNone(saved.__traceback__)
        other.record_refusal(peer_uid=501, role="owner", event="test", task_id="test",
                             detail="write after failed snapshot")
        other.connection.execute("PRAGMA busy_timeout=100")
        checkpoint = other.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        self.assertEqual(checkpoint[0], 0)
        self.assertIsNone(self.store._projection_cache)

    def test_external_commit_inside_stream_preserves_snapshot_and_invalidates_cache(self):
        first, second, third = self.prepared(), self.prepared(), self.prepared()
        self.append(self.store, first)
        self.append(self.store, second)
        self.store._projection_cache = None
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        original = self.store._row
        inserted = False
        def race(row):
            nonlocal inserted
            if not inserted:
                inserted = True
                self.append(other, third)
            return original(row)
        with mock.patch.object(self.store, "_row", side_effect=race):
            self.assertEqual(set(self.store.agent_states()), {first["task_id"], second["task_id"]})
        self.assertIsNone(self.store._projection_cache)
        self.assertIn(third["task_id"], self.store.agent_states())

    def test_cold_projection_consumes_records_without_retaining_history_list(self):
        for _ in range(8):
            self.append(self.store, self.prepared())
        expected = project(self.store.records())
        self.store._projection_cache = None
        references = []
        original_row = self.store._row
        class TrackedRecord(dict):
            pass
        def track(row):
            record = TrackedRecord(original_row(row))
            references.append(weakref.ref(record))
            self.assertLessEqual(sum(ref() is not None for ref in references), 2)
            return record
        with mock.patch.object(self.store, "_row", side_effect=track):
            actual = self.store.agent_states()
        self.assertEqual(actual, expected)
        self.assertEqual(len(references), 8)
        self.assertTrue(all(ref() is None for ref in references))
        self.assertIsInstance(self.store.records(), list)

    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.path = self.root / "control.sqlite3"
        self.store = self.module.ControlStore(self.path)
        self.addCleanup(self.store.close)
        self.engine_instance = self.engine()

    def prepared(self):
        state = self.submit(self.engine_instance).task
        return next(
            item for item in Ledger(Store(self.state_dir)).read_verified()
            if item["event"] == "task_prepared" and item["task_id"] == state.task_id
        )

    @staticmethod
    def append(store, record):
        return store.append(
            event=record["event"], task_id=record["task_id"],
            payload=record["payload"], idempotency_key=record["idempotency_key"],
            peer_uid=501, role="unrestricted",
        )

    def test_warm_reads_and_append_do_not_replay_history(self):
        first, second = self.prepared(), self.prepared()
        with mock.patch.object(
            self.store, "_records_unlocked", wraps=self.store._records_unlocked
        ) as read:
            self.append(self.store, first)
            self.assertEqual(read.call_count, 1)
            self.store.agent_states()
            self.store.agent_states()
            self.append(self.store, second)
            self.assertEqual(read.call_count, 1)
        self.assertEqual(set(self.store.agent_states()), {first["task_id"], second["task_id"]})

    def test_nested_rollback_discards_tentative_projection(self):
        record = self.prepared()
        with self.assertRaisesRegex(RuntimeError, "abort outer"):
            with self.store._write_transaction():
                self.append(self.store, record)
                self.assertIn(record["task_id"], self.store.agent_states())
                raise RuntimeError("abort outer")
        self.assertEqual(self.store.agent_states(), {})
        self.assertEqual(self.store.head()["records"], 0)
        self.append(self.store, record)
        self.assertIn(record["task_id"], self.store.agent_states())

    def test_empty_admission_polls_do_not_reload_task_history(self):
        record = self.prepared()
        self.append(self.store, record)
        self.store.agent_states()
        with mock.patch.object(self.store, "_records_unlocked",
                               wraps=self.store._records_unlocked) as read:
            for _ in range(10):
                for host in (COORDINATOR, CODEX_MAC):
                    self.assertIsNone(self.store.agent_admission_claim(source_host=host))
                    self.assertIn(record["task_id"], self.store.agent_states())
            read.assert_not_called()

    def test_external_writer_invalidates_warm_projection(self):
        first, second = self.prepared(), self.prepared()
        self.append(self.store, first)
        self.store.agent_states()
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        self.append(other, second)
        self.assertEqual(set(self.store.agent_states()), {first["task_id"], second["task_id"]})

    def test_external_commit_during_snapshot_is_never_cached(self):
        first, second = self.prepared(), self.prepared()
        self.append(self.store, first)
        self.store._projection_cache = None
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        read = self.store._records_unlocked

        def racing_snapshot(*, stream=False):
            snapshot = read()
            self.append(other, second)
            yield from snapshot

        with mock.patch.object(self.store, "_records_unlocked", side_effect=racing_snapshot):
            self.assertEqual(set(self.store.agent_states()), {first["task_id"]})
        self.assertIsNone(self.store._projection_cache)
        self.assertEqual(set(self.store.agent_states()), {first["task_id"], second["task_id"]})

    def test_external_auxiliary_write_also_invalidates(self):
        record = self.prepared()
        self.append(self.store, record)
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        other.record_refusal(
            peer_uid=501, role="owner", event="test", task_id=record["task_id"],
            detail="auxiliary write",
        )
        with mock.patch.object(
            self.store, "_records_unlocked", wraps=self.store._records_unlocked
        ) as read:
            self.store.agent_states()
            self.assertEqual(read.call_count, 1)

    def test_cold_rebuild_releases_old_projection_before_loading_history(self):
        record = self.prepared()
        self.append(self.store, record)
        old_state = weakref.ref(self.store._projection_cache[1][record["task_id"]])
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        other.record_refusal(
            peer_uid=501, role="owner", event="test", task_id=record["task_id"],
            detail="force cold rebuild",
        )
        read = self.store._records_unlocked

        def require_release(*, stream=False):
            gc.collect()
            self.assertIsNone(old_state())
            return read(stream=stream)

        with mock.patch.object(self.store, "_records_unlocked", side_effect=require_release):
            self.store.agent_states()

    def test_incremental_append_matches_full_projection(self):
        for record in (self.prepared(), self.prepared()):
            self.append(self.store, record)
            self.assertEqual(self.store.agent_states(), project(self.store.records()))

    def test_caller_mutation_cannot_change_cached_projection(self):
        record = self.prepared()
        payload = copy.deepcopy(record["payload"])
        self.store.append(
            event=record["event"], task_id=record["task_id"], payload=payload,
            idempotency_key=record["idempotency_key"], peer_uid=501,
            role="unrestricted",
        )
        original = self.store.agent_states()[record["task_id"]].packet["prompt"]
        returned = self.store.agent_states()[record["task_id"]]
        returned.packet["prompt"] = "returned mutation"
        payload["packet"]["prompt"] = "input mutation"
        self.assertEqual(self.store.agent_states()[record["task_id"]].packet["prompt"], original)

    def test_post_insert_and_return_mutation_cannot_change_cache(self):
        record = self.prepared()
        original = record["payload"]["packet"]["prompt"]

        def mutate_after_insert(candidate):
            candidate["payload"]["packet"]["prompt"] = "post-insert mutation"

        response = self.store.append(
            event=record["event"], task_id=record["task_id"],
            payload=copy.deepcopy(record["payload"]),
            idempotency_key=record["idempotency_key"], peer_uid=501,
            role="unrestricted", post_insert=mutate_after_insert,
        )
        self.assertEqual(self.store.agent_states()[record["task_id"]].packet["prompt"], original)
        self.assertEqual(self.store.records()[0]["payload"]["packet"]["prompt"], original)
        response["record"]["payload"]["packet"]["prompt"] = "return mutation"
        self.assertEqual(self.store.agent_states()[record["task_id"]].packet["prompt"], original)

    def test_illegal_transition_does_not_poison_cache(self):
        record = self.prepared()
        self.append(self.store, record)
        before = self.store.agent_states()[record["task_id"]]
        with self.assertRaises(Exception):
            self.store.append(
                event="task_prepared", task_id=record["task_id"],
                payload=record["payload"], idempotency_key="illegal-prepare",
                peer_uid=501, role="unrestricted",
            )
        self.assertEqual(self.store.agent_states()[record["task_id"]], before)
