"""Verified-tail cache behavior for the long-lived control client."""

from __future__ import annotations

import copy
import datetime as dt
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import fleet_marshal.broker as broker_module
from fleet_marshal.broker import MAX_RESPONSE_BYTES, BrokerBackend, ControlLedger
from fleet_marshal.errors import AiLinkError, UnavailableError
from fleet_marshal.state import project
from fleet_marshal.util import hash_object

from .harness import TempCase


class RecordingBackend:
    def __init__(self, records: list[dict]) -> None:
        self.replace(records)
        self.calls: list[int] = []

    def replace(self, records: list[dict]) -> None:
        self._records = copy.deepcopy(records)

    def records(self, since: int = 0) -> list[dict]:
        self.calls.append(since)
        return copy.deepcopy(
            [record for record in self._records if record["seq"] > since]
        )


class ControlLedgerCacheTests(TempCase):
    def prepared_history(self):
        engine = self.engine()
        state = self.submit(engine).task
        return engine, state, engine.ledger.read_verified()

    def approval_history(self):
        engine, state, prepared = self.prepared_history()
        self.target_preflight(engine, state)
        engine.request_approval(state.task_id)
        history = engine.ledger.read_verified()
        # request_approval всегда добавляет запись; target_preflight — только
        # когда lane её требует, поэтому ровное число здесь не утверждаем.
        self.assertGreater(len(history), len(prepared))
        return engine, state.task_id, prepared, history

    @staticmethod
    def reseal(record: dict) -> None:
        unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
        record["record_sha256"] = hash_object(unsigned)

    def test_unchanged_refresh_reads_only_the_tail_without_rehashing_history(self):
        _engine, _state, history = self.prepared_history()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        real_hash = broker_module.hash_object
        with patch.object(broker_module, "hash_object", wraps=real_hash) as hashes:
            first_records, first_states = ledger._read_snapshot()  # noqa: SLF001
            first_hashes = hashes.call_count
            second_records, second_states = ledger._read_snapshot()  # noqa: SLF001
        # The second read starts at the cached head record, its anchor.
        self.assertEqual(backend.calls, [0, history[-1]["seq"] - 1])
        self.assertGreater(first_hashes, 0)
        self.assertEqual(hashes.call_count, first_hashes)
        self.assertIs(second_records, first_records)
        self.assertIs(second_states, first_states)
        self.assertEqual(MAX_RESPONSE_BYTES, 64 * 1024 * 1024)

    def test_failed_second_tail_event_preserves_old_state_and_clears_cache(self):
        _engine, task_id, prepared, history = self.approval_history()
        backend = RecordingBackend(prepared)
        ledger = ControlLedger(backend)
        with ledger.transaction() as old_txn:
            old = old_txn.task(task_id)
        invalid = copy.deepcopy(history)
        invalid[-1]["idempotency_key"] = prepared[0]["idempotency_key"]
        self.reseal(invalid[-1])
        backend.replace(invalid)
        with self.assertRaisesRegex(AiLinkError, "duplicate idempotency key"):
            ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(old.status, "prepared")
        self.assertIsNone(old.target_preflight)
        self.assertEqual(old.event_count, 1)
        self.assertIsNone(ledger._records)  # noqa: SLF001
        self.assertIsNone(ledger._states)  # noqa: SLF001

    def test_tail_transport_failure_preserves_the_verified_cache(self):
        _engine, _state, history = self.prepared_history()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        records, states = ledger._read_snapshot()  # noqa: SLF001
        with patch.object(
            backend, "records", side_effect=UnavailableError("fixture timeout")
        ) as failed:
            with self.assertRaisesRegex(UnavailableError, "fixture timeout"):
                ledger._read_snapshot()  # noqa: SLF001
        failed.assert_called_once_with(since=history[-1]["seq"] - 1)
        self.assertIs(ledger._records, records)  # noqa: SLF001
        self.assertIs(ledger._states, states)  # noqa: SLF001
        self.assertIs(ledger._read_snapshot()[0], records)  # noqa: SLF001

    def test_tampered_tail_clears_cache_and_forces_verified_full_reload(self):
        _engine, _task_id, prepared, history = self.approval_history()
        for field in ("record_sha256", "previous_record_sha256"):
            with self.subTest(field=field):
                backend = RecordingBackend(prepared)
                ledger = ControlLedger(backend)
                ledger._read_snapshot()  # noqa: SLF001
                corrupt = copy.deepcopy(history)
                corrupt[-1][field] = "f" * 64
                backend.replace(corrupt)
                with self.assertRaises(AiLinkError):
                    ledger._read_snapshot()  # noqa: SLF001
                self.assertIsNone(ledger._records)  # noqa: SLF001
                with self.assertRaises(AiLinkError):
                    ledger._read_snapshot()  # noqa: SLF001
                self.assertEqual(backend.calls, [0, prepared[-1]["seq"] - 1, 0])

    def test_incremental_projection_matches_full_projection(self):
        engine, _task_id, prepared, _history = self.approval_history()
        self.submit(engine, prompt="Project a second task through the same tail.")
        history = engine.ledger.read_verified()
        backend = RecordingBackend(prepared)
        ledger = ControlLedger(backend)
        ledger._read_snapshot()  # noqa: SLF001
        backend.replace(history)
        records, states = ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(records, history)
        self.assertEqual(states, project(history))

    def test_rollback_between_pages_cannot_apply_a_mixed_history(self):
        _engine, _task_id, _prepared, history = self.approval_history()
        mixed = copy.deepcopy(history)
        previous = "e" * 64  # Page two belongs to another valid predecessor.
        for record in mixed[1:]:
            record["previous_record_sha256"] = previous
            self.reseal(record)
            previous = record["record_sha256"]
        backend = BrokerBackend("/unused")
        def call(request):
            if request["op"] == "head":
                return {"seq": len(mixed), "head_sha256": mixed[-1]["record_sha256"]}
            return {"records": mixed[request["since"]:request["since"]+1]}
        ledger = ControlLedger(backend)
        with patch.object(backend, "_call", side_effect=call):
            with self.assertRaisesRegex(AiLinkError, "chain mismatch"):
                ledger.read_verified()
        self.assertIsNone(ledger._states)
        self.assertIsNone(ledger._records)

    def test_long_lived_client_never_rereads_the_whole_history(self):
        # An idle client can reuse its verified snapshot regardless of its age.
        _engine, _task_id, _prepared, history = self.approval_history()
        self.assertGreater(history[-1]["seq"], 1)
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        ledger._read_snapshot()  # noqa: SLF001
        with patch("time.monotonic", return_value=10.0 ** 9):
            ledger._read_snapshot()  # noqa: SLF001
            ledger._read_snapshot()  # noqa: SLF001
        anchor = history[-1]["seq"] - 1
        self.assertEqual(backend.calls, [0, anchor, anchor])

    def test_client_replays_checkpoint_across_a_paged_tail_read(self):
        engine, task_id, _prepared, _ = self.approval_history()
        old = self.submit(engine, prompt="Old terminal task.").task
        engine.cancel(old.task_id, "finished")
        history = engine.ledger.read_verified()
        # Keep an unfinished task in the segment, with its original watch cursors.
        before = project(history)[task_id]
        from fleet_marshal.compaction import build_segment
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        segment, stats = build_segment(history, project(history), future)
        self.assertEqual(stats["compacted_tasks"], 1)
        original = [r for r in history if r["task_id"] == task_id]

        active = history
        pending_rotation = False
        backend = BrokerBackend("/unused")

        def call(request):
            nonlocal active, pending_rotation
            if request["op"] == "head":
                head = {"seq": active[-1]["seq"], "head_sha256": active[-1]["record_sha256"]}
                if active is segment:
                    head["segment_sha256"] = active[0]["record_sha256"]
                return head
            if pending_rotation:
                # The head has been pinned; the first page now belongs to a new segment.
                active, pending_rotation = segment, False
            rows = [row for row in active if request["since"] < row["seq"] <= request["until"]]
            return {"records": rows[:1]}

        ledger = ControlLedger(backend)
        with patch.object(backend, "_call", side_effect=call), patch.object(broker_module, "TAIL_WINDOW", 1):
            ledger._read_snapshot()
            pending_rotation = True
            with ledger.transaction() as tx:
                self.assertEqual(tx.task(task_id), before)
                self.assertEqual(tx.task(old.task_id).status, "cancelled")
            self.assertEqual(ledger.task_events(task_id, original[0]["seq"], 512), original[1:])
            self.assertEqual(ledger.digest()["records"], len(segment))
            self.assertEqual(ledger.read_verified(), segment)

    def test_checkpoint_disagrees_with_the_clients_exact_old_head(self):
        from fleet_marshal.compaction import build_segment

        engine, old, _ = self.prepared_history()
        engine.cancel(old.task_id, "finished")
        history = engine.ledger.read_verified()
        backend = RecordingBackend(history)
        client = ControlLedger(backend)
        client._read_snapshot()
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        fork, _ = build_segment(history, project(history), future)
        fork[0]["payload"]["old_head"] = "f" * 64
        for i, record in enumerate(fork):
            if i:
                record["previous_record_sha256"] = fork[i - 1]["record_sha256"]
            self.reseal(record)
        backend.replace(fork)
        with self.assertRaisesRegex(AiLinkError, "different verified head"):
            client._read_snapshot()

    def test_next_read_observes_a_journal_rollback(self):
        _engine, task_id, prepared, history = self.approval_history()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        _records, current = ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(current[task_id].status, "awaiting_approval")
        backend.replace(prepared)
        records, rolled_back = ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(backend.calls, [0, history[-1]["seq"] - 1, 0])
        self.assertEqual(records, prepared)
        self.assertEqual(rolled_back[task_id].status, "prepared")

    def test_replaced_history_of_the_same_length_forces_a_full_reload(self):
        # A rollback followed by different appends can reach the cached head
        # sequence again; only the anchor hash tells the histories apart.
        _engine, _task_id, _prepared, history = self.approval_history()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        ledger._read_snapshot()  # noqa: SLF001
        replacement = copy.deepcopy(history)
        last = replacement[-1]
        channel = "telegram" if last["payload"]["channel"] == "cli" else "cli"
        last["payload"] = {**last["payload"], "channel": channel}
        self.reseal(last)
        self.assertNotEqual(last["record_sha256"], history[-1]["record_sha256"])
        backend.replace(replacement)
        records, states = ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(backend.calls, [0, history[-1]["seq"] - 1, 0])
        self.assertEqual(records, replacement)
        self.assertEqual(states, project(replacement))

    def test_renewal_refresh_keeps_full_task_history(self):
        source = self.engine()
        claimed = self.claimed(source)
        assert claimed.lease is not None
        before_expiry = claimed.lease["expires_at"]
        history = source.ledger.read_verified()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        with ledger.transaction() as txn:
            before = txn.task(claimed.task_id)
            with source.ledger.transaction(True) as writer:
                writer.append(
                    "lease_renewed",
                    claimed.task_id,
                    {
                        "lease_id": claimed.lease["lease_id"],
                        "expires_at": "2099-08-12T14:00:00Z",
                    },
                    "heartbeat:p1-cache-test",
                )
            renewed = source.ledger.read_verified()
            backend.replace(renewed)
            self.assertTrue(
                txn.refresh_after_same_lease_renewals(claimed.task_id, before)
            )
            self.assertEqual(txn.records, renewed)
            self.assertEqual(before.lease["expires_at"], before_expiry)
            self.assertEqual(
                txn.task(claimed.task_id).event_count, before.event_count + 1
            )
            linked = copy.deepcopy(before)
            linked.event_count += 1
            def refresh_child_link():
                txn.states = {claimed.task_id: linked}
                txn._records = [*history, {
                    "seq": history[-1]["seq"] + 1,
                    "task_id": claimed.task_id,
                    "event": "task_child_linked",
                    "payload": {"child_task_id": "task-6b6b6b6b-6b6b-4b6b-8b6b-6b6b6b6b6b6b"},
                }]
            with patch.object(txn, "refresh", side_effect=refresh_child_link):
                self.assertTrue(
                    txn.refresh_after_same_lease_renewals(claimed.task_id, before)
                )

    def test_client_keeps_only_a_bounded_verified_window(self):
        # A long-lived journal must not be held whole by the runner and ownerd.
        engine, _task_id, _prepared, history = self.approval_history()
        for index in range(3):
            self.submit(engine, prompt=f"window {index}")
        history = engine.ledger.read_verified()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        with patch.object(broker_module, "TAIL_WINDOW", 2):
            records, states = ledger._read_snapshot()  # noqa: SLF001
        self.assertEqual(records, history[-2:])
        self.assertEqual(states, project(history))
        self.assertEqual(ledger.digest(), {
            "records": history[-1]["seq"], "head_sha256": history[-1]["record_sha256"],
            "tasks": len(project(history))})

    def test_task_events_older_than_the_window_are_fetched_and_authenticated(self):
        engine, task_id, _prepared, history = self.approval_history()
        for index in range(3):
            self.submit(engine, prompt=f"later {index}")
        history = engine.ledger.read_verified()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        with patch.object(broker_module, "TAIL_WINDOW", 2):
            ledger._read_snapshot()  # noqa: SLF001
            expected = [record for record in history if record["task_id"] == task_id]
            self.assertEqual(ledger.task_events(task_id, 0, 100), expected)
            self.assertEqual(ledger.task_events(task_id, expected[0]["seq"], 100), expected[1:])
            window_start = history[-2]["seq"]
            real = backend.records

            def serve(old_history):
                # Snapshot reads (from the anchor) stay honest; only the
                # older range fetched by task_events is rewritten.
                return lambda since=0: (copy.deepcopy([r for r in old_history if r["seq"] > since])
                                        if since < window_start - 1 else real(since))

            tampered = copy.deepcopy(history)
            tampered[0]["recorded_at"] = "2001" + tampered[0]["recorded_at"][4:]
            self.reseal(tampered[0])  # breaks the link to the next record
            with patch.object(backend, "records", side_effect=serve(tampered)):
                with self.assertRaisesRegex(AiLinkError, "chain mismatch"):
                    ledger.task_events(task_id, 0, 100)
            rewritten = copy.deepcopy(history)
            rewritten[0]["recorded_at"] = "2001" + rewritten[0]["recorded_at"][4:]
            previous = rewritten[0]["previous_record_sha256"]
            for record in rewritten:
                record["previous_record_sha256"] = previous
                self.reseal(record)
                previous = record["record_sha256"]
            with patch.object(backend, "records", side_effect=serve(rewritten)):
                with self.assertRaisesRegex(AiLinkError, "does not join"):
                    ledger.task_events(task_id, 0, 100)

    def test_renewal_check_refuses_when_the_window_cannot_prove_the_suffix(self):
        source = self.engine()
        claimed = self.claimed(source)
        history = source.ledger.read_verified()
        ledger = ControlLedger(RecordingBackend(history))
        with ledger.transaction() as txn:
            before = txn.task(claimed.task_id)
            txn._records = []  # nothing verified reaches back to the task
            with patch.object(txn, "refresh"):
                self.assertFalse(txn.refresh_after_same_lease_renewals(claimed.task_id, before))

    def test_concurrent_refreshes_serialize_tail_fetches(self):
        _engine, _state, history = self.prepared_history()
        backend = RecordingBackend(history)
        ledger = ControlLedger(backend)
        ledger._read_snapshot()  # noqa: SLF001
        original = backend.records
        entered, release, second_entered = (threading.Event() for _ in range(3))
        calls = 0
        def blocked(since=0):
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                self.assertTrue(release.wait(2))
            else:
                second_entered.set()
            return original(since)
        with patch.object(backend, "records", side_effect=blocked):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(ledger._read_snapshot)
                self.assertTrue(entered.wait(2))
                second = pool.submit(ledger._read_snapshot)
                try:
                    self.assertFalse(second_entered.wait(0.1))
                finally:
                    release.set()
                first.result(2)
                second.result(2)
        self.assertTrue(second_entered.is_set())
