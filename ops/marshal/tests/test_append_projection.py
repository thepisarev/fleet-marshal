"""Single-event append validation must match full ledger projection."""

import copy
from unittest import mock

from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.state import apply_event, project

from .harness import TempCase
from .test_control_plane import load_controld


class AppendProjectionTests(TempCase):
    def setUp(self):
        super().setUp()
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        cancelled = self.submit(engine, prompt="Independent cancellation fixture").task
        engine.cancel(cancelled.task_id, "fixture cancel")
        self.records = Ledger(Store(self.state_dir)).read_verified()
        for event in ("task_claimed", "run_result_recorded", "task_cancelled"):
            self.assertIn(event, [record["event"] for record in self.records])

    def test_each_mixed_prefix_has_identical_projection(self):
        for index, record in enumerate(self.records):
            with self.subTest(event=record["event"], index=index):
                prefix = copy.deepcopy(self.records[:index])
                old = project([*(dict(entry) for entry in prefix), copy.deepcopy(record)])
                new = project(copy.deepcopy(prefix))
                apply_event(new, copy.deepcopy(record))
                self.assertEqual(new, old)

    def test_illegal_transition_has_the_same_error(self):
        prepared = self.records[:1]
        completed = next(record for record in self.records if record["event"] == "task_completed")
        failures = []
        for candidate in (
            lambda: project([*copy.deepcopy(prepared), copy.deepcopy(completed)]),
            lambda: apply_event(project(copy.deepcopy(prepared)), copy.deepcopy(completed)),
        ):
            with self.assertRaises(Exception) as raised:
                candidate()
            failures.append((type(raised.exception), str(raised.exception)))
        self.assertEqual(failures[0], failures[1])

    def test_broker_mixed_history_rolls_back_post_insert_failure(self):
        module = load_controld()
        store = module.ControlStore(self.root / "append.sqlite3")
        self.addCleanup(store.close)
        for record in self.records:
            store.append(
                event=record["event"], task_id=record["task_id"],
                payload=record["payload"], idempotency_key=record["idempotency_key"],
                peer_uid=501, role="unrestricted",
            )
        before = store.head()
        retry = self.submit(self.engine(), prompt="Rollback fixture after mixed history").task
        prepared = next(
            record for record in Ledger(Store(self.state_dir)).read_verified()
            if record["task_id"] == retry.task_id and record["event"] == "task_prepared"
        )

        def abort(_record):
            raise RuntimeError("post-insert rollback")

        with self.assertRaisesRegex(RuntimeError, "post-insert rollback"):
            store.append(
                event="task_prepared", task_id=retry.task_id,
                payload=prepared["payload"], idempotency_key=prepared["idempotency_key"],
                peer_uid=501, role="unrestricted", post_insert=abort,
            )
        self.assertEqual(store.head(), before)
        self.assertNotIn(retry.task_id, store.agent_states())

    def test_failed_single_event_check_cannot_mutate_caller_payload(self):
        module = load_controld()
        store = module.ControlStore(self.root / "mutation.sqlite3")
        self.addCleanup(store.close)
        prepared = self.records[0]
        payload = copy.deepcopy(prepared["payload"])
        original = copy.deepcopy(payload)

        def corrupt_then_fail(_states, candidate):
            candidate["payload"]["packet"]["prompt"] = "corrupted"
            raise RuntimeError("transition aborted")

        with mock.patch.object(module, "apply_event", side_effect=corrupt_then_fail):
            with self.assertRaisesRegex(RuntimeError, "transition aborted"):
                store.append(
                    event="task_prepared", task_id=prepared["task_id"],
                    payload=payload, idempotency_key=prepared["idempotency_key"],
                    peer_uid=501, role="unrestricted",
                )
        self.assertEqual(payload, original)
        self.assertEqual(store.head()["records"], 0)
