from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import AiLinkError
from fleet_marshal.task_inputs import input_attempt, initial_inputs, with_initial_inputs, recordable_input
from fleet_marshal.remote_capability import execution_payload

from .harness import TempCase


class TaskInputTests(TempCase):
    def test_previous_attempt_live_channel_cannot_accept_input(self):
        engine = self.engine()
        task = self.submit(engine).task
        task.status, task.attempt = "running", 2
        task.live = {"phase": "running", "attempt": 1}
        with self.assertRaises(AiLinkError):
            recordable_input(task, request_id="areq-" + "a" * 32, author="owner", text="Wrong attempt")

    def test_interrupt_requires_a_current_live_turn(self):
        engine = self.engine()
        task = self.submit(engine).task
        for status, live in (("queued", None), ("running", None), ("running", {"phase": "completed"})):
            task.status, task.live = status, live
            with self.assertRaises(AiLinkError):
                recordable_input(task, request_id="areq-" + "a" * 32, author="owner", text="Interrupt", operation="interrupt")

    def test_multiline_clarification_survives_ledger(self):
        engine = self.engine()
        task = self.record(engine, self.submit(engine).task, "Первая строка\n\tВторая строка", 1)
        self.assertEqual(next(iter(task.inputs.values()))["text"], "Первая строка\n\tВторая строка")

    def record(self, engine, task, text, number):
        identifier = "areq-" + format(number, "032x")
        engine._append(task.task_id, "task_input_recorded", {
            "request_id": identifier, "author": "owner", "attempt": input_attempt(task), "text": text,
        }, "input:" + identifier)
        return engine.task(task.task_id)

    def test_claim_freezes_initial_inputs_without_changing_original_packet(self):
        engine = self.engine()
        queued = self.approved(
            engine, target_host=CODEX_MAC, target_agent="codex", mode="review", source_host=COORDINATOR,
        ).task
        original = dict(queued.packet)
        queued = self.record(engine, queued, "Before claim", 1)
        claimed = engine.claim(queued.lane, task_id=queued.task_id)
        first = execution_payload(claimed, "codex")
        self.assertIn(b"Before claim", first)
        after = self.record(engine, claimed, "During launch", 2)
        self.assertEqual(execution_payload(after, "codex"), first)
        self.assertEqual(after.packet, original)
        self.assertEqual(len(initial_inputs(after)), 1)
        self.assertEqual(len(after.inputs), 2)

    def test_idempotent_request_is_recorded_once(self):
        engine = self.engine()
        task = self.submit(engine).task
        self.record(engine, task, "Same", 1)
        task = self.record(engine, task, "Same", 1)
        self.assertEqual(len(task.inputs), 1)
        task = self.record(engine, task, "Same", 2)
        self.assertEqual(len(task.inputs), 2)

    def test_empty_and_oversized_input_rejected(self):
        engine = self.engine()
        task = self.submit(engine).task
        for text in ("  ", "я" * 32769):
            with self.assertRaises(AiLinkError):
                self.record(engine, task, text, 1)

    def test_inputs_do_not_approve_or_claim_task(self):
        engine = self.engine()
        task = self.submit(engine).task
        old_status, old_attempt = task.status, task.attempt
        task = self.record(engine, task, "More detail", 1)
        self.assertEqual((task.status, task.attempt), (old_status, old_attempt))
        self.assertIsNone(task.approval)

    def test_no_input_preserves_existing_payload_bytes(self):
        engine = self.engine()
        task = self.claimed(engine)
        self.assertEqual(with_initial_inputs(task, b"existing\n"), b"existing\n")

    def test_cancelled_task_refuses_input(self):
        engine = self.engine()
        task = self.submit(engine).task
        task.status = "cancelled"
        with self.assertRaises(AiLinkError):
            input_attempt(task)
