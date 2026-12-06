from __future__ import annotations

from fleet_marshal.adapters import CommandOutcome

from .harness import TempCase


class PromptAcceptanceTests(TempCase):
    def test_finished_live_turn_is_processing_not_working_or_completed(self):
        from fleet_marshal.cli import describe, _describe_remote
        engine = self.engine()
        state = self.claimed(engine, mode="ask", memory_policy="clean")
        state.status = "running"
        state.prompt_accepted = True
        for phase in ("completed", "failed", "interrupted"):
            state.live = {"attempt": state.attempt, "phase": phase}
            self.assertEqual(state.summary()["execution_phase"], "finalizing")
            self.assertEqual(state.status, "running")
            self.assertIsNone(state.result)
            self.assertIn("processing result (not yet available)", describe(state))
            self.assertIn("processing result (not yet available)", _describe_remote(state.summary()))
        for live in (None, {"attempt": state.attempt - 1, "phase": "completed"},
                     {"attempt": state.attempt, "phase": "running"},
                     {"attempt": state.attempt, "phase": "waiting"}):
            state.live = live
            self.assertEqual(state.summary()["execution_phase"], "working")
        state.live = {"attempt": state.attempt, "phase": "completed"}
        state.prompt_accepted = False
        self.assertEqual(state.summary()["execution_phase"], "starting")
        state.prompt_accepted = True
        state.status = "waiting"
        self.assertNotEqual(state.summary()["execution_phase"], "finalizing")
        for status in ("completed", "failed", "cancelled"):
            state.status = status
            self.assertIsNone(state.summary()["execution_phase"])
            self.assertNotIn("processing result", describe(state))

    def test_engine_records_started_delivered_accepted_in_order(self):
        engine = self.engine()
        claimed = self.claimed(engine, mode="ask", memory_policy="clean")
        engine.execute(claimed.task_id, self.coordinator_executor())
        events = [record["event"] for record in engine.ledger.read_verified()]
        self.assertLess(events.index("session_started"), events.index("prompt_delivered"))
        self.assertLess(events.index("prompt_delivered"), events.index("prompt_accepted"))
        state = engine.task(claimed.task_id)
        self.assertTrue(state.prompt_accepted)
        self.assertEqual(state.summary()["execution_phase"], "working")

    def test_unproven_delivery_stays_delivering_then_fails_at_bounded_deadline(self):
        engine = self.engine()
        claimed = self.claimed(engine, mode="ask", memory_policy="clean")
        executor = self.coordinator_executor()
        executor.responses["deliver-prompt"] = CommandOutcome(
            3, b"", b"post-send activity marker did not advance"
        )
        for expected in range(1, 10):
            outcome = engine.execute(claimed.task_id, executor)
            self.assertEqual(outcome.status, "running")
            state = engine.task(claimed.task_id)
            self.assertEqual(state.prompt_delivery_failures, expected)
            self.assertFalse(state.prompt_accepted)
            self.assertEqual(state.summary()["execution_phase"], "delivering")
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        state = engine.task(claimed.task_id)
        self.assertEqual(state.prompt_delivery_failures, 10)
        self.assertIn("acceptance remained unproven", state.failure["reason"])
        self.assertEqual(state.terminal_cleanup["state"], "pending")
