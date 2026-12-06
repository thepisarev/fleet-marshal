"""Detached work: accepted, not finished, and not a failure.

Anything that runs longer than a connection lives spends most of its life in a
state that is neither done nor broken. Getting that state wrong is expensive in
both directions — declaring failure loses work that was fine, and re-starting
loses it twice — so this is its own file.

The rules under test:

* a provider that has accepted work and not finished it leaves the task exactly
  where it was, with its lease pushed out;
* polling never consumes an attempt and never starts the job again;
* only a provider that has genuinely stopped without producing anything fails,
  and that failure keeps its diagnostics;
* two polls in different processes both renew the lease, which the old
  per-process renewal key silently prevented.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import unittest

from fleet_marshal.adapters import CommandOutcome
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.prompts import build_review_packet
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.util import hash_object

from .harness import TempCase


class CoordinatorPollingTests(TempCase):
    def test_a_working_session_without_a_result_is_polled_not_failed(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        outcome = engine.execute(claimed.task_id, self.coordinator_executor(active=True))
        self.assertEqual(outcome.status, "running")
        state = engine.task(claimed.task_id)
        self.assertEqual(state.status, "running")
        self.assertIsNone(state.failure)
        self.assertIsNotNone(state.lease)

    def test_an_unreadable_session_state_is_polled_rather_than_declared_dead(self):
        """Deciding a task failed because its status was unreadable loses work."""
        engine = self.engine()
        claimed = self.claimed(engine)
        executor = self.coordinator_executor()
        executor.responses["inspect-session"] = CommandOutcome(0, b"not json")
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "running")
        self.assertIn("could not be read", outcome.detail)

    def test_a_finished_session_with_no_result_fails_with_its_diagnostics(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        executor = self.coordinator_executor(active=False)
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        stored = engine.load_result(claimed.task_id)
        self.assertIn("ended without writing", stored["final"])
        session_diagnostic = executor.responses["inspect-session"].stdout.decode()
        self.assertIn(session_diagnostic, stored["stdout"])

    def test_polling_does_not_consume_an_attempt_or_restart_the_session(self):
        engine = self.engine()
        claimed = self.claimed(engine, max_attempts=2)
        first = self.coordinator_executor(active=True)
        engine.execute(claimed.task_id, first)
        attempt_after_first = engine.task(claimed.task_id).attempt
        session = engine.task(claimed.task_id).session["session_id"]

        second = self.coordinator_executor(active=True)
        engine.execute(claimed.task_id, second)
        state = engine.task(claimed.task_id)
        self.assertEqual(state.attempt, attempt_after_first)
        self.assertEqual(state.session["session_id"], session)
        self.assertNotIn(
            "start-session",
            [call.purpose for call in second.calls],
            "a poll must never start the work a second time",
        )

    def test_the_result_arriving_between_polls_completes_the_task(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.assertEqual(
            engine.execute(claimed.task_id, self.coordinator_executor(active=True)).status,
            "running",
        )
        self.write_result_file(claimed)
        outcome = engine.execute(claimed.task_id, self.coordinator_executor(active=True))
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(engine.task(claimed.task_id).status, "completed")


class LeaseRenewalTests(TempCase):
    def test_separate_polls_renew_only_after_half_the_lease(self):
        moment = {"now": dt.datetime(2026, 8, 12, 12, 0, 0, tzinfo=dt.timezone.utc)}
        engine = self.engine(clock=lambda: moment["now"])
        claimed = self.claimed(engine)
        first = engine.renew_lease(claimed.task_id)
        moment["now"] += dt.timedelta(minutes=5)
        self.assertEqual(engine.renew_lease(claimed.task_id), first)
        self.assertEqual(engine.task(claimed.task_id).event_count, claimed.event_count)
        moment["now"] += dt.timedelta(minutes=11)
        renewed = engine.renew_lease(claimed.task_id)
        self.assertNotEqual(first, renewed)
        self.assertEqual(engine.task(claimed.task_id).event_count, claimed.event_count + 1)

    def test_two_renewals_to_the_same_instant_are_one_event(self):
        moment = {"now": dt.datetime(2026, 8, 12, 12, 0, 0, tzinfo=dt.timezone.utc)}
        engine = self.engine(clock=lambda: moment["now"])
        claimed = self.claimed(engine)
        moment["now"] += dt.timedelta(minutes=16)
        before = engine.task(claimed.task_id).event_count
        engine.renew_lease(claimed.task_id)
        engine.renew_lease(claimed.task_id)
        self.assertEqual(engine.task(claimed.task_id).event_count, before + 1)

    def test_renewing_a_finished_task_is_a_no_op_not_an_error(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertIsNone(engine.renew_lease(claimed.task_id))


class RemotePollingTests(TempCase):
    """A remote Codex endpoint decides whether its job is still running."""

    def codex_task(self, engine):
        return self.approved(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task

    def acceptance(self, engine, task):
        current = engine.task(task.task_id)
        packet = build_review_packet(current.packet, current.packet_sha256)
        route = engine.execution_route(current)
        binding = route.binding_fields()
        binding["node_authority_epoch"] = binding.pop("authority_epoch")
        binding = {key: (None if value == "" else value) for key, value in binding.items()}
        capability = {
            **binding,
            "jti": "a" * 64,
            "token_sha256": "b" * 64,
            "lease_id": current.lease["lease_id"],
            "lease_owner": current.lease["lease_owner"],
        }
        plan = {
            "provider": "codex",
            "project": engine.remote_project(current),
            "task_id": current.task_id,
            "attempt": current.attempt,
            "payload_sha256": hashlib.sha256(packet).hexdigest(),
            "mode": "read-only",
            "binding": binding,
        }
        return {
            "state": "accepted",
            "task_id": current.task_id,
            "project": engine.remote_project(current),
            "attempt": current.attempt,
            "payload_sha256": plan["payload_sha256"],
            "plan_sha256": hash_object(plan),
            "acceptance_token": "c" * 64,
            "mode": "read-only",
            "host": "node-a",
            "capability": capability,
        }

    def executor(self, state: str, *, engine=None, task=None, **extra):
        endpoint = {"state": state}
        if state in {"running", "done"} and engine is not None and task is not None:
            endpoint["acceptance"] = self.acceptance(engine, task)
        responses = {
            "codex-health": CommandOutcome(0, b'{"codex_rc":0,"busy":false}'),
            "codex-status": CommandOutcome(0, json.dumps(endpoint).encode()),
        }
        responses.update(extra)
        from fleet_marshal.adapters import FakeExecutor

        return FakeExecutor(responses=responses)

    def test_a_running_endpoint_job_is_polled_and_never_restarted(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        first = self.executor("running", engine=engine, task=task)
        self.assertEqual(engine.execute(task.task_id, first).status, "running")
        self.assertIn("codex-start", [call.purpose for call in first.calls])

        second = self.executor("running", engine=engine, task=task)
        self.assertEqual(engine.execute(task.task_id, second).status, "running")
        purposes = [call.purpose for call in second.calls]
        self.assertNotIn("codex-start", purposes, "the job must not be started twice")
        self.assertNotIn("codex-health", purposes)
        self.assertIn("codex-status", purposes)

    def test_the_session_is_recorded_before_the_job_is_started(self):
        """A transport that dies mid-start must still leave evidence on this side."""
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine.execute(task.task_id, self.executor("running", engine=engine, task=task))
        session = engine.task(task.task_id).session
        self.assertEqual(session["session_id"], task.task_id)
        self.assertEqual(session["adapter"], "heavy-codex")

    def test_an_endpoint_with_no_record_of_the_task_is_a_durable_failure(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        outcome = engine.execute(task.task_id, self.executor("absent"))
        self.assertEqual(outcome.status, "failed")
        self.assertIn("no record of this task", engine.load_result(task.task_id)["final"])

    def test_an_unreadable_status_is_treated_as_still_running(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        outcome = engine.execute(
            task.task_id,
            self.executor("running", **{"codex-status": CommandOutcome(255, b"", b"broken pipe")}),
        )
        self.assertEqual(outcome.status, "running")

    def test_a_finished_job_is_collected(self):
        engine = self.engine()
        task = self.codex_task(engine)
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        packet = build_review_packet(claimed.packet, claimed.packet_sha256)
        payload_sha256 = hashlib.sha256(packet).hexdigest()
        payload = {
            "meta": {
                "exit_code": 0,
                "mode": "read-only",
                "task_id": claimed.task_id,
                "attempt": claimed.attempt,
                "payload_sha256": payload_sha256,
                "acceptance_token": "c" * 64,
            },
            "final": "the review, from the endpoint's own storage",
            "stdout": "",
            "stderr": "",
            "patch": "",
        }
        outcome = engine.execute(
            task.task_id,
            self.executor(
                "done", engine=engine, task=task,
                **{"codex-get": CommandOutcome(0, json.dumps({
                    **payload,
                    "meta": {**payload["meta"], "acceptance": self.acceptance(engine, task)},
                }).encode())}
            ),
        )
        self.assertEqual(outcome.status, "completed")
        self.assertIn("own storage", engine.load_result(task.task_id)["final"])


class SchedulerPollingTests(TempCase):
    def test_a_polling_lane_is_idle_rather_than_busy(self):
        """A 50-minute Codex run must not be polled every five seconds."""
        engine = self.engine()
        claimed = self.claimed(engine)
        scheduler = Scheduler(
            engine, lambda: self.coordinator_executor(active=True), lanes=[COORDINATOR_CLAUDE]
        )
        report = scheduler.tick()
        self.assertEqual([o.status for o in report.outcomes], ["running"])
        self.assertFalse(report.busy, "polling is not progress and must back off")

    def test_the_scheduler_keeps_polling_until_the_result_appears(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        scheduler = Scheduler(
            engine, lambda: self.coordinator_executor(active=True), lanes=[COORDINATOR_CLAUDE]
        )
        scheduler.tick()
        self.assertEqual(engine.task(claimed.task_id).status, "running")
        self.write_result_file(claimed)
        scheduler.tick()
        self.assertEqual(engine.task(claimed.task_id).status, "completed")


if __name__ == "__main__":
    unittest.main()
