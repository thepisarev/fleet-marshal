"""Provider scheduling: Grok's remote endpoint and generic fallback policy.

These exercise the engine's deferral accounting, backoff, queue behaviour and
fallback policy with fake provider responses.
"""

from __future__ import annotations

import datetime as dt
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import AiLinkError, UsageError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS, READ_AGENT_PROTOCOL
from fleet_marshal.lanes import lane_for
from fleet_marshal.providers import Classification
from fleet_marshal.util import now_iso, sha256_text

from .harness import TempCase


MAC_GROK = lane_for("grok", CODEX_MAC)
MAC_GROK_ENDPOINT = INSTALLED_TRANSPORTS.get(LEGACY_ENDPOINTS.get(MAC_GROK, ""))
MOMENT = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)


def endpoint(models: str, models_rc: int = 0, version: str = "0.2.118") -> bytes:
    return json.dumps(
        {"version": version, "version_rc": 0, "models": models, "models_rc": models_rc}
    ).encode()


def grok_result(text: str = "reviewed", exit_code: int = 0, stderr: str = "") -> bytes:
    payload = {
        "meta": {"exit_code": exit_code},
        "stdout": json.dumps({"text": text, "stopReason": "stop", "sessionId": "s-1"}),
        "stderr": stderr,
    }
    return json.dumps(payload).encode()


def bind_endpoint_identity(command, raw: bytes) -> CommandOutcome:
    """Make the fake answer prove the exact identity present in real argv."""
    value = json.loads(raw.decode("utf-8"))
    task_id, attempt, payload_sha256 = command.argv[-3:]
    value.setdefault("meta", {}).update(
        {
            "task_id": task_id,
            "attempt": int(attempt),
            "payload_sha256": payload_sha256,
            "acceptance_token": "d" * 64,
        }
    )
    return CommandOutcome(0, json.dumps(value).encode("utf-8"))


@unittest.skipUnless(
    MAC_GROK_ENDPOINT is not None
    and MAC_GROK_ENDPOINT.transport == "ssh"
    and MAC_GROK_ENDPOINT.protocol == READ_AGENT_PROTOCOL,
    "active profile has no remote Grok endpoint on the macOS node",
)
class GrokLaneTests(TempCase):
    def grok_task(self, engine, **overrides):
        values = dict(
            mode="review",
            prompt="Review the comparator change.",
            target_agent="grok",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        )
        values.update(overrides)
        outcome = self.submit(engine, **values)
        self.target_preflight(engine, outcome.task)
        engine.approve(outcome.task.task_id, outcome.task.packet_sha256)
        return outcome.task.task_id

    def executor(self, *, health: bytes, result: bytes | None = None) -> FakeExecutor:
        responses = {"grok-remote-health": CommandOutcome(0, health)}
        if result is not None:
            responses["grok-remote-start"] = CommandOutcome(0, b'{"exit_code":0}')
            responses["grok-remote-status"] = CommandOutcome(0, b'{"state":"done"}')
        def handler(command):
            if result is not None and command.purpose == "grok-remote-get":
                return bind_endpoint_identity(command, result)
            return None
        return FakeExecutor(responses=responses, handler=handler)

    # -- happy path -------------------------------------------------------

    def test_a_healthy_host_runs_and_persists_through_the_endpoint(self):
        engine = self.engine()
        task_id = self.grok_task(engine)
        claimed = engine.claim(MAC_GROK, task_id=task_id)
        self.assertEqual(claimed.status, "claimed")
        executor = self.executor(
            health=endpoint("grok-4\ngrok-3-mini"), result=grok_result("the comparator is unstable")
        )
        outcome = engine.execute(task_id, executor)
        self.assertEqual(outcome.status, "completed")
        self.assertIn("unstable", engine.load_result(task_id)["final"])
        issued = [list(call.argv[:4]) for call in executor.calls]
        self.assertEqual(issued[0], ["ai-link-remote", "grok", CODEX_MAC, "health"])
        for call in executor.calls:
            for token in call.argv:
                self.assertNotIn("ssh", token)

    def test_an_accepted_remote_grok_task_survives_a_poll_outage(self):
        engine = self.engine()
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        first = FakeExecutor(
            responses={
                "grok-remote-health": CommandOutcome(0, endpoint("grok-4")),
                "grok-remote-start": CommandOutcome(0, b'{"state":"accepted"}'),
                "grok-remote-get": CommandOutcome(69, b"", b"not ready"),
                "grok-remote-status": CommandOutcome(0, b'{"state":"running"}'),
            }
        )
        self.assertEqual(engine.execute(task_id, first).status, "running")

        second = FakeExecutor(
            responses={
                "grok-remote-get": CommandOutcome(75, b"", b"timeout"),
                "grok-remote-status": CommandOutcome(75, b"", b"timeout"),
            }
        )
        self.assertEqual(engine.execute(task_id, second).status, "running")
        purposes = [call.purpose for call in second.calls]
        self.assertNotIn("grok-remote-health", purposes)
        self.assertNotIn("grok-remote-start", purposes)
        self.assertEqual(engine.task(task_id).status, "running")

    # -- provider conditions ----------------------------------------------

    def test_quota_exhaustion_defers_without_consuming_an_attempt(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine, max_attempts=2)
        engine.claim(MAC_GROK, task_id=task_id)
        executor = self.executor(health=endpoint("You have reached your credit limit"))
        outcome = engine.execute(task_id, executor)

        self.assertEqual(outcome.status, "queued")
        state = engine.task(task_id)
        self.assertEqual(state.status, "queued")
        self.assertEqual(state.attempt, 0, "a quota block must not cost an attempt")
        self.assertEqual(state.deferrals[-1]["classification"], "quota")
        self.assertIsNotNone(state.cooldown_until)
        # The task never started, so no run command was issued.
        self.assertNotIn("grok-remote-start", [call.purpose for call in executor.calls])

    def test_expired_auth_is_classified_even_though_the_cli_exits_zero(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        outcome = engine.execute(
            task_id, self.executor(health=endpoint("You are not authenticated", models_rc=0))
        )
        self.assertEqual(outcome.status, "queued")
        self.assertEqual(engine.task(task_id).deferrals[-1]["classification"], "auth")

    def test_an_unknown_failure_is_provider_failure_and_never_a_quota_guess(self):
        error = "panic: unexpected internal error"
        failures = {
            "health": self.executor(health=endpoint(error, models_rc=3)),
            "run": self.executor(
                health=endpoint("grok-4"), result=grok_result("", exit_code=1, stderr=error)
            ),
        }
        for index, (stage, executor) in enumerate(failures.items()):
            with self.subTest(stage=stage):
                # The subtests share a ledger, so leave time for host cooldown.
                moment = MOMENT + dt.timedelta(hours=3 * index)
                engine = self.engine(clock=lambda: moment)
                task_id = self.grok_task(engine)
                self.assertIsNotNone(engine.claim(MAC_GROK, task_id=task_id))
                engine.execute(task_id, executor)
                self.assertEqual(
                    engine.task(task_id).deferrals[-1]["classification"], "provider_failure"
                )

    def test_a_cooling_host_is_not_claimed_and_the_task_keeps_its_place(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        engine.execute(task_id, self.executor(health=endpoint("credit limit reached")))

        self.assertIsNone(engine.claim(MAC_GROK), "the host is in backoff")
        self.assertEqual(engine.task(task_id).status, "queued")
        self.assertEqual(engine.queue(MAC_GROK)[MAC_GROK][0].task_id, task_id)

    def test_the_task_runs_once_the_cooldown_expires(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        engine.execute(task_id, self.executor(health=endpoint("credit limit reached")))

        later = self.engine(clock=lambda: MOMENT + dt.timedelta(hours=3))
        claimed = later.claim(MAC_GROK)
        self.assertIsNotNone(claimed)
        # The deferral refunded the first attempt, so this claim is attempt 1
        # again rather than burning the budget on an unavailable provider.
        self.assertEqual(claimed.attempt, 1)
        outcome = later.execute(
            task_id, self.executor(health=endpoint("grok-4"), result=grok_result("done"))
        )
        self.assertEqual(outcome.status, "completed")

    def test_backoff_grows_with_repeated_deferrals(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine, max_attempts=4)
        windows = []
        for index in range(3):
            # Each pass moves further past the previous cooldown so the next
            # claim is allowed; the backoff must still grow.
            moment = MOMENT + dt.timedelta(hours=9 * index)
            engine = self.engine(clock=lambda moment=moment: moment)
            claimed = engine.claim(MAC_GROK, task_id=task_id)
            self.assertIsNotNone(claimed, f"pass {index} should be claimable")
            engine.execute(task_id, self.executor(health=endpoint("credit limit reached")))
            entry = engine.task(task_id).deferrals[-1]
            windows.append(
                (
                    dt.datetime.fromisoformat(entry["cooldown_until"].replace("Z", "+00:00"))
                    - moment
                ).total_seconds()
            )
        self.assertEqual(windows, sorted(windows))
        self.assertEqual(len(set(windows)), len(windows), "backoff must actually grow")

    def test_a_retry_after_hint_is_respected(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        engine.execute(task_id, self.executor(health=endpoint("429 too many requests, retry-after: 45")))
        entry = engine.task(task_id).deferrals[-1]
        self.assertEqual(entry["classification"], "rate_limit")
        self.assertEqual(entry["cooldown_until"], "2026-08-12T12:00:45Z")

    def test_a_deferred_task_can_still_be_cancelled(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        engine.execute(task_id, self.executor(health=endpoint("credit limit reached")))
        engine.cancel(task_id, "no longer needed")
        self.assertEqual(engine.task(task_id).status, "cancelled")
        self.assertIsNone(engine.claim(MAC_GROK))

    def test_every_deferral_keeps_its_diagnostics(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.grok_task(engine)
        engine.claim(MAC_GROK, task_id=task_id)
        engine.execute(task_id, self.executor(health=endpoint("credit limit reached")))
        stored = engine.load_result(task_id)
        self.assertIn("unavailable", stored["final"])
        self.assertIn("quota", stored["final"])
        self.assertRegex(engine.task(task_id).deferrals[-1]["evidence_sha256"], r"^[0-9a-f]{64}$")


class FallbackTests(TempCase):
    def submit_with_fallback(self, engine, *, policy=None, fallbacks=(COORDINATOR_CLAUDE,)):
        outcome = self.approved(
            engine,
            mode="review",
            prompt="Review the comparator change.",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
            provider_policy=policy,
            fallback_lanes=list(fallbacks),
        )
        return outcome.task.task_id

    def defer(self, engine, task_id, classification="quota"):
        """Inject a classified provider condition at the engine's deferral boundary."""
        claimed = engine.claim(MAC_CODEX, task_id=task_id)
        self.assertIsNotNone(claimed, "the task should be claimable")
        adapter = SimpleNamespace(provider="codex", host=CODEX_MAC)
        evidence = f"synthetic provider condition: {classification}"
        condition = Classification(classification, None, sha256_text(evidence))

        def provider_run(state, _plan, executor, _memory):
            return engine._defer(
                state, adapter, condition, bytearray(), bytearray(evidence.encode()),
                now_iso(), executor,
            )

        with patch.object(engine, "_drive", side_effect=provider_run):
            return engine.execute(task_id, FakeExecutor())

    def test_a_read_only_task_falls_back_to_a_pre_approved_lane(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine)
        self.defer(engine, task_id)
        state = engine.task(task_id)
        self.assertEqual(state.lane, COORDINATOR_CLAUDE)
        self.assertEqual(state.requested_lane, MAC_CODEX)
        self.assertEqual(state.summary()["requested_provider"], "codex")
        self.assertEqual(state.summary()["actual_provider"], "claude")
        self.assertIn("quota", state.summary()["fallback_reason"])

    def test_the_reassignment_is_recorded_as_its_own_event(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine)
        self.defer(engine, task_id)
        events = [
            record["event"]
            for record in engine.ledger.read_verified()
            if record["task_id"] == task_id
        ]
        self.assertIn("task_deferred", events)
        self.assertIn("task_reassigned", events)
        self.assertLess(events.index("task_deferred"), events.index("task_reassigned"))

    def test_an_implement_task_never_auto_falls_back(self):
        engine = self.engine(clock=lambda: MOMENT)
        # An implement task can only pre-approve a Claude lane at all, and even
        # then the default policy is `ask`, so it must not move by itself.
        outcome = self.submit(
            engine,
            mode="implement",
            prompt="Implement the fix.",
            target_host=COORDINATOR,
            fallback_lanes=[],
        )
        self.assertEqual(outcome.task.packet["provider_policy"], "ask")

    def test_an_incompatible_fallback_is_refused_at_submit_time(self):
        engine = self.engine()
        with self.assertRaises(UsageError) as raised:
            self.submit(
                engine,
                mode="implement",
                prompt="Implement the fix.",
                target_host=COORDINATOR,
                fallback_lanes=[MAC_CODEX],
            )
        self.assertIn("not an acceptable fallback", str(raised.exception))

    def test_wait_policy_never_moves_the_task(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine, policy="wait")
        self.defer(engine, task_id)
        self.assertEqual(engine.task(task_id).lane, MAC_CODEX)

    def test_an_unknown_provider_failure_does_not_trigger_a_fallback(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine, policy="fallback")
        self.defer(engine, task_id, classification="provider_failure")
        self.assertEqual(
            engine.task(task_id).deferrals[-1]["classification"], "provider_failure"
        )
        self.assertEqual(engine.task(task_id).lane, MAC_CODEX)

    def test_every_host_unavailable_leaves_the_task_queued_not_lost(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine, policy="wait", fallbacks=())
        for index in range(2):
            moment = MOMENT + dt.timedelta(hours=9 * index)
            engine = self.engine(clock=lambda moment=moment: moment)
            self.defer(engine, task_id)
        state = engine.task(task_id)
        self.assertEqual(state.status, "queued")
        self.assertGreaterEqual(len(state.deferrals), 2)
        self.assertLessEqual(state.attempt, state.max_attempts)

    def test_a_fallback_lane_must_be_in_the_approved_packet(self):
        engine = self.engine(clock=lambda: MOMENT)
        task_id = self.submit_with_fallback(engine, fallbacks=())
        self.defer(engine, task_id)
        state = engine.task(task_id)
        self.assertEqual(state.lane, MAC_CODEX)
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(AiLinkError) as raised:
                txn.append(
                    "task_reassigned",
                    task_id,
                    {
                        "from_lane": MAC_CODEX,
                        "to_lane": COORDINATOR_CLAUDE,
                        "reason": "sneaking in",
                        "classification": "quota",
                        "decided_by": "policy",
                    },
                    "sneak:1",
                )
        self.assertIn("only move to a lane the owner approved", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
