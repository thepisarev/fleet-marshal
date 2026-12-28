"""The always-on scheduler: independent lanes, and a restart that costs nothing.

The claim that matters: a lane that blocks blocks only itself. A Codex review on a
macOS node can hold its connection for the better part of an hour, and every other lane
has to keep moving while it does — that is the entire reason the queue exists.
"""

from __future__ import annotations

import datetime as dt
import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters import CommandOutcome, Executor, FakeExecutor, LiveExecutor
from fleet_marshal.broker import BrokerBackend
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, LINUX_CODEX, MAC_CODEX
from fleet_marshal.engine import ExecutionOutcome
from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.gitpreflight import Check, PreflightReport
from fleet_marshal.inventory import parse_inventory, render
from fleet_marshal.memory import MemoryResult
from fleet_marshal.naming import task_branch
from fleet_marshal.result_transfer import TERMINAL_TRANSFER_BUSY_EXIT
from fleet_marshal.scheduler import PRO_MAX_STARTING, Scheduler, TickReport, read_status, single_instance
from fleet_marshal.topology import build_topology, legacy_projection
from fleet_marshal.util import hash_object, new_task_id, now_iso

from .harness import BASE_SHA, PACKAGE_ROOT, TempCase


UNIT = PACKAGE_ROOT / "install" / "ai-link-runner.service"


class RunnerUnitRestartFenceTests(unittest.TestCase):
    def test_start_limit_is_in_unit_section_not_ignored_service_section(self):
        body = UNIT.read_text(encoding="utf-8")
        unit, service = body.split("\n[Service]\n", 1)
        self.assertIn("StartLimitIntervalSec=300", unit)
        self.assertIn("StartLimitBurst=5", unit)
        self.assertNotIn("StartLimitIntervalSec=", service)
        self.assertNotIn("StartLimitBurst=", service)

    def test_runner_waits_for_stop_with_no_enrolled_lanes(self):
        engine = SimpleNamespace(topology=SimpleNamespace(lanes={}), control=None)
        scheduler = Scheduler(engine, lanes=[])
        with patch.object(scheduler, "_reap_loop"), patch.object(scheduler, "_publish"), \
                patch.object(scheduler._stop, "wait", return_value=True) as idle:
            self.assertEqual(scheduler.serve(), 0)
        idle.assert_called_once_with(1)


class BlockingExecutor(Executor):
    """Runs normally, except for one lane, which hangs until released."""

    name = "fake"

    def __init__(self, inner: Executor, block_on: str, released: threading.Event) -> None:
        self.inner = inner
        self.block_on = block_on
        self.released = released
        self.entered = threading.Event()

    def run(self, command):
        if self.block_on in command.argv[0]:
            self.entered.set()
            self.released.wait(20)
        return self.inner.run(command)


class LaneIndependenceTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.released = threading.Event()
        self.addCleanup(self.released.set)

    def test_a_blocked_lane_does_not_stall_the_others(self):
        engine = self.engine()
        # One Codex review on the macOS node, one Claude task on the coordinator, both approved.
        codex = self.approved(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        claude = self.approved(engine).task

        inner = self.coordinator_executor(writes_for=claude)
        blocking = BlockingExecutor(inner, "ai-link-remote", self.released)
        scheduler = Scheduler(
            engine,
            lambda: blocking,
            lanes=[MAC_CODEX, COORDINATOR_CLAUDE],
            interval=0.01,
            idle_interval=0.01,
        )
        thread = threading.Thread(target=scheduler.serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(scheduler.request_stop)

        # The macOS lane is inside a call that will not return yet.
        self.assertTrue(blocking.entered.wait(10), "the blocking lane never started")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if engine.task(claude.task_id).is_terminal:
                break
            time.sleep(0.05)
        self.assertEqual(
            engine.task(claude.task_id).status,
            "completed",
            "the coordinator lane must finish while the macOS lane is still blocked",
        )
        self.assertFalse(engine.task(codex.task_id).is_terminal)
        self.released.set()
        scheduler.request_stop()

    def test_each_lane_reports_itself(self):
        engine = self.engine()
        scheduler = Scheduler(
            engine, lanes=[COORDINATOR_CLAUDE, MAC_CODEX], interval=0.01, idle_interval=0.01
        )
        scheduler.serve(max_ticks=1)
        status = read_status(engine.store.root)
        self.assertIsNotNone(status)
        self.assertEqual(status["lanes_served"], [COORDINATOR_CLAUDE, MAC_CODEX])
        for lane in (COORDINATOR_CLAUDE, MAC_CODEX):
            self.assertTrue(status["lanes"][lane]["owned"], lane)
            self.assertTrue(status["lanes"][lane]["last_tick"])

    def test_daemon_serves_both_domestic_source_admission_hosts(self):
        engine = self.engine()
        engine.control = BrokerBackend(
            self.root / "unused-control.sock", role="runner"
        )
        called: list[str] = []
        both_called = threading.Event()

        def process(source_host, _executor, *, admission=None):
            self.assertEqual(admission["task_id"], f"admission-{source_host}")
            called.append(source_host)
            if {COORDINATOR, CODEX_MAC}.issubset(called):
                both_called.set()
            return None

        engine.process_agent_admission = process  # type: ignore[method-assign]
        scheduler = Scheduler(
            engine,
            lanes=[COORDINATOR_CLAUDE],
            interval=0.01,
            idle_interval=0.01,
        )

        def wait_for_admissions(_lane, _report, **_kwargs):
            self.assertTrue(both_called.wait(5), "source-admission workers never ran")

        scheduler._drain_lane = wait_for_admissions  # type: ignore[method-assign]
        with patch.object(engine.control, "claim_agent_admission",
                          side_effect=lambda source_host: {"task_id": f"admission-{source_host}"}):
            self.assertEqual(scheduler.serve(max_ticks=1), 1)
        self.assertEqual(set(called), {COORDINATOR, CODEX_MAC})
        status = read_status(engine.store.root)
        for source_host in (COORDINATOR, CODEX_MAC):
            label = f"_agent_admission:{source_host}"
            self.assertTrue(status["lanes"][label]["owned"], label)
            self.assertTrue(status["lanes"][label]["last_tick"], label)

    def test_the_status_file_is_a_report_and_never_an_input(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE], interval=0.01, idle_interval=0.01)
        scheduler.serve(max_ticks=1)
        # Corrupt it completely; the next run must not care in the slightest.
        scheduler.status_path.write_text("not json at all", encoding="utf-8")
        self.assertIsNone(read_status(engine.store.root))
        self.assertEqual(scheduler.serve(max_ticks=1), 1)
        self.assertIsNotNone(read_status(engine.store.root))

    def test_concurrent_status_publications_do_not_splice_json(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        first_writing = threading.Event()
        release_first = threading.Event()
        second_done = threading.Event()
        original_write = os.write
        detail = "later report " + "x" * 2000

        def blocked_write(descriptor, body):
            if threading.current_thread().name == "first-publisher":
                first_writing.set()
                self.assertTrue(release_first.wait(5))
            return original_write(descriptor, body)

        def publish_later():
            scheduler._record(MAC_CODEX, {"detail": detail}, states={})
            second_done.set()

        first = threading.Thread(
            target=lambda: scheduler._publish(states={}), name="first-publisher"
        )
        second = threading.Thread(target=publish_later, name="second-publisher")
        with patch("fleet_marshal.scheduler.os.write", side_effect=blocked_write):
            first.start()
            try:
                self.assertTrue(first_writing.wait(5))
                second.start()
                self.assertFalse(second_done.wait(0.1), "publish escaped the status lock")
            finally:
                release_first.set()
                first.join(5)
                if second.ident is not None:
                    second.join(5)
        self.assertFalse(first.is_alive())
        self.assertTrue(second_done.is_set())
        self.assertEqual(read_status(engine.store.root)["lanes"][MAC_CODEX]["detail"], detail)

    def test_separate_publishers_use_separate_temporary_files(self):
        engine = self.engine()
        first = Scheduler(engine, lanes=[MAC_CODEX])
        second = Scheduler(engine, lanes=[COORDINATOR_CLAUDE])
        first_writing = threading.Event()
        release_first = threading.Event()
        second_done = threading.Event()
        original_write = os.write
        inodes = {}

        def blocked_write(descriptor, body):
            inodes[threading.current_thread().name] = os.fstat(descriptor).st_ino
            if threading.current_thread().name == "first-process":
                first_writing.set()
                self.assertTrue(release_first.wait(5))
            return original_write(descriptor, body)

        def publish_second():
            second._publish(states={})
            second_done.set()

        first_thread = threading.Thread(
            target=lambda: first._publish(states={}), name="first-process"
        )
        second_thread = threading.Thread(target=publish_second, name="second-process")
        with patch("fleet_marshal.scheduler.os.write", side_effect=blocked_write):
            first_thread.start()
            try:
                self.assertTrue(first_writing.wait(5))
                second_thread.start()
                self.assertTrue(second_done.wait(5), "independent publisher was blocked")
            finally:
                release_first.set()
                first_thread.join(5)
                if second_thread.ident is not None:
                    second_thread.join(5)
        self.assertFalse(first_thread.is_alive())
        self.assertFalse(second_thread.is_alive())
        self.assertNotEqual(inodes["first-process"], inodes["second-process"])
        self.assertIsNotNone(read_status(engine.store.root))
        self.assertEqual(list(engine.store.root.glob(".runner-status.json.*.tmp")), [])

    def test_status_write_retries_short_writes(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        original_write = os.write
        writes = 0

        def short_write(descriptor, body):
            nonlocal writes
            writes += 1
            return original_write(descriptor, body[:max(1, len(body) // 2)])

        with patch("fleet_marshal.scheduler.os.write", side_effect=short_write):
            scheduler._record(MAC_CODEX, {"detail": "complete"}, states={})
        self.assertGreater(writes, 1)
        self.assertEqual(
            read_status(engine.store.root)["lanes"][MAC_CODEX]["detail"],
            "complete",
        )

    def test_unserializable_status_does_not_kill_lane_or_leave_temp(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0.01, idle_interval=0.01)
        scheduler._record(MAC_CODEX, {"detail": object()}, states={})
        self.assertIsNone(read_status(engine.store.root))
        self.assertEqual(scheduler.serve(max_ticks=1), 1)
        self.assertEqual(list(engine.store.root.glob(".runner-status.json.*.tmp")), [])
        scheduler._record(MAC_CODEX, {"detail": "recovered"}, states={})
        self.assertEqual(
            read_status(engine.store.root)["lanes"][MAC_CODEX]["detail"],
            "recovered",
        )

    def test_diagnostic_failure_publishes_an_explicit_fail_closed_gate(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        with patch.object(
            scheduler,
            "terminal_transfer_status",
            side_effect=RuntimeError("fixture diagnostic failure"),
        ):
            scheduler._publish()

        transfer = read_status(engine.store.root)["terminal_transfer"]
        self.assertFalse(transfer["available"])
        self.assertFalse(transfer["admission_safe"])
        self.assertIsNone(transfer["pending_count"])
        self.assertTrue(transfer["alert"])
        self.assertEqual(transfer["alert_reasons"], ["diagnostic-unavailable"])

    def test_idle_lane_tick_and_status_publish_share_one_ledger_projection(self):
        """An empty production queue must not replay the ledger per selector."""
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE])
        original = engine.snapshot
        calls = 0

        def counted_snapshot():
            nonlocal calls
            calls += 1
            return original()

        with patch.object(engine, "snapshot", side_effect=counted_snapshot):
            report = TickReport(started_at=now_iso())
            states = scheduler._drain_lane(COORDINATOR_CLAUDE, report)
            scheduler._record(
                COORDINATOR_CLAUDE,
                {"owned": True, "last_tick": report.started_at},
                states=states,
            )

        self.assertEqual(calls, 1)
        self.assertFalse(report.busy)
        self.assertTrue(
            read_status(engine.store.root)["terminal_transfer"]["admission_safe"]
        )

    def test_transport_publish_is_bounded_and_cannot_interrupt_work(self):
        from fleet_marshal.broker import BrokerBackend
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE])
        engine.control = BrokerBackend(self.root / "unused.sock")
        with patch.object(engine.control, "ping", side_effect=OSError("unavailable")) as ping, patch.object(
            scheduler, "_monotonic", return_value=100
        ):
            scheduler._publish(states={})
            scheduler._publish(states={})
            ping.assert_called_once_with(transport_cooldowns={})
        with patch.object(engine.control, "ping") as ping, patch.object(scheduler, "_monotonic", return_value=106):
            scheduler._publish(states={})
            ping.assert_called_once_with(transport_cooldowns={})
        self.assertIsNotNone(read_status(engine.store.root))

    def test_cancelling_outcome_does_not_make_tick_busy(self):
        report = TickReport(started_at=now_iso(), outcomes=[
            ExecutionOutcome("task", "cancelling", None, None, "pending")
        ])
        self.assertFalse(report.busy)

    def test_new_detached_start_uses_short_interval_but_poll_does_not(self):
        report = TickReport(started_at=now_iso(), outcomes=[
            ExecutionOutcome("task", "running", None, None, "working")
        ])
        self.assertFalse(report.busy)
        report.launched = True
        self.assertTrue(report.busy)

    def test_source_admission_wakes_destination_lane(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        outcome = ExecutionOutcome("task", "prepared", None, None, "admitted")
        with patch.object(engine.control, "claim_agent_admission",
                          return_value={"task_id": "task"}), patch.object(
            engine, "process_agent_admission", return_value=outcome
        ), patch.object(
            scheduler, "_coalesced_snapshot", return_value={"task": SimpleNamespace(lane=MAC_CODEX)}
        ), patch.object(scheduler, "_record"):
            scheduler._agent_admission_loop(COORDINATOR, 1)
        self.assertTrue(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_blocked_source_attestation_does_not_hold_next_intent_or_guard(self):
        engine = self.engine()
        engine.control = BrokerBackend(self.root / "unused-control.sock", role="runner")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)
        claims = [{"task_id": "first", "claim_nonce": "one"},
                  {"task_id": "second", "claim_nonce": "two"}]
        first_entered = threading.Event()
        second_entered = threading.Event()
        release_first = threading.Event()
        calls: list[str] = []
        claim_calls = 0

        def claim(_host):
            nonlocal claim_calls
            claim_calls += 1
            return claims.pop(0) if claims else None

        def attest(_host, _executor, *, admission):
            task_id = admission["task_id"]
            calls.append(task_id)
            if task_id == "first":
                first_entered.set()
                release_first.wait(10)
                return None
            second_entered.set()
            return ExecutionOutcome(task_id, "prepared", None, 0, "admitted")

        source = threading.Thread(target=scheduler._agent_admission_loop,
                                  args=(COORDINATOR, None), daemon=True)
        with patch.object(engine.control, "claim_agent_admission", side_effect=claim), \
                patch.object(engine, "process_agent_admission", side_effect=attest), \
                patch.object(scheduler, "_coalesced_snapshot",
                             return_value={"second": SimpleNamespace(lane=MAC_CODEX)}), \
                patch.object(scheduler, "_record"):
            source.start()
            try:
                self.assertTrue(first_entered.wait(5))
                self.assertTrue(second_entered.wait(2), "second source waited for first SSH")
                self.assertTrue(scheduler._lane_wake[MAC_CODEX].wait(2))
                self.assertEqual(sorted(calls), ["first", "second"])
                self.assertLessEqual(claim_calls, 5, "idle source loop spun on attesting tasks")
                scheduler.request_stop()
                self.assertTrue(source.is_alive(), "source guard left while attestation was live")
            finally:
                scheduler.request_stop()
                release_first.set()
                source.join(10)
        self.assertFalse(source.is_alive())

    def test_source_stop_after_claim_defers_without_starting_attestation(self):
        engine = self.engine()
        engine.control = BrokerBackend(self.root / "unused-control.sock", role="runner")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        admission = {"task_id": "claimed", "claim_nonce": "nonce"}

        def claim(_host):
            scheduler.request_stop()
            return admission

        with patch.object(engine.control, "claim_agent_admission", side_effect=claim), \
                patch.object(engine.control, "defer_agent_admission") as defer, \
                patch.object(engine, "process_agent_admission") as attest:
            scheduler._agent_admission_loop(COORDINATOR, 1)
        defer.assert_called_once_with(
            "claimed", "nonce", "source scheduler stopped before attestation", attempted=False
        )
        attest.assert_not_called()

    def test_source_stop_racing_wake_clear_does_not_claim(self):
        engine = self.engine()
        engine.control = BrokerBackend(self.root / "unused-control.sock", role="runner")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        wake = scheduler._admission_wake[COORDINATOR]
        original_clear = wake.clear

        def stop_then_clear():
            scheduler.request_stop()
            original_clear()

        with patch.object(wake, "clear", side_effect=stop_then_clear), \
                patch.object(engine.control, "claim_agent_admission") as claim:
            scheduler._agent_admission_loop(COORDINATOR, 1)
        claim.assert_not_called()

    def test_source_publish_failure_does_not_drop_held_reclaim(self):
        engine = self.engine()
        engine.control = BrokerBackend(self.root / "unused-control.sock", role="runner")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0.01, idle_interval=0.01)
        claims = [{"task_id": "same", "claim_nonce": "old"},
                  {"task_id": "same", "claim_nonce": "fresh"}]
        first_entered = threading.Event()
        second_entered = threading.Event()
        release = threading.Event()
        attempts = 0
        failed_publish = False

        def claim(_host):
            return claims.pop(0) if claims else None

        def attest(_host, _executor, *, admission):
            nonlocal attempts
            attempts += 1
            if admission["claim_nonce"] == "old":
                first_entered.set()
                release.wait(10)
            else:
                second_entered.set()
            return ExecutionOutcome("same", "prepared", None, 0, "admitted")

        def snapshot(*, fresh=False):
            nonlocal failed_publish
            if fresh and not failed_publish:
                failed_publish = True
                raise RuntimeError("temporary status replay failure")
            return {}

        source = threading.Thread(target=scheduler._agent_admission_loop,
                                  args=(COORDINATOR, None), daemon=True)
        with patch.object(engine.control, "claim_agent_admission", side_effect=claim), \
                patch.object(engine, "process_agent_admission", side_effect=attest), \
                patch.object(scheduler, "_coalesced_snapshot", side_effect=snapshot), \
                patch.object(scheduler, "_record"):
            source.start()
            try:
                self.assertTrue(first_entered.wait(5))
                self.assertFalse(second_entered.wait(0.05), "reclaim overlapped old call")
                release.set()
                self.assertTrue(second_entered.wait(5), "failed telemetry killed source owner")
                self.assertEqual(attempts, 2)
                self.assertTrue(source.is_alive())
            finally:
                scheduler.request_stop()
                release.set()
                source.join(10)
        self.assertFalse(source.is_alive())
        self.assertTrue(failed_publish)

    def test_claim_marks_detached_start_as_progress(self):
        engine = self.engine()
        task = self.approved(engine).task
        scheduler = Scheduler(engine, lanes=[task.lane])
        report = TickReport(started_at=now_iso())
        def detached(task_id, lane, report):
            report.outcomes.append(ExecutionOutcome(task_id, "running", None, None, "started"))
        with patch.object(scheduler, "_execute", side_effect=detached):
            scheduler._drain_lane(task.lane, report)
        self.assertTrue(report.launched)
        self.assertTrue(report.busy)

    def test_preflight_authorization_and_claim_share_one_pass(self):
        engine = self.engine()
        task = self.submit(engine).task
        scheduler = Scheduler(engine, lanes=[task.lane])
        calls = []
        def preflight(task_id, executor):
            calls.append('preflight')
            self.target_preflight(engine, engine.task(task_id))
            return ExecutionOutcome(task_id, 'prepared', None, None, '')
        def ready(lane, states):
            return [states[task.task_id]] if calls == ['preflight'] else []
        def finalize(task_id):
            calls.append('authorize')
            return engine.approve(task_id, task.packet_sha256).task
        with patch.object(engine, 'preflightable', return_value=[task]), \
                patch.object(engine, 'target_preflight', side_effect=preflight), \
                patch.object(engine, 'preauthorized_ready', side_effect=ready), \
                patch.object(engine, 'finalize_preauthorized', side_effect=finalize), \
                patch.object(scheduler, '_execute', side_effect=lambda *_: calls.append('execute')):
            scheduler._drain_lane(task.lane, TickReport(started_at=now_iso()))
        self.assertEqual(calls, ['preflight', 'authorize', 'execute'])
        self.assertEqual(engine.task(task.task_id).status, 'claimed')

    def test_preauthorization_failure_does_not_block_queued_neighbor(self):
        engine = self.engine()
        task = self.approved(engine, prompt='queued alongside failed authorization').task
        broken = self.submit(engine, prompt="another authorization").task
        scheduler = Scheduler(engine, lanes=[task.lane])
        with patch.object(engine, 'preflightable', return_value=[]), \
                patch.object(engine, 'preauthorized_ready', return_value=[broken]), \
                patch.object(engine, 'finalize_preauthorized', side_effect=AiLinkError('fixture conflict')), \
                patch.object(scheduler, '_execute') as execute:
            report = TickReport(started_at=now_iso())
            scheduler._drain_lane(task.lane, report)
            execute.assert_called_once()
            self.assertEqual(engine.task(task.task_id).status, "claimed")
            self.assertEqual(report.errors[0]['stage'], 'preauthorize:'+task.lane)

    def test_running_task_polled_between_admission_stages(self):
        engine = self.engine()
        task = self.submit(engine).task
        scheduler = Scheduler(engine, lanes=[task.lane])
        calls = []
        running = SimpleNamespace(task_id='existing-provider', mode='review')
        def preflight(task_id, executor):
            calls.append('preflight')
            self.target_preflight(engine, engine.task(task_id))
            return ExecutionOutcome(task_id, 'prepared', None, None, '')
        def finalize(task_id):
            calls.append('authorize')
            return engine.approve(task_id, task.packet_sha256).task
        def execute(task_id, *_):
            calls.append('poll' if task_id == running.task_id else 'launch')
        with patch.object(engine, 'resumable', return_value=[running]), \
                patch.object(engine, 'preflightable', return_value=[task]), \
                patch.object(engine, 'target_preflight', side_effect=preflight), \
                patch.object(engine, 'preauthorized_ready',
                             side_effect=lambda *_args, **_kw: [task] if 'preflight' in calls else []), \
                patch.object(engine, 'finalize_preauthorized', side_effect=finalize), \
                patch.object(scheduler, '_execute', side_effect=execute):
            scheduler._drain_lane(task.lane, TickReport(started_at=now_iso()))
        self.assertEqual(calls, ['poll', 'preflight', 'poll', 'authorize', 'poll', 'launch'])

    def test_running_task_polled_once_without_admission_stages(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        with patch.object(engine, 'resumable',
                          return_value=[SimpleNamespace(task_id='running', mode='review')]), \
                patch.object(scheduler, '_execute') as execute:
            scheduler._drain_lane(MAC_CODEX, TickReport(started_at=now_iso()))
        self.assertEqual(execute.call_count, 1)

    def test_ready_authorization_not_blocked_by_other_preflight(self):
        engine = self.engine()
        task = self.approved(engine).task
        scheduler = Scheduler(engine, lanes=[task.lane])
        with patch.object(engine, 'preauthorized_ready', return_value=[task]), \
                patch.object(engine, 'finalize_preauthorized', return_value=task) as finalize, \
                patch.object(engine, 'recoverable_target_preflights') as recover, \
                patch.object(engine, 'target_preflight', side_effect=AiLinkError('unavailable')) as preflight, \
                patch.object(scheduler, '_execute'):
            scheduler._drain_lane(task.lane, TickReport(started_at=now_iso()))
        finalize.assert_called_once()
        recover.assert_not_called()
        preflight.assert_not_called()

    def test_sequential_manual_tick_does_not_chain_lanes(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX, COORDINATOR_CLAUDE])
        with patch.object(scheduler, '_drain_lane') as drain:
            scheduler.tick()
        self.assertEqual(drain.call_count, 2)
        self.assertTrue(all(call.kwargs == {'chain_admission': False} for call in drain.call_args_list))

    def test_fast_idle_admission_poll_does_not_replay_ledger_each_time(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], monotonic=lambda: 0, interval=0.001)
        with patch.object(engine.control, "claim_agent_admission", return_value=None) as claim, patch.object(
            scheduler, "_coalesced_snapshot", return_value={}
        ) as snapshot, patch.object(scheduler, "_record"):
            scheduler._agent_admission_loop(COORDINATOR, 3)
        self.assertEqual(claim.call_count, 3)
        self.assertEqual(snapshot.call_count, 2)  # first publication and explicit final tick

    def test_source_discovery_polls_promptly_but_errors_keep_normal_backoff(self):
        for interval, error, delay in ((5, None, 1), (0.1, None, 0.1),
                                       (5, AiLinkError("broker unavailable"), 5)):
            with self.subTest(interval=interval, error=error):
                engine = self.engine()
                scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=interval)
                with patch.object(engine.control, "claim_agent_admission",
                                  return_value=None, side_effect=error) as claim, \
                        patch.object(scheduler, "_coalesced_snapshot", return_value={}), \
                        patch.object(scheduler, "_record"), \
                        patch.object(scheduler._admission_wake[COORDINATOR], "wait") as wait, \
                        patch.object(scheduler, "_execute") as execute:
                    scheduler._agent_admission_loop(COORDINATOR, 2)
                self.assertEqual(claim.call_count, 2)
                self.assertEqual([call.args for call in wait.call_args_list], [(delay,), (delay,)])
                execute.assert_not_called()

    def test_intermittent_source_errors_retain_backoff_for_recovery_tick(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5)
        with patch.object(engine.control, "claim_agent_admission", side_effect=[
                AiLinkError("busy"), None, AiLinkError("busy"), None, None]), \
                patch.object(scheduler, "_coalesced_snapshot", return_value={}), \
                patch.object(scheduler, "_record"), \
                patch.object(scheduler._admission_wake[COORDINATOR], "wait") as wait:
            scheduler._agent_admission_loop(COORDINATOR, 5)
        self.assertEqual([call.args for call in wait.call_args_list],
                         [(5,), (5,), (5,), (5,), (1,)])

    def test_admission_stops_after_preflight_error_stop_or_new_cleanup(self):
        for case in ('error', 'stop', 'cleanup'):
            with self.subTest(case=case):
                engine = self.engine()
                task = self.approved(engine, prompt=f'Update report for the {case} case.').task
                scheduler = Scheduler(engine, lanes=[task.lane])
                progressed = []
                def preflight(*_):
                    progressed.append(True)
                    if case == 'error':
                        raise AiLinkError('fixture unavailable')
                    if case == 'stop':
                        scheduler.request_stop()
                    return ExecutionOutcome(task.task_id, 'prepared', None, None, '')
                with patch.object(engine, 'preflightable', return_value=[task]), \
                        patch.object(engine, 'target_preflight', side_effect=preflight), \
                        patch.object(engine, 'terminal_cleanup_outstanding',
                                     side_effect=lambda *_args, **_kw: [task] if case == 'cleanup' and progressed else []), \
                        patch.object(engine, 'claim') as claim:
                    scheduler._drain_lane(task.lane, TickReport(started_at=now_iso()))
                    claim.assert_not_called()

    def test_stop_wakes_idle_lane(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        scheduler.request_stop()
        self.assertTrue(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_blocked_same_lane_poll_does_not_hold_next_launch(self):
        # A lane may report a nominal capacity below its effective model
        # concurrency; the runner must not reimpose that nominal limit.
        engine = self.engine()
        first = self.approved(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean", prompt="first review",
        ).task
        second = self.approved(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean", prompt="second review",
        ).task
        engine.claim(first.lane, task_id=first.task_id)
        entered = {first.task_id: threading.Event(), second.task_id: threading.Event()}
        release = threading.Event()
        calls: list[str] = []
        scheduler = Scheduler(engine, lanes=[first.lane], interval=0.01, idle_interval=0.01)

        def blocked_execute(task_id, _lane, _report):
            calls.append(task_id)
            entered[task_id].set()
            release.wait(10)

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        self.addCleanup(release.set)
        self.addCleanup(scheduler.request_stop)
        self.addCleanup(thread.join, 10)
        with patch.object(scheduler, "_execute", side_effect=blocked_execute):
            thread.start()
            self.assertTrue(entered[first.task_id].wait(5))
            self.assertTrue(entered[second.task_id].wait(5), "second task waited for first poll")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status = read_status(engine.store.root)
                polling = (status or {}).get("lanes", {}).get(first.lane, {}).get("polling", [])
                if {first.task_id, second.task_id}.issubset(polling):
                    break
                time.sleep(0.01)
            self.assertTrue({first.task_id, second.task_id}.issubset(polling))
            self.assertEqual(calls.count(first.task_id), 1)
            self.assertEqual(calls.count(second.task_id), 1)
            self.assertEqual(engine.task(second.task_id).status, "claimed")
            scheduler.request_stop()
            self.assertTrue(thread.is_alive(), "stop abandoned live provider calls")
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())

    def test_ready_mac_tasks_do_not_wait_five_seconds_between_launches(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        tasks = [self.approved(engine, prompt=f"ready {index}", **options).task
                 for index in range(2)]
        entered = {task.task_id: threading.Event() for task in tasks}
        release = threading.Event()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)

        def execute(task_id, _lane, _report):
            entered[task_id].set()
            release.wait(10)

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        with patch.object(scheduler, "_execute", side_effect=execute):
            thread.start()
            try:
                self.assertTrue(entered[tasks[0].task_id].wait(5))
                self.assertTrue(entered[tasks[1].task_id].wait(2),
                                "second ready task waited a full scheduler interval")
            finally:
                scheduler.request_stop()
                release.set()
                thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_ready_mac_batch_claims_all_in_one_lane_projection(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        tasks = [self.approved(engine, prompt=f"batch review {index}", **options).task
                 for index in range(PRO_MAX_STARTING)]
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        release = threading.Event()
        entered = {task.task_id: threading.Event() for task in tasks}
        snapshot = scheduler._coalesced_snapshot

        def execute(task_id, _lane, _report):
            entered[task_id].set()
            release.wait(10)

        try:
            with patch.object(scheduler, "_coalesced_snapshot", wraps=snapshot) as observed, \
                    patch.object(scheduler, "_execute", side_effect=execute):
                report = TickReport(started_at=now_iso())
                scheduler._drain_lane(MAC_CODEX, report, background=True)
                self.assertTrue(report.launched)
                self.assertTrue(all(signal.wait(5) for signal in entered.values()))
                self.assertEqual(
                    sum(call.kwargs.get("fresh", False) for call in observed.call_args_list), 1,
                    "each macOS claim replayed and published the lane separately",
                )
                self.assertTrue(all(engine.task(task.task_id).status == "claimed" for task in tasks))
        finally:
            release.set()
            scheduler._wait_background(MAC_CODEX)

    def test_mac_stop_during_claim_does_not_start_provider(self):
        engine = self.engine()
        task = self.approved(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean",
        ).task
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        original_claim = engine.claim

        def claim(lane, **kwargs):
            claimed = original_claim(lane, **kwargs)
            scheduler.request_stop()
            return claimed

        with patch.object(engine, "claim", side_effect=claim), \
                patch.object(scheduler, "_execute") as execute:
            report = TickReport(started_at=now_iso())
            scheduler._drain_lane(MAC_CODEX, report, background=True)
        execute.assert_not_called()
        self.assertFalse(report.launched)
        self.assertIsNotNone(engine.task(task.task_id).lease)
        self.assertEqual(engine.release_scheduler_leases(MAC_CODEX), [task.task_id])
        self.assertIsNone(engine.task(task.task_id).lease)

    def test_failed_mac_worker_start_recovers_claim_next_pass(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        for prompt in ("worker start first", "worker start second"):
            self.approved(engine, prompt=prompt, **options)
        from fleet_marshal.state import queue_order
        first, second = queue_order(engine.snapshot().values(), MAC_CODEX)
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        release = threading.Event()
        entered = {first.task_id: threading.Event(), second.task_id: threading.Event()}
        calls: list[str] = []
        original_start = threading.Thread.start

        def start(worker):
            if first.task_id in worker.name:
                raise RuntimeError("simulated thread exhaustion")
            return original_start(worker)

        def execute(task_id, _lane, _report):
            calls.append(task_id)
            entered[task_id].set()
            release.wait(10)

        try:
            with patch.object(scheduler, "_execute", side_effect=execute):
                with patch.object(threading.Thread, "start", new=start):
                    report = TickReport(started_at=now_iso())
                    scheduler._drain_lane(MAC_CODEX, report, background=True)
                self.assertTrue(entered[second.task_id].wait(5))
                self.assertIn(first.task_id, report.errors[0]["detail"])
                self.assertFalse(scheduler._background_has_task(MAC_CODEX, first.task_id))
                self.assertEqual(engine.task(first.task_id).status, "claimed")
                scheduler._drain_lane(MAC_CODEX, TickReport(started_at=now_iso()), background=True)
                self.assertTrue(entered[first.task_id].wait(5))
                self.assertEqual(sorted(calls), sorted([first.task_id, second.task_id]))
        finally:
            release.set()
            scheduler._wait_background(MAC_CODEX)

    def test_unexpected_middle_mac_claim_does_not_block_last_candidate(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        for index in range(3):
            self.approved(engine, prompt=f"middle failure {index}", **options)
        from fleet_marshal.state import queue_order
        first, middle, last = queue_order(engine.snapshot().values(), MAC_CODEX)
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        original_claim = engine.claim

        def claim(lane, **kwargs):
            if kwargs.get("task_id") == middle.task_id:
                raise RuntimeError("SECRET-FIXTURE")
            return original_claim(lane, **kwargs)

        with patch.object(engine, "claim", side_effect=claim), \
                patch.object(scheduler, "_execute"):
            report = TickReport(started_at=now_iso())
            scheduler._drain_lane(MAC_CODEX, report, background=True)
            scheduler._wait_background(MAC_CODEX)
        self.assertEqual(engine.task(first.task_id).status, "claimed")
        self.assertEqual(engine.task(middle.task_id).status, "queued")
        self.assertEqual(engine.task(last.task_id).status, "claimed")
        self.assertIn(middle.task_id, report.errors[0]["detail"])
        self.assertIn("RuntimeError", report.errors[0]["detail"])
        self.assertNotIn("SECRET-FIXTURE", report.errors[0]["detail"])

    def test_background_preflight_does_not_spin_when_all_calls_are_busy(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX], interval=5, idle_interval=30)
        calls = 0

        def drain(_lane, report, **_kwargs):
            nonlocal calls
            calls += 1
            return {}

        with patch.object(scheduler, "_drain_lane", side_effect=drain), \
                patch.object(scheduler, "_wait_for_lane") as wait:
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        wait.assert_called_once_with(MAC_CODEX, 30, {})

    def test_idle_observation_wakes_only_for_new_pending_work(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        old = SimpleNamespace(task_id="old", lane=MAC_CODEX, status="prepared",
                              run_authorization={"owner": True}, mode="review", dot_lookup_seq=0)
        new = SimpleNamespace(task_id="new", lane=MAC_CODEX, status="prepared",
                              run_authorization={"owner": True}, mode="review", dot_lookup_seq=0)
        running = SimpleNamespace(task_id="running", lane=MAC_CODEX, status="running",
                                  run_authorization={"owner": True}, mode="review", dot_lookup_seq=0)
        clock = [0.0]
        waits = []

        def wait(delay):
            waits.append(delay)
            clock[0] += delay
            return False

        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", side_effect=[
                    {"old": old, "running": running}, {"old": old, "new": new},
                ]), patch.object(scheduler, "_execute") as execute:
            scheduler._wait_for_lane(MAC_CODEX, 30, {"old": old})
        self.assertEqual(waits, [1.0, 1.0])
        execute.assert_not_called()

    def test_idle_observation_keeps_full_delay_for_unchanged_work(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        task = SimpleNamespace(task_id="old", lane=MAC_CODEX, status="prepared",
                               run_authorization=None, mode="review", dot_lookup_seq=0)
        clock = [0.0]
        def wait(delay):
            clock[0] += delay
            return False
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", return_value={"old": task}):
            scheduler._wait_for_lane(MAC_CODEX, 30, {"old": task})
        self.assertEqual(clock[0], 30)

    def test_requeued_existing_task_does_not_shorten_retry_delay(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        old = SimpleNamespace(task_id="retry", lane=MAC_CODEX, status="running",
                              run_authorization={"owner": True}, mode="review", dot_lookup_seq=0)
        queued = SimpleNamespace(**{**vars(old), "status": "queued"})
        clock = [0.0]
        def wait(delay):
            clock[0] += delay
            return False
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", return_value={"retry": queued}):
            scheduler._wait_for_lane(MAC_CODEX, 5, {"retry": old})
        self.assertEqual(clock[0], 5)

    def test_lane_loop_does_not_redrain_unchanged_pending_work_during_idle(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        task = SimpleNamespace(task_id="old", lane=MAC_CODEX, status="prepared",
                               run_authorization=None, prompt_accepted=False,
                               mode="review", dot_lookup_seq=0)
        states = {"old": task}
        clock = [0.0]
        def wait(delay):
            clock[0] += delay
            return False
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", return_value=states), \
                patch.object(scheduler, "_drain_lane", return_value=states) as drain, \
                patch.object(scheduler, "_record"):
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        self.assertEqual(drain.call_count, 2)
        self.assertEqual(clock[0], 30)

    def test_idle_observation_detects_authorization_on_existing_proposal(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        before = SimpleNamespace(task_id="proposal", lane=MAC_CODEX, status="prepared",
                                 run_authorization=None, mode="review", dot_lookup_seq=0)
        after = SimpleNamespace(**{**vars(before), "run_authorization": {"owner": True}})
        with patch.object(scheduler._lane_wake[MAC_CODEX], "wait", return_value=False) as wait, \
                patch.object(scheduler, "_coalesced_snapshot", return_value={"proposal": after}):
            scheduler._wait_for_lane(MAC_CODEX, 30, {"proposal": before})
        wait.assert_called_once_with(1.0)

    def test_idle_observation_honors_wake_and_stop_without_snapshot(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        with patch.object(scheduler, "_coalesced_snapshot") as snapshot:
            scheduler._lane_wake[MAC_CODEX].set()
            scheduler._wait_for_lane(MAC_CODEX, 30, {})
            scheduler._lane_wake[MAC_CODEX].clear()
            scheduler._stop.set()
            scheduler._wait_for_lane(MAC_CODEX, 30, {})
        snapshot.assert_not_called()

    def test_other_lanes_keep_their_existing_wait(self):
        scheduler = Scheduler(self.engine(), lanes=[COORDINATOR_CLAUDE])
        with patch.object(scheduler._lane_wake[COORDINATOR_CLAUDE], "wait") as wait, \
                patch.object(scheduler, "_coalesced_snapshot") as snapshot:
            scheduler._wait_for_lane(COORDINATOR_CLAUDE, 30, {})
        wait.assert_called_once_with(30)
        snapshot.assert_not_called()

    def test_idle_observation_broker_error_preserves_backoff(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        clock = [0.0]
        waits = []
        def wait(delay):
            waits.append(delay)
            clock[0] += delay
            return False
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", side_effect=RuntimeError("secret")), \
                patch.object(scheduler, "log") as log:
            scheduler._wait_for_lane(MAC_CODEX, 30, {})
        self.assertEqual(waits, [1.0, 29.0])
        log.assert_not_called()

    def test_failed_drain_uses_full_wait_without_stale_baseline(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        with patch.object(scheduler, "_drain_lane", side_effect=AiLinkError("broken")), \
                patch.object(scheduler, "_record"), \
                patch.object(scheduler, "log"), \
                patch.object(scheduler, "_coalesced_snapshot", return_value={}), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait") as wait:
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        wait.assert_called_once_with(scheduler.interval)

    def test_completed_turn_hint_requires_current_owned_accepted_attempt(self):
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex",
                             target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        state.status = "running"
        state.prompt_accepted = True
        state.live = {"attempt": state.attempt, "phase": "completed", "updated_at": now_iso()}
        self.assertTrue(scheduler._completed_turn_pending(state))
        for field, invalid in (("status", "waiting"), ("prompt_accepted", False),
                               ("live", {"attempt": state.attempt - 1, "phase": "completed"}),
                               ("live", {"attempt": state.attempt, "phase": "running"}),
                               ("lease", {**state.lease, "lease_owner": "other"}),
                               ("lease", {**state.lease, "expires_at": "2000-01-01T00:00:00Z"}),
                               ("live", {**state.live, "updated_at": "2000-01-01T00:00:00Z"}),
                               ("live", []), ("lease", None), ("live", ["bad"])):
            before = getattr(state, field)
            setattr(state, field, invalid)
            self.assertFalse(scheduler._completed_turn_pending(state), (field, invalid))
            setattr(state, field, before)

    def test_terminal_live_event_wakes_without_relaunch_or_remote_call(self):
        import copy
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex",
                             target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        state.status = "running"
        state.prompt_accepted = True
        state.live = {"attempt": state.attempt, "phase": "running", "updated_at": now_iso()}
        done = copy.deepcopy(state)
        done.live["phase"] = "completed"
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        with patch.object(scheduler._lane_wake[MAC_CODEX], "wait", return_value=False) as wait, \
                patch.object(scheduler, "_coalesced_snapshot", return_value={done.task_id: done}):
            scheduler._wait_for_lane(MAC_CODEX, 30, {state.task_id: state})
        wait.assert_called_once_with(1.0)
        self.assertEqual(engine.task(state.task_id).status, "claimed")

    def test_ended_turn_awaiting_manifest_keeps_bounded_five_second_retry(self):
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex",
                             target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        state.status = "running"
        state.prompt_accepted = True
        state.live = {"attempt": state.attempt, "phase": "completed", "updated_at": now_iso()}
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        states = {state.task_id: state}
        with patch.object(scheduler, "_drain_lane", return_value=states), \
                patch.object(scheduler, "_record"), \
                patch.object(scheduler, "_coalesced_snapshot", return_value=states), \
                patch.object(scheduler, "_wait_for_lane") as wait:
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        wait.assert_called_once_with(MAC_CODEX, scheduler.interval, states)

    def test_unchanged_ended_turn_does_not_repeatedly_wake_observer(self):
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex",
                             target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        state.status = "running"
        state.prompt_accepted = True
        state.live = {"attempt": state.attempt, "phase": "completed", "updated_at": now_iso()}
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        states = {state.task_id: state}
        clock = [0.0]
        def wait(delay):
            clock[0] += delay
            return False
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[MAC_CODEX], "wait", side_effect=wait) as waiting, \
                patch.object(scheduler, "_coalesced_snapshot", return_value=states):
            scheduler._wait_for_lane(MAC_CODEX, scheduler.interval, states)
        self.assertEqual(clock[0], scheduler.interval)
        self.assertEqual(waiting.call_count, 5)

    def test_detached_running_poll_does_not_wake_lane_into_hot_loop(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        scheduler._start_background(
            MAC_CODEX, "execute", "polling",
            lambda report: report.outcomes.append(
                ExecutionOutcome("polling", "running", None, None, "still working")
            ),
        )
        scheduler._wait_background(MAC_CODEX)
        self.assertFalse(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_quiet_running_codex_poll_waits_but_ended_turn_is_polled_at_once(self):
        # Space out SSH polls while work continues. Poll promptly when a turn ends.
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex",
                             target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        state.status = "running"
        state.prompt_accepted = True
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        clock = [100.0]
        scheduler._monotonic = lambda: clock[0]
        working = TickReport(started_at=now_iso())
        working.outcomes.append(ExecutionOutcome(state.task_id, "running", None, None, "still working"))
        scheduler._pace_poll(state.task_id, state, working, False)
        self.assertFalse(scheduler._poll_due(state))
        clock[0] += 87
        self.assertFalse(scheduler._poll_due(state))
        state.live = {"attempt": state.attempt, "phase": "completed", "updated_at": now_iso()}
        self.assertTrue(scheduler._poll_due(state))  # the relay said the turn ended
        state.live = None
        clock[0] += 1
        self.assertTrue(scheduler._poll_due(state))  # within the 2 s slack of the deadline
        # A node still saving the result of an ended turn is asked more often.
        state.live = {"attempt": state.attempt, "phase": "completed", "updated_at": "2026-01-01T00:00:00Z"}
        scheduler._pace_poll(state.task_id, state, working, False)
        clock[0] += 27
        self.assertFalse(scheduler._poll_due(state))
        clock[0] += 1
        self.assertTrue(scheduler._poll_due(state))
        state.live = None
        moved = TickReport(started_at=now_iso())
        moved.outcomes.append(ExecutionOutcome(state.task_id, "REMOTE_TERMINAL_TRANSFER_PENDING", None, None, ""))
        scheduler._pace_poll(state.task_id, state, working, False)
        scheduler._pace_poll(state.task_id, state, moved, False)
        self.assertTrue(scheduler._poll_due(state))  # result transfer is never paced
        scheduler._pace_poll(state.task_id, state, working, True)
        self.assertTrue(scheduler._poll_due(state))  # start retries keep their own delay
        failed = TickReport(started_at=now_iso())
        failed.errors.append({"stage": f"execute:{MAC_CODEX}", "detail": "AiLinkError: truncated"})
        scheduler._pace_poll(state.task_id, state, failed, False, started=clock[0])
        self.assertFalse(scheduler._poll_due(state))  # an overloaded macOS node is not hammered
        clock[0] += 88
        self.assertTrue(scheduler._poll_due(state))  # paced from the poll start, with slack
        scheduler._pace_poll(state.task_id, state, working, False)
        state.prompt_accepted = False
        self.assertTrue(scheduler._poll_due(state))  # only accepted running work is paced

    def test_unaccepted_mac_start_uses_short_interval_only_while_owned(self):
        engine = self.engine()
        task = self.claimed(engine, mode="review", target_agent="codex",
                            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        with engine.ledger.transaction(True) as txn:
            txn.append("execution_started", task.task_id, {
                "lease_id": task.lease["lease_id"], "executor": "fake",
                "attempt": task.attempt, "plan_sha256": "a" * 64,
            }, "test-start")
            txn.append("provider_start_deferred", task.task_id, {
                "attempt": task.attempt, "failure_count": 1, "detail": "temporary",
                "endpoint_state": "unreachable", "deadline_at": None,
            }, "test-start-deferred")
        state = engine.task(task.task_id)
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)
        self.assertTrue(scheduler._unaccepted_start_retry(state))
        with patch.object(scheduler, "_drain_lane", return_value={task.task_id: state}), \
                patch.object(scheduler, "_record"), \
                patch.object(scheduler, "_wait_for_lane") as wait:
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        wait.assert_called_once_with(MAC_CODEX, 5, {task.task_id: state})
        state.prompt_accepted = True
        self.assertFalse(scheduler._unaccepted_start_retry(state))
        with patch.object(scheduler, "_drain_lane", return_value={task.task_id: state}), \
                patch.object(scheduler, "_coalesced_snapshot", return_value={task.task_id: state}), \
                patch.object(scheduler, "_record"), \
                patch.object(scheduler, "_wait_for_lane") as wait:
            scheduler._lane_loop(MAC_CODEX, 2, {MAC_CODEX: 0})
        wait.assert_called_once_with(MAC_CODEX, 30, {task.task_id: state})
        state.prompt_accepted = False
        state.lease["expires_at"] = "2000-01-01T00:00:00Z"
        self.assertFalse(scheduler._unaccepted_start_retry(state))
        state.lease = None
        self.assertFalse(scheduler._unaccepted_start_retry(state))

    def test_new_mac_start_deferral_wakes_after_interval_but_cooldown_does_not(self):
        engine = self.engine()
        task = self.claimed(engine, mode="review", target_agent="codex",
                            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)

        def defer(result):
            with engine.ledger.transaction(True) as txn:
                txn.append("execution_started", task.task_id, {
                    "lease_id": task.lease["lease_id"], "executor": "fake",
                    "attempt": task.attempt, "plan_sha256": "a" * 64,
                }, "test-start")
                txn.append("provider_start_deferred", task.task_id, {
                    "attempt": task.attempt, "failure_count": 1, "detail": "temporary",
                    "endpoint_state": "unreachable", "deadline_at": None,
                }, "test-start-deferred")
            result.outcomes.append(ExecutionOutcome(task.task_id, "running", None, None, "retry"))

        with patch.object(scheduler._stop, "wait", return_value=False) as wait:
            scheduler._start_background(MAC_CODEX, "execute", task.task_id, defer,
                                        retry_state=task)
            scheduler._wait_background(MAC_CODEX)
        wait.assert_called_once_with(15)
        self.assertTrue(scheduler._lane_wake[MAC_CODEX].is_set())
        scheduler._lane_wake[MAC_CODEX].clear()
        deferred = engine.task(task.task_id)
        with patch.object(scheduler._stop, "wait") as wait:
            scheduler._start_background(
                MAC_CODEX, "execute", task.task_id,
                lambda result: result.outcomes.append(
                    ExecutionOutcome(task.task_id, "running", None, None, "transport cooling down")
                ), retry_state=deferred,
            )
            scheduler._wait_background(MAC_CODEX)
        wait.assert_not_called()
        self.assertFalse(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_cancel_during_delayed_mac_start_retry_does_not_wake_old_attempt(self):
        engine = self.engine()
        task = self.claimed(engine, mode="review", target_agent="codex",
                            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)

        def defer(result):
            with engine.ledger.transaction(True) as txn:
                txn.append("execution_started", task.task_id, {
                    "lease_id": task.lease["lease_id"], "executor": "fake",
                    "attempt": task.attempt, "plan_sha256": "a" * 64,
                }, "test-start")
                txn.append("provider_start_deferred", task.task_id, {
                    "attempt": task.attempt, "failure_count": 1, "detail": "temporary",
                    "endpoint_state": "unreachable", "deadline_at": None,
                }, "test-start-deferred")
            result.outcomes.append(ExecutionOutcome(task.task_id, "running", None, None, "retry"))

        def cancel(_seconds):
            engine.cancel(task.task_id, "owner withdrew task")
            return False

        with patch.object(scheduler._stop, "wait", side_effect=cancel) as wait:
            scheduler._start_background(MAC_CODEX, "execute", task.task_id, defer,
                                        retry_state=task)
            scheduler._wait_background(MAC_CODEX)
        wait.assert_called_once_with(15)
        self.assertEqual(engine.task(task.task_id).status, "cancelling")
        self.assertFalse(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_cpu_start_deferral_reserves_task_for_thirty_seconds(self):
        engine = self.engine()
        task = self.claimed(engine, mode='review', target_agent='codex',
                            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy='clean')
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=5, idle_interval=30)

        def defer(result):
            with engine.ledger.transaction(True) as txn:
                txn.append('execution_started', task.task_id, {
                    'lease_id': task.lease['lease_id'], 'executor': 'fake',
                    'attempt': task.attempt, 'plan_sha256': 'a' * 64}, 'test-start')
                txn.append('provider_start_deferred', task.task_id, {
                    'attempt': task.attempt, 'failure_count': 1,
                    'detail': 'Pro CPU busy: load1=72.00, threshold=16; waiting',
                    'endpoint_state': 'prepared', 'deadline_at': None,
                    'capacity_wait': True}, 'test-cpu-wait')
            result.outcomes.append(ExecutionOutcome(task.task_id, 'running', None, 75, 'waiting'))

        def waiting(seconds):
            self.assertEqual(seconds, 30)
            self.assertTrue(scheduler._background_has_task(MAC_CODEX, task.task_id))
            return False

        with patch.object(scheduler._stop, 'wait', side_effect=waiting) as wait:
            scheduler._start_background(MAC_CODEX, 'execute', task.task_id, defer, retry_state=task)
            scheduler._wait_background(MAC_CODEX)
        wait.assert_called_once_with(30)
        self.assertTrue(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_start_retry_hint_failure_does_not_strand_background_worker(self):
        engine = self.engine()
        task = self.claimed(engine, mode="review", target_agent="codex",
                            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean")
        messages: list[str] = []
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], log=messages.append)
        with patch.object(scheduler, "_unaccepted_start_retry", side_effect=RuntimeError("SECRET-FIXTURE")):
            scheduler._start_background(
                MAC_CODEX, "execute", task.task_id,
                lambda result: result.outcomes.append(
                    ExecutionOutcome(task.task_id, "running", None, None, "still running")
                ), retry_state=task,
            )
            scheduler._wait_background(MAC_CODEX)
            with patch.object(scheduler, "log", side_effect=RuntimeError("logger failed")):
                scheduler._start_background(
                    MAC_CODEX, "execute", task.task_id, lambda _result: None,
                    retry_state=task,
                )
                scheduler._wait_background(MAC_CODEX)
        self.assertIn(f"[start-retry:{MAC_CODEX}] hint failed: RuntimeError", messages)
        self.assertFalse(any("SECRET-FIXTURE" in message for message in messages))
        self.assertFalse(scheduler._background_has_task(MAC_CODEX, task.task_id))
        self.assertFalse(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_fast_execute_error_is_reported_without_immediate_retry_wake(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        scheduler._start_background(
            MAC_CODEX, "execute", "polling",
            lambda report: report.errors.append({"stage": f"execute:{MAC_CODEX}", "detail": "offline"}),
        )
        scheduler._wait_background(MAC_CODEX)
        report = TickReport(started_at=now_iso())
        scheduler._collect_background(MAC_CODEX, report)
        self.assertEqual(report.errors[0]["detail"], "offline")
        self.assertFalse(scheduler._lane_wake[MAC_CODEX].is_set())

    def test_woken_lane_joins_completed_call_even_before_thread_exits(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        wake = scheduler._lane_wake[MAC_CODEX]
        original_set = wake.set
        setting = threading.Event()
        release = threading.Event()
        result: list[BaseException] = []

        def delayed_set():
            setting.set()
            release.wait(5)
            original_set()

        def drain():
            try:
                scheduler._drain_lane(MAC_CODEX, TickReport(started_at=now_iso()), background=True)
            except BaseException as error:
                result.append(error)

        with patch.object(wake, "set", side_effect=delayed_set):
            scheduler._start_background(
                MAC_CODEX, "execute", "completed-poll",
                lambda report: report.outcomes.append(
                    ExecutionOutcome("completed-poll", "completed", None, 0, "done")
                ),
            )
            self.assertTrue(setting.wait(5))
            self.assertIn(("execute", "completed-poll"), scheduler._background_done[MAC_CODEX])
            lane = threading.Thread(target=drain, daemon=True)
            lane.start()
            try:
                self.assertTrue(lane.is_alive(), "drain failed to join the finishing call")
            finally:
                release.set()
                lane.join(5)
        self.assertFalse(lane.is_alive())
        self.assertEqual(result, [])
        self.assertFalse(scheduler._background_has_task(MAC_CODEX, "completed-poll"))

    def test_bad_mac_candidate_does_not_block_next_claim(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        for prompt in ("first", "second"):
            self.approved(engine, prompt=prompt, **options)
        from fleet_marshal.state import queue_order
        first, second = queue_order(engine.snapshot().values(), MAC_CODEX)
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        original_claim = engine.claim

        def claim(lane, **kwargs):
            if kwargs.get("task_id") == first.task_id:
                raise AiLinkError("first candidate refused")
            return original_claim(lane, **kwargs)

        with patch.object(engine, "claim", side_effect=claim), \
                patch.object(scheduler, "_execute"):
            report = TickReport(started_at=now_iso())
            scheduler._drain_lane(MAC_CODEX, report, background=True)
            scheduler._wait_background(MAC_CODEX)
        self.assertEqual(engine.task(second.task_id).status, "claimed")
        self.assertEqual(report.errors[0]["detail"], f"{first.task_id}: first candidate refused")

    def test_finished_background_call_keeps_task_reserved_until_next_snapshot(self):
        engine = self.engine()
        task = self.submit(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean",
        ).task
        engine.authorize_when_ready(task.task_id, task.packet_sha256,
                                    request_id="stale-projection-race")
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        release = threading.Event()
        scheduler._start_background(
            MAC_CODEX, "preflight", task.task_id,
            lambda _report: release.wait(5),
        )

        def finish_after_snapshot(_lane, **_kwargs):
            release.set()
            scheduler._background[MAC_CODEX][("preflight", task.task_id)].join(5)
            return []

        with patch.object(engine, "terminal_transfer_pending", side_effect=finish_after_snapshot), \
                patch.object(engine, "target_preflight") as preflight:
            scheduler._drain_lane(MAC_CODEX, TickReport(started_at=now_iso()), background=True)
            preflight.assert_not_called()
        self.assertTrue(scheduler._background_has_task(MAC_CODEX, task.task_id))
        scheduler._wait_background(MAC_CODEX)

    def test_owner_cancel_waits_for_same_task_execute_to_exit(self):
        engine = self.engine()
        task = self.claimed(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean",
        )
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0.01, idle_interval=0.01)
        executing = threading.Event()
        release = threading.Event()
        cancelling = threading.Event()
        cancel_observed = threading.Event()

        def execute(_task_id, _lane, _report):
            executing.set()
            release.wait(10)

        def cancel(_task_id, _executor, **_kwargs):
            cancelling.set()
            return ExecutionOutcome(task.task_id, "cancelling", None, None, "pending")

        pending = engine.cancellation_pending

        def observed_pending(*args, **kwargs):
            result = pending(*args, **kwargs)
            if result:
                cancel_observed.set()
            return result

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        with patch.object(scheduler, "_execute", side_effect=execute), \
                patch.object(engine, "cancellation_pending", side_effect=observed_pending), \
                patch.object(engine, "reconcile_cancel", side_effect=cancel):
            thread.start()
            try:
                self.assertTrue(executing.wait(5))
                engine.cancel(task.task_id, "owner stop")
                scheduler._coalesced_snapshot(fresh=True)
                scheduler._lane_wake[MAC_CODEX].set()
                self.assertTrue(cancel_observed.wait(5), "lane did not inspect cancellation")
                self.assertFalse(cancelling.is_set(), "cancel overlapped the same task's execute")
                release.set()
                self.assertTrue(cancelling.wait(5), "cancel was not retried after execute returned")
            finally:
                scheduler.request_stop()
                release.set()
                thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_slow_terminal_transfer_does_not_hold_mac_admission_or_lease(self):
        engine = self.engine()
        task = self.approved(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=COORDINATOR, memory_policy="clean",
        ).task
        parked = SimpleNamespace(task_id="parked-transfer")
        transfer_entered = threading.Event()
        launch_entered = threading.Event()
        launch_returned = threading.Event()
        release_transfer = threading.Event()
        release_launch = threading.Event()
        calls: list[str] = []
        scheduler = Scheduler(engine, lanes=[task.lane], interval=0.01, idle_interval=0.01)

        def transfer(*_args, **_kwargs):
            transfer_entered.set()
            release_transfer.wait(10)
            return ExecutionOutcome(parked.task_id, "REMOTE_TERMINAL_TRANSFER_PENDING", None, None, "")

        def launch(task_id, _lane, _report):
            calls.append(task_id)
            launch_entered.set()
            release_launch.wait(10)
            launch_returned.set()

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        self.addCleanup(release_transfer.set)
        self.addCleanup(release_launch.set)
        self.addCleanup(scheduler.request_stop)
        self.addCleanup(thread.join, 10)
        with patch.object(engine, "terminal_transfer_pending", return_value=[parked]), \
                patch.object(scheduler, "_select_due_terminal_transfer", return_value=parked), \
                patch.object(engine, "reconcile_terminal_transfer", side_effect=transfer), \
                patch.object(scheduler, "_record_terminal_transfer_retry_from_durable"), \
                patch.object(scheduler, "_execute", side_effect=launch):
            thread.start()
            self.assertTrue(transfer_entered.wait(5))
            self.assertTrue(launch_entered.wait(5), "macOS launch waited for result transfer")
            self.assertEqual(calls, [task.task_id])
            scheduler.request_stop()
            release_launch.set()
            self.assertTrue(launch_returned.wait(5))
            self.assertTrue(thread.is_alive(), "lane owner left while transfer was live")
            self.assertIsNotNone(engine.task(task.task_id).lease)
            release_transfer.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(engine.task(task.task_id).lease)

    def test_blocked_mac_preflight_does_not_hold_independent_launch(self):
        engine = self.engine()
        other = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        first = self.submit(engine, prompt="first preflight", **options).task
        second = self.submit(engine, prompt="second preflight", **options).task
        for task in (first, second):
            engine.authorize_when_ready(task.task_id, task.packet_sha256,
                                        request_id=f"test-{task.task_id}")
        entered_first = threading.Event()
        entered_second = threading.Event()
        launched_second = threading.Event()
        release_first = threading.Event()
        release_launch = threading.Event()
        calls: list[str] = []
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0.01, idle_interval=0.01)

        def preflight(task_id, _executor):
            calls.append(task_id)
            if task_id == first.task_id:
                entered_first.set()
                release_first.wait(10)
            else:
                entered_second.set()
            self.target_preflight(other, other.task(task_id))
            return ExecutionOutcome(task_id, engine.task(task_id).status, None, None, "receipt")

        def execute(task_id, _lane, _report):
            if task_id == second.task_id:
                launched_second.set()
                release_launch.wait(10)

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        with patch.object(engine, "target_preflight", side_effect=preflight), \
                patch.object(scheduler, "_execute", side_effect=execute):
            thread.start()
            try:
                self.assertTrue(entered_first.wait(5))
                self.assertTrue(entered_second.wait(5), "second preflight waited for first import")
                self.assertTrue(launched_second.wait(5), "second launch waited for first receipt")
                self.assertEqual(calls.count(first.task_id), 1)
                self.assertEqual(calls.count(second.task_id), 1)
                self.assertIsNone(engine.task(first.task_id).target_preflight)
                scheduler.request_stop()
                release_launch.set()
                self.assertTrue(thread.is_alive(), "stop abandoned in-flight preflight")
            finally:
                scheduler.request_stop()
                release_launch.set()
                release_first.set()
                thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_blocked_mac_cancel_does_not_hold_independent_launch(self):
        engine = self.engine()
        options = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                       source_host=COORDINATOR, memory_policy="clean")
        cancelling = self.claimed(engine, prompt="cancel me", **options)
        engine.cancel(cancelling.task_id, "owner stop")
        ready = self.approved(engine, prompt="independent review", **options).task
        entered_cancel = threading.Event()
        entered_launch = threading.Event()
        release_cancel = threading.Event()
        release_launch = threading.Event()
        cancel_calls: list[str] = []
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0.01, idle_interval=0.01)

        def cancel(task_id, _executor, **_kwargs):
            cancel_calls.append(task_id)
            entered_cancel.set()
            release_cancel.wait(10)
            return ExecutionOutcome(task_id, "cancelling", None, None, "pending")

        def execute(task_id, _lane, _report):
            if task_id == ready.task_id:
                entered_launch.set()
                release_launch.wait(10)

        thread = threading.Thread(target=scheduler.serve, daemon=True)
        with patch.object(engine, "reconcile_cancel", side_effect=cancel), \
                patch.object(scheduler, "_execute", side_effect=execute):
            thread.start()
            try:
                self.assertTrue(entered_cancel.wait(5))
                self.assertTrue(entered_launch.wait(5), "ready launch waited for cancellation SSH")
                time.sleep(0.05)
                self.assertEqual(cancel_calls, [cancelling.task_id])
                scheduler.request_stop()
                release_launch.set()
                self.assertTrue(thread.is_alive(), "stop abandoned cancellation call")
            finally:
                scheduler.request_stop()
                release_launch.set()
                release_cancel.set()
                thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_concurrent_idle_workers_coalesce_one_broker_projection(self):
        """A daemon wake-up cohort must not stampede the full broker ledger."""
        engine = self.engine()
        lanes = [lane["name"] for lane in PROFILE.lanes if lane["served_live"] and not lane["inventory_only"]]
        scheduler = Scheduler(engine, lanes=lanes)
        original = engine.snapshot
        calls = 0
        calls_lock = threading.Lock()
        start = threading.Barrier(len(lanes) + 1)
        failures: list[BaseException] = []

        def counted_snapshot():
            nonlocal calls
            with calls_lock:
                calls += 1
            # Make the cold-cache race deterministic: without the scheduler's
            # lock every worker enters the expensive replay before one returns.
            time.sleep(0.02)
            return original()

        def worker(lane):
            try:
                start.wait()
                report = TickReport(started_at=now_iso())
                states = scheduler._drain_lane(lane, report)
                scheduler._record(
                    lane,
                    {"owned": True, "last_tick": report.started_at},
                    states=states,
                )
            except BaseException as error:  # noqa: BLE001 - expose thread failure
                failures.append(error)

        threads = [threading.Thread(target=worker, args=(lane,)) for lane in lanes]
        with patch.object(engine, "snapshot", side_effect=counted_snapshot):
            for thread in threads:
                thread.start()
            start.wait()
            for thread in threads:
                thread.join(5)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(calls, 1)


class MacPreparationWindowTests(TempCase):
    lane = MAC_CODEX
    review = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                  source_host=COORDINATOR, memory_policy="clean")

    def generation(self, capacity=12):
        document = json.loads(render(legacy_projection()))
        node = next(node for node in document["nodes"].values() if node["lane"] == self.lane)
        node["capacity"] = capacity
        return build_topology(parse_inventory(document, source="test"))

    @staticmethod
    def agent(state, **changes):
        """An agent prepare: authorized up front, so no owner card waits on it."""
        priority = changes.get("priority", state.priority)
        return replace(state, run_authorization={"priority": priority}, **changes)

    def recorder(self, scheduler, *, start_kinds=("preflight",)):
        requested = []
        start = scheduler._start_background

        def record(lane, kind, task_id, call, **kwargs):
            requested.append((kind, task_id))
            if kind in start_kinds:
                start(lane, kind, task_id, call, **kwargs)

        return requested, patch.object(scheduler, "_start_background", side_effect=record)

    def test_saturated_generation_limits_preflights_and_refills_on_next_pass(self):
        engine = self.engine(topology=self.generation())
        seed = self.submit(engine, **self.review).task
        # Read the same central projection on each pass. Insert the urgent tasks
        # last and in reverse timestamp order to catch traversal-order admission.
        waiting = [
            self.agent(seed, task_id=f"waiting-{i}", priority=1 if i < 3 else 5,
                       created_at=f"2026-12-02T12:00:{i:02d}Z")
            for i in reversed(range(50))
        ]
        busy = [replace(seed, task_id=f"busy-{i}", status="running",
                        prompt_accepted=True) for i in range(12)]
        states = {state.task_id: state for state in [*busy, *waiting]}
        scheduler = Scheduler(engine, lanes=[self.lane])
        # Keep the first requests in flight across both passes.
        requested = []
        release = threading.Event()

        def hold(task_id, _executor):
            release.wait(10)
            return ExecutionOutcome(task_id, "prepared", None, None, "test preflight")

        start = scheduler._start_background

        def record(lane, kind, task_id, call, **kwargs):
            requested.append((kind, task_id))
            start(lane, kind, task_id, call, **kwargs)

        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), \
                patch.object(scheduler, "_start_background", side_effect=record), \
                patch.object(engine, "target_preflight", side_effect=hold):
            try:
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(requested, [("preflight", "waiting-0"), ("preflight", "waiting-1")])
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(len(requested), 2)
                busy[0].status = "completed"
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(requested[2:], [("preflight", "waiting-2")])
            finally:
                release.set()
                scheduler._wait_background(self.lane)

    def test_ready_and_claimed_peers_keep_their_places_after_preflight(self):
        engine = self.engine(topology=self.generation())
        # Two successful preflights may launch in the reserve. A third ready
        # peer and the remaining preflight must wait until a slot opens.
        ready = [self.approved(engine, prompt=f"ready {i}", **self.review).task
                 for i in range(3)]
        pending = self.submit(engine, prompt="still preparing", **self.review).task
        busy = [replace(pending, task_id=f"busy-{i}", status="running",
                        prompt_accepted=True) for i in range(12)]
        scheduler = Scheduler(engine, lanes=[self.lane])
        # Keep the ledger-backed ready/claimed transitions, adding the already
        # occupied remote slots to each projection.
        def snapshot(**_kwargs):
            states = {**engine.snapshot(), **{state.task_id: state for state in busy}}
            # An agent prepare: the owner-card extra receipt is tested separately.
            states[pending.task_id] = self.agent(states[pending.task_id])
            return states

        outcome = ExecutionOutcome(pending.task_id, "prepared", None, None, "test preflight")
        with patch.object(scheduler, "_coalesced_snapshot", side_effect=snapshot), \
                patch.object(engine, "target_preflight", return_value=outcome) as preflight, \
                patch.object(scheduler, "_execute") as launch:
            for _ in range(2):
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                scheduler._wait_background(self.lane)
                preflight.assert_not_called()
            queued = [state.task_id for state in ready if engine.task(state.task_id).status == "queued"]
            self.assertEqual(len(queued), 1)
            next_task = queued[0]
            self.assertNotIn(next_task, [call.args[0] for call in launch.call_args_list])
            busy[0].status = "completed"
            launch.reset_mock()
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
            scheduler._wait_background(self.lane)
            self.assertIn(next_task, [call.args[0] for call in launch.call_args_list])
            self.assertEqual(engine.task(next_task).status, "claimed")
            preflight.assert_not_called()

    def saturated(self, engine, *, busy=12, waiting=50):
        seed = self.submit(engine, **self.review).task
        tasks = [self.agent(seed, task_id=f"waiting-{i}",
                            created_at=f"2026-12-02T12:00:{i:02d}Z") for i in range(waiting)]
        tasks += [replace(seed, task_id=f"busy-{i}", status="running", prompt_accepted=True)
                  for i in range(busy)]
        return seed, {state.task_id: state for state in tasks}

    def test_nominal_generation_capacity_never_shrinks_the_mac_pool(self):
        # A legacy projection says 1 for the macOS lane. The window must still
        # be the 12-way pool plus headroom, not 1 + 2.
        engine = self.engine(topology=self.generation(capacity=1))
        _seed, states = self.saturated(engine)
        scheduler = Scheduler(engine, lanes=[self.lane])
        self.assertEqual(scheduler._pro_admission_window(self.lane, states), 2)
        del states["busy-0"], states["busy-1"]
        self.assertEqual(scheduler._pro_admission_window(self.lane, states), 4)
        # A drained lane stays closed.
        with patch.object(type(engine.topology), "capacity", return_value=0):
            self.assertEqual(scheduler._pro_admission_window(self.lane, states), 0)

    def test_finalizing_runs_do_not_hold_window_places(self):
        engine = self.engine(topology=self.generation())
        _seed, states = self.saturated(engine)
        states["busy-0"] = replace(states["busy-0"], status="needs_finalize")
        states["busy-1"] = replace(states["busy-1"], live={
            "attempt": states["busy-1"].attempt, "phase": "completed",
        })
        scheduler = Scheduler(engine, lanes=[self.lane])
        self.assertEqual(scheduler._pro_admission_window(self.lane, states), 4)

    def test_urgent_prepare_overtakes_a_tail_of_routine_starts(self):
        engine = self.engine(topology=self.generation())
        seed, states = self.saturated(engine, waiting=0)
        receipt = {"attempt": seed.attempt + 1, "ok": True}
        for i in range(5):
            start = self.agent(seed, task_id=f"start-{i}", status="queued", priority=5,
                               target_preflight=receipt,
                               enqueued_at=f"2026-12-02T12:00:{i:02d}Z")
            states[start.task_id] = start
        urgent = self.agent(seed, task_id="urgent", priority=1,
                            created_at="2026-12-02T12:30:00Z")
        states[urgent.task_id] = urgent
        scheduler = Scheduler(engine, lanes=[self.lane])
        requested, recording = self.recorder(scheduler, start_kinds=())

        def claim(_lane, *, lease_seconds, task_id):
            return replace(states[task_id], status="claimed")

        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), recording, \
                patch.object(engine, "_require_target_preflight"), \
                patch.object(engine, "claim", side_effect=claim):
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
        self.assertEqual(requested, [("preflight", "urgent"), ("execute", "start-0")])

    def test_preparations_enter_a_few_at_a_time_while_ready_tasks_start(self):
        from fleet_marshal.scheduler import PRO_MAX_PREPARING
        engine = self.engine(topology=self.generation())
        seed, states = self.saturated(engine, busy=0, waiting=8)
        receipt = {"attempt": seed.attempt + 1, "ok": True}
        for i in range(4):
            start = self.agent(seed, task_id=f"start-{i}", status="queued",
                               target_preflight=receipt,
                               enqueued_at=f"2026-12-02T11:00:{i:02d}Z")
            states[start.task_id] = start
        scheduler = Scheduler(engine, lanes=[self.lane])
        requested, recording = self.recorder(scheduler, start_kinds=())

        def claim(_lane, *, lease_seconds, task_id):
            return replace(states[task_id], status="claimed")

        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), recording, \
                patch.object(engine, "_require_target_preflight"), \
                patch.object(engine, "claim", side_effect=claim):
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
        kinds = [kind for kind, _task in requested]
        self.assertEqual(kinds.count("preflight"), PRO_MAX_PREPARING)
        self.assertEqual(kinds.count("execute"), 4)

    def test_starts_enter_a_few_at_a_time_until_their_models_live(self):
        engine = self.engine(topology=self.generation())
        seed, states = self.saturated(engine, busy=0, waiting=0)
        for i in range(9):
            states[f"start-{i}"] = self.agent(
                seed, task_id=f"start-{i}", status="queued",
                target_preflight={"attempt": seed.attempt + 1, "ok": True},
                enqueued_at=f"2026-12-02T11:00:{i:02d}Z")

        def launch():
            scheduler = Scheduler(engine, lanes=[self.lane])
            requested, recording = self.recorder(scheduler, start_kinds=())

            def claim(_lane, *, lease_seconds, task_id):
                states[task_id] = replace(states[task_id], status="claimed")
                return states[task_id]

            with patch.object(scheduler, "_coalesced_snapshot", side_effect=lambda **_: dict(states)), recording, \
                    patch.object(engine, "_require_target_preflight"), \
                    patch.object(engine, "claim", side_effect=claim):
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
            return [task for kind, task in requested if kind == "execute"]

        self.assertEqual(launch(), [f"start-{i}" for i in range(PRO_MAX_STARTING)])
        self.assertEqual(launch(), [], "none of them has shown life yet")
        states["start-0"] = replace(states["start-0"], status="running",
                                    live={"attempt": states["start-0"].attempt, "phase": "running"})
        states["start-1"] = replace(states["start-1"], status="running", prompt_accepted=True)
        self.assertEqual(launch(), ["start-4", "start-5"])

    def test_owner_card_gets_one_receipt_over_a_full_window(self):
        engine = self.engine(topology=self.generation())
        seed, states = self.saturated(engine, busy=14, waiting=5)
        # The owner's tasks are routine and fresh; agent prepares are urgent.
        for i in range(2):
            owner = replace(seed, task_id=f"owner-{i}", priority=5,
                            created_at=f"2026-12-02T12:30:{i:02d}Z")
            states[owner.task_id] = owner
        for state in list(states.values()):
            if state.task_id.startswith("waiting-"):
                states[state.task_id] = self.agent(state, priority=1)
        scheduler = Scheduler(engine, lanes=[self.lane])
        requested, recording = self.recorder(scheduler)
        release = threading.Event()

        def hold(task_id, _executor):
            release.wait(10)
            return ExecutionOutcome(task_id, "prepared", None, None, "test preflight")

        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), recording, \
                patch.object(engine, "target_preflight", side_effect=hold):
            try:
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(requested, [("preflight", "owner-0")])
                # One extra receipt at a time, and it does not eat a place.
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(requested, [("preflight", "owner-0")])
                self.assertEqual(scheduler._pro_admission_window(self.lane, states), 0)
                states["busy-0"] = replace(states["busy-0"], status="completed")
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
                self.assertEqual(requested[1:], [("preflight", "waiting-0")])
            finally:
                release.set()
                scheduler._wait_background(self.lane)

    def test_refused_window_is_explained_once_per_reason(self):
        engine = self.engine(topology=self.generation())
        _seed, states = self.saturated(engine, busy=14, waiting=3)
        logged = []
        scheduler = Scheduler(engine, lanes=[self.lane], log=logged.append)
        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), \
                patch.object(engine, "target_preflight") as preflight:
            for _ in range(3):
                scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
        preflight.assert_not_called()
        detail = scheduler._admission_wait[self.lane]
        self.assertRegex(detail, r"^ждёт места на .+: занято 14, в подготовке 0, окно 14; задач ждёт: 3$")
        self.assertEqual(sum(detail in line for line in logged), 1)

    def test_unreadable_node_log_uses_pinned_capacity_and_keeps_the_pass(self):
        engine = self.engine(topology=self.generation())
        _seed, states = self.saturated(engine)
        scheduler = Scheduler(engine, lanes=[self.lane])
        requested, recording = self.recorder(scheduler, start_kinds=())
        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), recording, \
                patch.object(type(engine.topology), "live",
                             side_effect=AiLinkError("cannot open the node log")):
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
        self.assertEqual(requested, [("preflight", "waiting-0"), ("preflight", "waiting-1")])
        self.assertIn("закреплённой topology", scheduler._admission_wait[self.lane])

    def test_cooldown_does_not_hold_back_lease_readoption(self):
        engine = self.engine(topology=self.generation())
        seed, states = self.saturated(engine, busy=14, waiting=2)
        recovery = self.agent(seed, task_id="recover", status="queued",
                              lease_recovery={"reason": "lease expired"})
        states[recovery.task_id] = recovery
        scheduler = Scheduler(engine, lanes=[self.lane])
        requested, recording = self.recorder(scheduler, start_kinds=())

        def claim(_lane, *, lease_seconds, task_id):
            return replace(states[task_id], status="claimed")

        with patch.object(scheduler, "_coalesced_snapshot", return_value=states), recording, \
                patch.object(LiveExecutor, "transport_waiting", return_value=True), \
                patch.object(engine, "_require_target_preflight"), \
                patch.object(engine, "claim", side_effect=claim):
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
        self.assertEqual(requested, [("execute", "recover")])

    def test_cooldown_end_wakes_parked_lane(self):
        engine = self.engine()
        waiting = self.submit(engine, **self.review).task
        states = {waiting.task_id: waiting}
        scheduler = Scheduler(engine, lanes=[self.lane])
        host = engine.topology.lane(self.lane).host
        clock = [100.0]

        def wait(seconds):
            clock[0] += seconds
            return False

        cooling = {host: {"failures": 2, "retry_after_seconds": 5.0}}
        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[self.lane], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", return_value=states), \
                patch.object(LiveExecutor, "transport_cooldowns", return_value=cooling):
            scheduler._wait_for_lane(self.lane, 30, states)
        self.assertAlmostEqual(clock[0], 105.1, places=6,
                               msg="the end of the host cooldown did not wake the lane")

    def test_free_slot_wakes_idle_lane_with_existing_backlog(self):
        engine = self.engine()
        waiting = self.submit(engine, **self.review).task
        active = replace(waiting, task_id="already-running", status="running",
                         prompt_accepted=True)
        before = {state.task_id: state for state in (active, waiting)}
        after = {**before, active.task_id: replace(active, status="completed")}
        scheduler = Scheduler(engine, lanes=[self.lane])
        clock = [100.0]

        def wait(seconds):
            clock[0] += seconds
            return False

        with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                patch.object(scheduler._lane_wake[self.lane], "wait", side_effect=wait), \
                patch.object(scheduler, "_coalesced_snapshot", return_value=after):
            scheduler._wait_for_lane(self.lane, 30, before)
        self.assertEqual(clock[0], 101, "a released slot waited out the idle interval")

    def test_control_timeout_parks_prepared_peers_until_host_retry(self):
        engine = self.engine()
        for i in range(3):
            self.submit(engine, prompt=f"review {i}", **self.review)
        scheduler = Scheduler(engine, LiveExecutor, lanes=[self.lane])
        error = CommandOutcome(69, stderr=b"pinned SSH control request timed out after 12 seconds")
        clock = [100.0]
        with patch.object(LiveExecutor, "_transport_failures", {}), \
                patch.object(LiveExecutor, "_transport_success", {}), \
                patch.object(LiveExecutor, "_transport_probes", set()), \
                patch("fleet_marshal.adapters.base.time.monotonic", side_effect=lambda: clock[0]), \
                patch.object(LiveExecutor, "resolve", return_value="/bin/true"), \
                patch.object(LiveExecutor, "_run_pinned", return_value=error) as remote, \
                patch.object(engine, "target_preflight", wraps=engine.target_preflight) as preflight:
            scheduler.tick()
            self.assertEqual(remote.call_count, 1)
            self.assertEqual(remote.call_args.args[0].purpose, "codex-target-preflight")
            clock[0] += 29
            scheduler._drain_lane(self.lane, TickReport(now_iso()), background=True)
            scheduler._wait_background(self.lane)
            self.assertEqual(preflight.call_count, 1, "cooling peers still spawned local preflight workers")
            clock[0] += 2
            scheduler.tick()
            self.assertEqual(remote.call_count, 2)


class LaneOwnershipTests(TempCase):
    def test_two_schedulers_on_one_lane_refuse_each_other(self):
        engine = self.engine()
        holder = single_instance(engine.store.root / f"scheduler.{COORDINATOR_CLAUDE}.lock")
        holder.__enter__()
        self.addCleanup(holder.__exit__)
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE], interval=0.01, idle_interval=0.01)
        scheduler.serve(max_ticks=1)
        status = read_status(engine.store.root)
        self.assertFalse(status["lanes"][COORDINATOR_CLAUDE]["owned"])
        self.assertIn("already holds", status["lanes"][COORDINATOR_CLAUDE]["detail"])

    def test_two_schedulers_on_disjoint_lanes_both_run(self):
        """Splitting lanes across processes is a supported deployment, not a race."""
        engine = self.engine()
        holder = single_instance(engine.store.root / f"scheduler.{MAC_CODEX}.lock")
        holder.__enter__()
        self.addCleanup(holder.__exit__)
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE], interval=0.01, idle_interval=0.01)
        self.assertEqual(scheduler.serve(max_ticks=1), 1)
        self.assertTrue(read_status(engine.store.root)["lanes"][COORDINATOR_CLAUDE]["owned"])

    def test_a_released_lock_is_immediately_reusable(self):
        """A killed scheduler must not need a human to unwedge the lane."""
        engine = self.engine()
        path = engine.store.root / f"scheduler.{COORDINATOR_CLAUDE}.lock"
        first = single_instance(path)
        first.__enter__()
        with self.assertRaises(ConflictError):
            single_instance(path).__enter__()
        first.__exit__()
        second = single_instance(path)
        second.__enter__()
        second.__exit__()


class RecoveryTests(TempCase):
    def test_cancel_budget_preserves_unconfirmed_remote_state(self):
        for by_age in (True, False):
            with self.subTest(by_age=by_age):
                engine = self.engine()
                task = self.claimed(engine, target_agent="codex", target_host=CODEX_MAC)
                engine.cancel(task.task_id, "owner requested stop")
                state = engine.task(task.task_id)
                baseline = dt.datetime.fromisoformat(state.cancellation["requested_at"].replace("Z", "+00:00"))
                engine._clock = lambda: baseline + dt.timedelta(seconds=7200 if by_age else 1)
                executor = FakeExecutor()
                outcome = engine.reconcile_cancel(task.task_id, executor, retry_attempts=0 if by_age else 20)
                self.assertEqual(outcome.status, "cancelled")
                self.assertEqual(executor.calls, [])
                final = engine.task(task.task_id)
                self.assertEqual(final.cancellation["remote_state"], "unconfirmed")
                self.assertIn("dirty", final.cancellation["reason"])
                self.assertIn(task.task_id, final.cancellation["reason"])

    def test_cancel_backoff_is_separate_from_result_transfer(self):
        engine = self.engine()
        task = self.claimed(engine, target_agent="codex", target_host=CODEX_MAC)
        engine.cancel(task.task_id, "owner stop")
        state = engine.task(task.task_id)
        clock = [0.0]
        scheduler = Scheduler(engine, monotonic=lambda: clock[0])
        for _ in range(5):
            scheduler._record_terminal_transfer_retry(task.task_id, "cancelling", cancellation=True)
        retry = scheduler._cancellation_retries[task.task_id]
        self.assertGreaterEqual(retry["retry_after_seconds"], 60)
        self.assertIsNone(scheduler._select_cancellation(MAC_CODEX, [state]))
        clock[0] = retry["next_retry_monotonic"]
        self.assertEqual(scheduler._select_cancellation(MAC_CODEX, [state]).task_id, task.task_id)
        self.assertNotIn(task.task_id, scheduler._terminal_transfer_retries)

    def test_unreachable_cancel_head_cannot_starve_the_next_task(self):
        engine = self.engine()

        def waiting_cancel(prompt, suffix):
            task = self.claimed(engine, prompt=prompt)
            self.assertEqual(
                engine.execute(task.task_id, self.coordinator_executor()).status, "running"
            )
            with engine.ledger.transaction(True) as txn:
                txn.append(
                    "question_raised",
                    task.task_id,
                    {
                        "question_id": f"q-{suffix:0>16}",
                        "text": "Wait for the owner.",
                        "asked_by": "claude",
                        "kind": "clarification",
                    },
                    f"cancel-fairness:{suffix}:question",
                )
            engine.cancel(task.task_id, f"owner cancels {suffix}")
            return task

        first = waiting_cancel("First cancellation.", "1")
        second = waiting_cancel("Second cancellation.", "2")
        pending = engine.cancellation_pending(COORDINATOR_CLAUDE)
        blocked, other = pending[0], pending[1]

        def handler(command):
            if command.purpose != "cancel-task":
                return None
            if blocked.task_id in command.argv:
                return CommandOutcome(69, b"", b"unreachable")
            return CommandOutcome(0, b'{"state":"cancelled"}')

        executor = FakeExecutor(handler=handler)
        scheduler = Scheduler(engine, lambda: executor, lanes=[COORDINATOR_CLAUDE])
        scheduler.tick()
        self.assertEqual(engine.task(blocked.task_id).status, "cancelling")
        self.assertEqual(engine.task(other.task_id).status, "cancelling")
        cursor_path = scheduler.cancellation_cursor_path(COORDINATOR_CLAUDE)
        self.assertEqual(cursor_path.read_text(encoding="ascii").strip(), blocked.task_id)
        self.assertEqual(cursor_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(cursor_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(cursor_path.parent.stat().st_uid, os.geteuid())

        # A process restart reconstructs both Engine and Scheduler. Fairness
        # therefore has to come from the runner-private durable hint, not an
        # object-local cursor left in the first Scheduler.
        restarted = Scheduler(
            self.engine(), lambda: executor, lanes=[COORDINATOR_CLAUDE]
        )
        restarted.tick()
        self.assertEqual(engine.task(blocked.task_id).status, "cancelling")
        self.assertEqual(engine.task(other.task_id).status, "cancelled")
        cancel_calls = [call for call in executor.calls if call.purpose == "cancel-task"]
        self.assertEqual(len(cancel_calls), 2)
        self.assertTrue(all(call.timeout <= 60 for call in cancel_calls))

    def test_non_regular_cursor_never_stalls_cancellation_selection(self):
        scheduler = Scheduler(self.engine(), lanes=[COORDINATOR_CLAUDE])
        path = scheduler.cancellation_cursor_path(COORDINATOR_CLAUDE)
        path.parent.mkdir(mode=0o700)
        os.mkfifo(path, 0o600)
        head = SimpleNamespace(task_id="task-0000000000000001", updated_at="1")
        peer = SimpleNamespace(task_id="task-0000000000000002", updated_at="2")
        selected: dict[str, object] = {}
        done = threading.Event()

        def select() -> None:
            try:
                selected["task"] = scheduler._select_cancellation(
                    COORDINATOR_CLAUDE, [head, peer]
                )
            except BaseException as error:  # noqa: BLE001 - expose worker failure
                selected["error"] = error
            finally:
                done.set()

        worker = threading.Thread(target=select, daemon=True)
        worker.start()
        self.assertTrue(done.wait(2), "FIFO cursor stalled the cancellation lane")
        self.assertNotIn("error", selected)
        self.assertIs(selected["task"], head)
        self.assertTrue(scheduler._cancellation_lock.acquire(timeout=1))
        scheduler._cancellation_lock.release()
        self.assertIs(
            scheduler._select_cancellation(COORDINATOR_CLAUDE, [head, peer]), peer
        )

    def test_cursor_persist_failure_is_logged_once_per_throttle_window(self):
        messages: list[str] = []
        clock = [100.0]
        scheduler = Scheduler(
            self.engine(),
            lanes=[COORDINATOR_CLAUDE],
            monotonic=lambda: clock[0],
            log=messages.append,
        )
        failure = OSError(errno.ENOSPC, "fixture full")
        with patch("fleet_marshal.scheduler.os.replace", side_effect=failure):
            scheduler._write_cancellation_cursor(
                COORDINATOR_CLAUDE, "task-0000000000000001"
            )
            scheduler._write_cancellation_cursor(
                COORDINATOR_CLAUDE, "task-0000000000000002"
            )
            clock[0] += 301
            scheduler._write_cancellation_cursor(
                COORDINATOR_CLAUDE, "task-0000000000000003"
            )
        self.assertEqual(len(messages), 2)
        self.assertTrue(all("errno=28" in message for message in messages))
        self.assertTrue(all("task-" not in message for message in messages))

    def test_cursor_close_error_never_recloses_the_released_descriptor(self):
        messages: list[str] = []
        scheduler = Scheduler(
            self.engine(), lanes=[COORDINATOR_CLAUDE], log=messages.append
        )
        real_close = os.close
        failed_descriptor: list[int] = []
        repeated = []

        def close_once(descriptor: int) -> None:
            if failed_descriptor and descriptor == failed_descriptor[0]:
                repeated.append(descriptor)
            info = os.fstat(descriptor)
            if not failed_descriptor and (info.st_mode & 0o170000) == 0o100000:
                failed_descriptor.append(descriptor)
                real_close(descriptor)
                raise OSError(errno.EIO, "fixture close failure")
            real_close(descriptor)

        with patch("fleet_marshal.scheduler.os.close", side_effect=close_once):
            scheduler._write_cancellation_cursor(
                COORDINATOR_CLAUDE, "task-0000000000000001"
            )
        self.assertTrue(failed_descriptor)
        self.assertEqual(repeated, [])
        self.assertEqual(len(messages), 1)

    def test_cursor_path_rejects_nonmember_and_unsafe_lane(self):
        scheduler = Scheduler(self.engine(), lanes=[COORDINATOR_CLAUDE])
        with self.assertRaisesRegex(AiLinkError, "unknown or unsafe"):
            scheduler.cancellation_cursor_path(f"../{COORDINATOR_CLAUDE}")
        with self.assertRaisesRegex(AiLinkError, "unknown or unsafe"):
            scheduler.cancellation_cursor_path("not-a-real-lane")

    def test_cursor_cleanup_removes_only_owned_stale_matching_temps(self):
        scheduler = Scheduler(self.engine(), lanes=[COORDINATOR_CLAUDE])
        cursor = scheduler.cancellation_cursor_path(COORDINATOR_CLAUDE)
        cursor.parent.mkdir(mode=0o700)
        stale = cursor.parent / f".{COORDINATOR_CLAUDE}.cursor.12.34.tmp"
        fresh = cursor.parent / f".{COORDINATOR_CLAUDE}.cursor.12.35.tmp"
        symlink = cursor.parent / f".{COORDINATOR_CLAUDE}.cursor.12.36.tmp"
        stale.write_text("old", encoding="ascii")
        fresh.write_text("fresh", encoding="ascii")
        stale.chmod(0o600)
        fresh.chmod(0o600)
        os.utime(stale, (time.time() - 3700, time.time() - 3700))
        symlink.symlink_to(stale.name)

        scheduler._write_cancellation_cursor(
            COORDINATOR_CLAUDE, "task-0000000000000001"
        )

        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(symlink.is_symlink())

    def test_scheduler_reconciles_a_waiting_owner_cancel_without_a_live_lease(self):
        engine = self.engine()
        task = self.claimed(engine, prompt="Wait for an owner decision.")
        self.assertEqual(engine.execute(task.task_id, self.coordinator_executor()).status, "running")
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "question_raised",
                task.task_id,
                {
                    "question_id": "q-0123456789abcdef",
                    "text": "Should this exact provider continue?",
                    "asked_by": "claude",
                    "kind": "clarification",
                },
                "scheduler-waiting-cancel:question",
            )
        waiting = engine.task(task.task_id)
        self.assertEqual(waiting.status, "waiting")
        self.assertIsNone(waiting.lease)
        self.assertTrue(waiting.open_questions())

        engine.cancel(task.task_id, "owner closes the waiting task")
        cancelling = engine.task(task.task_id)
        self.assertEqual(cancelling.status, "cancelling")
        self.assertIsNone(cancelling.lease)
        self.assertEqual(cancelling.open_questions(), [])

        executor = self.coordinator_executor()
        executor.responses["cancel-task"] = CommandOutcome(
            0, b'{"state":"cancelled"}'
        )
        report = Scheduler(engine, lambda: executor, lanes=[COORDINATOR_CLAUDE]).tick()
        self.assertFalse(report.errors)
        self.assertEqual(engine.task(task.task_id).status, "cancelled")
        self.assertEqual(engine.task(task.task_id).open_questions(), [])
        self.assertIn("cancel-task", [call.purpose for call in executor.calls])

    def test_unavailable_cancel_does_not_starve_an_unrelated_running_session(self):
        engine = self.engine()
        first = self.claimed(engine, prompt="Sort the first report.")
        self.assertEqual(engine.execute(first.task_id, self.coordinator_executor()).status, "running")
        engine.cancel(first.task_id, "stop first")
        second = self.claimed(engine, prompt="Sort the second report.")
        executor = self.coordinator_executor(writes_for=second)
        executor.responses["cancel-task"] = CommandOutcome(69, b"", b"offline")
        report = Scheduler(
            engine, lambda: executor, lanes=[COORDINATOR_CLAUDE]
        ).tick()
        self.assertFalse(report.errors)
        self.assertEqual(engine.task(first.task_id).status, "cancelling")
        self.assertEqual(engine.task(second.task_id).status, "completed")

    def test_running_session_is_polled_before_new_target_preflight(self):
        engine = self.engine()
        running = self.claimed(engine, prompt="Already accepted.")
        self.assertEqual(engine.execute(running.task_id, self.coordinator_executor()).status, "running")
        self.write_result_file(engine.task(running.task_id))
        pending = self.submit(engine, prompt="Needs preflight.").task
        executor = self.coordinator_executor()
        Scheduler(engine, lambda: executor, lanes=[COORDINATOR_CLAUDE]).tick()
        calls = [call.purpose for call in executor.calls]
        self.assertIn("read-result", calls)
        self.assertEqual(engine.task(running.task_id).status, "completed")
        # The optional preflight may also run in this tick, but never first.
        for index, call in enumerate(executor.calls):
            if call.argv[1:2] == ("preflight",):
                self.assertLess(calls.index("read-result"), index)
        self.assertIn(engine.task(pending.task_id).status, {"prepared", "awaiting_approval"})

    def test_stopping_lets_the_current_task_finish(self):
        engine = self.engine()
        claimed = self.approved(engine).task
        scheduler = Scheduler(
            engine,
            lambda: self.coordinator_executor(writes_for=claimed),
            lanes=[COORDINATOR_CLAUDE],
            interval=0.01,
            idle_interval=0.01,
        )
        scheduler.serve(max_ticks=1)
        self.assertEqual(engine.task(claimed.task_id).status, "completed")

    def test_lane_stop_waits_for_inflight_mac_transport_thread(self):
        scheduler = Scheduler(self.engine(), lanes=[MAC_CODEX])
        release, joined = threading.Event(), threading.Event()
        transport = threading.Thread(target=release.wait, daemon=True)
        transport.start()
        scheduler._background[MAC_CODEX][('execute', 'inflight')] = transport
        scheduler.request_stop()
        lane = threading.Thread(target=lambda: (
            scheduler._lane_loop(MAC_CODEX, None, {MAC_CODEX: 0}), joined.set()))
        lane.start()
        try:
            self.assertFalse(joined.wait(0.1), 'lane exited while transport was still active')
        finally:
            release.set()
            lane.join(5)
            transport.join(5)
        self.assertTrue(joined.is_set())
        self.assertFalse(lane.is_alive())

    def test_graceful_release_is_owner_and_lane_scoped_and_keeps_attempt(self):
        engine = self.engine(executor_id="old-runner")
        task = self.approved(engine).task
        claimed = engine.claim(COORDINATOR_CLAUDE, lease_seconds=1800)
        other = self.engine(executor_id="new-runner")
        self.assertEqual(other.release_scheduler_leases(COORDINATOR_CLAUDE), [])
        self.assertEqual(engine.release_scheduler_leases(MAC_CODEX), [])
        self.assertEqual(engine.release_scheduler_leases(COORDINATOR_CLAUDE), [task.task_id])
        self.assertEqual(engine.release_scheduler_leases(COORDINATOR_CLAUDE), [])
        adopted = other.claim(COORDINATOR_CLAUDE)
        self.assertEqual(adopted.attempt, claimed.attempt)
        self.assertEqual(adopted.lease["lease_owner"], "new-runner")

    def test_lane_exit_releases_detached_poll_without_waiting_for_expiry(self):
        engine = self.engine(executor_id="old-runner")
        task = self.approved(engine).task
        engine.claim(COORDINATOR_CLAUDE, lease_seconds=1800)
        scheduler = Scheduler(engine, lanes=[COORDINATOR_CLAUDE])
        with patch.object(scheduler, "_drain_lane", return_value=None):
            scheduler._lane_loop(COORDINATOR_CLAUDE, 1, {COORDINATOR_CLAUDE: 0})
        self.assertIsNone(engine.task(task.task_id).lease)
        self.assertEqual(engine.task(task.task_id).status, "queued")

    def test_reap_survives_snapshot_outage_and_recovers_next_expiry(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        scheduler = Scheduler(engine, lanes=[], reap_interval=0.001)
        snapshot = scheduler._coalesced_snapshot
        calls = []

        def flaky(**kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                engine._clock = lambda: dt.datetime.fromisoformat(claimed.lease["expires_at"]) + dt.timedelta(seconds=1)
                raise AiLinkError("snapshot unavailable")
            return snapshot(**kwargs)

        def publish(**kwargs):
            if len(calls) >= 2:
                scheduler.request_stop()

        with patch.object(scheduler, "_coalesced_snapshot", side_effect=flaky), \
                patch.object(scheduler, "_publish", side_effect=publish):
            scheduler._reap_loop()
        self.assertEqual(engine.task(claimed.task_id).status, "queued")
        self.assertEqual(scheduler._status["_reap"]["recovered"], 1)
        self.assertTrue(scheduler._status["_reap"]["last_success_at"])

    def test_serve_restarts_dead_reaper(self):
        scheduler = Scheduler(self.engine(), lanes=[])
        calls = []
        def reap():
            calls.append(1)
            if len(calls) == 2:
                scheduler.request_stop()
        with patch.object(scheduler, "_reap_loop", side_effect=reap):
            scheduler.serve()
        self.assertEqual(len(calls), 2)

    def test_reaping_keeps_happening_while_a_lane_is_busy(self):
        """Recovery is global work; it must not sit behind a lane's turn."""
        engine = self.engine()
        scheduler = Scheduler(
            engine, lanes=[COORDINATOR_CLAUDE], interval=0.01, idle_interval=0.01, reap_interval=0.01
        )
        scheduler.serve(max_ticks=2)
        status = read_status(engine.store.root)
        self.assertIn("_reap", status["lanes"])
        self.assertIn("at", status["lanes"]["_reap"])

    def test_a_sequential_tick_still_covers_every_lane(self):
        engine = self.engine()
        claimed = self.approved(engine).task
        scheduler = Scheduler(engine, lambda: self.coordinator_executor(writes_for=claimed))
        report = scheduler.tick()
        self.assertTrue(report.busy)
        self.assertEqual(engine.task(claimed.task_id).status, "completed")


class TerminalTransferLivenessTests(TempCase):
    def parked_task(self, engine, prompt):
        task = self.approved(
            engine,
            prompt=prompt,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        engine.claim(MAC_CODEX, task_id=task.task_id)
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        current = engine.task(task.task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                task.task_id,
                {
                    "lease_id": current.lease["lease_id"],
                    "executor": "fake",
                    "attempt": current.attempt,
                    "plan_sha256": engine.plan_for(current, memory).sha256(),
                },
                f"start:{current.claims}",
            )
            txn.append(
                "memory_snapshot_recorded",
                task.task_id,
                memory.to_payload(),
                f"memory:{current.claims}",
            )
        engine._park_terminal_transfer(task, b"fixture", 75, "fixture park")
        return engine.task(task.task_id)

    def test_scheduler_redrives_transfer_only_with_bounded_backoff_and_health(self):
        clock = [100.0]
        engine = self.engine()
        task = self.parked_task(engine, "one parked transfer")
        calls = []

        def handler(command):
            calls.append(command.purpose)
            self.assertEqual(command.purpose, "codex-get")
            return CommandOutcome(
                TERMINAL_TRANSFER_BUSY_EXIT,
                b"",
                b"terminal snapshot freeze is busy; retry transfer only\n",
            )

        scheduler = Scheduler(
            engine,
            lambda: FakeExecutor(handler=handler),
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
            monotonic=lambda: clock[0],
        )
        first = scheduler.tick()
        self.assertEqual(calls, ["codex-get"])
        self.assertFalse(first.busy)

        scheduler.tick()
        self.assertEqual(calls, ["codex-get"], "retry ignored its backoff")
        clock[0] += 10
        scheduler.tick()
        self.assertEqual(calls, ["codex-get", "codex-get"])

        health = scheduler.terminal_transfer_status()
        self.assertTrue(health["alert"])
        self.assertEqual(health["pending_count"], 1)
        self.assertEqual(health["tasks"][0]["automatic_redrive"]["attempts"], 2)
        self.assertFalse(
            health["tasks"][0]["automatic_redrive"]["provider_start_allowed"]
        )
        self.assertEqual(health["automatic_redrive"]["never_redriven"], [])
        park_events = [
            record
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
        ]
        self.assertEqual(len(park_events), 1, "retries minted unbounded park events")

    def test_running_outcome_cannot_clear_backoff_for_a_durably_parked_task(self):
        clock = [100.0]
        engine = self.engine()
        task = self.parked_task(engine, "running outcome but durable park")
        scheduler = Scheduler(
            engine,
            FakeExecutor,
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
            monotonic=lambda: clock[0],
        )
        outcome = ExecutionOutcome(
            task.task_id,
            "running",
            None,
            None,
            "accepted provider is still running",
        )
        with patch.object(
            engine, "reconcile_terminal_transfer", return_value=outcome
        ) as reconcile:
            first = scheduler.tick()
            scheduler.tick()

        self.assertEqual(first.outcomes, [outcome])
        reconcile.assert_called_once()
        self.assertEqual(
            engine.task(task.task_id).status,
            "REMOTE_TERMINAL_TRANSFER_PENDING",
        )
        health = scheduler.terminal_transfer_status()
        self.assertEqual(health["tasks"][0]["automatic_redrive"]["attempts"], 1)
        self.assertEqual(health["automatic_redrive"]["never_redriven"], [])

    def test_unexpected_reconcile_error_is_bounded_and_does_not_hot_loop(self):
        clock = [100.0]
        engine = self.engine()
        task = self.parked_task(engine, "unexpected reconcile failure")
        scheduler = Scheduler(
            engine,
            FakeExecutor,
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
            monotonic=lambda: clock[0],
        )
        with patch.object(
            engine,
            "reconcile_terminal_transfer",
            side_effect=RuntimeError("SECRET-FIXTURE-MUST-NOT-LEAK"),
        ) as reconcile:
            first = scheduler.tick()
            second = scheduler.tick()

        reconcile.assert_called_once()
        self.assertEqual(second.errors, [])
        self.assertEqual(len(first.errors), 1)
        self.assertIn("unexpected RuntimeError", first.errors[0]["detail"])
        self.assertNotIn("SECRET-FIXTURE", first.errors[0]["detail"])
        health = scheduler.terminal_transfer_status()
        self.assertEqual(health["tasks"][0]["automatic_redrive"]["attempts"], 1)
        self.assertEqual(health["automatic_redrive"]["never_redriven"], [])

    def test_due_round_robin_prevents_a_busy_head_from_starving_later_parks(self):
        clock = [100.0]
        engine = self.engine()
        tasks = [
            self.parked_task(engine, "first parked transfer"),
            self.parked_task(engine, "second parked transfer"),
        ]
        ordered = sorted(tasks, key=lambda state: (state.updated_at, state.task_id))
        calls = []

        def handler(command):
            self.assertEqual(command.purpose, "codex-get")
            task_id = next(
                task.task_id for task in tasks if task.task_id in command.argv
            )
            calls.append(task_id)
            return CommandOutcome(
                TERMINAL_TRANSFER_BUSY_EXIT,
                b"",
                b"terminal snapshot freeze is busy; retry transfer only\n",
            )

        scheduler = Scheduler(
            engine,
            lambda: FakeExecutor(handler=handler),
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
            monotonic=lambda: clock[0],
        )
        scheduler.tick()
        self.assertEqual(calls, [ordered[0].task_id])
        first_health = scheduler.terminal_transfer_status()
        self.assertEqual(
            first_health["automatic_redrive"]["never_redriven"],
            [ordered[1].task_id],
        )

        scheduler.tick()
        self.assertEqual(calls, [ordered[0].task_id, ordered[1].task_id])
        self.assertEqual(
            scheduler.terminal_transfer_status()["automatic_redrive"][
                "never_redriven"
            ],
            [],
        )
        scheduler.tick()
        self.assertEqual(len(calls), 2, "both per-task backoffs were ignored")

        clock[0] += 10
        scheduler.tick()
        scheduler.tick()
        self.assertEqual(
            calls,
            [
                ordered[0].task_id,
                ordered[1].task_id,
                ordered[0].task_id,
                ordered[1].task_id,
            ],
        )
        self.assertEqual(
            scheduler.terminal_transfer_status()["automatic_redrive"]["selection"],
            "due-round-robin",
        )
        park_events = [
            record
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
        ]
        self.assertEqual(len(park_events), 2)

        # Retry/backoff is deliberately process-local.  A restart gives every
        # task one immediate turn, then the same per-task cap applies again.
        restarted_calls = []

        def restarted_handler(command):
            self.assertEqual(command.purpose, "codex-get")
            restarted_calls.append(next(
                task.task_id for task in tasks if task.task_id in command.argv
            ))
            return CommandOutcome(
                TERMINAL_TRANSFER_BUSY_EXIT,
                b"",
                b"terminal snapshot freeze is busy; retry transfer only\n",
            )

        restarted = Scheduler(
            engine,
            lambda: FakeExecutor(handler=restarted_handler),
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
            monotonic=lambda: clock[0],
        )
        restart_health = restarted.terminal_transfer_status()
        self.assertEqual(
            restart_health["automatic_redrive"]["never_redriven"],
            [task.task_id for task in ordered],
        )
        self.assertEqual(
            restart_health["automatic_redrive"]["restart_policy"],
            "immediate-per-task-retry-with-fresh-backoff",
        )
        restarted.tick()
        restarted.tick()
        self.assertEqual(
            restarted_calls, [ordered[0].task_id, ordered[1].task_id]
        )

    def test_reconcile_error_advances_fairness_before_retrying_the_same_task(self):
        engine = self.engine()
        tasks = [
            self.parked_task(engine, "erroring parked transfer"),
            self.parked_task(engine, "healthy parked transfer"),
        ]
        ordered = sorted(tasks, key=lambda state: (state.updated_at, state.task_id))
        transport_calls = []

        def handler(command):
            self.assertEqual(command.purpose, "codex-get")
            transport_calls.append(next(
                task.task_id for task in tasks if task.task_id in command.argv
            ))
            return CommandOutcome(
                TERMINAL_TRANSFER_BUSY_EXIT,
                b"",
                b"terminal snapshot freeze is busy; retry transfer only\n",
            )

        scheduler = Scheduler(
            engine,
            lambda: FakeExecutor(handler=handler),
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=10,
            terminal_transfer_retry_max=20,
        )
        original = engine.reconcile_terminal_transfer
        selected = []

        def reconcile(task_id, executor):
            selected.append(task_id)
            if len(selected) == 1:
                raise ConflictError("fixture control conflict")
            return original(task_id, executor)

        with patch.object(engine, "reconcile_terminal_transfer", side_effect=reconcile):
            first = scheduler.tick()
            self.assertEqual(selected, [ordered[0].task_id])
            self.assertEqual(len(first.errors), 1)
            self.assertEqual(
                scheduler.terminal_transfer_status()["automatic_redrive"][
                    "never_redriven"
                ],
                [ordered[1].task_id],
            )
            scheduler.tick()

        self.assertEqual(selected, [ordered[0].task_id, ordered[1].task_id])
        self.assertEqual(transport_calls, [ordered[1].task_id])
        self.assertEqual(
            scheduler.terminal_transfer_status()["automatic_redrive"][
                "never_redriven"
            ],
            [],
        )

    def test_pending_health_alert_exists_even_without_a_running_scheduler(self):
        engine = self.engine()
        task = self.approved(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._park_terminal_transfer(task, b"fixture", 75, "fixture park")
        health = engine.terminal_transfer_diagnostics(alert_age_seconds=0)
        self.assertTrue(health["alert"])
        self.assertEqual(
            set(health["alert_reasons"]), {"pending-count", "pending-age"}
        )
        self.assertEqual(health["tasks"][0]["recovery"], "transfer-only")
        self.assertFalse(health["tasks"][0]["provider_start_allowed"])

    def test_terminal_transfer_budget_stops_without_touching_remote_result(self):
        for by_age in (True, False):
            with self.subTest(by_age=by_age):
                engine = self.engine()
                task = self.approved(
                    engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
                    source_host=COORDINATOR, memory_policy="clean",
                ).task
                engine.claim(MAC_CODEX, task_id=task.task_id)
                engine._park_terminal_transfer(task, b"partial", 69, "transport refused")
                parked = engine.task(task.task_id)
                baseline = dt.datetime.fromisoformat(parked.updated_at.replace("Z", "+00:00"))
                engine._clock = lambda: baseline + dt.timedelta(seconds=7200 if by_age else 1)
                executor = FakeExecutor()
                outcome = engine.reconcile_terminal_transfer(
                    task.task_id, executor, retry_attempts=0 if by_age else 20
                )
                self.assertEqual(outcome.status, "failed")
                self.assertEqual(executor.calls, [])
                final = engine.task(task.task_id)
                self.assertIn(CODEX_MAC, final.failure["reason"])
                self.assertIn(f"tasks/{task.task_id}/attempt-1", final.failure["reason"])
                self.assertIn("transport refused", final.failure["reason"])
                self.assertEqual(final.terminal_transfer, parked.terminal_transfer)

    def test_scheduler_enforces_twenty_transfer_attempts(self):
        engine = self.engine()
        task = self.parked_task(engine, "Exhaust transfer retries.")
        executor = FakeExecutor()
        scheduler = Scheduler(engine, lambda: executor, lanes=[MAC_CODEX])
        scheduler._terminal_transfer_retries[task.task_id] = {
            "attempts": 20, "next_retry_monotonic": 0,
        }
        scheduler.tick()
        self.assertEqual(engine.task(task.task_id).status, "failed")
        self.assertEqual(executor.calls, [])


class LaneSurvivalTests(TempCase):
    def test_new_unit_lane_is_skipped_and_logged_during_lanes_package_rollback(self):
        import fleet_marshal.scheduler as scheduler_module

        engine = self.engine()
        messages: list[str] = []
        historical = {
            name: lane for name, lane in scheduler_module.LANES.items()
            if name != LINUX_CODEX
        }
        # The historical package had no inventory-only lane: the rule now
        # lives on the engine, so the rollback is simulated there.
        with patch.dict(scheduler_module.LANES, historical, clear=True), patch.object(
            engine, "_inventory_only", lambda lane: False
        ):
            scheduler = Scheduler(
                engine,
                lanes=[COORDINATOR_CLAUDE, LINUX_CODEX, MAC_CODEX],
                log=messages.append,
            )
        self.assertEqual(scheduler.lanes, [COORDINATOR_CLAUDE, MAC_CODEX])
        self.assertTrue(any(f"skipping optional unit lane {LINUX_CODEX}" in item for item in messages))

        with self.assertRaisesRegex(AiLinkError, "unknown lane"):
            Scheduler(engine, lanes=["unreviewed-lane"])

    def test_a_drain_exception_does_not_kill_the_lane_worker(self):
        engine = self.engine()
        scheduler = Scheduler(
            engine,
            FakeExecutor,
            lanes=[COORDINATOR_CLAUDE],
            interval=0.01,
            idle_interval=0.01,
        )
        seen = {"n": 0}

        def boom(lane, report, **_kwargs):
            seen["n"] += 1
            if seen["n"] == 1:
                raise PermissionError("/home/agent/workspaces/demo")

        scheduler._drain_lane = boom  # type: ignore[method-assign]
        ticks = scheduler.serve(max_ticks=3)
        self.assertGreaterEqual(ticks, 2)
        self.assertGreaterEqual(seen["n"], 2)

    def test_coordinator_path_permission_failure_is_retryable_and_lane_continues(self):
        now = [dt.datetime(2026, 8, 18, 10, 0, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        identity = engine.registry.identity("demo")
        task_id = new_task_id()
        branch = task_branch(task_id)
        state = self.submit(
            engine,
            source_host="workstation",
            task_id=task_id,
            source_preflight=PreflightReport(
                host="workstation",
                checks=[Check("source", True)],
                facts={
                    "repo": "demo",
                    "repo_path": str(self.root / "workstation-checkout"),
                    "registered_identity": identity,
                    "canonical_remote": identity,
                    "base_sha": BASE_SHA,
                    "base_sha_present": True,
                    "worktree_dirty": False,
                    "mode": "implement",
                    "branch": branch,
                    "handoff_expected_sha256": None,
                },
                checked_at=now_iso(),
            ),
        ).task
        receipt = {
            "protocol_version": 1,
            "task_id": state.task_id,
            "attempt": 1,
            "packet_sha256": state.packet_sha256,
            "base_sha": state.packet["base_sha"],
            "mode": state.mode,
            "scope_sha256": hash_object(list(state.packet["scope"])),
            "repo_identity": state.packet["repo_identity"],
            "host": COORDINATOR,
            "checked_at": engine._clock().astimezone(dt.timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "endpoint_sha256": "e" * 64,
            "ok": True,
            "checks": [],
            "facts": {},
        }
        calls = {"count": 0}

        def preflight(command):
            self.assertEqual(command.argv[1], "preflight")
            calls["count"] += 1
            if calls["count"] == 1:
                raise PermissionError("/home/agent/workspaces/demo")

            return CommandOutcome(
                0, json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
            )

        executor = FakeExecutor(handler=preflight)
        scheduler = Scheduler(engine, lambda: executor, lanes=[COORDINATOR_CLAUDE])

        first = scheduler.tick()
        self.assertFalse(first.errors)
        self.assertEqual(len(first.outcomes), 1)
        self.assertEqual(first.outcomes[0].exit_code, 69)
        self.assertEqual(first.outcomes[0].status, "prepared")
        self.assertNotIn("/home/agent", first.outcomes[0].detail)
        deferred = engine.task(task_id)
        self.assertEqual(deferred.status, "prepared")
        self.assertEqual(deferred.target_preflight_failures, 1)
        self.assertEqual(deferred.target_preflight_retry_at, "2026-08-18T10:00:30Z")

        # The scheduler must honor the durable cooldown rather than hot-looping
        # the unavailable boundary on every tick.
        second = scheduler.tick()
        self.assertFalse(second.errors)
        self.assertEqual(engine.task(task_id).status, "prepared")
        self.assertEqual(calls["count"], 1)

        now[0] = dt.datetime.fromisoformat(
            deferred.target_preflight_retry_at.replace("Z", "+00:00")
        )
        third = scheduler.tick()
        self.assertFalse(third.errors)
        self.assertEqual(engine.task(task_id).status, "awaiting_approval")
        self.assertEqual(calls["count"], 2)


class UnitTests(unittest.TestCase):
    def rendered_runner_units(self):
        command = [
            sys.executable, "-B", str(UNIT.with_name("coordinator_profile.py")),
            "--test-mode", "--render", str(UNIT),
        ]
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory).resolve() / "coordinator.json"
            profile.write_text(json.dumps({
                "schema_version": 1,
                "role": "coordinator",
                "registry_source": "/etc/marshal/registry-source.json",
                "private_module": str(profile.with_name("coordinator-extension.sh")),
                "runner_extra_write_path": "/srv/ai-link-sources/p",
            }), encoding="utf-8")
            profile.chmod(0o600)
            return {
                "public": subprocess.check_output(command, text=True),
                "private": subprocess.check_output(
                    [*command, "--profile", str(profile)], text=True,
                ),
            }

    def test_the_unit_runs_as_the_runner_and_not_as_the_agent(self):
        unit = UNIT.read_text(encoding="utf-8")
        self.assertEqual(
            [line for line in unit.splitlines() if line.startswith("User=")],
            ["User=ai-link-runner"],
        )
        self.assertIn("Group=ai-link-runner", unit)
        self.assertIn("SupplementaryGroups=ai-link", unit)
        self.assertIn("NoNewPrivileges=false", unit)
        self.assertNotIn("RestrictNamespaces=", unit)
        self.assertNotIn("LockPersonality=", unit)

    def test_systemd_does_not_reown_the_installer_managed_runner_tree(self):
        unit = UNIT.read_text(encoding="utf-8")
        directives = [
            line for line in unit.splitlines() if line and not line.startswith("#")
        ]
        self.assertIn("WorkingDirectory=/var/lib/ai-link-runner", unit)
        self.assertFalse(any(line.startswith("StateDirectory=") for line in directives))
        self.assertFalse(
            any(line.startswith("StateDirectoryMode=") for line in directives)
        )

    def test_the_unit_restarts_but_not_in_a_storm(self):
        unit = UNIT.read_text(encoding="utf-8")
        self.assertIn("Restart=always", unit)
        self.assertIn("StartLimitBurst=", unit)
        # A stop has to be long enough for a task to finish rather than be
        # abandoned mid-lease.
        self.assertIn("TimeoutStopSec=900", unit)
        self.assertIn("KillSignal=SIGTERM", unit)
        service = unit.split("\n[Service]\n", 1)[1].split("\n[Install]", 1)[0]
        self.assertEqual(
            [line for line in service.splitlines() if line.startswith("KillMode=")],
            ["KillMode=mixed"],
        )

    def test_the_unit_is_explicit_about_running_live(self):
        unit = UNIT.read_text(encoding="utf-8")
        self.assertIn("--executor live", unit)
        self.assertIn("E2E-CHECKLIST", unit)

    def test_the_unit_takes_its_lanes_from_the_host_list(self):
        """The unit no longer pins --lanes; `served-lanes.json` does."""
        for profile, unit in self.rendered_runner_units().items():
            with self.subTest(profile=profile):
                self.assertEqual(
                    [line for line in unit.splitlines() if line.startswith("ExecStart=")],
                    ["ExecStart=/usr/local/bin/ai-link runner serve --executor live"],
                )

    def test_the_root_boundary_can_write_only_exact_runner_transfer_roots(self):
        transfer_roots = (
            "ReadWritePaths=/var/lib/ai-link-runner "
            "/var/lib/ai-link-memory-publications "
            "/var/lib/ai-link-base-spool "
            "/var/lib/ai-link-review-contexts"
        )
        expected = {
            "public": transfer_roots,
            "private": transfer_roots + " -/srv/ai-link-sources/p",
        }
        for profile, unit in self.rendered_runner_units().items():
            with self.subTest(profile=profile):
                self.assertIn("ProtectSystem=strict", unit)
                self.assertEqual(
                    [line for line in unit.splitlines() if line.startswith("ReadWritePaths=")],
                    [expected[profile]],
                )
                self.assertNotIn("ReadWritePaths=/var/lib\n", unit)

    def test_the_cli_exposes_live_only_as_an_explicit_choice(self):
        from fleet_marshal.cli import EXECUTORS, build_parser

        self.assertIn("live", EXECUTORS)
        parsed = build_parser().parse_args(["runner", "serve"])
        self.assertEqual(parsed.executor, "plan", "live is never a default")


if __name__ == "__main__":
    unittest.main()
