import datetime as dt
import errno
import json
import os
import socket
import stat
import threading
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal import node_reports
from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.agent_protocol import ATTEMPT_RESULT, ATTEMPTS_SHADOW, build_request, parse_response
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import ConflictError
from fleet_marshal.node_books import DAY
from fleet_marshal.scheduler import Scheduler, TickReport
from fleet_marshal.shadow_reports import disagreement
from fleet_marshal.util import canonical_json, new_task_id, parse_iso, sha256

from .test_control_plane import load_controld
from .test_endpoints import load_pro_agent_relayd
from .test_pro_start_lifecycle import ProStartLifecycleCase

PACKET = "a" * 64


def item(task, phase, **fields):
    return {"task": task, "attempt": 1, "payload_sha256": PACKET, "phase": phase,
            "result_sha256": PACKET if phase == "sealed" else None, "first_seen": 1,
            "last_change": 2, **fields}


class ShadowReportsTests(ProStartLifecycleCase):
    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.store = self.module.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(self.store.close)
        self.principal = self.store.deployment.relay_principal
        self.shadow = self.store.shadow_reports
        self.now = 100000
        self.shadow.clock = lambda: self.now
        self.shadow.logger = Mock()
        self.instance = str(uuid.uuid4())
        self.task = new_task_id()
        self.report_file = self.shadow.directory / (self.principal + ".json")

    def report(self, counter=1, attempts=(), **fields):
        return {"instance": self.instance, "counter": counter, "complete": True,
                "attempts": list(attempts), **fields}

    def rpc(self, operation, request, *, account=None, **options):
        uid = 12345
        client, server = socket.socketpair()
        client.settimeout(5)
        account = account or next(name for name, principal in self.store.deployment.principals.items()
                                  if principal == self.principal)
        resolver = lambda _: (1, uid, 0)
        with patch.object(self.module.pwd, "getpwuid", return_value=SimpleNamespace(pw_name=account)), client:
            thread = threading.Thread(target=self.module.handle_agent, args=(server, self.store, b"key", resolver))
            thread.start()
            try:
                client.sendall(build_request(operation, request, **options))
                client.shutdown(socket.SHUT_WR)
                with client.makefile("rb") as stream:
                    return parse_response(stream.readline())
            finally:
                thread.join(5)
                self.assertFalse(thread.is_alive())

    def saved(self):
        return json.loads(self.report_file.read_text())

    def test_principal_authentication_and_validation(self):
        self.assertIn(ATTEMPTS_SHADOW, self.rpc("ping", {})["operations"])
        self.assertNotIn(ATTEMPTS_SHADOW, self.rpc("ping", {}, account="unknown")["operations"])
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(), account="unknown")["ok"])
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(), capability="bearer")["ok"])
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(principal="codex@other"))["ok"])
        foreign = item(self.task, "starting", host="other")
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(attempts=[foreign]))["ok"])
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(attempts=[item(self.task, "x" * (2**21))]))["ok"])
        self.assertFalse(self.rpc(ATTEMPTS_SHADOW, self.report(attempts=[item(self.task, "starting")] * 2))["ok"])
        self.assertFalse(self.report_file.exists())
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report())["ok"])
        self.assertEqual(stat.S_IMODE(self.report_file.stat().st_mode), 0o600)
        self.assertEqual(list(self.shadow.directory.iterdir()), [self.report_file])
        self.assertEqual(self.store.records(), [])

    def test_counters_confirmation_closure_and_new_instance(self):
        lost = item(self.task, "lost")
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report(3, [lost]))["ok"])
        self.now += 89
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report(2, [lost]))["ignored"])
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report(3, [lost]))["ignored"])
        self.rpc(ATTEMPTS_SHADOW, self.report(4, [lost]))
        self.assertEqual(self.saved()["disagreements"], [])
        self.now += 1
        self.rpc(ATTEMPTS_SHADOW, self.report(5, [lost]))
        self.rpc(ATTEMPTS_SHADOW, self.report(6, [lost]))
        self.shadow.logger.warning.assert_called_once()
        self.assertEqual(self.saved()["disagreements"][0]["confirmed_at"], self.now)
        replacement = str(uuid.uuid4())
        self.now += 15
        self.rpc(ATTEMPTS_SHADOW, self.report(1, instance=replacement, complete=False))
        self.assertIsNone(self.saved()["disagreements"][0]["closed_at"])
        self.now += 15
        self.rpc(ATTEMPTS_SHADOW, self.report(2, instance=replacement))
        self.assertEqual(self.saved()["instance"], replacement)
        self.assertEqual(self.saved()["disagreements"][0]["closed_at"], self.now)
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report(100, [lost]))["ignored"])
        self.assertEqual(self.store.records(), [])

    def test_each_agreement_and_disagreement(self):
        cases = [
            ("claimed", self.now, {None, "starting", "accepted", "running", "ended", "sealed"}),
            ("running", self.now, {"accepted", "running", "ended", "sealed"}),
            ("terminal", self.now, {"ended", "sealed", "cleaned", "removed"}),
            ("terminal", self.now - DAY - 1, {None, "ended", "sealed", "cleaned", "removed"}),
        ]
        phases = {None, "starting", "accepted", "running", "ended", "sealed",
                  "cleaned", "removed", "conflict", "lost"}
        for status, at, agree in cases:
            for phase in phases:
                with self.subTest(status=status, at=at, phase=phase):
                    diff = disagreement((status, at, None),
                                        None if phase is None else item(self.task, phase), self.now)
                    self.assertEqual(diff is None, phase in agree)

    def test_attempts_the_ledger_does_not_know_leave_no_trace(self):
        for counter in range(1, 6):
            self.rpc(ATTEMPTS_SHADOW, self.report(counter, [
                item(task, "ended") for task in sorted(new_task_id() for _ in range(20))]))
        saved = self.saved()
        self.assertEqual((saved["known"], saved["observations"], len(saved["pending"])), ([], {}, 20))

    def test_work_that_ended_before_the_first_report_is_not_measured(self):
        self.rpc(ATTEMPTS_SHADOW, self.report(1, [item(self.task, "ended")]))
        self.rpc(ATTEMPTS_SHADOW, self.report(2, [item(self.task, "sealed")]))
        self.assertEqual(self.saved()["observations"], {})

    def test_active_census_authoritative_result_time_and_gain(self):
        engine = self.engine()
        task = self.approved(engine, target_agent="codex", target_host=CODEX_MAC,
                             source_host=COORDINATOR, mode="review", memory_policy="clean").task
        engine.claim(MAC_CODEX, task_id=task.task_id)
        for record in engine.ledger.read_verified():
            self.store.append(event=record["event"], task_id=record["task_id"], payload=record["payload"],
                              idempotency_key=record["idempotency_key"], peer_uid=0, role="unrestricted")
        self.rpc(ATTEMPTS_SHADOW, self.report(attempts=[item(task.task_id, "running")]))
        self.assertIn([task.task_id, 1], self.saved()["known"])
        row = item(task.task_id, "ended")
        self.rpc(ATTEMPTS_SHADOW, self.report(2, [row]))
        first = self.now
        self.now += 30
        # Use the projection and SQL interfaces of the real store. Fixture
        # payload completion time deliberately differs from the ledger clock.
        original = self.store._projection_unlocked()
        result = {"result_id": "fixture", "attempt": 1, "lane": MAC_CODEX,
                  "completed_at": "1970-01-01T00:00:12Z"}
        seq = self.store.head()["seq"] + 1
        state = self.store.agent_state(task.task_id, required=True)
        state.results["fixture"] = result
        state.result_seq["fixture"] = seq
        stamp = dt.datetime.fromtimestamp(self.now, dt.timezone.utc).isoformat()
        self.store.connection.execute(
            "INSERT INTO events (event,event_id,task_id,idempotency_key,recorded_at,peer_uid,"
            "previous_record_sha256,record_sha256,payload) VALUES (?,?,?,?,?,0,'','','{}')",
            ("run_result_recorded", "fixture", task.task_id, "fixture", stamp),
        )
        with patch.object(self.store, "_projection_unlocked", return_value={**original, task.task_id: state}):
            self.rpc(ATTEMPTS_SHADOW, self.report(3, [row]))
            self.rpc(ATTEMPTS_SHADOW, self.report(4, [row]))
        self.assertEqual(self.saved()["gain"], {"count": 1, "median": self.now - first, "largest": self.now - first})

    def test_scheduler_tick_never_reads_report_store(self):
        engine = self.engine()
        self.approved(engine, target_agent="codex", target_host=CODEX_MAC,
                      source_host=COORDINATOR, mode="review", memory_policy="clean")
        self.rpc(ATTEMPTS_SHADOW, self.report(attempts=[item(self.task, "lost")]))
        opener = Path.open

        def guard(path, *args, **kwargs):
            if "shadow-attempts" in path.parts:
                raise AssertionError("scheduler read a shadow report")
            return opener(path, *args, **kwargs)

        executor = FakeExecutor(responses={"codex-health": CommandOutcome(0, b'{"codex_rc":0,"busy":false}')})
        with patch.object(Path, "open", guard), patch.object(self.shadow, "receive", side_effect=AssertionError):
            tick = Scheduler(engine, lambda: executor, lanes=[MAC_CODEX]).tick()
        self.assertIn("codex-health", [call.purpose for call in executor.calls])
        self.assertFalse(tick.errors)

    def start_report_run(self):
        self.share = 100
        for patcher in (
            patch.object(node_reports, "read_share", side_effect=lambda _: self.share),
            patch.object(node_reports, "control_owner", return_value=(os.geteuid(), os.getegid())),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        origin = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.now, self.elapsed = origin.timestamp(), 0
        clock = lambda: dt.datetime.fromtimestamp(self.now, dt.timezone.utc)
        engine = self.engine(clock=clock, executor_id="runner")
        engine._explicit_node_state_dir = self.root
        task = self.codex_task(engine)
        self.task = task.task_id
        engine.claim(MAC_CODEX, task_id=self.task)
        executor = self.executor(**{
            "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            "codex-get": CommandOutcome(69),
            "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            "codex-cancel": CommandOutcome(255),
        })
        start = engine.execute(self.task, executor)
        self.assertTrue(start.running_poll_succeeded, start.detail)
        for record in engine.ledger.read_verified():
            self.store.append(event=record["event"], task_id=record["task_id"], payload=record["payload"],
                              idempotency_key=record["idempotency_key"], peer_uid=0, role="unrestricted")
        self.view = self.shadow.publisher.directory / (self.principal + ".json")
        self.counter = 0
        return engine, executor, self.report_scheduler(engine, executor)

    def report_scheduler(self, engine, executor):
        return Scheduler(engine, lambda: executor, lanes=[MAC_CODEX], monotonic=lambda: self.elapsed)

    def advance(self, seconds):
        self.now += seconds
        self.elapsed += seconds

    def send_view(self, phase="running", **fields):
        self.counter += 1
        attempts = [] if phase is None else [item(self.task, phase, **fields)]
        self.assertEqual(self.rpc(ATTEMPTS_SHADOW, self.report(self.counter, attempts)),
                         {"ok": True, "ignored": False})

    def drain_report_lane(self, scheduler, executor, *, background=True):
        executor.calls.clear()
        report = TickReport(started_at=scheduler.engine._clock().isoformat())
        scheduler._drain_lane(MAC_CODEX, report, background=background)
        scheduler._wait_background(MAC_CODEX)
        scheduler._collect_background(MAC_CODEX, report)
        self.assertFalse(report.errors)
        return self.purposes(executor)

    def test_real_control_publishes_only_current_agreement_and_scheduler_consumes_it(self):
        engine, executor, scheduler = self.start_report_run()
        self.send_view()
        expected = {"received_at": self.now, "running": [self.task + ".1"]}
        self.assertEqual(json.loads(self.view.read_bytes()), expected)
        self.assertEqual(stat.S_IMODE(self.view.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(self.view.parent.stat().st_mode), 0o750)
        self.assertEqual((self.view.stat().st_uid, self.view.stat().st_gid), (os.geteuid(), os.getegid()))
        self.advance(5)
        self.assertTrue(self.rpc(ATTEMPTS_SHADOW, self.report(self.counter, [item(self.task, "ended")]))["ignored"])
        self.assertEqual(json.loads(self.view.read_bytes()), expected)

        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()
        self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(5)
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor, background=False))
        self.assertIn("codex-status", self.drain_report_lane(self.report_scheduler(engine, executor), executor))

        self.advance(90)
        self.send_view()
        self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(5)
        self.send_view(attempt=2)
        self.assertIn(self.task + ":2", self.saved()["pending"])
        self.assertEqual(json.loads(self.view.read_bytes())["running"], [])
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        scheduler._publish(states=engine.snapshot())
        status = json.loads(scheduler.status_path.read_text())["node_reports"]
        self.assertEqual((status["skipped"], status["real_in_share"], status["reasons"]["absent"]), (2, 3, 1))

    def test_phases_expiry_and_rollback_to_zero_restore_polling(self):
        _, executor, scheduler = self.start_report_run()
        self.share = 0
        self.send_view()
        self.assertFalse(self.view.exists())
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(30)
        self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(60)
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.assertFalse(scheduler._report_poll_counts)

        self.share = 100
        for phase in ("ended", "lost", "conflict", None, "stopped", "disabled"):
            with self.subTest(phase=phase):
                self.advance(90)
                self.send_view()
                self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
                self.advance(5)
                if phase == "stopped":
                    self.advance(55)
                    self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
                    self.advance(5)
                elif phase == "disabled":
                    self.share = 0
                    before = self.view.read_bytes()
                    self.send_view("lost")
                    self.assertEqual(self.view.read_bytes(), before)
                else:
                    self.send_view(phase)
                self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.assertEqual(scheduler._report_poll_counts["stale"], 1)

    def test_one_hour_of_reports_renews_real_lease_and_forces_polls_every_ten_minutes(self):
        engine, executor, scheduler = self.start_report_run()
        rival = self.engine(clock=engine._clock, executor_id="other-runner")
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        initial_expiry = parse_iso(engine.task(self.task).lease["expires_at"])
        skipped_renewals = 0
        for elapsed in range(30, 3601, 30):
            self.advance(30)
            self.send_view()
            expiry = parse_iso(engine.task(self.task).lease["expires_at"])
            was_polled = "codex-status" in self.drain_report_lane(scheduler, executor)
            self.assertEqual(was_polled, elapsed % 600 == 0, elapsed)
            current = engine.task(self.task)
            new_expiry = parse_iso(current.lease["expires_at"])
            skipped_renewals += not was_polled and new_expiry > expiry
            self.assertGreater(new_expiry, engine._clock())
            self.assertNotIn(self.task, rival.reap())
            self.assertIsNone(rival.claim(MAC_CODEX, task_id=self.task))
        self.assertGreater(parse_iso(engine.task(self.task).lease["expires_at"]), initial_expiry)
        self.assertGreater(skipped_renewals, 0)
        self.assertEqual(scheduler._report_poll_counts["bound"], 7)

    def test_failed_real_poll_does_not_create_a_skip_window_and_cancellation_stays_immediate(self):
        engine, executor, scheduler = self.start_report_run()
        self.send_view()
        executor.responses["codex-status"] = CommandOutcome(255)
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()
        task = engine.task(self.task)
        executor.responses["codex-status"] = CommandOutcome(0, self.running_bytes(engine, task))
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()
        self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(5)
        engine.cancel(self.task, "owner cancelled")
        self.assertIn("codex-cancel", self.drain_report_lane(scheduler, executor))

    def test_individual_skip_gates_and_renewal_failure(self):
        engine, executor, scheduler = self.start_report_run()
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()
        cases = {
            "unaccepted": lambda state: setattr(state, "prompt_accepted", False),
            "claimed": lambda state: setattr(state, "status", "claimed"),
            "wrong-lane": lambda state: setattr(state, "active_lane", "local-claude"),
            "different-attempt": lambda state: setattr(state, "attempt", 2),
            "ended": lambda state: setattr(state, "live", {
                "attempt": 1, "phase": "completed", "updated_at": "1970-01-01T00:00:00Z",
            }),
            "result": lambda state: state.results.update({"fixture": {"attempt": 1}}),
            "cancel": lambda state: setattr(state, "cancellation", {"requested_at": "now"}),
            "expired": lambda state: state.lease.update(expires_at=engine._clock().isoformat()),
            "foreign-lease": lambda state: state.lease.update(lease_owner="other-runner"),
            "missing-lease": lambda state: setattr(state, "lease", None),
        }
        for label, change in cases.items():
            with self.subTest(gate=label):
                state = engine.task(self.task)
                change(state)
                reports = node_reports.NodeReportTick(self.view.parent)
                self.assertTrue(scheduler._poll_due(state, node_reports=reports))
        self.share = int(sha256(self.task.encode())[:8], 16) % 100
        self.assertTrue(scheduler._poll_due(engine.task(self.task), node_reports=node_reports.NodeReportTick(self.view.parent)))
        self.share += 1
        with patch.object(engine, "_lease_needs_renewal", return_value=True), \
                patch.object(engine, "renew_lease", return_value=None) as renew:
            self.assertTrue(scheduler._poll_due(engine.task(self.task), node_reports=node_reports.NodeReportTick(self.view.parent)))
            renew.assert_called_once()
        self.assertFalse(scheduler._poll_due(engine.task(self.task), node_reports=node_reports.NodeReportTick(self.view.parent)))

    def test_result_in_the_inbox_fenced_route_and_short_lease_end_the_skipping(self):
        engine, executor, scheduler = self.start_report_run()
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()

        def due():
            scheduler._report_poll_after[MAC_CODEX].clear()
            return scheduler._poll_due(engine.task(self.task), node_reports=node_reports.NodeReportTick(self.view.parent))

        self.assertFalse(due())
        with patch.object(engine.pushed_results, "includes", return_value=True):
            self.assertFalse(due())
            with patch.object(engine.pushed_results, "should_wait", return_value=False):
                self.assertTrue(due())
        with patch.object(engine, "execution_route", side_effect=ConflictError("fenced")), \
                patch.object(engine, "renew_lease") as renew:
            self.assertTrue(due())
            renew.assert_not_called()
        with patch.object(engine, "lease_seconds", 1199):
            self.assertTrue(due())
        self.assertFalse(due())

    def test_unsafe_views_fall_back_and_directory_denial_is_counted(self):
        _, executor, scheduler = self.start_report_run()
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        target = self.view.with_name("other.json")
        open_fd, fstat = os.open, os.fstat

        def deny_directory(path, *args, **kwargs):
            if path == self.view.parent:
                raise PermissionError(errno.EACCES, "test directory denial")
            return open_fd(path, *args, **kwargs)

        def foreign_file_owner(fd):
            info = fstat(fd)
            if (info.st_dev, info.st_ino) == view_inode:
                return SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size, st_nlink=info.st_nlink,
                                       st_uid=info.st_uid + 1, st_gid=info.st_gid)
            return info

        for case in ("other principal", "other attempt", "damaged", "oversized", "symlink",
                     "foreign owner", "wrong mode", "unreadable directory"):
            with self.subTest(case=case):
                self.advance(90)
                self.send_view()
                self.assertNotIn("codex-status", self.drain_report_lane(scheduler, executor))
                self.advance(5)
                info = self.view.lstat()
                view_inode = info.st_dev, info.st_ino
                if case == "other principal":
                    self.view.rename(self.view.with_name("codex@other.json"))
                elif case == "other attempt":
                    self.view.write_bytes(canonical_json({"received_at": self.now, "running": [self.task + ".2"]}))
                elif case == "damaged":
                    self.view.write_bytes(b'{"received_at":0, "received_at":1}')
                elif case == "oversized":
                    self.view.write_bytes(b" " * (node_reports.MAX_BYTES + 1))
                elif case == "symlink":
                    self.view.rename(target)
                    self.view.symlink_to(target)
                elif case == "wrong mode":
                    self.view.chmod(0o644)
                opener = deny_directory if case == "unreadable directory" else open_fd
                stat_fd = foreign_file_owner if case == "foreign owner" else fstat
                with patch.object(os, "open", opener), patch.object(os, "fstat", stat_fd):
                    self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        scheduler._publish()
        reasons = json.loads(scheduler.status_path.read_text())["node_reports"]["reasons"]
        self.assertEqual((reasons["absent"], reasons["unreadable"]), (2, 6))

    def test_clock_steps_and_one_read_per_principal_per_tick(self):
        engine, executor, scheduler = self.start_report_run()
        self.assertIn("codex-status", self.drain_report_lane(scheduler, executor))
        self.advance(90)
        self.send_view()
        state = engine.task(self.task)
        reports = node_reports.NodeReportTick(self.view.parent)
        with patch.object(reports, "_read", wraps=reports._read) as read:
            self.assertFalse(scheduler._poll_due(state, node_reports=reports))
            self.assertFalse(scheduler._poll_due(state, node_reports=reports))
            read.assert_called_once_with(self.principal)
        for step in (-1, 61):
            with self.subTest(wall_step=step):
                self.send_view()
                stamp = self.now
                self.now += step
                reports = node_reports.NodeReportTick(self.view.parent)
                self.assertTrue(scheduler._poll_due(state, node_reports=reports))
                self.assertEqual(reports.real_reasons[self.task], "stale")
                self.now = stamp
        self.elapsed = -1
        scheduler._next_poll.pop(self.task, None)
        reports = node_reports.NodeReportTick(self.view.parent)
        # The existing monotonic pace can be past due even when the report's
        # separate bound detects that the clock is earlier than the last poll.
        self.assertTrue(scheduler._poll_due(state, node_reports=reports))
        self.assertEqual(reports.real_reasons[self.task], "bound")

    def test_publication_failure_is_logged_once_and_report_is_still_accepted(self):
        self.start_report_run()
        logger = Mock()
        self.shadow.publisher.logger = logger
        with patch.object(node_reports, "MAX_BYTES", 1):
            self.send_view()
            self.send_view()
        self.assertFalse(self.view.exists())
        logger.warning.assert_called_once()
        with patch.object(node_reports, "_atomic_write", side_effect=PermissionError(errno.EACCES, "test")):
            self.send_view()
            self.send_view()
        self.assertEqual(logger.warning.call_count, 2)
        self.assertEqual(self.saved()["counter"], self.counter)
        self.send_view()
        self.assertTrue(self.view.is_file())


class LocalSocketRefusalTests(unittest.TestCase):
    def test_managed_and_manual_socket_refuse_node_observations_without_forwarding(self):
        module = load_pro_agent_relayd()
        config = module.RelayConfig(("/usr/bin/ssh",), Path("/verifier"), Path("/tasks"), 12, 12)
        store = Mock()
        store.managed_audit_task.side_effect = [None, "t", None, "t"]
        store.managed_session.return_value = False
        store.active.return_value = []
        relay = module.Relay(config, store)
        with patch.object(module, "peer_credentials", return_value=(123, 12, 0)), \
                patch.object(module, "peer_audit_session", return_value=42), \
                patch.object(module, "session_identity", return_value=(123, "stamp")), \
                patch.object(module, "descendant", return_value=True), \
                patch.object(module, "forward", side_effect=AssertionError("unexpected forward")):
            for operation in (ATTEMPTS_SHADOW, ATTEMPT_RESULT):
                for call, args in ((relay.manual_connection, ()), (relay._managed_connection, (
                        {"task_id": "t", "provider_pid": 123, "provider_start": "stamp"},))):
                    with self.subTest(operation=operation, call=call.__name__):
                        client, server = socket.socketpair()
                        with client:
                            client.settimeout(2)
                            client.sendall(build_request(operation, {}))
                            call(server, *args)
                            reply = parse_response(client.recv(4096))
                        self.assertFalse(reply["ok"])
                        self.assertIn("reserved for the node relay", reply["error"])
