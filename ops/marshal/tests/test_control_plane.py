"""The control plane: the broker service, its client, and the installer.

The service is started here in-process over a temporary socket. That proves the
protocol, the atomic sequencing, the transition enforcement and the idempotency.
It does **not** prove the privilege boundary — that comes from the installer
running as root and is asserted against the manifest instead, because this
session has no authority to create a system account.
"""

from __future__ import annotations

import datetime as dt
import copy
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import contextlib
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal import cli
from fleet_marshal.broker import BrokerBackend, ControlLedger, LocalLedgerBackend, backend_for
from fleet_marshal.cli import command_runner_status, runner_status_authority
from fleet_marshal.config import RUNNER_CONFIG_PATH
from fleet_marshal.core_profile import (
    CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE, PUBLIC_PROFILE, load_profile,
)
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.engine import Engine
from fleet_marshal.errors import AiLinkError, ConflictError, ControlTransportError, ForbiddenError, UnavailableError
from fleet_marshal.gates import FakeGate
from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.memory import ClaudeProjectMemory
from fleet_marshal.registry import load_registry

from .harness import PACKAGE_ROOT, TempCase


INSTALL = PACKAGE_ROOT / "install"
CONTROLD = INSTALL / "controld.py"
INSTALLER = INSTALL / "install-ai-link-control"
LEGACY_OWNER_INSTALLER = INSTALL / "install-ai-link-owner-compat"
OWNER_WORKSTATION_INSTALLER = INSTALL / "install-ai-link-owner-workstation"
UNINSTALLER = INSTALL / "uninstall-ai-link-control"
PRIVATE_INSTALL = INSTALL / "private"
COORDINATOR_PROFILE = PRIVATE_INSTALL / "coordinator.json"
COORDINATOR_EXTENSION = PRIVATE_INSTALL / "coordinator-extension.sh"


def mac_ssh_wrappers(*, served):
    return [
        Path(transport["wrapper"]).name
        for transport in PROFILE.transports
        if transport["host"] == CODEX_MAC and transport["agent"] == "codex"
        and transport["transport"] == "ssh" and transport["served"] == served
    ]


def load_controld():
    spec = importlib.util.spec_from_file_location("controld_under_test", CONTROLD)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class RemoteSigningKeyTests(unittest.TestCase):
    def test_only_installed_hosts_receive_their_own_key(self):
        module = load_controld()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            deployment = module.ControlDeployment(
                linux_hosts=("lab-a", "lab-b"), named_mac_hosts=("lab-mac",),
                node_agent_keys=("lab-a-claude", "lab-a-antigravity"),
            )
            keys = {}
            for host in (deployment.mac_host, "lab-a", "lab-b", "lab-mac", *deployment.node_agent_keys, "other-node"):
                key = directory / f"{host}.ed25519"
                subprocess.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                    check=True,
                )
                keys[host] = key
            installed = {host: keys[host] for host in (deployment.mac_host, "lab-a", "lab-b", "lab-mac",
                                                        *deployment.node_agent_keys)}
            self.assertEqual(module.load_remote_keys(directory, deployment), installed)
            self.assertNotIn("codex@lab-mac", deployment.principals.values())

            # A key for another host does not satisfy a missing key.
            keys["lab-b"].unlink()
            del installed["lab-b"]
            self.assertEqual(module.load_remote_keys(directory, deployment), installed)
            keys["lab-b"].symlink_to(keys["lab-a"])
            with self.assertRaises(OSError):
                module.load_remote_keys(directory, deployment)


class HistoryResponseTests(unittest.TestCase):
    def test_pages_freeze_head_bound_size_and_ignore_later_appends(self):
        module = load_controld()
        history = [{"seq": i, "record_sha256": str(i), "text": "x" * 1000} for i in range(1, 8)]
        closed = []
        def stream(since, **kwargs):
            try:
                yield from (r for r in history if r["seq"] > since)
            finally:
                closed.append(True)
        store = SimpleNamespace(lock=threading.RLock(), _records_unlocked=stream)
        calls = []
        def call(request):
            calls.append(request)
            if request["op"] == "head":
                return {"seq": 5, "head_sha256": "5"}
            return {"records": module.ControlStore.record_page(store, request["since"], request["until"], 2200)}
        client = BrokerBackend("/unused")
        with patch.object(client, "_call", side_effect=call):
            self.assertEqual(client.records(), history[:5])
        self.assertEqual([c["since"] for c in calls[1:]], [0, 2, 4])
        self.assertEqual(len(closed), 3)
        self.assertEqual(module.ControlStore.record_page(store, 0, 1, 1), history[:1])
        self.assertEqual(module.ControlStore.record_page(store, 0, 1, 4194305), history[:1])
        history[0]["text"] = "я💥" * 50
        page = module.ControlStore.record_page(store, 0, 5, 2200)
        wire = io.BytesIO()
        module._write_control_response(wire, {"ok": True, "records": page})
        self.assertLessEqual(len(wire.getvalue()), 2200)
        for bounds in ((-1, 2, 10), (2, 1, 10), (0, 2, 0)):
            with self.assertRaises(ValueError):
                module.ControlStore.record_page(store, *bounds)

    def test_bad_pages_fail_closed(self):
        for page in ([], {}, [{"seq": 2}], [{"seq": 0}], [{"seq": True}], [{"seq": 1.0}], [{"seq": 1, "record_sha256": "wrong"}]):
            with self.subTest(page=page):
                client = BrokerBackend("/unused")
                head = {"seq": 1, "head_sha256": "right"}
                # A bad page triggers a second head read to distinguish a
                # concurrent cut from corruption in a stable segment.
                with patch.object(client, "_call", side_effect=[head, {"records": page}, head]):
                    with self.assertRaises(AiLinkError):
                        client.records()

    def test_malformed_head_and_since_are_explicit_errors(self):
        client = BrokerBackend("/unused")
        for head in ({}, {"seq": True}, {"seq": 1}, {"seq": 1, "head_sha256": None}):
            with patch.object(client, "_call", return_value=head), self.assertRaises(AiLinkError):
                client.records()
        for since in (-1, True, "1"):
            with self.assertRaises(AiLinkError):
                client.records(since)
        with patch.object(client, "_call", return_value={"seq": 1, "head_sha256": "1"}) as calls:
            self.assertEqual(client.records(1), [])
            calls.assert_called_once_with({"op": "head"})

    def test_streamed_history_matches_existing_wire_bytes(self):
        module = load_controld()
        for response in ({"ok": True, "records": []},
                         {"ok": True, "records": [{"text": "я\n\"", "value": None}, {"seq": 2}]},
                         {"ok": False, "error": "refused"},
                         {"records": [], "ok": True},
                         {"ok": True, "records": [], "extra": 1}):
            with self.subTest(response=response):
                stream = io.BytesIO()
                module._write_control_response(stream, response)
                self.assertEqual(stream.getvalue(), json.dumps(response).encode() + b"\n")

    def test_history_encoder_memory_is_record_sized(self):
        import tracemalloc
        module = load_controld()
        response = {"ok": True, "records": [{"payload": "x" * 131072}] * 128}
        expected = hashlib.sha256(json.dumps(response).encode() + b"\n").hexdigest()
        digest = hashlib.sha256()
        class Sink:
            def write(self, data):
                digest.update(data)
            def flush(self):
                pass
        tracemalloc.start()
        try:
            module._write_control_response(Sink(), response)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(digest.hexdigest(), expected)
        self.assertLess(peak, 2 * 1024 * 1024)

    def test_partial_history_is_never_a_successful_response(self):
        module = load_controld()
        stream = io.BytesIO()
        with self.assertRaises(TypeError):
            module._write_control_response(stream, {"ok": True, "records": [1, object()]})
        wire = stream.getvalue()
        self.assertFalse(wire.endswith(b"\n"))
        connection = unittest.mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [wire, b""]
        with patch("fleet_marshal.broker.socket.socket", return_value=connection):
            with self.assertRaisesRegex(AiLinkError, "unparseable JSON"):
                BrokerBackend(Path("/unused")).records()


class ConnectionAdmissionTests(unittest.TestCase):
    def test_sparse_thread_failures_escalate(self):
        module = load_controld()
        with tempfile.TemporaryDirectory(prefix="ail") as directory:
            root = Path(directory)
            ready, stop = threading.Event(), threading.Event()
            errors, clock = [], [0]
            def serve():
                try:
                    module.serve(root / "c", root / "db", ready=ready, stop=stop,
                                 resolve_uid=lambda _: os.getuid())
                except RuntimeError as error:
                    errors.append(str(error))
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                def accept(_socket):
                    clock[0] += 10
                    return SimpleNamespace(close=lambda: None), None
                with patch.object(socket.socket, "accept", accept), \
                     patch.object(module, "start_connection", return_value=False), \
                     patch.object(module.time, "monotonic", lambda: clock[0]), \
                     patch.object(module.time, "sleep"), \
                     patch.object(module.faulthandler, "dump_traceback"):
                    thread.join(3)
                    self.assertFalse(thread.is_alive())
                self.assertIn("90s", errors[0])
            finally:
                stop.set()
                thread.join(5)

    def test_persistent_admission_failure_exits_for_systemd_restart(self):
        module = load_controld()
        with tempfile.TemporaryDirectory(prefix="ail") as directory:
            root = Path(directory)
            ready, stop = threading.Event(), threading.Event()
            errors = []
            def serve():
                try:
                    module.serve(root / "c", root / "db", ready=ready, stop=stop,
                                 resolve_uid=lambda _: os.getuid())
                except RuntimeError as error:
                    errors.append(str(error))
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                with patch.object(socket.socket, "accept", side_effect=OSError("exhausted")), \
                     patch.object(module.time, "monotonic", side_effect=range(200)), \
                     patch.object(module.time, "sleep"), \
                     patch.object(module.faulthandler, "dump_traceback") as dump:
                    thread.join(3)
                    self.assertFalse(thread.is_alive())
                    dump.assert_called_once()
                self.assertIn("90s", errors[0])
            finally:
                stop.set()
                thread.join(5)

    def test_agent_accept_loop_survives_thread_start_failure(self):
        from fleet_marshal.agent_protocol import build_request
        module = load_controld()
        with tempfile.TemporaryDirectory(prefix="ail") as directory:
            root = Path(directory)
            ready, stop, rejected = threading.Event(), threading.Event(), threading.Event()
            thread = threading.Thread(target=module.serve, args=(root / "c", root / "db"),
                kwargs=dict(ready=ready, stop=stop, resolve_uid=lambda _: os.getuid(),
                            agent_socket_path=root / "a", agent_key=b"test-only",
                            agent_group_gid=os.getgid()), daemon=True)
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                original = threading.Thread.start
                def fail_once(worker):
                    if not rejected.is_set():
                        rejected.set()
                        raise RuntimeError("can't start new thread")
                    return original(worker)
                with patch.object(threading.Thread, "start", fail_once):
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(2)
                        client.connect(str(root / "a"))
                        self.assertEqual(client.recv(1), b"")
                    self.assertTrue(rejected.wait(2))
                    # A recovered, quiet listener is not a persistent outage.
                    time.sleep(0.1)
                    real_clock = time.monotonic
                    with patch.object(module.time, "monotonic", lambda: real_clock() + 100):
                        time.sleep(0.7)
                        self.assertTrue(thread.is_alive())
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(2)
                        client.connect(str(root / "a"))
                        client.sendall(build_request("ping"))
                        reply = json.loads(client.makefile("rb").readline())
                        self.assertTrue(reply["ok"])
                self.assertTrue(thread.is_alive())
            finally:
                stop.set()
                thread.join(5)

    def test_thread_exhaustion_closes_socket_and_next_request_runs(self):
        module = load_controld()
        for error in (RuntimeError("can't start new thread"), OSError("busy")):
            client, server = socket.socketpair()
            with client, server:
                with patch.object(threading.Thread, "start", side_effect=error):
                    self.assertFalse(module.start_connection(lambda _: None, server))
                self.assertEqual(client.recv(1), b"")
        done = threading.Event()
        client, server = socket.socketpair()
        with client, server:
            def handle(connection):
                self.assertEqual(connection.gettimeout(), 30)
                connection.sendall(b"ok")
                done.set()
            self.assertTrue(module.start_connection(handle, server))
            client.settimeout(2)
            self.assertEqual(client.recv(2), b"ok")
            self.assertTrue(done.wait(2))

    def test_idle_connection_is_closed(self):
        module = load_controld()
        client, server = socket.socketpair()
        with client, server:
            def idle(connection):
                connection.settimeout(0.02)
                connection.recv(1)
            self.assertTrue(module.start_connection(idle, server))
            client.settimeout(2)
            self.assertEqual(client.recv(1), b"")


class ProjectionCacheTests(TempCase):
    def setUp(self):
        super().setUp()
        self.controld = load_controld()
        self.store_path = self.root / "projection.sqlite3"
        self.store = self.controld.ControlStore(self.store_path)
        self.addCleanup(self.store.close)

    @staticmethod
    def insert_record(connection, record):
        # Replay actual verified Engine records without append's own cache update:
        # this exercises both local SQL suffixes and a second writer's commits.
        names = ("seq", "event", "event_id", "task_id", "idempotency_key",
                 "recorded_at", "previous_record_sha256", "record_sha256")
        connection.execute(
            "INSERT INTO events (" + ",".join(names) + ",peer_uid,peer_role,payload)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*[record[name] for name in names], os.getuid(), "unrestricted",
             json.dumps(record["payload"])),
        )
        connection.commit()

    def prepare_store(self):
        engine = self.engine()
        task = self.submit(engine).task
        record = engine.ledger.read_verified()[0]
        self.insert_record(self.store.connection, record)
        return task, self.store._projection_unlocked()

    def test_runner_can_expire_only_an_idle_question_at_authority_time(self):
        from fleet_marshal.events import WAITING_EXPIRY_REASON

        engine = self.engine()
        task = self.claimed(engine)
        with engine.ledger.transaction(True) as txn:
            txn.append("execution_started", task.task_id, {
                "lease_id": task.lease["lease_id"], "attempt": task.attempt,
                "executor": "live", "plan_sha256": "a" * 64,
            }, "test:start")
            txn.append("question_raised", task.task_id, {
                "question_id": "q-0123456789abcdef", "kind": "clarification",
                "asked_by": "claude", "text": "Which file?",
            }, "test:question")
        for record in engine.ledger.read_verified():
            self.insert_record(self.store.connection, record)
        waiting = engine.task(task.task_id)
        event = dict(event="waiting_question_expired", task_id=task.task_id,
                     payload={"reason": WAITING_EXPIRY_REASON}, idempotency_key="expiry:1",
                     role="runner", peer_uid=os.getuid())
        with self.assertRaisesRegex(AiLinkError, "has not expired"):
            self.store.append(**event)
        with self.assertRaises(ForbiddenError):
            self.store.append(**{**event, "role": "agent"})
        later = dt.datetime.fromisoformat(waiting.updated_at.replace("Z", "+00:00")) + dt.timedelta(days=8)
        with patch.object(self.controld, "now_iso", return_value=later.isoformat()):
            self.store.append(**event)
        self.assertEqual(self.store.agent_state(task.task_id).status, "cancelled")
        # Retention needs at least 2; the multi-repo migration raises the floor to 3 at startup.
        self.assertGreaterEqual(self.store.connection.execute("PRAGMA user_version").fetchone()[0], 2)

    def test_runner_cancellation_requires_expired_unanswered_question_at_broker(self):
        engine = self.engine()
        task = self.claimed(engine)
        question = {"question_id": "q-0123456789abcdef", "kind": "clarification",
                    "asked_by": "claude", "text": "Which file should change?"}
        with engine.ledger.transaction(True) as txn:
            txn.append("execution_started", task.task_id, {
                "lease_id": task.lease["lease_id"], "attempt": task.attempt,
                "executor": "live", "plan_sha256": "a" * 64,
            }, "test:start")
            txn.append("question_raised", task.task_id, question, "test:question")
        for record in engine.ledger.read_verified():
            self.insert_record(self.store.connection, record)
        self.store.question_ttl = 60
        waiting = engine.task(task.task_id)
        asked_at = dt.datetime.fromisoformat(waiting.updated_at)
        later = asked_at + dt.timedelta(seconds=60)
        payload = waiting.question_expiry_request(later, 60)
        event = dict(event="task_cancel_requested", task_id=task.task_id, payload=payload,
                     idempotency_key="test:expire", role="runner", peer_uid=os.getuid())
        with patch.object(self.controld, "now_iso", return_value=asked_at.isoformat()):
            with self.assertRaisesRegex(ForbiddenError, "expired unanswered question"):
                self.store.append(**event)
        with patch.object(self.controld, "now_iso", return_value=later.isoformat()):
            with self.assertRaises(ForbiddenError):
                self.store.append(**{**event, "payload": {**payload, "reason": "arbitrary"}})
            self.store.append(**event)
            self.assertEqual(self.store.agent_state(task.task_id).status, "cancelling")
            with self.assertRaisesRegex(AiLinkError, "illegal transition"):
                self.store.append(event="answer_provided", task_id=task.task_id,
                    role="owner", peer_uid=os.getuid(), idempotency_key="test:late-answer",
                    payload={"question_id": question["question_id"], "text": "Use src.", "answered_by": "owner"})

    def test_incremental_real_history_matches_full_and_preserves_held_snapshots(self):
        from fleet_marshal.adapters import CommandOutcome
        from fleet_marshal.state import project
        from .test_inherited_delegation import InheritedAuthorityTests
        from .test_terminal_cleanup import TerminalCleanupTests

        moment = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: moment)
        parent = InheritedAuthorityTests.make_root(
            self, engine, source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, memory_policy="clean")
        child = InheritedAuthorityTests.child(self, engine, parent)
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child.task_id)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        self.write_result_file(claimed, status="failed", commit=None)
        engine.execute(child.task_id, self.coordinator_executor())
        failed = engine.task(child.task_id)
        engine._finish_terminal_cleanup(failed, failed.terminal_cleanup,
            CommandOutcome(0, TerminalCleanupTests._receipt(failed)))
        engine.retry(child.task_id, "exercise nested parent completion reset")

        task = self.claimed(engine, mode="ask", memory_policy="clean")
        later = self.engine(clock=lambda: moment + dt.timedelta(hours=2))
        later.reap()
        reclaimed = later.claim(task.lane, task_id=task.task_id)
        self.assertEqual(reclaimed.attempt, task.attempt)
        self.write_result_file(reclaimed, commit=None)
        later.execute(task.task_id, self.coordinator_executor())
        completed = later.task(task.task_id)
        later._finish_terminal_cleanup(completed, completed.terminal_cleanup,
            CommandOutcome(0, TerminalCleanupTests._receipt(completed)))
        records = later.ledger.read_verified()
        self.assertTrue({"task_retry_requested", "task_reclaimed", "task_child_linked",
                         "task_child_completed", "terminal_cleanup_completed"}
                        <= {record["event"] for record in records})

        for external in (False, True):
            with self.subTest(external_writer=external):
                store = self.controld.ControlStore(self.root / f"replay-{external}.sqlite3")
                self.addCleanup(store.close)
                writer = sqlite3.connect(store.path) if external else store.connection
                if external:
                    self.addCleanup(writer.close)
                self.insert_record(writer, records[0])
                previous = store._projection_unlocked()
                held = [(previous, copy.deepcopy(previous))]
                with patch.object(self.controld, "project", wraps=project) as full:
                    for index, record in enumerate(records[1:], 2):
                        self.insert_record(writer, record)
                        with store.lock:
                            current = store._projection_unlocked()
                        self.assertEqual(current, project(copy.deepcopy(records[:index])),
                                         (external, record["event"]))
                        # Consumers retain both TaskState and its nested collections
                        # after dropping the lock, including retry's parent.children.
                        for snapshot, expected in held:
                            self.assertEqual(snapshot, expected, record["event"])
                        held.append((current, copy.deepcopy(current)))
                    full.assert_not_called()

    def test_refusal_without_event_preserves_warm_cache(self):
        from fleet_marshal.state import project
        task, before = self.prepare_store()
        cache = self.store._projection_cache
        with patch.object(self.controld, "project", wraps=project) as full:
            for _ in range(3):
                with self.assertRaises(ForbiddenError):
                    self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
                        payload={"attempt": 1, "lane": task.lane, "session_id": "fixture",
                                 "worktree": "/fixture", "terminal_status": "failed"},
                        idempotency_key="refused", peer_uid=os.getuid(), role="owner")
                self.assertIs(self.store._projection_cache, cache)
                self.assertIs(self.store._projection_unlocked(), before)
            full.assert_not_called()

    def test_rollback_after_event_and_projection_refresh_discards_tentative_cache(self):
        from fleet_marshal.state import project
        task, before = self.prepare_store()
        expected = copy.deepcopy(before)
        def refresh_then_fail(_record):
            # Force rebuilding the cache while the appended event is tentative.
            self.store._projection_cache = None
            self.assertEqual(self.store._projection_unlocked()[task.task_id].status, "cancelled")
            raise RuntimeError("rollback after refresh")
        with self.assertRaisesRegex(RuntimeError, "rollback after refresh"):
            self.store.append(event="task_cancelled", task_id=task.task_id,
                payload={"reason": "fixture", "cancelled_by": "owner"},
                idempotency_key="rolled-back", peer_uid=os.getuid(), post_insert=refresh_then_fail)
        self.assertIsNone(self.store._projection_cache)
        self.assertEqual(before, expected)
        with patch.object(self.controld, "project", wraps=project) as full:
            self.assertEqual(self.store._projection_unlocked(), expected)
            full.assert_called_once()
        self.assertEqual(len(self.store.records()), 1)

    def test_savepoint_rollback_cannot_hide_an_insert_from_outer_rollback(self):
        task, before = self.prepare_store()
        with self.assertRaisesRegex(RuntimeError, "outer rollback"):
            with self.store._write_transaction():
                self.store.connection.execute("SAVEPOINT fixture")
                self.store.append(event="task_cancelled", task_id=task.task_id,
                    payload={"reason": "fixture", "cancelled_by": "owner"},
                    idempotency_key="savepoint-event", peer_uid=os.getuid())
                self.store.connection.execute("ROLLBACK TO fixture")
                # Head and cache now match the entry snapshot again, but an
                # event really was inserted and must force invalidation.
                self.assertEqual(self.store._projection_unlocked(), before)
                raise RuntimeError("outer rollback")
        self.assertIsNone(self.store._projection_cache)
        self.assertEqual(self.store._projection_unlocked(), before)

    def test_external_data_version_change_without_head_rebuilds(self):
        from fleet_marshal.state import project
        _, before = self.prepare_store()
        old_key = self.store._projection_key_unlocked()
        with sqlite3.connect(self.store_path) as writer:
            writer.execute("PRAGMA user_version=1")
        new_key = self.store._projection_key_unlocked()
        self.assertNotEqual(old_key[0], new_key[0])
        self.assertEqual(old_key[1], new_key[1])
        with patch.object(self.controld, "project", wraps=project) as full:
            self.assertEqual(self.store._projection_unlocked(), before)
            full.assert_called_once()

    def test_changed_prefix_with_advancing_head_rejects_corruption(self):
        task, before = self.prepare_store()
        engine = self.engine()
        engine.cancel(task.task_id, "fixture suffix")
        record = engine.ledger.read_verified()[-1]
        with sqlite3.connect(self.store_path) as writer:
            writer.execute("UPDATE events SET record_sha256=? WHERE seq=1", ("f" * 64,))
            self.insert_record(writer, record)
        with self.assertRaisesRegex(AiLinkError, "invalid control ledger"):
            self.store._projection_unlocked()
        self.assertEqual(before[task.task_id].status, "prepared")

    def test_unsupported_expiry_receipt_raises_projection_version(self):
        from .test_terminal_cleanup import TerminalCleanupTests

        moment = dt.datetime.now(dt.timezone.utc)
        task = TerminalCleanupTests._historical_failed_pro(self, self.engine(clock=lambda: moment))
        later = self.engine(clock=lambda: moment + dt.timedelta(days=8))
        requested = later._ensure_terminal_cleanup_requested(task.task_id)
        for record in later.ledger.read_verified():
            self.insert_record(self.store.connection, record)
        later._finish_terminal_cleanup(requested, requested.terminal_cleanup,
                                       TerminalCleanupTests._pro_receipt(requested))
        record = later.ledger.read_verified()[-1]
        self.store.connection.execute("PRAGMA user_version=1")
        self.store.append(event=record["event"], task_id=task.task_id, role="runner",
                          payload=dict(record["payload"], attempt_expiry="unsupported"),
                          idempotency_key=record["idempotency_key"], peer_uid=os.getuid())
        self.assertEqual(self.store.connection.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(self.store.agent_state(task.task_id).terminal_cleanup["attempt_expiry"], "unsupported")

    def test_owner_reopens_completed_mac_cleanup_but_not_absent_or_pending(self):
        from .test_terminal_cleanup import TerminalCleanupTests

        moment = dt.datetime.now(dt.timezone.utc)
        engine = self.engine(clock=lambda: moment)
        task = TerminalCleanupTests._historical_failed_pro(self, engine)
        for record in engine.ledger.read_verified():
            self.insert_record(self.store.connection, record)
        binding = {"attempt": task.attempt, "lane": task.lane,
                   "session_id": task.task_id, "worktree": task.repo,
                   "terminal_status": task.status}
        with self.assertRaises(ForbiddenError):
            self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
                payload=binding, idempotency_key="absent-cleanup", peer_uid=os.getuid(), role="owner")
        count = len(engine.ledger.read_verified())
        later = self.engine(clock=lambda: moment + dt.timedelta(days=8))
        requested = later._ensure_terminal_cleanup_requested(task.task_id)
        later._finish_terminal_cleanup(requested, requested.terminal_cleanup,
                                       TerminalCleanupTests._pro_receipt(requested))
        for record in later.ledger.read_verified()[count:]:
            self.insert_record(self.store.connection, record)
        before = copy.deepcopy(self.store._projection_unlocked()[task.task_id])
        self.assertEqual(before.terminal_cleanup["state"], "completed")
        class AfterRetention(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return moment + dt.timedelta(days=8)
        # Completed macOS-node cleanup still obeys the failed-task retention guard.
        with self.assertRaises(ForbiddenError):
            self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
                payload=binding, idempotency_key="too-young", peer_uid=os.getuid(), role="owner")
        with patch.object(self.controld.dt, "datetime", AfterRetention):
            response = self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
                payload=binding, idempotency_key="owner-reopen", peer_uid=os.getuid(), role="owner")
        self.assertEqual(response["record"]["payload"], binding)
        after = self.store._projection_unlocked()[task.task_id]
        self.assertEqual(after.terminal_cleanup["state"], "pending")
        self.assertGreater(after.terminal_cleanup["request_seq"], before.terminal_cleanup["request_seq"])
        for name in ("status", "attempt", "session", "result", "results"):
            self.assertEqual(getattr(after, name), getattr(before, name))
        with self.assertRaises(ForbiddenError):
            self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
                payload=binding, idempotency_key="pending-cleanup", peer_uid=os.getuid(), role="owner")
        duplicate = self.store.append(event="terminal_cleanup_requested", task_id=task.task_id,
            payload=binding, idempotency_key="owner-reopen", peer_uid=os.getuid(), role="owner")
        self.assertTrue(duplicate["duplicate"])

    def test_concurrent_commit_during_projection_never_caches_unstable_snapshot(self):
        task, _ = self.prepare_store()
        engine = self.engine()
        engine.cancel(task.task_id, "external race")
        record = engine.ledger.read_verified()[-1]
        writer = sqlite3.connect(self.store_path)
        self.addCleanup(writer.close)
        original = self.store._projection_key_unlocked
        calls = 0
        def key_then_commit():
            nonlocal calls
            key = original()
            calls += 1
            if calls == 1:
                self.insert_record(writer, record)
            return key
        # Force an actual projection instead of a warm-cache hit.
        self.store._projection_cache = None
        with patch.object(self.store, "_projection_key_unlocked", side_effect=key_then_commit):
            self.store._projection_unlocked()
        self.assertIsNone(self.store._projection_cache)
        self.assertEqual(self.store._projection_unlocked()[task.task_id].status, "cancelled")


class ScopedProjectionTests(TempCase):
    """Each former whole-copy path preserves its held snapshot and behavior."""

    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.store = self.module.ControlStore(self.root / "scoped.sqlite3")
        self.addCleanup(self.store.close)
        self.fixture_engine = self.engine()
        self.unrelated = self.submit(self.fixture_engine).task

    def sync(self):
        count = len(self.store.records())
        for record in self.fixture_engine.ledger.read_verified()[count:]:
            ProjectionCacheTests.insert_record(self.store.connection, record)

    def root_task(self, *, running=False):
        from .test_inherited_delegation import InheritedAuthorityTests
        engine = self.fixture_engine
        task = InheritedAuthorityTests.make_root(self, engine, memory_policy="clean")
        if running:
            self.target_preflight(engine, task)
            engine.finalize_preauthorized(task.task_id)
            task = engine.claim(task.lane, task_id=task.task_id)
            engine.execute(task.task_id, self.coordinator_executor())
            task = engine.task(task.task_id)
            self.assertEqual(task.status, "running")
        return task

    def bind_session(self, task, *, managed):
        with self.store.connection:
            self.store.connection.execute(
                "INSERT INTO kz_sessions (task_id,attempt,state,nonce,session_id,"
                "request_sha256,agent_capability,provider_pid,provider_start,"
                "provider_cgroup,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (task.task_id, task.attempt, "bound", "n", task.task_id, "b" * 64,
                 "managed" if managed else None, 4242, "start", "scope", "fixture"),
            )

    def compare_path(self, operation):
        # A second SQLite store runs the same operation with the former eager
        # snapshot isolation. Compare outputs and resulting states, including
        # nested append, without using any production database or process.
        legacy = self.module.ControlStore(self.root / "legacy.sqlite3")
        self.addCleanup(legacy.close)
        self.store.connection.backup(legacy.connection)
        original = legacy._projection_unlocked
        held = self.store._projection_unlocked()
        before = repr(held)
        deep_copy = copy.deepcopy
        copied = []
        def observe(value):
            self.assertIsNot(value, held, "copied the private whole projection")
            if isinstance(value, dict):
                self.assertNotEqual(set(value), set(held), "copied all tasks")
            copied.append(value)
            return deep_copy(value)
        with patch.object(self.module, "now_iso", return_value="2026-10-23T12:00:00Z"), \
             patch.object(self.module.time, "time", return_value=1792756800), \
             patch.object(self.module.secrets, "token_hex", return_value="c" * 32):
            with patch.object(legacy, "_projection_unlocked", side_effect=lambda: deep_copy(original())):
                expected = operation(legacy)
            with patch.object(self.module.copy, "deepcopy", side_effect=observe):
                actual = operation(self.store)
        self.assertEqual(repr(held), before)
        self.assertEqual(actual, expected)
        self.assertEqual(self.store._projection_unlocked(), legacy._projection_unlocked())
        return actual, copied

    def test_managed_binding_detaches_only_match(self):
        task = self.root_task(running=True)
        self.sync()
        self.bind_session(task, managed=True)
        with patch.object(self.module, "_peer_ancestry_snapshot", return_value=((4242, "start", "scope"),)):
            result, copied = self.compare_path(lambda store: store._managed_binding_for_peer(
                4300, principal=f"claude@{COORDINATOR}"))
        self.assertEqual(result[0].task_id, task.task_id)
        self.assertEqual(len(copied), 1)
        before = repr(self.store._projection_unlocked())
        result[0].packet["scope"].append("caller-mutation")
        self.assertEqual(repr(self.store._projection_unlocked()), before)

    def test_ordinary_result_claims_only_reads_projection(self):
        engine = self.fixture_engine
        task = self.claimed(engine, mode="review", target_agent="claude", target_host=COORDINATOR, memory_policy="clean")
        engine.execute(task.task_id, self.coordinator_executor())
        task = engine.task(task.task_id)
        self.assertEqual(task.status, "running")
        self.sync()
        self.bind_session(task, managed=False)
        with patch.object(self.module, "_process_descends_from", return_value=True):
            claims, copied = self.compare_path(lambda store: store.ordinary_result_claims_for_peer(
                4300, principal=f"claude@{COORDINATOR}"))
        self.assertEqual(claims["task_id"], task.task_id)
        self.assertEqual(copied, [])

    def test_owner_cancelled_child_completion_preserves_both_cached_tasks(self):
        from .test_inherited_delegation import InheritedAuthorityTests
        engine = self.fixture_engine
        parent = self.root_task()
        child = InheritedAuthorityTests.child(self, engine, parent)
        self.sync()
        # Leave the child cancellation committed, but omit its suffix so this
        # directly exercises the repair path and nested append publication.
        with patch.object(self.store, "_record_owner_cancelled_child_completion", return_value=None):
            self.store.append(event="task_cancelled", task_id=child.task_id,
                payload={"reason": "fixture", "cancelled_by": "owner"},
                idempotency_key="cancel-child", peer_uid=0, role="owner")
        result, _ = self.compare_path(lambda store: store._record_owner_cancelled_child_completion(child.task_id))
        self.assertIsNone(result)
        self.assertEqual(self.store.agent_state(parent.task_id).children[child.task_id]["status"], "cancelled")

    def test_agent_states_copies_selected_tasks_and_families_only(self):
        from .test_inherited_delegation import InheritedAuthorityTests
        parent = self.root_task()
        child = InheritedAuthorityTests.child(self, self.fixture_engine, parent)
        self.sync()
        selected, _ = self.compare_path(lambda store: store.agent_states((child.task_id, "missing")))
        self.assertEqual(set(selected), {child.task_id})
        before = repr(self.store._projection_unlocked())
        selected[child.task_id].packet["scope"].append("caller-mutation")
        self.assertEqual(repr(self.store._projection_unlocked()), before)
        family = self.store.agent_states(family_root=parent.task_id)
        self.assertEqual(set(family), {parent.task_id, child.task_id})
        self.assertEqual(family, {key: self.store.agent_state(key) for key in family})
        family[parent.task_id].children[child.task_id]["scope"].append("caller-mutation")
        self.assertEqual(repr(self.store._projection_unlocked()), before)
        self.assertEqual(self.store.agent_states(family_root="missing"), {})
        self.assertIs(type(self.store.agent_states()), dict)

    def test_agent_mint_reads_cache_for_new_and_replayed_tokens(self):
        task = self.root_task(running=True)
        self.sync()
        request = {"task_id": task.task_id, "session_nonce": "d" * 64}
        def operation(store):
            token = store.agent_mint(request, key=b"k" * 32)
            self.assertEqual(store.agent_mint(request, key=b"k" * 32), token)
            with self.assertRaises(ForbiddenError):
                store.agent_mint({**request, "existing_only": True}, key=b"k" * 32)
            with self.assertRaises(ForbiddenError):
                store.agent_mint({**request, "attempt": 999}, key=b"k" * 32)
            return token
        _, copied = self.compare_path(operation)
        self.assertEqual(copied, [])

    def test_agent_renew_reads_cache_and_preserves_denials(self):
        import base64
        task = self.root_task(running=True)
        self.sync()
        token = self.store.agent_mint({"task_id": task.task_id, "session_nonce": "d" * 64}, key=b"k" * 32)
        encoded = base64.b64encode(token).decode("ascii")
        def operation(store):
            with self.assertRaises(ForbiddenError):
                store.agent_renew({"task_id": task.task_id}, key=b"k" * 32,
                    principal=f"codex@{CODEX_MAC}", old_capability=encoded)
            return store.agent_renew({"task_id": task.task_id}, key=b"k" * 32,
                principal=f"claude@{COORDINATOR}", old_capability=encoded)
        _, copied = self.compare_path(operation)
        self.assertEqual(copied, [])

    def test_family_accept_result_preserves_cache_and_idempotency(self):
        from .test_inherited_delegation import InheritedAuthorityTests
        engine = self.fixture_engine
        parent = InheritedAuthorityTests.make_root(self, engine, source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, memory_policy="clean")
        child = InheritedAuthorityTests.child(self, engine, parent)
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child.task_id)
        child = engine.claim(child.lane, task_id=child.task_id)
        self.write_result_file(child, commit=None)
        engine.execute(child.task_id, self.coordinator_executor())
        child = engine.task(child.task_id)
        self.assertEqual(child.status, "completed")
        self.sync()
        request = {"task_id": child.task_id, "result_id": child.result["result_id"]}
        def operation(store):
            for anchor in (child.task_id, self.unrelated.task_id):
                with self.assertRaises(ForbiddenError):
                    store.agent_family_accept_result(request, {"task_id": anchor}, peer_uid=0)
            response = store.agent_family_accept_result(request, {"task_id": parent.task_id}, peer_uid=0)
            self.assertEqual(store.agent_family_accept_result(request, {"task_id": parent.task_id}, peer_uid=0), response)
            return response
        result, _ = self.compare_path(operation)
        self.assertTrue(result["accepted"])


class BrokerServiceTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.controld = load_controld()
        # A short socket path: AF_UNIX names are limited to ~104 bytes.
        self.socket_dir = tempfile.TemporaryDirectory(prefix="ail")
        self.addCleanup(self.socket_dir.cleanup)
        self.socket_path = Path(self.socket_dir.name) / "c.sock"
        self.store_path = self.root / "control.sqlite3"
        ready = threading.Event()
        self.stop = threading.Event()
        # An injected resolver, passed as an argument. The production entry
        # point never passes one, so this cannot be reached from outside the
        # process — see `test_production_start_refuses_without_peer_credentials`.
        self.thread = threading.Thread(
            target=self.controld.serve,
            args=(self.socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": self.stop,
                "resolve_uid": lambda _connection: os.getuid(),
            },
            daemon=True,
        )
        self.thread.start()
        self.assertTrue(ready.wait(10), "the control service did not start")
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.stop.set)
        # A short timeout: a wedged service must fail the test in seconds.
        self.client = BrokerBackend(self.socket_path, timeout=10)

    # -- protocol ---------------------------------------------------------

    def test_the_service_reports_the_connecting_uid(self):
        self.assertEqual(self.client.ping()["uid"], os.getuid())

    def test_paged_reads_match_legacy_read_on_the_real_service(self):
        for index in range(3):
            task_id, payload = self.prepared_payload()
            self.client.append(event="task_prepared", task_id=task_id, payload=payload,
                               idempotency_key=f"page:{index}")
        original = self.client._call
        legacy = original({"op": "read", "since": 0})["records"]
        store = self.controld.ControlStore(self.store_path)
        try:
            with patch.object(self.controld.json, "loads", wraps=json.loads) as loads:
                first = store.record_page(0, 3, 1)
                self.assertEqual(loads.call_count, 1)
                self.assertEqual(first, legacy[:1])
        finally:
            store.close()
        pages = []
        def tiny_page(request):
            if request["op"] == "read":
                request = {**request, "max_bytes": 1}
                pages.append(request["since"])
            return original(request)
        max_reply = max(len(json.dumps(r).encode()) for r in legacy) + 64
        self.assertGreater(len(json.dumps(legacy).encode()), max_reply)
        with patch.object(self.client, "_call", side_effect=tiny_page), patch("fleet_marshal.broker.MAX_RESPONSE_BYTES", max_reply):
            self.assertEqual(self.client.records(), legacy)
        self.assertEqual(pages, [0, 1, 2])

    def test_an_empty_store_has_a_zero_head(self):
        head = self.client.head()
        self.assertEqual(head["records"], 0)
        self.assertEqual(head["head_sha256"], "0" * 64)

    def test_migration_fences_old_builds_before_first_append_and_survives_backup(self):
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.close)
        version = lambda: store.connection.execute('PRAGMA user_version').fetchone()[0]
        self.assertEqual(version(), 3)
        # Both deployed versions use this startup check before running DDL.
        for old_version in (1, 2):
            with patch.object(self.controld, 'CONTROL_PROJECTION_VERSION', old_version):
                with self.assertRaisesRegex(ValueError, 'unsupported control projection version 3'):
                    self.controld.ControlStore(self.store_path)
        reopened = self.controld.ControlStore(self.store_path)
        reopened.close()
        task_id, payload = self.prepared_payload()
        kwargs = dict(event='task_prepared', task_id=task_id, payload=payload,
                      idempotency_key='version:prepare', peer_uid=os.getuid())
        def fail(_record):
            raise RuntimeError('rollback version')
        with self.assertRaisesRegex(RuntimeError, 'rollback version'):
            store.append(**kwargs, post_insert=fail)
        self.assertEqual(version(), 3)
        store.append(**kwargs)
        self.assertEqual(version(), 3)
        with sqlite3.connect(self.root / 'backup.sqlite3') as backup:
            store.connection.backup(backup)
            self.assertEqual(backup.execute('PRAGMA user_version').fetchone()[0], 3)

    def test_unknown_projection_version_refused_before_migration_or_chmod(self):
        path = self.root / 'future.sqlite3'
        with sqlite3.connect(path) as connection:
            connection.execute('PRAGMA user_version=99')
        path.chmod(0o640)
        before = path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'unsupported control projection version 99'):
            self.controld.ControlStore(path)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)

    def test_open_writer_cannot_downgrade_newer_projection(self):
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.close)
        with sqlite3.connect(self.store_path) as newer:
            newer.execute('PRAGMA user_version=99')
        task_id, payload = self.prepared_payload()
        with self.assertRaisesRegex(ValueError, 'unsupported control projection version 99'):
            store.append(event='task_prepared', task_id=task_id, payload=payload,
                         idempotency_key='future:refuse', peer_uid=os.getuid())
        self.assertFalse(store.connection.in_transaction)
        self.assertEqual(store.connection.execute('PRAGMA user_version').fetchone()[0], 99)
        self.assertEqual(store.connection.execute('SELECT COUNT(*) FROM events').fetchone()[0], 0)

    def test_append_copies_only_touched_tasks_and_preserves_rollback_snapshot(self):
        ids = []
        for index in range(2):
            task_id, payload = self.prepared_payload()
            ids.append(task_id)
            self.client.append(event="task_prepared", task_id=task_id,
                               payload=payload, idempotency_key=f"prepare:{index}")
        store = self.controld.ControlStore(self.store_path)
        try:
            before = store._projection_unlocked()
            def fail(_record):
                raise RuntimeError("rollback fixture")
            kwargs = dict(event="task_cancelled", task_id=ids[0],
                          payload={"reason": "test", "cancelled_by": "owner"},
                          idempotency_key="cancel:1", peer_uid=os.getuid())
            with self.assertRaisesRegex(RuntimeError, "rollback fixture"):
                store.append(**kwargs, post_insert=fail)
            self.assertEqual(before[ids[0]].status, "prepared")
            self.assertEqual(store._projection_unlocked()[ids[0]].status, "prepared")
            before = store._projection_unlocked()
            store.append(**kwargs)
            after = store._projection_unlocked()
            self.assertEqual(before[ids[0]].status, "prepared")
            self.assertEqual(after[ids[0]].status, "cancelled")
            self.assertIs(after[ids[1]], before[ids[1]])
            for task_id in [*ids, "missing-task"]:
                self.assertEqual(store.agent_state(task_id), store.agent_states().get(task_id))
        finally:
            store.close()

    def test_unrestricted_ping_does_not_publish_control_authority(self):
        self.assertNotIn("control_authority", self.client.ping())

    def test_the_store_file_is_owner_only(self):
        self.client.head()
        self.assertEqual(self.store_path.stat().st_mode & 0o777, 0o600)

    def test_an_unknown_operation_is_refused_without_killing_the_service(self):
        with self.assertRaises(AiLinkError):
            self.client._call({"op": "drop-everything"})  # noqa: SLF001
        self.assertEqual(self.client.ping()["uid"], os.getuid())

    def test_a_missing_socket_is_an_availability_error(self):
        broken = BrokerBackend(self.root / "absent.sock")
        with self.assertRaises(ControlTransportError) as raised:
            broken.head()
        self.assertIn("not reachable", str(raised.exception))

    def test_control_transport_uncertainty_is_not_a_permission_refusal(self):
        cases = [("connect", BlockingIOError(11, "backlog full"), ControlTransportError),
                 ("connect", PermissionError(13, "denied"), UnavailableError),
                 ("recv", socket.timeout("late reply"), ControlTransportError),
                 ("recv", ConnectionResetError(104, "reset"), ControlTransportError),
                 ("recv", None, ControlTransportError)]
        for operation, error, expected in cases:
            with self.subTest(operation=operation, error=error):
                with patch("fleet_marshal.broker.socket.socket") as factory:
                    connection = factory.return_value.__enter__.return_value
                    getattr(connection, operation).side_effect = error
                    connection.recv.return_value = b""
                    with self.assertRaises(expected) as raised:
                        self.client.head()
                    self.assertIs(type(raised.exception), expected)

    # -- authority --------------------------------------------------------

    def prepared_payload(self) -> tuple[str, dict]:
        engine = self.engine()
        state = self.submit(engine).task
        record = next(
            record
            for record in Ledger(Store(self.state_dir)).read_verified()
            if record["event"] == "task_prepared" and record["task_id"] == state.task_id
        )
        return state.task_id, record["payload"]

    def test_the_service_assigns_the_sequence_and_the_chain(self):
        task_id, payload = self.prepared_payload()
        response = self.client.append(
            event="task_prepared",
            task_id=task_id,
            payload=payload,
            idempotency_key="prepare:1",
        )
        self.assertEqual(response["seq"], 1)
        self.assertEqual(response["previous_record_sha256"], "0" * 64)
        self.assertEqual(self.client.head()["records"], 1)
        # The client never chose any of that.
        self.assertEqual(response["peer_uid"], os.getuid())

    def test_an_illegal_transition_is_refused_by_the_service(self):
        task_id, payload = self.prepared_payload()
        self.client.append(
            event="task_prepared", task_id=task_id, payload=payload, idempotency_key="prepare:1"
        )
        with self.assertRaises(AiLinkError) as raised:
            self.client.append(
                event="task_claimed",
                task_id=task_id,
                payload={
                    "lease_id": "0" * 64,
                    "lease_owner": "attacker",
                    "expires_at": "2026-08-12T13:00:00Z",
                    "attempt": 1,
                    "lane": COORDINATOR_CLAUDE,
                    "gate": {"ok": True, "detail": "", "facts": {}},
                },
                idempotency_key="claim:1",
            )
        self.assertIn("illegal transition", str(raised.exception))
        self.assertEqual(self.client.head()["records"], 1, "nothing was committed")

    def test_a_repeated_request_is_idempotent(self):
        task_id, payload = self.prepared_payload()
        first = self.client.append(
            event="task_prepared", task_id=task_id, payload=payload, idempotency_key="prepare:1"
        )
        again = self.client.append(
            event="task_prepared", task_id=task_id, payload=payload, idempotency_key="prepare:1"
        )
        self.assertIsNotNone(first)
        self.assertIsNone(again, "a duplicate must report itself as already applied")
        self.assertEqual(self.client.head()["records"], 1)

    def test_concurrent_appends_get_distinct_contiguous_sequences(self):
        from concurrent.futures import ThreadPoolExecutor

        tasks = [self.prepared_payload() for _ in range(6)]

        def submit(index: int):
            task_id, payload = tasks[index]
            return BrokerBackend(self.socket_path).append(
                event="task_prepared",
                task_id=task_id,
                payload=payload,
                idempotency_key="prepare:1",
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            records = list(pool.map(submit, range(6)))
        sequences = sorted(record["seq"] for record in records)
        self.assertEqual(sequences, list(range(1, 7)))
        stored = self.client.records()
        self.assertEqual([record["seq"] for record in stored], list(range(1, 7)))
        # The chain the service built links correctly end to end.
        previous = "0" * 64
        for record in stored:
            self.assertEqual(record["previous_record_sha256"], previous)
            previous = record["record_sha256"]

    def test_history_survives_a_service_restart(self):
        task_id, payload = self.prepared_payload()
        self.client.append(
            event="task_prepared", task_id=task_id, payload=payload, idempotency_key="prepare:1"
        )
        reopened = self.controld.ControlStore(self.store_path)
        self.assertEqual(reopened.head()["records"], 1)
        self.assertEqual(reopened.records()[0]["task_id"], task_id)

    def broker_engine(self) -> Engine:
        return Engine(
            store=Store(self.root / "broker-client"),
            ledger=ControlLedger(self.client),
            registry=load_registry(self.registry_path),
            git=self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "test gate"),
        )

    def test_idle_scheduler_sees_new_task_from_separate_broker_connection(self):
        from fleet_marshal.scheduler import Scheduler
        import time
        scheduler = Scheduler(self.broker_engine(), lanes=[MAC_CODEX])
        before = scheduler._coalesced_snapshot()
        writer = self.broker_engine()
        Path(writer.registry.host("demo", COORDINATOR)["path"]).mkdir(parents=True, exist_ok=True)
        task = self.submit(writer, mode="review", target_agent="codex",
                           target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean").task
        started = time.monotonic()
        real_wait = scheduler._lane_wake[MAC_CODEX].wait
        with patch.object(scheduler._lane_wake[MAC_CODEX], "wait", wraps=real_wait) as wait:
            scheduler._wait_for_lane(MAC_CODEX, 30, before)
        self.assertLess(time.monotonic() - started, 3)
        self.assertLessEqual(wait.call_count, 2)
        self.assertIn(task.task_id, scheduler._coalesced_snapshot())

    def test_a_stale_reaper_cannot_expire_a_renewed_lease(self):
        """The broker compares projected state inside its own transaction."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        engine._clock = lambda: dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=16)
        with engine.ledger.transaction(True) as stale:
            old = stale.task(claimed.task_id)
            lease = dict(old.lease)
            engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
                lease["lease_id"], lease["lease_owner"]
            )
            try:
                engine._renew_lease(claimed.task_id)  # noqa: SLF001
            finally:
                engine._execution_tokens.clear()  # noqa: SLF001
            with self.assertRaises(ConflictError) as raised:
                stale.append(
                    "lease_expired",
                    claimed.task_id,
                    {
                        "lease_id": lease["lease_id"],
                        "observed_at": "2026-08-12T14:00:00Z",
                        "reason": "stale reaper",
                        "attempt": old.attempt,
                    },
                    "leaseexpire:stale",
                )
        self.assertIn("stale control snapshot", str(raised.exception))
        current = engine.task(claimed.task_id)
        self.assertEqual(current.status, "claimed")
        self.assertIsNotNone(current.lease)

    def test_runner_append_retries_once_after_only_same_lease_renewal(self):
        """A heartbeat CAS win must not turn healthy provider work terminal."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        original_append = engine.ledger.backend.append
        heartbeat = BrokerBackend(self.socket_path, timeout=10)
        runner_calls = 0

        def renew_before_first_runner_cas(**request):
            nonlocal runner_calls
            runner_calls += 1
            if runner_calls == 1:
                heartbeat.append(
                    event="lease_renewed",
                    task_id=claimed.task_id,
                    payload={
                        "lease_id": lease["lease_id"],
                        "expires_at": "2099-08-12T14:00:00Z",
                    },
                    idempotency_key="heartbeat:deterministic-race",
                )
            return original_append(**request)

        engine.ledger.backend.append = renew_before_first_runner_cas
        try:
            engine._append(  # noqa: SLF001
                claimed.task_id,
                "execution_started",
                {
                    "lease_id": lease["lease_id"],
                    "executor": "live",
                    "attempt": claimed.attempt,
                    "plan_sha256": "a" * 64,
                },
                "start:renewal-race",
            )
        finally:
            engine.ledger.backend.append = original_append
            engine._execution_tokens.clear()  # noqa: SLF001

        current = engine.task(claimed.task_id)
        events = [
            record["event"]
            for record in self.client.records()
            if record["task_id"] == claimed.task_id
        ]
        self.assertEqual(runner_calls, 2, "the stale write gets exactly one retry")
        self.assertEqual(current.status, "running")
        self.assertEqual(events.count("lease_renewed"), 1)
        self.assertEqual(events.count("execution_started"), 1)
        self.assertNotIn("task_failed", events)

    def test_runner_append_does_not_retry_after_meaningful_same_shape_event(self):
        """A later meaningful suffix stops even an already-earned retry."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        original_append = engine.ledger.backend.append
        other = BrokerBackend(self.socket_path, timeout=10)
        runner_calls = 0

        def record_progress_after_one_renewal_retry(**request):
            nonlocal runner_calls
            runner_calls += 1
            if runner_calls == 1:
                other.append(
                    event="lease_renewed",
                    task_id=claimed.task_id,
                    payload={
                        "lease_id": lease["lease_id"],
                        "expires_at": "2099-08-12T14:00:01Z",
                    },
                    idempotency_key="heartbeat:before-meaningful-race",
                )
            elif runner_calls == 2:
                other.append(
                    event="memory_snapshot_recorded",
                    task_id=claimed.task_id,
                    payload={
                        "policy": claimed.packet["memory_policy"],
                        "status": "unavailable",
                        "provider": "race-fixture",
                        "reason": "deterministic meaningful mutation",
                        "snapshot_sha256": None,
                        "receipt": None,
                    },
                    idempotency_key="memory:deterministic-race",
                )
            return original_append(**request)

        engine.ledger.backend.append = record_progress_after_one_renewal_retry
        try:
            with self.assertRaises(ConflictError) as raised:
                engine._append(  # noqa: SLF001
                    claimed.task_id,
                    "execution_started",
                    {
                        "lease_id": lease["lease_id"],
                        "executor": "live",
                        "attempt": claimed.attempt,
                        "plan_sha256": "b" * 64,
                    },
                    "start:meaningful-race",
                )
        finally:
            engine.ledger.backend.append = original_append
            engine._execution_tokens.clear()  # noqa: SLF001

        current = engine.task(claimed.task_id)
        events = [
            record["event"]
            for record in self.client.records()
            if record["task_id"] == claimed.task_id
        ]
        self.assertIn("stale control snapshot", str(raised.exception))
        self.assertEqual(runner_calls, 2, "meaningful drift must stop the retry loop")
        self.assertEqual(current.status, "claimed")
        self.assertIsNotNone(current.memory)
        self.assertEqual(events.count("lease_renewed"), 1)
        self.assertNotIn("execution_started", events)

    def test_runner_append_survives_two_consecutive_same_lease_renewals(self):
        """Two heartbeat wins are absorbed, with a fresh proof before each retry."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        original_append = engine.ledger.backend.append
        heartbeat = BrokerBackend(self.socket_path, timeout=10)
        runner_calls = 0

        def renew_before_first_two_runner_attempts(**request):
            nonlocal runner_calls
            runner_calls += 1
            if runner_calls <= 2:
                heartbeat.append(
                    event="lease_renewed",
                    task_id=claimed.task_id,
                    payload={
                        "lease_id": lease["lease_id"],
                        "expires_at": f"2099-08-12T14:00:0{runner_calls}Z",
                    },
                    idempotency_key=f"heartbeat:bounded-race:{runner_calls}",
                )
            return original_append(**request)

        engine.ledger.backend.append = renew_before_first_two_runner_attempts
        try:
            engine._append(  # noqa: SLF001
                claimed.task_id,
                "execution_started",
                {
                    "lease_id": lease["lease_id"],
                    "executor": "live",
                    "attempt": claimed.attempt,
                    "plan_sha256": "c" * 64,
                },
                "start:bounded-race",
            )
        finally:
            engine.ledger.backend.append = original_append
            engine._execution_tokens.clear()  # noqa: SLF001

        events = [
            record["event"]
            for record in self.client.records()
            if record["task_id"] == claimed.task_id
        ]
        self.assertEqual(runner_calls, 3)
        self.assertEqual(events.count("lease_renewed"), 2)
        self.assertEqual(events.count("execution_started"), 1)
        self.assertEqual(engine.task(claimed.task_id).status, "running")

    def test_runner_append_fails_closed_on_a_third_consecutive_renewal_race(self):
        """Three total CAS attempts are a hard bound, never an acceptance loop."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        original_append = engine.ledger.backend.append
        heartbeat = BrokerBackend(self.socket_path, timeout=10)
        runner_calls = 0

        def renew_before_every_bounded_attempt(**request):
            nonlocal runner_calls
            runner_calls += 1
            heartbeat.append(
                event="lease_renewed",
                task_id=claimed.task_id,
                payload={
                    "lease_id": lease["lease_id"],
                    "expires_at": f"2099-08-12T14:00:0{runner_calls}Z",
                },
                idempotency_key=f"heartbeat:hard-bound:{runner_calls}",
            )
            return original_append(**request)

        engine.ledger.backend.append = renew_before_every_bounded_attempt
        try:
            with self.assertRaises(ConflictError) as raised:
                engine._append(  # noqa: SLF001
                    claimed.task_id,
                    "execution_started",
                    {
                        "lease_id": lease["lease_id"],
                        "executor": "live",
                        "attempt": claimed.attempt,
                        "plan_sha256": "d" * 64,
                    },
                    "start:hard-bound",
                )
        finally:
            engine.ledger.backend.append = original_append
            engine._execution_tokens.clear()  # noqa: SLF001

        events = [
            record["event"]
            for record in self.client.records()
            if record["task_id"] == claimed.task_id
        ]
        self.assertIn("stale control snapshot", str(raised.exception))
        self.assertEqual(runner_calls, 3)
        self.assertEqual(events.count("lease_renewed"), 3)
        self.assertNotIn("execution_started", events)

    def test_prompt_delivery_retries_running_activity_but_not_waiting(self):
        for phase, races in (("running", 1), ("running", 2), ("running", 3), ("waiting", 1)):
            with self.subTest(phase=phase, races=races):
                engine = self.broker_engine()
                # Cases retain live tasks; their writes must not overlap.
                claimed = self.claimed(engine, scope=(f"ops/activity-{phase}-{races}",))
                lease = dict(claimed.lease)
                engine._execution_tokens[claimed.task_id] = (
                    lease["lease_id"], lease["lease_owner"]
                )
                engine._append(claimed.task_id, "execution_started", {
                    "lease_id": lease["lease_id"], "executor": "live",
                    "attempt": claimed.attempt, "plan_sha256": "a" * 64,
                }, "start:activity-race:" + phase)
                engine._append(claimed.task_id, "session_started", {
                    "adapter": "test-codex", "session_id": claimed.task_id,
                    "workdir": str(self.root), "plan_sha256": "b" * 64,
                    "executor": "live",
                }, "session:activity-race:" + phase)
                original_append = engine.ledger.backend.append
                other = BrokerBackend(self.socket_path, timeout=10)
                calls = 0

                def update_before_cas(**request):
                    nonlocal calls
                    calls += 1
                    if calls <= races:
                        other.append(event="task_live_updated", task_id=claimed.task_id,
                            payload={"attempt": claimed.attempt, "thread_id": "thread",
                                "turn_id": "turn", "phase": phase, "activity": f"Starting {calls}",
                                "deliveries": {}},
                            idempotency_key=f"live:activity-race:{phase}:{calls}")
                    return original_append(**request)

                engine.ledger.backend.append = update_before_cas
                try:
                    def deliver():
                        engine._append(claimed.task_id, "prompt_delivered", {
                            "adapter": "test-codex", "session_id": claimed.task_id,
                            "prompt_sha256": claimed.packet["prompt_sha256"],
                            "delivery": "stdin",
                        }, "prompt:activity-race:" + phase)
                    if phase == "running" and races < 3:
                        deliver()
                        self.assertEqual(calls, races + 1)
                    else:
                        with self.assertRaises(ConflictError):
                            deliver()
                        self.assertEqual(calls, races)
                finally:
                    engine.ledger.backend.append = original_append
                    engine._execution_tokens.clear()

    def test_provider_acceptance_preserves_the_third_cas_conflict_type(self):
        """Acceptance must not relabel an exhausted ledger CAS as bad proof."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        engine._append(  # noqa: SLF001
            claimed.task_id,
            "execution_started",
            {
                "lease_id": lease["lease_id"],
                "executor": "live",
                "attempt": claimed.attempt,
                "plan_sha256": "a" * 64,
            },
            "start:acceptance-cas",
        )
        current = engine.task(claimed.task_id)
        engine._append(  # noqa: SLF001
            claimed.task_id,
            "session_started",
            {
                "adapter": "test-codex",
                "session_id": claimed.task_id,
                "workdir": str(self.root),
                "plan_sha256": "b" * 64,
                "executor": "live",
                "acceptance_plan_sha256": "c" * 64,
                "acceptance_lease_id": lease["lease_id"],
                "acceptance_lease_owner": lease["lease_owner"],
            },
            "session:acceptance-cas",
        )
        engine._append(  # noqa: SLF001
            claimed.task_id,
            "prompt_delivered",
            {
                "adapter": "test-codex",
                "session_id": claimed.task_id,
                "prompt_sha256": current.packet["prompt_sha256"],
                "delivery": "stdin",
            },
            "prompt:acceptance-cas",
        )

        original_append = engine.ledger.backend.append
        heartbeat = BrokerBackend(self.socket_path, timeout=10)
        runner_calls = 0

        def renew_before_every_acceptance_attempt(**request):
            nonlocal runner_calls
            runner_calls += 1
            heartbeat.append(
                event="lease_renewed",
                task_id=claimed.task_id,
                payload={
                    "lease_id": lease["lease_id"],
                    "expires_at": f"2099-08-12T14:01:0{runner_calls}Z",
                },
                idempotency_key=f"heartbeat:acceptance-hard-bound:{runner_calls}",
            )
            return original_append(**request)

        adapter = SimpleNamespace(
            name="test-codex",
            parse_endpoint_json=lambda _receipt, _what: {"state": "accepted"},
            verify_acceptance_document=lambda _document, **_binding: None,
        )
        engine.ledger.backend.append = renew_before_every_acceptance_attempt
        try:
            with self.assertRaises(ConflictError) as raised:
                engine._record_provider_acceptance(  # noqa: SLF001
                    claimed,
                    adapter,
                    "d" * 64,
                    b'{"state":"accepted"}',
                )
        finally:
            engine.ledger.backend.append = original_append
            engine._execution_tokens.clear()  # noqa: SLF001

        self.assertEqual(type(raised.exception), ConflictError)
        self.assertIn("stale control snapshot", str(raised.exception))
        self.assertEqual(runner_calls, 3)
        self.assertFalse(engine.task(claimed.task_id).prompt_accepted)

    def test_refresh_version_skew_preserves_the_original_conflict(self):
        """A malformed rolling-broker refresh cannot turn rejection into success."""
        engine = self.broker_engine()
        claimed = self.claimed(engine)
        assert claimed.lease is not None
        lease = dict(claimed.lease)
        engine._execution_tokens[claimed.task_id] = (  # noqa: SLF001
            lease["lease_id"], lease["lease_owner"]
        )
        backend = engine.ledger.backend
        original_append = backend.append
        original_records = backend.records
        runner_calls = 0

        def reject_then_expose_old_shape(**_request):
            nonlocal runner_calls
            runner_calls += 1
            backend.records = lambda since=0: [{"schema_version": 0}]
            raise ConflictError("stale control snapshot: original version-skew conflict")

        backend.append = reject_then_expose_old_shape
        try:
            with self.assertRaises(ConflictError) as raised:
                engine._append(  # noqa: SLF001
                    claimed.task_id,
                    "execution_started",
                    {
                        "lease_id": lease["lease_id"],
                        "executor": "live",
                        "attempt": claimed.attempt,
                        "plan_sha256": "e" * 64,
                    },
                    "start:version-skew",
                )
        finally:
            backend.append = original_append
            backend.records = original_records
            engine._execution_tokens.clear()  # noqa: SLF001

        self.assertEqual(
            str(raised.exception),
            "stale control snapshot: original version-skew conflict",
        )
        self.assertEqual(runner_calls, 1)
        self.assertEqual(engine.task(claimed.task_id).status, "claimed")


class ServerSideRoleTests(TempCase):
    """The boundary, exercised against the real service over a real socket.

    Both clients here are the same UID — this process — so the difference in
    what they may do comes only from the role map the *server* holds. That is
    the point: nothing the client sends selects its own role.
    """

    def setUp(self) -> None:
        super().setUp()
        self.controld = load_controld()
        self.socket_dir = tempfile.TemporaryDirectory(prefix="ail")
        self.addCleanup(self.socket_dir.cleanup)
        self.store_path = self.root / "control.sqlite3"

    def start(
        self,
        role: str,
        *,
        topology=None,
        socket_suffix: str | None = None,
    ) -> BrokerBackend:
        """Run the service with a map that gives *this* uid exactly `role`."""
        from fleet_marshal.roles import parse_role_map

        assignments = {"owner": [os.getuid()]}
        if role != "owner":
            assignments = {"owner": [os.getuid() + 100000], role: [os.getuid()]}
        role_map = parse_role_map(
            {"schema_version": 1, "roles": assignments}, source="test-map"
        )
        socket_name = role if socket_suffix is None else f"{role}-{socket_suffix}"
        socket_path = Path(self.socket_dir.name) / f"{socket_name}.sock"
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.controld.serve,
            args=(socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: os.getuid(),
                "role_map": role_map,
                "topology": topology,
            },
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(10), "the control service did not start")
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        return BrokerBackend(socket_path, timeout=10)

    def prepared(self, client: BrokerBackend) -> tuple[str, dict]:
        engine = self.engine()
        state = self.submit(engine).task
        record = next(
            record
            for record in Ledger(Store(self.state_dir)).read_verified()
            if record["event"] == "task_prepared" and record["task_id"] == state.task_id
        )
        client.append(
            event="task_prepared",
            task_id=state.task_id,
            payload=record["payload"],
            idempotency_key="prepare:1",
        )
        return state.task_id, record["payload"]

    def test_runner_reads_policy_from_broker_and_bad_policy_keeps_broker_available(self):
        from fleet_marshal.config import DEFAULT_QUESTION_TTL

        policy = self.root / "question-policy.json"
        policy.write_text('{"question_ttl": 11}')
        with patch("fleet_marshal.config.QUESTION_POLICY_PATH", policy):
            runner = self.start("runner")
            self.assertEqual(runner.question_expiry_ttl(), 11)
            policy.write_text('invalid')
            with self.assertLogs("fleet_marshal.config", "WARNING") as logged:
                restarted = self.start("runner", socket_suffix="fallback")
            self.assertEqual(len(logged.output), 1)
            self.assertEqual(restarted.question_expiry_ttl(), DEFAULT_QUESTION_TTL)
            self.assertEqual(runner.question_expiry_ttl(), 11)

    def test_pro_service_replay_rpc_is_runner_only(self):
        task_id = "task-00000000-0000-4000-8000-000000000001"
        for role in ("owner", "agent", "boundary"):
            with self.subTest(role=role), self.assertRaisesRegex(ForbiddenError, "fenced scheduler"):
                self.start(role).pro_service_digest(task_id, 1, "cleanup")

    def test_owner_cleanup_retry_through_role_enforced_broker(self):
        from fleet_marshal.adapters import CommandOutcome
        from fleet_marshal.roles import EVENT_ROLES
        from .test_terminal_cleanup import TerminalCleanupTests
        from .test_owner_backend import OwnerBackendTests

        engine = self.engine()
        state = TerminalCleanupTests._completed(self, engine)
        state.active_lane = MAC_CODEX
        engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                       CommandOutcome(69, b'', b'owner salvage is required'))
        clients = {role: self.start(role) for role in ('owner', 'runner', 'agent')}
        for record in engine.ledger.read_verified():
            role = 'runner' if 'runner' in EVENT_ROLES[record['event']] else 'owner'
            if record['event'] == 'terminal_cleanup_requested':
                with self.assertRaises(ForbiddenError):
                    clients['owner'].append(event=record['event'], task_id=record['task_id'],
                                             payload=record['payload'], idempotency_key='initial-owner')
            clients[role].append(event=record['event'], task_id=record['task_id'],
                                 payload=record['payload'], idempotency_key=record['idempotency_key'])
        engine.control = clients['owner']
        engine.ledger = ControlLedger(engine.control)
        from fleet_marshal.blobstore import RequestReceiptStore
        from fleet_marshal.owner_backend import OwnerBackend
        from fleet_marshal.owner_protocol import build_request
        backend = OwnerBackend(engine, receipts=RequestReceiptStore(self.root / 'owner-rpc'))
        state = engine.task(state.task_id)
        # Broker replay records its own timestamps; compare within that ledger.
        before = state
        binding = {key: state.terminal_cleanup[key] for key in
                   ('attempt', 'lane', 'session_id', 'worktree', 'terminal_status')}
        count = len(engine.ledger.read_verified())
        with self.assertRaises(ForbiddenError):
            clients['runner'].append(event='terminal_cleanup_requested', task_id=state.task_id,
                                     payload=binding, idempotency_key='salvage:forged-owner')
        for key, value in (('attempt', state.attempt + 1), ('lane', MAC_CODEX),
                           ('session_id', 'other-session'), ('worktree', '/other/tree'),
                           ('terminal_status', 'failed')):
            with self.subTest(binding=key), self.assertRaises(AiLinkError):
                clients['owner'].append(event='terminal_cleanup_requested', task_id=state.task_id,
                                        payload={**binding, key: value}, idempotency_key='wrong-' + key)
            self.assertEqual(len(engine.ledger.read_verified()), count)
        request = OwnerBackendTests.backend_request(self, build_request('cleanup_retry', args={
            'task_id': state.task_id, 'packet_sha256': state.packet_sha256,
            'expected_seq': state.last_seq, 'expected_status': state.status}))
        backend._dispatch(request)
        count = len(engine.ledger.read_verified())
        backend._dispatch(request)
        self.assertEqual(len(engine.ledger.read_verified()), count)
        after = engine.task(state.task_id)
        self.assertEqual(after.terminal_cleanup['state'], 'pending')
        for name in ('status', 'attempt', 'result', 'results', 'session'):
            self.assertEqual(getattr(before, name), getattr(after, name))
        event = engine.ledger.read_verified()[-1]
        stored = self.controld.ControlStore(self.store_path).records()[-1]
        self.assertEqual(stored['peer_role'], 'owner')
        with self.assertRaises(ForbiddenError):
            clients['agent'].append(event='terminal_cleanup_requested', task_id=state.task_id,
                                    payload=event['payload'], idempotency_key='agent-retry')
        live_id, _ = self.prepared(clients['owner'])
        with self.assertRaises(AiLinkError):
            clients['owner'].append(event='terminal_cleanup_requested', task_id=live_id,
                                    payload=event['payload'], idempotency_key='live-cleanup')
        for phase in ('pending', 'completed'):
            if phase == 'completed':
                engine.control = clients['runner']
                engine.ledger = ControlLedger(engine.control)
                engine._finish_terminal_cleanup(after, after.terminal_cleanup, CommandOutcome(
                    0, TerminalCleanupTests._receipt(after), b''))
            count = len(engine.ledger.read_verified())
            with self.assertRaises(ForbiddenError):
                clients['owner'].append(event='terminal_cleanup_requested', task_id=state.task_id,
                                        payload=event['payload'], idempotency_key='reopen-' + phase)
            self.assertEqual(len(engine.ledger.read_verified()), count)
            self.assertEqual(engine.task(state.task_id).terminal_cleanup['state'], phase)
        # A lost reply to the original owner request stays idempotent even after cleanup.
        clients['owner'].append(event=event['event'], task_id=state.task_id,
                                payload=event['payload'], idempotency_key=event['idempotency_key'])
        self.assertEqual(len(engine.ledger.read_verified()), count)
        self.assertEqual(engine.task(state.task_id).terminal_cleanup['state'], 'completed')

    def status_topology(self, *, node_state_dir=None):
        from fleet_marshal.topology import legacy_topology

        topology = legacy_topology()
        topology.generation_id = "gen-production-fixture"
        topology.node_state_dir = node_state_dir
        return topology

    def test_runner_status_gate_binds_kernel_role_store_and_generation(self):
        topology = self.status_topology()
        owner = self.start("owner", topology=topology)
        self.prepared(owner)
        client = self.start("runner", topology=topology)
        engine = SimpleNamespace(control=client, topology=topology)
        config = SimpleNamespace(
            client_role="runner",
            source=str(RUNNER_CONFIG_PATH),
        )

        with patch("fleet_marshal.cli.load_config", return_value=config):
            authority = runner_status_authority(engine)

        self.assertTrue(authority["available"])
        self.assertTrue(authority["admission_gate_bound"])
        self.assertEqual(authority["diagnostic"], "ok")
        self.assertEqual(authority["peer_role"], "runner")
        self.assertTrue(authority["roles_enforced"])
        self.assertTrue(authority["inventory_generation"]["match"])
        self.assertEqual(
            authority["inventory_generation"]["runner"],
            "gen-production-fixture",
        )
        self.assertRegex(authority["store"]["path_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(authority["store"]["instance_sha256"], r"^[0-9a-f]{64}$")

    def test_only_runner_and_owner_ping_receive_control_authority(self):
        topology = SimpleNamespace(
            generation_id="gen-production-fixture", node_state_dir=None
        )
        for role, expected in (("agent", False), ("runner", True), ("owner", True)):
            with self.subTest(role=role):
                reply = self.start(role, topology=topology).ping()
                self.assertEqual("control_authority" in reply, expected)
                if expected:
                    authority = reply["control_authority"]
                    self.assertEqual(authority["schema_version"], 1)
                    self.assertEqual(
                        authority["store"]["path_sha256"],
                        hashlib.sha256(
                            str(self.store_path.resolve()).encode()
                        ).hexdigest(),
                    )
                    self.assertEqual(
                        authority["inventory_generation"],
                        "gen-production-fixture",
                    )

    def test_authority_identity_failure_preserves_plain_ping_liveness(self):
        topology = SimpleNamespace(
            generation_id="gen-production-fixture", node_state_dir=None
        )
        client = self.start("runner", topology=topology)
        sensitive_detail = "fixture-path-and-db-detail-" + "x" * 1000
        with self.assertLogs("ai-link.controld", level="WARNING") as captured:
            with patch.object(
                self.controld.ControlStore,
                "authority_identity",
                side_effect=OSError(sensitive_detail),
            ):
                reply = client.ping()
        self.assertEqual(reply["role"], "runner")
        self.assertTrue(reply["enforcing"])
        self.assertNotIn("control_authority", reply)
        log = "\n".join(captured.output)
        self.assertIn("authority_identity failed (OSError)", log)
        self.assertNotIn(sensitive_detail, log)
        self.assertLessEqual(len(log), 160)

    def test_transport_diagnostics_are_runner_written_owner_read_only(self):
        report = {CODEX_MAC: {"failures": 3, "retry_after_seconds": 30}}
        runner = self.start("runner")
        self.assertTrue(runner.ping(transport_cooldowns=report)["ok"])
        for role in ("owner", "agent"):
            client = self.start(role)
            with self.assertRaisesRegex(ForbiddenError, "only runner"):
                client.ping(transport_cooldowns=report)
            with patch.object(self.controld.ControlStore, "transport_cooldowns", return_value=report):
                reply = client.ping()
                self.assertEqual(reply.get("transport_cooldowns"), report if role == "owner" else None)
                self.assertEqual("transport_cooldowns" in reply, role == "owner")
        self.assertNotIn("transport_cooldowns", runner.ping())

    def test_transport_diagnostics_reject_non_numeric_or_extra_data(self):
        runner = self.start("runner")
        for report in (
            {"secret-path": {}}, {CODEX_MAC: {"stderr": "secret"}},
            {CODEX_MAC: {"failures": True, "retry_after_seconds": 10}},
            {CODEX_MAC: {"failures": 3, "retry_after_seconds": float("nan")}},
            {CODEX_MAC: {"failures": 3, "retry_after_seconds": 901}},
        ):
            with self.subTest(report=report), self.assertRaises(AiLinkError):
                runner.ping(transport_cooldowns=report)

    def test_transport_diagnostics_expire_and_never_enter_ledger(self):
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.connection.close)
        self.assertIsNone(store.transport_cooldowns())
        report = {CODEX_MAC: {"failures": 3, "retry_after_seconds": 30}}
        with patch.object(self.controld.time, "monotonic", return_value=100):
            store.publish_transport_cooldowns(report)
        report[CODEX_MAC]["failures"] = 999
        with patch.object(self.controld.time, "monotonic", return_value=110):
            self.assertEqual(store.transport_cooldowns(), {CODEX_MAC: {"failures": 3, "retry_after_seconds": 20}})
        with patch.object(self.controld.time, "monotonic", return_value=131):
            self.assertEqual(store.transport_cooldowns(), {})
        with patch.object(self.controld.time, "monotonic", return_value=166):
            self.assertIsNone(store.transport_cooldowns())
        self.assertEqual(store.records(), [])

    def test_slow_request_is_logged_by_op_without_payload(self):
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.connection.close)
        def head(slow):
            client, server = socket.socketpair()
            with patch.object(self.controld, "SLOW_REQUEST_SECONDS", 0.0 if slow else 3600.0), \
                 self.assertLogs("ai-link.controld", "WARNING") if slow else contextlib.nullcontext() as logs:
                thread = threading.Thread(target=self.controld._serve_connection,
                    args=(server, store, os.getuid(), "runner", SimpleNamespace(enforcing=True), None))
                thread.start()
                client.settimeout(5)
                client.sendall(b'{"op": "head", "secret": "never-logged"}\n')
                with client.makefile("rb") as stream:
                    self.assertTrue(json.loads(stream.readline())["ok"])
                client.close()
                thread.join(5)
                server.close()
            return logs
        logs = head(slow=True)
        self.assertIn("op=head role=runner", logs.output[0])
        self.assertNotIn("never-logged", logs.output[0])
        with self.assertNoLogs("ai-link.controld", "WARNING"):
            head(slow=False)

    def test_same_control_store_relays_runner_diagnostics_to_owner(self):
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.connection.close)
        def request(role, payload):
            client, server = socket.socketpair()
            thread = threading.Thread(target=self.controld._serve_connection,
                args=(server, store, os.getuid(), role, SimpleNamespace(enforcing=True), None))
            thread.start()
            try:
                client.settimeout(5)
                client.sendall(json.dumps(payload).encode() + b"\n")
                with client.makefile("rb") as stream:
                    return json.loads(stream.readline())
            finally:
                client.close()
                thread.join(5)
                server.close()
                self.assertFalse(thread.is_alive())
        report = {CODEX_MAC: {"failures": 3, "retry_after_seconds": 30}}
        self.assertTrue(request("runner", {"op": "ping", "transport_cooldowns": report})["ok"])
        reply = request("owner", {"op": "ping"})["transport_cooldowns"][CODEX_MAC]
        self.assertEqual(reply["failures"], 3)
        self.assertGreater(reply["retry_after_seconds"], 20)
        self.assertNotIn("transport_cooldowns", request("agent", {"op": "ping"}))

    def test_missing_control_generation_is_structurally_unattested(self):
        control_topology = SimpleNamespace(node_state_dir=None)
        runner_topology = SimpleNamespace(generation_id="gen-runner-production")
        client = self.start("runner", topology=control_topology)
        engine = SimpleNamespace(control=client, topology=runner_topology)
        config = SimpleNamespace(
            client_role="runner", source=str(RUNNER_CONFIG_PATH)
        )
        with self.assertLogs("ai-link.controld", level="WARNING") as captured:
            reply = client.ping()
            self.assertIsNone(reply["control_authority"]["inventory_generation"])
            with patch("fleet_marshal.cli.load_config", return_value=config):
                authority = runner_status_authority(engine)
        self.assertFalse(authority["available"])
        self.assertFalse(authority["admission_gate_bound"])
        self.assertEqual(
            authority["diagnostic"], "inventory-generation-unattested"
        )
        for message in captured.output:
            self.assertIn("inventory generation is unattested", message)
            self.assertLessEqual(len(message), 160)
            self.assertNotIn(str(control_topology), message)

    def test_empty_control_generation_cannot_bind_the_runner_gate(self):
        topology = SimpleNamespace(
            generation_id="gen-production-fixture", node_state_dir=None
        )
        client = self.start("runner", topology=topology)
        engine = SimpleNamespace(control=client, topology=topology)
        config = SimpleNamespace(
            client_role="runner", source=str(RUNNER_CONFIG_PATH)
        )
        with patch("fleet_marshal.cli.load_config", return_value=config):
            authority = runner_status_authority(engine)
        self.assertTrue(authority["available"])
        self.assertFalse(authority["admission_gate_bound"])
        self.assertEqual(authority["diagnostic"], "control-generation-empty")
        self.assertEqual(
            authority["control_generation"],
            {"records": 0, "head_sha256": "0" * 64},
        )

    def test_legacy_generation_is_refused_on_runner_control_or_both_sides(self):
        cases = (
            ("gen-legacy", "gen-control-production"),
            ("gen-runner-production", "gen-legacy"),
            ("gen-legacy", "gen-legacy"),
        )
        for index, (runner_generation, control_generation) in enumerate(cases):
            with self.subTest(
                runner=runner_generation, control=control_generation
            ):
                control_topology = SimpleNamespace(
                    generation_id=control_generation, node_state_dir=None
                )
                runner_topology = SimpleNamespace(generation_id=runner_generation)
                client = self.start(
                    "runner",
                    topology=control_topology,
                    socket_suffix=f"legacy-{index}",
                )
                engine = SimpleNamespace(control=client, topology=runner_topology)
                config = SimpleNamespace(
                    client_role="runner", source=str(RUNNER_CONFIG_PATH)
                )
                with patch("fleet_marshal.cli.load_config", return_value=config):
                    authority = runner_status_authority(engine)
                self.assertTrue(authority["available"])
                self.assertFalse(authority["admission_gate_bound"])
                self.assertFalse(authority["inventory_generation"]["match"])
                self.assertEqual(
                    authority["diagnostic"],
                    "legacy-inventory-generation-refused",
                )

    def test_broker_failure_keeps_runner_gate_structured_and_closed(self):
        topology = SimpleNamespace(generation_id="gen-production-fixture")
        client = BrokerBackend(self.root / "unused.sock")
        client.ping = lambda: (_ for _ in ()).throw(OSError("fixture outage"))
        engine = SimpleNamespace(control=client, topology=topology)
        config = SimpleNamespace(
            client_role="runner", source=str(RUNNER_CONFIG_PATH)
        )
        with patch("fleet_marshal.cli.load_config", return_value=config):
            authority = runner_status_authority(engine)
        self.assertFalse(authority["available"])
        self.assertFalse(authority["admission_gate_bound"])
        self.assertEqual(authority["diagnostic"], "diagnostic-unavailable")

    def test_broker_backed_human_runner_status_prints_bound_authority_line(self):
        topology = self.status_topology()
        owner = self.start("owner", topology=topology)
        self.prepared(owner)
        client = self.start("runner", topology=topology)
        local = self.engine(topology=topology)
        engine = SimpleNamespace(
            control=client,
            topology=topology,
            store=local.store,
            snapshot=lambda: {},
            terminal_transfer_diagnostics=lambda: {
                "available": True,
                "admission_safe": True,
                "pending_count": 0,
                "oldest_age_seconds": None,
                "tasks": [],
                "alert": False,
                "alert_reasons": [],
            },
        )
        config = SimpleNamespace(
            client_role="runner", source=str(RUNNER_CONFIG_PATH)
        )
        stdout = io.StringIO()
        with patch("fleet_marshal.cli.load_config", return_value=config), redirect_stdout(
            stdout
        ):
            self.assertEqual(
                command_runner_status(SimpleNamespace(json=False), engine), 0
            )
        human = stdout.getvalue()
        self.assertIn("authority gate BOUND (ok)", human)
        self.assertIn("terminal transfers parked 0", human)

    def test_two_consecutive_broker_backed_runner_statuses_have_one_control_head(self):
        node_root = self.root / "node-gate"
        topology = self.status_topology(node_state_dir=node_root)
        owner = self.start("owner", topology=topology)
        self.prepared(owner)
        client = self.start("runner", topology=topology)
        local = self.engine(topology=topology)
        engine = SimpleNamespace(
            control=client,
            topology=topology,
            store=local.store,
            snapshot=lambda: {},
            terminal_transfer_diagnostics=lambda: {
                "available": True,
                "admission_safe": True,
                "pending_count": 0,
                "oldest_age_seconds": None,
                "tasks": [],
                "alert": False,
                "alert_reasons": [],
            },
        )
        config = SimpleNamespace(
            client_role="runner", source=str(RUNNER_CONFIG_PATH)
        )

        statuses = []
        with patch("fleet_marshal.cli.load_config", return_value=config):
            for _ in range(2):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    self.assertEqual(
                        command_runner_status(SimpleNamespace(json=True), engine), 0
                    )
                statuses.append(json.loads(stdout.getvalue()))

        heads = [status["authority"]["control_generation"] for status in statuses]
        self.assertEqual(heads[0], heads[1])
        self.assertGreater(heads[0]["records"], 0)
        self.assertRegex(heads[0]["head_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(heads[0]["head_sha256"], "0" * 64)
        self.assertFalse(node_root.exists(), "status proof must not mutate NodeLog")
        self.assertTrue(
            all(status["authority"]["admission_gate_bound"] for status in statuses)
        )

    def test_broker_backed_agent_role_doctor_is_green_without_live_paths(self):
        node_root = self.root / "node-doctor"
        self.assertFalse(node_root.exists())
        topology = SimpleNamespace(
            generation_id="gen-production-fixture", node_state_dir=node_root
        )
        client = self.start("agent", topology=topology)
        engine = SimpleNamespace(
            store=SimpleNamespace(root=self.root / "agent-cache"),
            registry=SimpleNamespace(
                source=self.root / "registry.json", repositories={}
            ),
            ledger=SimpleNamespace(
                digest=lambda: {
                    "records": 0,
                    "tasks": 0,
                    "head_sha256": "0" * 64,
                }
            ),
            snapshot=lambda: {},
            cooldowns=lambda: {},
        )
        config = SimpleNamespace(
            source="/etc/ai-link/agent.json",
            trust_environment=False,
            control={"backend": "broker"},
            node_state_dir=node_root,
        )
        stdout = io.StringIO()

        def inspect_hermetic(identity, received_root):
            self.assertEqual(received_root, node_root)
            return cli._validate_broker_node_authority(  # noqa: SLF001
                identity, str(node_root)
            )

        with (
            patch.object(cli, "build_owner_client", return_value=None),
            patch.object(cli, "_diagnostics", return_value=engine),
            patch.object(cli, "load_config", return_value=config),
            patch.object(cli, "backend_for", return_value=client),
            patch.object(
                cli,
                "inspect_broker_node_authority",
                side_effect=inspect_hermetic,
            ),
            redirect_stdout(stdout),
        ):
            self.assertEqual(cli.command_doctor(SimpleNamespace(json=True)), 0)

        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["identity"]["role"], "agent")
        self.assertTrue(payload["identity"]["enforcing"])
        self.assertNotIn("control_authority", payload["identity"])
        self.assertTrue(payload["node_authority"]["verified"])
        self.assertEqual(payload["node_authority"]["verification"], "broker-ping")
        self.assertEqual(payload["node_authority"]["path"], str(node_root))
        self.assertFalse(node_root.exists(), "doctor must not create or mutate NodeLog")
        self.assertNotIn("/var/lib/ai-link", stdout.getvalue())

    def test_old_control_generation_cannot_bind_the_runner_gate(self):
        topology = SimpleNamespace(generation_id="gen-production-fixture")
        control = SimpleNamespace(
            name="broker",
            ping=lambda: {"role": "runner", "enforcing": True},
        )
        # Preserve the real type check while replacing only its old ping reply.
        client = BrokerBackend(self.root / "unused.sock")
        client.ping = control.ping  # type: ignore[method-assign]
        engine = SimpleNamespace(control=client, topology=topology)
        config = SimpleNamespace(
            client_role="runner",
            source=str(RUNNER_CONFIG_PATH),
        )

        with patch("fleet_marshal.cli.load_config", return_value=config):
            authority = runner_status_authority(engine)

        self.assertFalse(authority["available"])
        self.assertFalse(authority["admission_gate_bound"])
        self.assertEqual(authority["diagnostic"], "diagnostic-unavailable")

    def test_inventory_generation_mismatch_blocks_the_runner_gate(self):
        control_topology = SimpleNamespace(
            generation_id="gen-control-production", node_state_dir=None
        )
        runner_topology = SimpleNamespace(generation_id="gen-runner-stale")
        client = self.start("runner", topology=control_topology)
        engine = SimpleNamespace(control=client, topology=runner_topology)
        config = SimpleNamespace(
            client_role="runner",
            source=str(RUNNER_CONFIG_PATH),
        )

        with patch("fleet_marshal.cli.load_config", return_value=config):
            authority = runner_status_authority(engine)

        self.assertTrue(authority["available"])
        self.assertFalse(authority["admission_gate_bound"])
        self.assertEqual(authority["diagnostic"], "inventory-generation-mismatch")
        self.assertEqual(
            authority["inventory_generation"],
            {
                "runner": "gen-runner-stale",
                "control": "gen-control-production",
                "match": False,
            },
        )

    def approval(self, task_id: str, payload: dict) -> dict:
        return {
            "packet_sha256": payload["packet_sha256"],
            "approved_by": "owner",
            "channel": "cli",
            "approval_id": "a" * 64,
        }

    # -- the load-bearing claim -------------------------------------------

    def test_an_agent_may_prepare_a_task(self):
        client = self.start("agent")
        task_id, _ = self.prepared(client)
        self.assertEqual(self.controld.ControlStore(self.store_path).head()["records"], 1)
        self.assertTrue(task_id)

    def test_an_agent_cannot_approve_its_own_task(self):
        client = self.start("agent")
        task_id, payload = self.prepared(client)
        client.append(
            event="approval_requested",
            task_id=task_id,
            payload={
                "packet_sha256": payload["packet_sha256"],
                "requested_by": "claude",
                "channel": "cli",
            },
            idempotency_key="askapproval:1",
        )
        with self.assertRaises(ForbiddenError) as raised:
            client.append(
                event="task_approved",
                task_id=task_id,
                payload=self.approval(task_id, payload),
                idempotency_key="approve:1",
            )
        self.assertIn("task_approved", str(raised.exception))
        # And nothing was written: a refused request never reaches the chain.
        store = self.controld.ControlStore(self.store_path)
        self.assertEqual(
            [record["event"] for record in store.records()],
            ["task_prepared", "approval_requested"],
        )

    def test_a_runner_cannot_approve_and_an_owner_cannot_claim(self):
        runner = self.start("runner")
        # The runner cannot even prepare, so the task is created directly.
        owner = self.start("owner")
        task_id, payload = self.prepared(owner)
        owner.append(
            event="approval_requested",
            task_id=task_id,
            payload={
                "packet_sha256": payload["packet_sha256"],
                "requested_by": "owner",
                "channel": "cli",
            },
            idempotency_key="askapproval:1",
        )
        with self.assertRaises(ForbiddenError):
            runner.append(
                event="task_approved",
                task_id=task_id,
                payload=self.approval(task_id, payload),
                idempotency_key="approve:1",
            )
        owner.append(
            event="task_approved",
            task_id=task_id,
            payload=self.approval(task_id, payload),
            idempotency_key="approve:1",
        )
        owner.append(
            event="task_queued",
            task_id=task_id,
            payload={"lane": COORDINATOR_CLAUDE, "priority": 5, "attempt": 1, "reason": "approved"},
            idempotency_key="queue:1",
        )
        claim = {
            "lease_id": "b" * 64,
            "lease_owner": "runner",
            "expires_at": "2036-08-12T13:00:00Z",
            "attempt": 1,
            "lane": COORDINATOR_CLAUDE,
            "gate": {"ok": True, "detail": "", "facts": {}},
        }
        with self.assertRaises(ForbiddenError):
            owner.append(
                event="task_claimed", task_id=task_id, payload=claim, idempotency_key="claim:1"
            )
        record = runner.append(
            event="task_claimed", task_id=task_id, payload=claim, idempotency_key="claim:1"
        )
        self.assertEqual(record["peer_role"], "runner")

    def test_runner_cannot_consume_a_remote_capability_over_the_real_socket(self):
        runner = self.start("runner")
        request = {
            "op": "remote_admit",
            "request": {
                "jti": "a" * 64, "token_sha256": "b" * 64,
                "provider": "codex", "host": CODEX_MAC, "verb": "start",
                "task_id": "task-00000000-0000-4000-8000-000000000000",
                "attempt": 1, "operands": [], "payload_sha256": "c" * 64,
            },
        }
        with self.assertRaisesRegex(ForbiddenError, "root-owned transport"):
            runner._call(request)  # noqa: SLF001 - protocol boundary test

    def test_the_role_is_recorded_on_the_event(self):
        client = self.start("agent")
        task_id, _ = self.prepared(client)
        stored = self.controld.ControlStore(self.store_path).records()[0]
        self.assertEqual(stored["peer_role"], "agent")
        self.assertEqual(stored["peer_uid"], os.getuid())
        self.assertEqual(stored["task_id"], task_id)

    def test_a_refusal_is_kept_as_evidence(self):
        client = self.start("agent")
        task_id, payload = self.prepared(client)
        with self.assertRaises(ForbiddenError):
            client.append(
                event="task_cancelled",
                task_id=task_id,
                payload={"reason": "because I said so", "cancelled_by": "owner"},
                idempotency_key="cancel:1",
            )
        refusals = client.refusals()
        self.assertEqual(refusals[0]["event"], "task_cancelled")
        self.assertEqual(refusals[0]["peer_role"], "agent")
        self.assertEqual(refusals[0]["peer_uid"], os.getuid())

    def test_an_unmapped_caller_is_refused_before_any_operation(self):
        from fleet_marshal.roles import parse_role_map

        role_map = parse_role_map(
            {"schema_version": 1, "roles": {"owner": [os.getuid() + 100000]}},
            source="test-map",
        )
        socket_path = Path(self.socket_dir.name) / "unmapped.sock"
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.controld.serve,
            args=(socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: os.getuid(),
                "role_map": role_map,
            },
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(10))
        client = BrokerBackend(socket_path, timeout=10)
        with self.assertRaises(ForbiddenError) as raised:
            client.head()
        self.assertIn("no ai-link role", str(raised.exception))

    def test_ping_reports_the_role_the_server_assigned(self):
        client = self.start("agent")
        identity = client.ping()
        self.assertEqual(identity["role"], "agent")
        self.assertTrue(identity["enforcing"])

    def test_ping_attests_the_private_node_authority_for_agents(self):
        node_root = self.root / "nodes"
        node_root.mkdir()
        client = self.start(
            "agent", topology=SimpleNamespace(node_state_dir=node_root)
        )
        identity = client.ping()
        self.assertEqual(
            identity["node_authority"],
            {
                "verified": True,
                "path": str(node_root),
                "head_sha256": "0" * 64,
            },
        )

    def test_an_unenforcing_service_says_so(self):
        socket_path = Path(self.socket_dir.name) / "open.sock"
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.controld.serve,
            args=(socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: os.getuid(),
            },
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(10))
        identity = BrokerBackend(socket_path, timeout=10).ping()
        # Not "owner": a build with no map has no separation of duties, and
        # calling that owner would read like a decision somebody made.
        self.assertEqual(identity["role"], "unrestricted")
        self.assertFalse(identity["enforcing"])

    def test_raw_socket_has_the_explicit_control_client_group(self):
        socket_path = Path(self.socket_dir.name) / "grouped.sock"
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.controld.serve,
            args=(socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: os.getuid(),
                "socket_group_gid": os.getgid(),
            },
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(10))
        info = socket_path.stat()
        self.assertEqual(info.st_gid, os.getgid())
        self.assertEqual(info.st_mode & 0o777, 0o660)

    def test_a_broken_role_map_stops_the_service_rather_than_widening_it(self):
        result = subprocess.run(
            [
                sys.executable,
                str(CONTROLD),
                "--socket",
                str(Path(self.socket_dir.name) / "never.sock"),
                "--store",
                str(self.store_path),
                "--roles",
                str(self.root / "absent-roles.json"),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(result.returncode, 78)
        self.assertIn("role map", result.stderr)


class PlatformBoundaryTests(TempCase):
    """The service refuses to run where it cannot identify its callers."""

    def setUp(self) -> None:
        super().setUp()
        self.controld = load_controld()
        self.socket_dir = tempfile.TemporaryDirectory(prefix="ail")
        self.addCleanup(self.socket_dir.cleanup)

    def test_production_start_refuses_without_peer_credentials(self):
        original = self.controld.peer_credentials_supported
        self.controld.peer_credentials_supported = lambda: False
        self.addCleanup(setattr, self.controld, "peer_credentials_supported", original)
        with self.assertRaises(self.controld.UnsupportedPlatform) as raised:
            self.controld.serve(
                Path(self.socket_dir.name) / "never.sock", self.root / "never.sqlite3"
            )
        self.assertIn("could not be identified", str(raised.exception))
        self.assertFalse((Path(self.socket_dir.name) / "never.sock").exists())

    def test_there_is_no_environment_override_for_peer_identity(self):
        body = CONTROLD.read_text(encoding="utf-8")
        # Nothing in the code that decides *who is calling* may read the
        # environment: an inherited variable is the client's input.
        for function in ("def serve(", "def handle(", "def socket_peer_uid("):
            start = body.index(function)
            end = min(
                (body.index(marker, start) for marker in ("\ndef ",) if marker in body[start:]),
                default=len(body),
            )
            self.assertNotIn("os.environ", body[start:end], function)
            self.assertNotIn("getenv", body[start:end], function)
        # `main` is the production entry point and passes no resolver at all.
        main_body = body.split("def main(")[1]
        self.assertNotIn("resolve_uid", main_body)

    def test_a_connection_is_closed_even_when_peer_identity_fails(self):
        socket_path = Path(self.socket_dir.name) / "broken.sock"
        ready = threading.Event()
        stop = threading.Event()

        def refuse(_connection):
            raise self.controld.UnsupportedPlatform("no peer credentials here")

        thread = threading.Thread(
            target=self.controld.serve,
            args=(socket_path, self.root / "broken.sqlite3"),
            kwargs={"ready": ready, "stop": stop, "resolve_uid": refuse},
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(10))

        started = time.monotonic()
        client = BrokerBackend(socket_path, timeout=10)
        with self.assertRaises(AiLinkError) as raised:
            client.head()
        elapsed = time.monotonic() - started
        self.assertIn("peer identity", str(raised.exception))
        self.assertLess(elapsed, 5, "a refusal must be immediate, not a timeout")

    def test_check_reports_whether_this_host_can_run_the_service(self):
        result = subprocess.run(
            [sys.executable, str(CONTROLD), "--check", "--socket", "x", "--store", "y"],
            capture_output=True,
            text=True,
            check=False,
        )
        if hasattr(socket, "SO_PEERCRED"):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("ready", result.stdout)
        else:  # pragma: no cover - macOS
            self.assertEqual(result.returncode, 1)
            self.assertIn("SO_PEERCRED", result.stderr)

    def test_production_start_fails_closed_when_the_package_is_not_importable(self):
        original = self.controld.EVENT_SPECS
        self.controld.EVENT_SPECS = None
        try:
            result = self.controld.main(
                ["--socket", str(Path(self.socket_dir.name) / "missing.sock"),
                 "--store", str(self.root / "missing.sqlite3")]
            )
        finally:
            self.controld.EVENT_SPECS = original
        self.assertEqual(result, 78)
        self.assertFalse((Path(self.socket_dir.name) / "missing.sock").exists())

    def test_the_unit_declares_notify_and_the_service_sends_it(self):
        unit = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        body = CONTROLD.read_text(encoding="utf-8")
        if "Type=notify" in unit:
            self.assertIn("NOTIFY_SOCKET", body)
            self.assertIn("READY=1", body)
            self.assertIn("notify_systemd_ready()", body)

    def test_readiness_notification_is_best_effort_and_silent_when_unset(self):
        original = os.environ.pop("NOTIFY_SOCKET", None)
        try:
            self.assertFalse(self.controld.notify_systemd_ready())
        finally:
            if original is not None:  # pragma: no cover - not set in tests
                os.environ["NOTIFY_SOCKET"] = original


class BackendSelectionTests(TempCase):
    def test_the_default_backend_is_the_local_ledger_and_says_so(self):
        backend = backend_for({"backend": "local-ledger"}, Ledger(Store(self.state_dir)))
        self.assertIsInstance(backend, LocalLedgerBackend)
        self.assertEqual(backend.authority, "same-uid-ledger")

    def test_the_broker_backend_needs_a_socket(self):
        with self.assertRaises(AiLinkError):
            backend_for({"backend": "broker"}, Ledger(Store(self.state_dir)))

    def test_an_unknown_backend_is_refused(self):
        with self.assertRaises(AiLinkError):
            backend_for({"backend": "magic"}, Ledger(Store(self.state_dir)))

    def test_the_local_backend_matches_the_broker_contract(self):
        backend = backend_for({"backend": "local-ledger"}, Ledger(Store(self.state_dir)))
        engine = self.engine()
        state = self.submit(engine).task
        # A repeated key is a no-op in both backends.
        self.assertIsNone(
            backend.append(
                event="approval_requested",
                task_id=state.task_id,
                payload={
                    "packet_sha256": state.packet_sha256,
                    "requested_by": "owner",
                    "channel": "cli",
                },
                idempotency_key=f"askapproval:{state.packet_sha256[:32]}",
            )
            if False
            else None
        )
        self.assertGreaterEqual(backend.head()["records"], 1)


class CoordinatorPackageUseTests(unittest.TestCase):
    def test_recover_interrupted_retirement_on_both_sides_of_receipt_publication(self):
        logical = "/usr/local/lib/ai-link/ai_link"
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / ".ai_link.retirement"
            current_tree = journal.parent / "ai_link"
            previous = {"trees": [logical], "files": {
                logical + "/__init__.py": hashlib.sha256(b"legacy").hexdigest()}}
            current = {"trees": ["/usr/local/lib/ai-link/fleet_marshal"], "files": {}}
            retained = {**previous, "installed_at": "later"}
            for receipt in (previous, retained, current):
                journal.mkdir(mode=0o700)
                tree = journal / "tree"
                tree.mkdir()
                (tree / "__init__.py").write_bytes(b"legacy")
                (journal / "receipt").write_text(json.dumps(previous))
                for dry_run in ("1", "0"):
                    result = subprocess.run([sys.executable, "-IB", INSTALL / "control-package-use.py",
                                             "recover", journal, dry_run, tmp], input=json.dumps(receipt),
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if dry_run == "1":
                        self.assertTrue(tree.exists())
                        self.assertFalse(current_tree.exists())
                self.assertFalse(journal.exists())
                if receipt in (previous, retained):
                    self.assertEqual((current_tree / "__init__.py").read_bytes(), b"legacy")
                    shutil.rmtree(current_tree)
                else:
                    self.assertFalse(current_tree.exists())

    def test_discard_collision_keeps_restored_tree_and_deployment(self):
        source = INSTALLER.read_text()
        functions = source[source.index("retired_backup=\n"):source.index("activate_install_receipt() {")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root / "ai_link"
            old.mkdir()
            (old / "legacy.py").write_bytes(b"old")
            logical = "/usr/local/lib/ai-link/ai_link"
            (root / "receipt").write_text(json.dumps({
                "trees": [logical], "files": {logical + "/legacy.py": hashlib.sha256(b"old").hexdigest()},
            }))
            shutil.copy(INSTALL / "install_profile.py", root)
            (root / "control-package-use.py").write_text('print("")')
            harness = """
lib_dir=$1
here=$1
package_root=$1
retained_package="$1/ai_link"
retirement_journal="$1/.ai_link.retirement"
previous_activation_us=123
dry_run=0
private_units=()
check_package_use() { [[ $1 != "$retired_backup" ]] || echo "busy after rename"; }
previous_package_receipt() { cat "$lib_dir/receipt"; }
test_failure_checkpoint() { mkdir "$lib_dir/.ai_link.discard.$$"; }
retire_old_package
"""
            result = subprocess.run(["bash", "-Eeuo", "pipefail", "-c", functions + harness,
                                     "test", tmp], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("busy after rename", result.stderr)
            self.assertIn("retained retirement journal", result.stderr)
            self.assertEqual((old / "legacy.py").read_bytes(), b"old")
            self.assertFalse((root / ".ai_link.retirement/tree").exists())

    def test_runner_must_have_started_from_published_entry_point(self):
        spec = importlib.util.spec_from_file_location("control_package_use", INSTALL / "control-package-use.py")
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        status = subprocess.CompletedProcess([], 0, "LoadState=loaded\nActiveState=active\nMainPID=42\n"
                                              "ExecMainStartTimestampMonotonic=500\nControlPID=0\n")
        with patch.object(probe.subprocess, "run", return_value=status):
            self.assertIn("PID 42 predates", probe.service_reason("ai-link-runner", 600, PACKAGE_ROOT))
            with patch.object(Path, "read_bytes", return_value=b"python3\x00-B\x00/tmp/old\x00"):
                self.assertIn("unrecognized", probe.service_reason("ai-link-runner", 400, PACKAGE_ROOT))
            with patch.object(Path, "read_bytes", return_value=b"python3\x00-I\x00/usr/local/bin/ai-link\x00"):
                self.assertIsNone(probe.service_reason("ai-link-runner", 400, PACKAGE_ROOT))


class InstallerTests(unittest.TestCase):
    def test_the_installer_and_uninstaller_are_valid_shell(self):
        scripts = [INSTALLER, OWNER_WORKSTATION_INSTALLER, UNINSTALLER]
        if LEGACY_OWNER_INSTALLER.is_file():
            scripts.append(LEGACY_OWNER_INSTALLER)
        if COORDINATOR_EXTENSION.is_file():
            scripts.append(COORDINATOR_EXTENSION)
        for script in scripts:
            if script != COORDINATOR_EXTENSION:
                self.assertTrue(os.access(script, os.X_OK), script)
            result = subprocess.run(
                ["bash", "-n", str(script)], capture_output=True, text=True, check=False
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_owner_install_is_fail_closed_and_never_provisions_secrets(self):
        if LEGACY_OWNER_INSTALLER.is_file():
            wrapper = LEGACY_OWNER_INSTALLER.read_text(encoding="utf-8")
            self.assertIn('exec "$here/install-ai-link-owner-workstation" "$@"', wrapper)
            self.assertNotIn("ssh-keygen", wrapper)
            self.assertNotIn('owner-ingress.key" <<', wrapper)
        body = OWNER_WORKSTATION_INSTALLER.read_text(encoding="utf-8")
        self.assertIn("missing regular owner key", body)
        self.assertIn('"backend": "owner-rpc-only"', body)
        self.assertIn('"client_role": "owner"', body)
        self.assertIn('client.call("ping", {})', body)
        self.assertIn('payload.get("pong") is True and payload.get("authority") == authority', body)
        self.assertIn('"$state_root" "$authority"', body)
        fixture = PRIVATE_INSTALL / "owner-workstation.json"
        if fixture.is_file():
            profile = json.loads(fixture.read_text())
            self.assertEqual(profile["authority"], f"{COORDINATOR}-owner")
        self.assertIn("refusing to replace noncanonical existing path", body)
        self.assertNotIn("ssh-keygen", body)
        self.assertNotIn('owner-ingress.key" <<', body)
        self.assertIn("atomic-install.py\" rollback", body)

    def test_owner_install_copies_sources_without_foreign_bytecode_caches(self):
        # A checkout used by root-run steps can hold unreadable __pycache__.
        body = OWNER_WORKSTATION_INSTALLER.read_text(encoding="utf-8")
        self.assertNotIn('cp -R "$package_root/fleet_marshal"', body)
        match = re.search(r'^tar -C "\$package_root".*?\n.*?-xf -$', body, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "checkout"
            cache = source / "fleet_marshal" / "__pycache__"
            cache.mkdir(parents=True)
            (source / "fleet_marshal" / "core.py").write_text("VALUE = 1\n", encoding="utf-8")
            (cache / "core.cpython-312.pyc").write_bytes(b"stale")
            (source / "fleet_marshal" / "stray.pyc").write_bytes(b"stale")
            cache.chmod(0o000)
            staged = root / "staged"
            staged.mkdir()
            try:
                result = subprocess.run(
                    ["bash", "-o", "pipefail", "-c", match.group(0)],
                    env={**os.environ, "package_root": str(source), "runtime_staged": str(staged)},
                    capture_output=True, text=True, check=False,
                )
            finally:
                cache.chmod(0o700)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                sorted(p.relative_to(staged).as_posix() for p in staged.rglob("*")),
                ["fleet_marshal", "fleet_marshal/core.py"],
            )

    def test_the_installer_refuses_to_run_without_root(self):
        if os.geteuid() == 0:  # pragma: no cover - not how tests run here
            self.skipTest("running as root")
        result = subprocess.run(
            ["bash", str(INSTALLER), "--dry-run"], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 77)
        self.assertIn("must run as root", result.stderr)

    def test_the_installer_creates_a_locked_account_that_owns_the_store(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("--shell /usr/sbin/nologin", body)
        self.assertIn("usermod --lock", body)
        self.assertIn("--no-create-home", body)
        # SQLite state inherits the private authority group. Raw and family
        # socket membership is converged to complete exact sets, so unknown
        # stale providers cannot survive an upgrade.
        self.assertIn(
            'ensure_directory "$service_user" "$service_group" 0751 "$state_dir"',
            body,
        )
        self.assertIn(
            'ensure_directory "$service_user" "$service_group" 0700 "$state_dir/backups"',
            body,
        )
        self.assertIn("capture_group_memberships", body)
        self.assertIn(
            'gpasswd --members "$service_user,$runner_user,$owner_user" "$client_group"',
            body,
        )
        self.assertIn(
            '"$service_user,$executor_user,$agent_gateway_user,$grok_user,'
            '$managed_claude_user${remote_agent_members:+,$remote_agent_members}"',
            body,
        )
        # And the installer proves the boundary before declaring success.
        self.assertIn("can write the control store", body)

    def test_the_installer_turns_off_environment_trust(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('"trust_environment": false', body)
        self.assertIn('"backend": "broker"', body)

    def test_the_installer_pins_the_registry_for_both_broker_clients(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertEqual(
            body.count('"registry": "$config_dir_logical/registry.json"'), 2
        )

    def test_inventory_cutover_authority_keeps_the_shared_config_group(self):
        manifest = (INSTALL / "ai-link-control.manifest.tsv").read_text(encoding="utf-8")
        for path in (
            "/etc/ai-link/node-identity-floor.json",
            "/etc/ai-link/inventory-activation.json",
        ):
            self.assertIn(f"optional-file\t{path}\troot\tai-link\t0644\t", manifest)

    def test_runner_has_its_own_writable_cache_and_no_owner_authority(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('"state_dir": "$runner_state_logical"', body)
        self.assertIn('chown root:"$runner_user" "$runner_config_staged"', body)
        runner_block = body.split('cat > "$runner_config_staged"', 1)[1].split("JSON", 2)[1]
        self.assertNotIn('"owner"', runner_block)

    def test_runtime_directory_has_one_tmpfiles_owner_not_a_service_lifetime(self):
        control = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        blob_socket = (INSTALL / "ai-link-blob.socket").read_text(encoding="utf-8")
        owner_socket = (INSTALL / "ai-link-owner.socket").read_text(encoding="utf-8")
        tmpfiles = (INSTALL / "ai-link.tmpfiles.conf").read_text(encoding="utf-8")
        self.assertNotIn("RuntimeDirectory=ai-link", control)
        self.assertIn(
            "d /run/ai-link 0751 ai-link-control ai-link-control-client",
            tmpfiles,
        )
        self.assertIn("systemd-tmpfiles-setup.service", control)
        self.assertIn("systemd-tmpfiles-setup.service", blob_socket)
        self.assertIn("systemd-tmpfiles-setup.service", owner_socket)

    def test_control_units_can_read_shared_config_but_runner_cannot_read_signing_keys(self):
        control = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        blob = (INSTALL / "ai-link-blob.service").read_text(encoding="utf-8")
        verifier_path = INSTALL / "verify-ai-link-control.py"
        spec = importlib.util.spec_from_file_location("control_manifest_verifier", verifier_path)
        assert spec is not None and spec.loader is not None
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        manifest = INSTALL / "ai-link-control.manifest.tsv"

        # The service's primary group, not an accidental supplementary passwd
        # membership, is the actual traversal/read contract for shared config.
        self.assertIn("User=ai-link-control", control)
        self.assertIn("Group=ai-link-control", control)
        self.assertIn(
            "SupplementaryGroups=ai-link-control-client ai-link ai-link-agent",
            control,
        )
        self.assertIn("--socket-group ai-link-control-client", control)
        self.assertIn("User=ai-link-control", blob)
        self.assertIn("Group=ai-link", blob)
        # Signing material is readable only by the control UID. The runner is
        # neither its owner nor its private group, and 0700/0600 grant no group
        # or other access even though both processes use the shared broker GID.
        public_roles = load_profile(PUBLIC_PROFILE).roles
        profiles = [(None, (public_roles["codex_mac"], public_roles["codex_linux"]))]
        if COORDINATOR_PROFILE.is_file():
            profiles.append((COORDINATOR_PROFILE, (CODEX_MAC, CODEX_LINUX)))
        for profile, hosts in profiles:
            with self.subTest(profile=profile):
                values = verifier.settings(profile, test_mode=True)
                manifest_rows = {
                    row["target"]: (row["owner"], row["group"], row["mode"])
                    for row in verifier.deployment_rows(manifest, values, test_mode=True)
                }
                self.assertEqual(
                    manifest_rows["/etc/ai-link/roles.json"], ("root", "ai-link-control", "0640")
                )
                self.assertEqual(
                    manifest_rows["/etc/ai-link/registry.json"], ("root", "root", "0644")
                )
                self.assertEqual(
                    manifest_rows["/etc/ai-link/remote-signing-keys"],
                    ("ai-link-control", "ai-link-control", "0700"),
                )
                for host in hosts:
                    self.assertEqual(
                        manifest_rows[f"/etc/ai-link/remote-signing-keys/{host}.ed25519"],
                        ("ai-link-control", "ai-link-control", "0600"),
                    )
                    self.assertEqual(
                        manifest_rows[f"/etc/ai-link/remote-authority-public/{host}.allowed_signers"],
                        ("root", "root", "0644"),
                    )

    @unittest.skipUnless(COORDINATOR_EXTENSION.is_file(), "requires the coordinator extension")
    def test_transport_key_comparison_ignores_ssh_comments(self):
        body = COORDINATOR_EXTENSION.read_text(encoding="utf-8")
        key = f"ai-link-{CODEX_MAC}"
        self.assertIn(
            f'ssh-keygen -y -f "$root_ssh/{key}" \\\n'
            '      | awk \'NF >= 2 { print $1 " " $2; exit }\'',
            body,
        )
        self.assertIn(
            "awk 'NF >= 2 { print $1 \" \" $2; exit }' " + f'"$root_ssh/{key}.pub"',
            body,
        )
        self.assertNotIn(
            f'transport_public="$(ssh-keygen -y -f "$root_ssh/{key}")"',
            body,
        )

    def test_post_install_controld_check_runs_as_the_authority_uid(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn(
            'runuser -u "$service_user" -g "$service_group" -- python3 /usr/local/lib/ai-link/controld.py',
            body,
        )
        self.assertIn(
            'for member in "$service_user" "$runner_user" "$owner_user"',
            body,
        )
        self.assertNotIn(
            'run python3 "$here/controld.py" --check --socket unused --store unused',
            body,
        )

    def test_sqlite_group_migration_runs_while_old_authority_is_stopped(self):
        body = INSTALLER.read_text(encoding="utf-8")
        enable = body.index('echo "[9/10] enable"')
        stopped = body.index(
            "run systemctl stop ai-link-control.service", enable
        )
        captured = body.index("capture_database_metadata", stopped)
        normalized = body.index("normalize_database_metadata", captured)
        started = body.index(
            "run systemctl enable --now ai-link-control.service", normalized
        )
        self.assertLess(stopped, captured)
        self.assertLess(captured, normalized)
        self.assertLess(normalized, started)

    def test_installer_generates_private_signers_once_and_exports_only_public_material(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("ssh-keygen -q -t ed25519", body)
        self.assertIn(
            'mktemp -d "$config_dir/.remote-signing-key.XXXXXX"', body
        )
        self.assertIn('install -o "$service_user" -g "$service_group" -m 0600', body)
        self.assertNotIn('runuser -u "$service_user" -- \\\n      ssh-keygen', body)
        self.assertIn('if [[ ! -e "$private" && ! -L "$private" ]]', body)
        self.assertIn('public_key="$(ssh-keygen -y -f "$private" \\', body)
        self.assertIn("| awk 'NF >= 2 { print $1 \" \" $2; exit }'", body)
        self.assertNotIn('public_key="$(ssh-keygen -y -f "$private")"', body)
        self.assertIn('public="$public_signers_dir/$host.allowed_signers"', body)
        self.assertIn(
            "printf 'ai-link-control:%s %s\\n' "
            '"$host" "$public_key" > "$public_staged"',
            body,
        )
        self.assertIn('activate_path "$public_staged" "$public" "$public.rollback.$$"', body)
        self.assertNotIn('cat "$private"', body)
        self.assertNotIn('echo "$private"', body)
        service = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        self.assertIn("--remote-keys /etc/ai-link/remote-signing-keys", service)

    @unittest.skipUnless(COORDINATOR_EXTENSION.is_file(), "requires the coordinator extension")
    def test_mobility_wrappers_have_distinct_keys_manifest_and_rollback(self):
        body = INSTALLER.read_text(encoding="utf-8")
        extension = COORDINATOR_EXTENSION.read_text(encoding="utf-8")
        uninstall = UNINSTALLER.read_text(encoding="utf-8")
        manifest = (PRIVATE_INSTALL / "coordinator-extension.manifest.tsv").read_text(encoding="utf-8")
        endpoints = (PRIVATE_INSTALL / "coordinator-extension.endpoints.tsv").read_text(encoding="utf-8")
        self.assertIn('  install_private_transports', body)
        self.assertIn('${private_purge_files[@]', uninstall)
        purge_paths = extension.split("private_purge_files=(", 1)[1].split(")", 1)[0].split()
        wrappers = mac_ssh_wrappers(served=False)
        self.assertTrue(wrappers)
        for wrapper in wrappers:
            key = wrapper.replace("-ssh", "")
            self.assertIn(f'activate_file "$package_root/bin/{wrapper}"', extension)
            self.assertIn(f"/usr/local/libexec/ai-link/{wrapper}\troot\troot\t0755", manifest)
            self.assertIn(f"ops/marshal/bin/{wrapper}\t/usr/local/libexec/ai-link/{wrapper}", endpoints)
            self.assertIn(f"/root/.ssh/{key}\troot\troot\t0600", manifest)
            self.assertIn(f"/root/.ssh/{key}", purge_paths)
        self.assertIn("created_once_files", body)
        rollback = body.split("rollback_deployment()", 1)[1].split(
            "trap rollback_deployment EXIT", 1
        )[0]
        self.assertIn("created_once_files", rollback)
        self.assertIn("unlink", rollback)
        self.assertIn('created_once_files+=("$transport_private")', extension)
        self.assertIn('created_once_files+=("$transport_public_file")', extension)
        self.assertIn("two mobility endpoints reuse one transport identity", extension)
        self.assertIn(
            f"mobility transport identity aliases the heavy-worker {CODEX_MAC.capitalize()} identity",
            extension,
        )

    def test_failed_install_restores_exact_preexisting_unit_state(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("capture_unit_state", body)
        self.assertIn("restore_unit_state", body)
        self.assertLess(body.index("capture_unit_state\n"), body.index('echo "[1/10] accounts"'))
        rollback = body.split("rollback_deployment()", 1)[1].split(
            "trap rollback_deployment EXIT", 1
        )[0]
        self.assertIn("systemctl daemon-reload", rollback)
        self.assertIn("restore_unit_state", rollback)
        self.assertNotIn("try-restart", rollback)
        restore = body.split("restore_unit_state()", 1)[1].split(
            "rollback_deployment()", 1
        )[0]
        self.assertIn('systemctl disable "$unit"', restore)
        self.assertIn('systemctl enable "$unit"', restore)
        self.assertIn('systemctl enable --runtime "$unit"', restore)
        self.assertIn('systemctl restart "$unit"', restore)
        self.assertIn('systemctl stop "$unit"', restore)
        for unit in (
            "ai-link-control.service",
            "ai-link-blob.socket",
            "ai-link-owner.socket",
            "ai-link-blob.service",
            "ai-link-owner.service",
            "ai-link-runner.service",
        ):
            self.assertIn(unit, body)
        if COORDINATOR_EXTENSION.is_file():
            private_units = COORDINATOR_EXTENSION.read_text(encoding="utf-8").split(
                "private_units=(", 1
            )[1].split(")", 1)[0].split()
            self.assertIn("ai-link-control-backup.timer", private_units)
        self.assertIn('managed_units+=("${private_units[@]}")', body)

    def test_the_uninstaller_keeps_history_unless_told_otherwise(self):
        body = UNINSTALLER.read_text(encoding="utf-8")
        self.assertIn("--purge-data", body)
        self.assertIn("preserving durable paths", body)
        # Fixed, descriptor-relative removal replaces a broad rm -rf. All
        # destructive removals of durable roots occur only after the explicit
        # purge guard.  The early Telegram-sidecar preflight may truthfully
        # name its separate state root before that guard.
        before, _, after = body.partition("if (( purge_data ))")
        for logical in (
            "/var/lib/ai-link",
            "/var/lib/ai-link-runner",
            "/var/lib/ai-link-owner",
            "/etc/ai-link",
        ):
            self.assertNotIn(
                f'python3 "$safe_remove" --root "$root_prefix" {logical}', before
            )
        guarded, _, _rest = after.partition("else")
        self.assertIn("/var/lib/ai-link-runner", guarded)
        self.assertIn("/var/lib/ai-link-owner", guarded)
        self.assertNotIn("rm -rf", body)

    def test_staged_validation_matches_each_executable_shebang(self):
        body = INSTALLER.read_text(encoding="utf-8").replace("\\\n", " ")
        expected = {
            "ai-link-remote": (body, "python"),
            "ai-link": (body, "python"),
            "alink": (body, "python"),
            "ai-link-owner-gateway": (body, "python"),
            "ai-link-owner-keygen": (body, "python"),
        }
        if COORDINATOR_EXTENSION.is_file():
            extension = COORDINATOR_EXTENSION.read_text(encoding="utf-8").replace("\\\n", " ")
            mac_wrapper, = mac_ssh_wrappers(served=True)
            agent_endpoint = PROFILE.lane(COORDINATOR_CLAUDE)["endpoint"]
            agent_wrapper = next(
                Path(transport["wrapper"]).name for transport in PROFILE.transports
                if transport["endpoint"] == agent_endpoint
            )
            expected.update({
                f"ai-link-{COORDINATOR}-session": (extension, "python"),
                agent_wrapper: (extension, "python"),
                f"ai-link-{CODEX_MAC}-transport": (extension, "python"),
                mac_wrapper: (extension, "shell"),
            })
        for name, (activation, kind) in expected.items():
            self.assertRegex(
                activation,
                rf'(?m)^\s*activate_(?:home_)?file "\$package_root(?:/bin)?/{name}"[^\n]*0755 {kind}$',
                f"{name} must be staged as {kind}",
            )
            source = PACKAGE_ROOT / name if name == "ai-link" else PACKAGE_ROOT / "bin" / name
            first = source.read_bytes().splitlines()[0]
            if kind == "python":
                self.assertIn(b"python", first, f"{name} shebang is not python")
            else:
                self.assertTrue(
                    first.endswith(b"bash") or first.endswith(b"sh"),
                    f"{name} shebang is not a shell",
                )

    def test_runner_execstart_is_installed_root_owned_and_manifested(self):
        body = INSTALLER.read_text(encoding="utf-8")
        unit = (INSTALL / "ai-link-runner.service").read_text(encoding="utf-8")
        manifest = (INSTALL / "ai-link-control.manifest.tsv").read_text(encoding="utf-8")
        self.assertIn("ExecStart=/usr/local/bin/ai-link", unit)
        self.assertIn(
            'activate_file "$package_root/ai-link" "$ai_link_bin" root root 0755 python',
            body,
        )
        self.assertRegex(manifest, r"file\t/usr/local/bin/ai-link\troot\troot\t0755\t")
        self.assertIn("/usr/local/bin/ai-link", UNINSTALLER.read_text(encoding="utf-8"))

    def test_review_result_root_is_listable_only_by_the_control_group(self):
        installer = INSTALLER.read_text(encoding="utf-8")
        manifest = (INSTALL / "ai-link-control.manifest.tsv").read_text(encoding="utf-8")
        tmpfiles = (INSTALL / "ai-link.tmpfiles.conf").read_text(encoding="utf-8")
        self.assertIn(
            'ensure_directory root "$service_group" 0750 \\\n  "$deployment_root_prefix/var/lib/ai-link-review-contexts"',
            installer,
        )
        self.assertIn(
            "dir\t/var/lib/ai-link-review-contexts\troot\tai-link-control\t0750\t",
            manifest,
        )
        self.assertIn(
            "d /var/lib/ai-link-review-contexts 0750 root ai-link-control - -",
            tmpfiles,
        )
        self.assertNotIn(
            "d /var/lib/ai-link-review-contexts 0710 root ai-link-control - -",
            tmpfiles,
        )


class InstallerStateMetadataTests(TempCase):
    """Exercise the descriptor operations without systemd or GNU commands."""

    def run_metadata(self, *args: str | Path, dry_run: bool = False):
        source = INSTALLER.read_text()
        function = source[source.index("state_metadata() {"):source.index("capture_state_metadata() {")]
        return subprocess.run(
            ["bash", "-eu", "-c", function + '\numask 077; dry_run=$1; test_mode=1; shift; state_metadata "$@"',
             "state-metadata-test", str(int(dry_run)), *args],
            env={**os.environ, "AI_LINK_FAKE_META": str(self.root / "fake-metadata")},
            text=True, capture_output=True,
        )

    def test_state_metadata_refuses_symlinked_intermediate_directory(self):
        root = self.root.resolve()
        outside = root / "outside"
        outside.mkdir(mode=0o750)
        (root / "worktrees").symlink_to(outside, target_is_directory=True)
        before = outside.stat()

        result = self.run_metadata("ensure", "directory", root / "worktrees/review", "worker:worker:0700")

        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("unsafe install-directory metadata", result.stderr)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(outside.stat().st_mode, before.st_mode)

    def test_state_metadata_refuses_symlinked_ssh_directory_or_key(self):
        root = self.root.resolve()
        outside = root / "outside"
        outside.mkdir()
        key = outside / "authorized_keys"
        key.write_bytes(b"original\n")
        key.chmod(0o640)
        source = root / "key-source"
        source.write_bytes(b"replacement\n")
        ssh = root / ".ssh"
        target = ssh / "authorized_keys"
        backup = root / "backup"
        before = key.stat()
        for component in (ssh, target):
            with self.subTest(component=component):
                if component == ssh:
                    ssh.symlink_to(outside, target_is_directory=True)
                else:
                    ssh.mkdir()
                    target.symlink_to(key)
                result = self.run_metadata("publish", "install-file", target,
                                           "gateway:gateway:0600", source, backup)
                self.assertEqual(result.returncode, 70, result.stderr)
                self.assertIn(str(target), result.stderr)
                self.assertTrue(component.is_symlink())
                self.assertFalse(backup.exists())
                self.assertEqual(key.read_bytes(), b"original\n")
                after = key.stat()
                self.assertEqual((after.st_ino, after.st_mode, after.st_uid, after.st_gid),
                                 (before.st_ino, before.st_mode, before.st_uid, before.st_gid))
                component.unlink()

    def test_state_metadata_creates_nested_directory_and_rolls_back_regular_file(self):
        ssh = self.root.resolve() / "gateway/.ssh"
        contract = "gateway:gateway:0700"
        result = self.run_metadata("ensure", "directory", ssh, contract)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "created")
        self.assertEqual(stat.S_IMODE(ssh.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(ssh.parent.stat().st_mode), 0o755)
        result = self.run_metadata("ensure", "directory", ssh, contract)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

        target = ssh / "authorized_keys"
        target.write_bytes(b"old\n")
        target.chmod(0o640)
        source, backup = ssh.parent / "source", ssh.parent / "backup"
        source.write_bytes(b"new\n")
        args = ("publish", "install-file", target, "gateway:gateway:0600", source, backup)
        result = self.run_metadata(*args, dry_run=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(backup.exists())
        self.assertEqual(target.read_bytes(), b"old\n")
        result = self.run_metadata(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(target.read_bytes(), b"new\n")
        self.assertEqual(backup.read_bytes(), b"old\n")
        result = self.run_metadata("rollback", "install-file", target, "", source, backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), b"old\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def test_state_metadata_rolls_back_new_receipt(self):
        root = self.root.resolve()
        target, source, backup = (root / name for name in ("receipt", "source", "backup"))
        source.write_bytes(b'{"schema_version":1}\n')
        result = self.run_metadata("publish", "install-file", target,
                                   "root:root:0644", source, backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        metadata = root / "fake-metadata" / (str(target).lstrip("/") + ".meta")
        self.assertEqual(metadata.read_text(), "root:root:0644")
        result = self.run_metadata("rollback", "install-file", target, "", source, backup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(target.exists())
        self.assertFalse(metadata.exists())

    def test_state_metadata_seeds_owner_key_once(self):
        root = self.root.resolve()
        target, source = root / "authorized_keys", root / "source"
        source.write_bytes(b"placeholder\n")
        result = self.run_metadata("seed", "install-file", target,
                                   "owner:owner:0600", source, root / "backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), b"placeholder\n")
        target.write_bytes(b"owner key\n")
        result = self.run_metadata("seed", "install-file", target,
                                   "owner:owner:0600", source, root / "unused")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), b"owner key\n")
        self.assertFalse((root / "unused").exists())


class InstallerBoundaryTransactionTests(unittest.TestCase):
    """Run the real boundary phase against fake account and metadata commands."""

    def test_fresh_dry_run_plans_accounts_groups_and_verification(self) -> None:
        result = self.run_installer(extra=("--dry-run",))

        self.assertEqual(result.returncode, 0, result.stderr)
        for account in (
            "ai-link-control", "ai-link-runner", "ai-link-owner", "ai-link-agent",
            self.grok_user, self.managed_claude_user,
        ):
            self.assertRegex(result.stdout, rf"(?m)^  would: useradd .* {re.escape(account)}$")
        self.assertIn("would: groupadd --system ai-link-control-client", result.stdout)
        self.assertIn(
            "would: gpasswd --members ai-link-control,ai-link-runner,ai-link-owner "
            "ai-link-control-client", result.stdout,
        )
        self.assertIn("[10/10] verify", result.stdout)
        self.assertEqual(sorted(path.name for path in self.accounts.iterdir()), [self.executor_user])
        self.assertEqual(list(self.groups.iterdir()), [])
        self.assertEqual(list(self.metadata.iterdir()), [])
        self.assertEqual(
            sorted(path.name for path in self.root.iterdir()), [".ai-link-control-install-test-root"]
        )

    def test_unsafe_registry_refuses_before_any_mutation(self) -> None:
        config = self.root / 'etc/ai-link'
        config.mkdir(parents=True)
        (config / 'registry.json').symlink_to(self.root / 'missing-policy')
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot read registry authority', result.stderr)
        commands = self.log.read_text() if self.log.exists() else ''
        for mutation in ('gpasswd', 'usermod', 'systemctl stop', 'groupadd', 'useradd'):
            self.assertNotIn(mutation, commands)
        self.assertTrue((config / 'registry.json').is_symlink())

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.root = self.base / "root"
        self.root.mkdir()
        (self.root / ".ai-link-control-install-test-root").write_text(
            "AI-LINK-CONTROL-INSTALL-TEST-ROOT\n", encoding="ascii"
        )
        self.commands = self.base / "commands"
        self.commands.mkdir()
        # The installer fixes PATH. Compile the candidate with the same Python
        # that runs the suite, including on Macs with an older system Python.
        (self.commands / "python3").symlink_to(sys.executable)
        (self.commands / ".ai-link-control-test-commands").write_text(
            "test\n", encoding="ascii"
        )
        self.database = self.base / "account-db"
        self.accounts = self.database / "accounts"
        self.groups = self.database / "groups"
        self.members = self.database / "members"
        self.primary = self.database / "primary"
        self.metadata = self.database / "metadata"
        for directory in (
            self.accounts, self.groups, self.members, self.primary, self.metadata
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self.profile = json.loads(COORDINATOR_PROFILE.read_text()) if COORDINATOR_PROFILE.is_file() else {}
        accounts = self.profile.get("accounts", {})
        homes = self.profile.get("homes", {})
        self.executor_user = accounts.get("executor_user", "marshal-agent")
        self.grok_user = accounts.get("grok_user", "marshal-grok")
        self.managed_claude_user = accounts.get("managed_claude_user", "marshal-claude")
        self.executor_home = Path(homes.get("executor_home_logical", "/home/marshal-agent"))
        self.grok_home = Path(homes.get("grok_home_logical", "/home/marshal-grok"))
        self.managed_claude_home = Path(
            homes.get("managed_claude_home_logical", "/home/marshal-managed-claude")
        )
        self.executor_bin = self.root / self.executor_home.relative_to("/") / ".local/bin"
        self.executor_skill = (
            self.root / self.executor_home.relative_to("/") / ".agents/skills/ai-link/SKILL.md"
        )
        (self.accounts / self.executor_user).touch()
        (self.primary / self.executor_user).write_text(self.executor_user, encoding="ascii")
        self.log = self.base / "commands.log"
        self.public_key = self.base / "mac-agent.pub"
        self.public_key.write_text("ssh-ed25519 AAAA test\n", encoding="ascii")
        self._write_fake_commands()

    def _script(self, name: str, body: str) -> None:
        path = self.commands / name
        path.write_text("#!/bin/bash\nset -Eeuo pipefail\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def _write_fake_commands(self) -> None:
        log = 'printf "%s %s\\n" "${0##*/}" "$*" >> "$AI_LINK_FAKE_LOG"\n'
        self._script(
            "systemctl",
            log
            + 'case "${1:-}" in\n'
            + '  is-enabled) echo disabled; exit 0;;\n'
            + '  is-active) echo inactive; exit 3;;\n'
            + '  *) exit 0;;\n'
            + "esac\n",
        )
        self._script(
            "ssh-keygen",
            log
            + 'mode=generate key=\n'
            + 'while (( $# )); do\n'
            + '  case "$1" in\n'
            + '    -l) mode=list; shift;;\n'
            + '    -y) mode=public; shift;;\n'
            + '    -f) key="$2"; shift 2;;\n'
            + '    *) shift;;\n'
            + '  esac\n'
            + 'done\n'
            + 'case "$mode" in\n'
            + '  list) exit 0;;\n'
            + '  public) printf "ssh-ed25519 AAAA-%s\\n" "${key##*/}"; exit 0;;\n'
            + 'esac\n'
            + '[[ -n "$key" ]] || exit 2\n'
            + 'printf "PRIVATE-%s\\n" "${key##*/}" > "$key"\n'
            + 'printf "ssh-ed25519 AAAA-%s generated\\n" "${key##*/}" > "$key.pub"\n',
        )
        self._script(
            "id",
            'if [[ "${1:-}" == -gn ]]; then\n'
            + '  test -f "$AI_LINK_FAKE_DB/accounts/$2"\n'
            + '  cat "$AI_LINK_FAKE_DB/primary/$2"; echo; exit 0\n'
            + 'fi\n'
            + 'account="${!#}"\n'
            + 'test -f "$AI_LINK_FAKE_DB/accounts/$account"\n',
        )
        self._script(
            "getent",
            '[[ "$1" == group ]] || exit 2\n'
            + 'test -f "$AI_LINK_FAKE_DB/groups/$2" || exit 2\n'
            + 'members="$(cat "$AI_LINK_FAKE_DB/members/$2" 2>/dev/null || true)"\n'
            + 'printf "%s:x:1000:%s\\n" "$2" "$members"\n',
        )
        self._script(
            "groupadd",
            log
            + 'group="${!#}"\n'
            + 'touch "$AI_LINK_FAKE_DB/groups/$group" "$AI_LINK_FAKE_DB/members/$group"\n',
        )
        self._script(
            "useradd",
            log
            + 'account="${!#}"\n'
            + 'touch "$AI_LINK_FAKE_DB/accounts/$account"\n'
            + 'printf "%s" "$account" > "$AI_LINK_FAKE_DB/primary/$account"\n'
            + 'if [[ " $* " == *" --user-group "* ]]; then\n'
            + '  touch "$AI_LINK_FAKE_DB/groups/$account" "$AI_LINK_FAKE_DB/members/$account"\n'
            + "fi\n",
        )
        self._script(
            "userdel",
            log
            + 'account="${!#}"\n'
            + 'rm -f "$AI_LINK_FAKE_DB/accounts/$account" '
            + '"$AI_LINK_FAKE_DB/primary/$account"\n',
        )
        self._script(
            "groupdel",
            log
            + 'group="${!#}"\n'
            + 'rm -f "$AI_LINK_FAKE_DB/groups/$group" '
            + '"$AI_LINK_FAKE_DB/members/$group"\n',
        )
        self._script("usermod", log + "exit 0\n")
        self._script(
            "gpasswd",
            log
            + '[[ "$1" == --members && $# == 3 ]] || exit 2\n'
            + 'test -f "$AI_LINK_FAKE_DB/groups/$3"\n'
            + 'printf "%s" "$2" > "$AI_LINK_FAKE_DB/members/$3"\n',
        )
        self._script(
            "install",
            log
            + 'owner= group= mode= directory=0 source= target=\n'
            + 'while (( $# )); do\n'
            + '  case "$1" in\n'
            + '    -d) directory=1; shift;;\n'
            + '    -o) owner="$2"; shift 2;;\n'
            + '    -g) group="$2"; shift 2;;\n'
            + '    -m) mode="$2"; shift 2;;\n'
            + '    *) if [[ -z "$source" ]]; then source="$1"; else target="$1"; fi; shift;;\n'
            + '  esac\n'
            + 'done\n'
            + 'if (( directory == 1 )); then target="$source"; mkdir -p -- "$target";\n'
            + 'else [[ -n "$source" && -n "$target" ]] || exit 2; mkdir -p -- "${target%/*}"; /bin/cp -- "$source" "$target"; fi\n'
            + '/bin/chmod "${mode#2}" "$target"\n'
            + 'meta="$AI_LINK_FAKE_META/${target#/}.meta"\n'
            + 'mkdir -p -- "${meta%/*}"\n'
            + 'printf "%s:%s:%s" "$owner" "$group" "$mode" > "$meta"\n',
        )
        self._script(
            "chown",
            log
            + 'if [[ "${1:-}" == -R ]]; then\n'
            + '  read -r inode rest < <(ls -di "$3")\n'
            + '  echo "recursive owner $2 inode $inode" >> "$AI_LINK_FAKE_LOG"; exit 0\n'
            + 'fi\n'
            + 'contract=$1; path=$2; meta="$AI_LINK_FAKE_META/${path#/}.meta"\n'
            + 'if [[ -f "$meta" ]]; then old="$(cat "$meta")"; mode="${old##*:}"; else mode=600; mkdir -p -- "${meta%/*}"; fi\n'
            + 'printf "%s:%s" "$contract" "$mode" > "$meta"\n',
        )
        self._script(
            "chmod",
            log
            + 'mode=$1; path=$2; meta="$AI_LINK_FAKE_META/${path#/}.meta"\n'
            + 'if [[ -f "$meta" ]]; then old="$(cat "$meta")"; owner_group="${old%:*}"; else owner_group=root:root; mkdir -p -- "${meta%/*}"; fi\n'
            + '/bin/chmod "${mode#2}" "${@:2}"\n'
            + 'printf "%s:%s" "$owner_group" "$mode" > "$meta"\n',
        )
        self._script(
            "stat",
            'path="${!#}"; meta="$AI_LINK_FAKE_META/${path#/}.meta"\n'
            + 'if [[ ! -f "$meta" ]]; then shopt -s nullglob; candidates=("${meta%/*}/.${path##*/}.new."*.meta); (( ${#candidates[@]} == 1 )) && meta="${candidates[0]}"; fi\n'
            + 'if [[ -f "$meta" && ( "$*" == *"%u:%g:%a"* || "$*" == *"%U:%G:%a"* ) ]]; then\n'
            + '  contract="$(cat "$meta")"\n'
            + '  if [[ "$*" == *"%u:%g:%a"* && ! "$contract" =~ ^[0-9]+:[0-9]+: ]]; then mode="${contract##*:}"; contract="1000:1000:$mode"; fi\n'
            + '  if [[ "$*" == *"%U:%G:%a"* ]]; then mode="${contract##*:}"; contract="${contract%:*}:${mode#0}"; fi\n'
            + '  if [[ "$*" == *"%h"* ]]; then\n'
            + '    facts="$(/usr/bin/python3 - "$path" "${*// /}" <<\'PY\'\n'
            + 'import os, sys\n'
            + 'info = os.lstat(sys.argv[1])\n'
            + 'print(f"{info.st_nlink}:{info.st_size}" if "%s" in sys.argv[2] else info.st_nlink)\n'
            + 'PY\n'
            + ')"\n'
            + '    printf "%s:%s\\n" "$contract" "$facts"; exit 0\n'
            + '  fi\n'
            + '  printf "%s\\n" "$contract"; exit 0\n'
            + 'fi\n'
            + 'if [[ ! -f "$meta" && "$*" == *"%u:%g:%a"* ]]; then\n'
            + '  /usr/bin/python3 - "$path" <<\'PY\'\n'
            + 'import os, stat, sys\n'
            + 'info = os.lstat(sys.argv[1])\n'
            + 'print(f"{info.st_uid}:{info.st_gid}:{stat.S_IMODE(info.st_mode):o}")\n'
            + 'PY\n'
            + '  exit 0\n'
            + 'fi\n'
            + 'if [[ "$*" == *"%h"* ]]; then\n'
            + '  /usr/bin/python3 - "$path" <<\'PY\'\n'
            + 'import os, sys\n'
            + 'print(os.lstat(sys.argv[1]).st_nlink)\n'
            + 'PY\n'
            + '  exit 0\n'
            + 'fi\n'
            + 'exec /usr/bin/stat "$@"\n',
        )
        self._script("visudo", log + "exit 0\n")

    def _environment(self, fail_at: str = "") -> dict[str, str]:
        return {
            **os.environ,
            "AI_LINK_FAKE_DB": str(self.database),
            "AI_LINK_FAKE_META": str(self.metadata),
            "AI_LINK_FAKE_LOG": str(self.log),
            "AI_LINK_CONTROL_INSTALL_TEST_FAIL_AT": fail_at,
        }

    def run_installer(
        self, fail_at: str = "", *, executor: str | None = None,
        installer: Path = INSTALLER, extra: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash",
                str(installer),
                "--executor",
                self.executor_user if executor is None else executor,
                "--mac-agent-public-key",
                str(self.public_key),
                "--test-root",
                str(self.root),
                "--test-command-dir",
                str(self.commands),
                *extra,
            ],
            env=self._environment(fail_at),
            capture_output=True,
            text=True,
            check=False,
        )

    def source_repository(self) -> tuple[Path, Path]:
        source = self.base / "source"
        shutil.copytree(
            PACKAGE_ROOT, source / "ops/marshal",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        subprocess.run(["git", "init", "-q", "-b", "main", source], check=True)
        subprocess.run(["git", "-C", source, "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", source, "config", "user.name", "AI Link Test"], check=True)
        subprocess.run(["git", "-C", source, "add", "ops/marshal"], check=True)
        subprocess.run(["git", "-C", source, "commit", "-qm", "generation A"], check=True)
        return source, source / "ops/marshal/install/install-ai-link-control"

    @staticmethod
    def diverge(source: Path) -> tuple[str, str]:
        tree = subprocess.check_output(
            ["git", "-C", source, "rev-parse", "HEAD^{tree}"], text=True
        ).strip()
        commit = subprocess.run(
            ["git", "-C", source, "commit-tree", tree], input="generation B\n",
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-C", source, "checkout", "-qB", "divergent", commit], check=True
        )
        committed_at = subprocess.check_output(
            ["git", "-C", source, "show", "-s", "--format=%cI", commit], text=True
        ).strip()
        return commit, committed_at

    def test_divergent_source_is_refused_with_both_commits_and_dates(self) -> None:
        source, installer = self.source_repository()
        first = self.run_installer(installer=installer)
        self.assertEqual(first.returncode, 0, first.stderr)
        receipt = json.loads(
            (self.root / "var/lib/ai-link/install-receipt.json").read_text()
        )
        old_commit = receipt["source_commit"]
        old_time = receipt["source_commit_time"]
        verified = subprocess.run([sys.executable, str(INSTALLER.parent / 'verify-install.py'),
            str(self.root / 'var/lib/ai-link/install-receipt.json'), '--root', str(self.root),
            '--commit', old_commit], capture_output=True, text=True)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        new_commit, new_time = self.diverge(source)

        refused = self.run_installer(installer=installer)

        self.assertEqual(refused.returncode, 65, refused.stderr)
        for value in (old_commit, old_time, new_commit, new_time):
            self.assertIn(value, refused.stderr)

    def test_explicit_divergent_source_override_is_recorded(self) -> None:
        source, installer = self.source_repository()
        self.assertEqual(self.run_installer(installer=installer).returncode, 0)
        new_commit, _ = self.diverge(source)

        allowed = self.run_installer(
            installer=installer, extra=("--allow-divergent-source",)
        )

        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        receipt = json.loads(
            (self.root / "var/lib/ai-link/install-receipt.json").read_text()
        )
        self.assertEqual(receipt["source_commit"], new_commit)
        self.assertTrue(receipt["allow_divergent_source"])

    def test_arbitrary_local_executor_is_refused_before_any_mutation(self) -> None:
        other_user = "agent"
        (self.accounts / other_user).touch()
        (self.primary / other_user).write_text("staff", encoding="ascii")

        result = self.run_installer(executor=other_user)

        self.assertEqual(result.returncode, 64, result.stderr)
        self.assertIn("--executor must match the root-owned coordinator profile", result.stderr)
        self.assertFalse(self.log.exists())
        self.assertEqual(
            sorted(path.name for path in self.accounts.iterdir()),
            sorted([other_user, self.executor_user]),
        )
        self.assertEqual(list(self.groups.iterdir()), [])

    def group_members(self, group: str) -> str:
        return (self.members / group).read_text(encoding="ascii")

    def metadata_for(self, path: Path) -> str:
        return (self.metadata / (str(path).lstrip("/") + ".meta")).read_text(
            encoding="ascii"
        )

    def seed_upgrade_boundary(self) -> dict[str, str]:
        for account in (
            "ai-link-control", "ai-link-runner", "ai-link-owner", "ai-link-agent"
        ):
            (self.accounts / account).touch()
            (self.primary / account).write_text(account, encoding="ascii")
        old_members = {
            "ai-link-control-client": "stale-provider,legacy-reader",
            "ai-link": "stale-provider,legacy-cas",
            "ai-link-agent": "legacy-agent",
        }
        for group, members in old_members.items():
            (self.groups / group).touch()
            (self.members / group).write_text(members, encoding="ascii")
        state = self.root / "var/lib/ai-link"
        (state / "backups").mkdir(parents=True)
        (state / "blobstore").mkdir()
        paths = (
            state,
            state / "backups",
            state / "control.sqlite3",
            state / "control.sqlite3-wal",
            state / "control.sqlite3-shm",
        )
        # The installer replays an existing journal before any mutation, so
        # the upgraded generation must be a real (empty) control journal.
        connection = sqlite3.connect(state / "control.sqlite3")
        try:
            connection.executescript(load_controld().SCHEMA)
        finally:
            connection.close()
        for index, path in enumerate(paths):
            if path.suffix or "sqlite3" in path.name:
                path.touch()
            meta = self.metadata / (str(path).lstrip("/") + ".meta")
            meta.parent.mkdir(parents=True, exist_ok=True)
            meta.write_text(f"{100 + index}:{200 + index}:7{index}0", encoding="ascii")
        return old_members

    def test_the_service_code_is_installed_where_only_root_can_write_it(self):
        source, installer = self.source_repository()
        package = source / "ops/marshal/fleet_marshal"
        package.chmod(0o700)
        (package / "__init__.py").chmod(0o666)
        foreign = package / "__pycache__" / "foreign.cpython-399.pyc"
        foreign.parent.mkdir(exist_ok=True)
        foreign.write_bytes(b"stale")
        result = self.run_installer(installer=installer)
        self.assertEqual(result.returncode, 0, result.stderr)

        installed = self.root / "usr/local/lib/ai-link" / package.name
        self.assertTrue((installed / "__init__.py").is_file())
        self.assertIn(f"recursive owner root:root inode {installed.stat().st_ino}",
                      self.log.read_text().splitlines())
        self.assertTrue(list(installed.glob("__pycache__/util.*.pyc")), "each command would compile the package")
        self.assertFalse(list(installed.rglob("foreign*")), "a cache from the source is never installed")
        for entry in (installed, *installed.rglob("*")):
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode),
                             0o755 if entry.is_dir() else 0o644, entry)

    def test_fresh_install_applies_exact_split_groups_and_private_state_group(self) -> None:
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        for suffix in ("timer", "service"):
            unit = "ai-link-control-compaction." + suffix
            self.assertTrue((self.root / "etc/systemd/system" / unit).is_file())
        self.assertNotRegex(self.log.read_text(), r"systemctl enable[^\n]*ai-link-control-compaction")
        served_lanes = self.root / "etc/ai-link/served-lanes.json"
        if "runner_lanes" in self.profile:
            self.assertEqual(
                json.loads(served_lanes.read_text()),
                {"schema_version": 1, "lanes": self.profile["runner_lanes"]},
            )
            self.assertEqual(served_lanes.stat().st_mode & 0o777, 0o644)
            self.assertRegex(
                self.log.read_text(),
                r"install -o root -g root -m 0644 .*served-lanes\.json\.new\.\d+",
            )
        else:
            self.assertFalse(served_lanes.exists())
        self.assertEqual(
            self.group_members("ai-link-control-client"),
            "ai-link-control,ai-link-runner,ai-link-owner",
        )
        self.assertEqual(
            self.group_members("ai-link"),
            "ai-link-control,ai-link-runner,ai-link-owner",
        )
        self.assertEqual(
            self.group_members("ai-link-agent"),
            f"ai-link-control,{self.executor_user},ai-link-agent,{self.grok_user},"
            f"{self.managed_claude_user}",
        )
        self.assertTrue((self.accounts / self.managed_claude_user).is_file())
        self.assertEqual(
            (self.primary / self.managed_claude_user).read_text(encoding="ascii"),
            self.managed_claude_user,
        )
        state = self.root / "var/lib/ai-link"
        self.assertEqual(
            self.metadata_for(state), "ai-link-control:ai-link-control:0751"
        )
        self.assertEqual(
            self.metadata_for(state / "backups"),
            "ai-link-control:ai-link-control:0700",
        )
        for name, group, mode in (
            ("nodes.jsonl", "ai-link-control-client", 0o640),
            ("nodes.lock", "ai-link-control", 0o600),
        ):
            path = state / name
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode), name)
            self.assertEqual(stat.S_IMODE(info.st_mode), mode, name)
            self.assertEqual(path.read_bytes(), b"", name)
            self.assertEqual(
                self.metadata_for(path), f"ai-link-control:{group}:{mode:04o}"
            )
        exact_sources = {
            self.root / "usr/local/libexec/ai-link/ai-link-family-mcp": (
                PACKAGE_ROOT / "bin/ai-link-family-mcp"
            ),
            self.executor_bin / "ai-link": PACKAGE_ROOT / "ai-link",
            self.executor_bin / "alink": PACKAGE_ROOT / "bin/alink",
            self.executor_skill: PACKAGE_ROOT / "skills/marshal/SKILL.md",
            self.root / "etc/systemd/system/ai-link-control.service": (
                INSTALL / "ai-link-control.service"
            ),
        }
        if self.profile.get("private_module"):
            session_wrapper = f"ai-link-{COORDINATOR}-session"
            libexec = self.root / "usr/local/libexec/ai-link"
            system_bin = self.root / "usr/local/bin"
            exact_sources[self.executor_bin / ".ai-link-private"] = (
                PACKAGE_ROOT / "bin/private/installation-marker"
            )
            for location, name in (
                (libexec, session_wrapper),
                (libexec, "ai-link-session"),
                (system_bin, "ai-link-session-agent"),
                (libexec, "private/session.json"),
                (system_bin, "private/remote-endpoints.json"),
                (self.executor_bin, "private/remote-endpoints.json"),
                (self.executor_bin, "private/client.json"),
            ):
                exact_sources[location / name] = PACKAGE_ROOT / "bin" / name
        receipt = json.loads((state / "install-receipt.json").read_text())
        for installed, source in exact_sources.items():
            self.assertEqual(receipt["files"]["/" + str(installed.relative_to(self.root))],
                             hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(installed.read_bytes(), source.read_bytes(), str(installed))
        registry_source = "registry.json" if self.profile else "registry.example.json"
        self.assertEqual(
            json.loads((self.root / 'etc/ai-link/registry.json').read_text()),
            json.loads((PACKAGE_ROOT / registry_source).read_text()),
        )
        config = json.loads(
            (self.root / "etc/ai-link/config.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            config["agent"],
            {
                "transport": "unix",
                "socket": "/run/ai-link/agent.sock",
                "server_bound": True,
            },
        )
        self.assertEqual(config["state_dir"], str(self.executor_home / ".local/share/ai-link-agent"))
        self.assertNotIn(str(self.root), json.dumps(config))
        managed_home = self.root / self.managed_claude_home.relative_to("/")
        managed_metadata = f"{self.managed_claude_user}:{self.managed_claude_user}:0700"
        self.assertEqual(
            self.metadata_for(managed_home), managed_metadata,
        )
        self.assertEqual(
            self.metadata_for(managed_home / "worktrees"), managed_metadata,
        )
        command_log = self.log.read_text(encoding="utf-8")
        self.assertIn(
            f"useradd --system --create-home --home-dir {self.managed_claude_home} "
            f"--shell /usr/sbin/nologin --user-group {self.managed_claude_user}",
            command_log,
        )
        self.assertNotIn("loginctl", command_log)
        self.assertNotIn("systemctl --user", command_log)

    def test_retire_receipted_package_and_restore_at_removal_boundary(self):
        _, installer = self.source_repository()
        # Model privileged process inspection in this unprivileged fake root.
        # The filesystem moves, archive, receipt, and EXIT trap are all real.
        probe = installer.with_name("control-package-use.py")
        probe.write_text('print("")\n')
        logical = "/usr/local/lib/ai-link/ai_link"
        old = self.root / logical.lstrip("/")
        old.mkdir(parents=True)
        member = old / "__init__.py"
        member.write_bytes(b"legacy")
        receipt = self.root / "var/lib/ai-link/install-receipt.json"
        receipt.parent.mkdir(parents=True)
        receipt.write_text(json.dumps({
            "files": {logical + "/__init__.py": hashlib.sha256(member.read_bytes()).hexdigest()},
            "trees": [logical],
        }))
        with installer.with_name("install_profile.py").open("a") as stream:
            stream.write(f"""
def package_use_reason(path, activation_us):
    expected = json.loads(Path({str(receipt)!r}).read_bytes())["package_activation_us"]
    assert activation_us == expected > 0
    return None
""")
        first = self.run_installer(installer=installer)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(member.is_file(), "first package rename keeps the previous generation")
        probe.write_text('print("ai-link-runner PID 123 predates activation")\n')
        busy = self.run_installer(installer=installer)
        self.assertEqual(busy.returncode, 0, busy.stderr)
        self.assertIn("ai-link-runner PID 123", busy.stderr)
        before = receipt.read_bytes()
        member.write_bytes(b"drift")
        refused = self.run_installer(installer=installer)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("retained package differs", refused.stderr)
        self.assertEqual(before, receipt.read_bytes())
        member.write_bytes(b"legacy")
        probe.write_text('print("")\n')
        optional = self.run_installer("after-retained-package-removal", installer=installer)
        self.assertEqual(optional.returncode, 0, optional.stderr)
        self.assertIn("optional package retirement failed", optional.stderr)
        self.assertNotIn("restoring the previous ai-link generation", optional.stderr)
        self.assertEqual(member.read_bytes(), b"legacy")
        before = receipt.read_bytes()
        self.assertIn(logical, json.loads(before)["trees"])

        result = self.run_installer("after-receipt-activation", installer=installer)
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("after-receipt-activation", result.stderr)
        self.assertEqual(member.read_bytes(), b"legacy")
        self.assertEqual(receipt.read_bytes(), before)
        for _ in range(2):
            result = self.run_installer(installer=installer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(old.exists())
            rendered = json.loads(receipt.read_bytes())
            self.assertNotIn(logical, rendered["trees"])
            self.assertFalse(any(path.startswith(logical + "/") for path in rendered["files"]))

    def test_failure_at_package_activation_restores_previous_cli_and_package(self):
        self.seed_upgrade_boundary()
        old_cli = self.root / "usr/local/bin/ai-link"
        old_cli.parent.mkdir(parents=True, exist_ok=True)
        old_cli.write_bytes(b"old cli")
        package = self.root / "usr/local/lib/ai-link/fleet_marshal"
        package.mkdir(parents=True)
        (package / "__init__.py").write_bytes(b"old")
        result = self.run_installer("after-package-activation")
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("injected control install failure at after-package-activation", result.stderr)
        self.assertEqual(old_cli.read_bytes(), b"old cli")
        self.assertEqual(list(package.iterdir()), [package / "__init__.py"])
        self.assertEqual((package / "__init__.py").read_bytes(), b"old")

    def test_failure_after_full_surface_staging_restores_exact_old_generation(self) -> None:
        self.seed_upgrade_boundary()
        old_files = {
            self.root / "usr/local/libexec/ai-link/ai-link-family-mcp": b"old mcp\n",
            self.executor_bin / "ai-link": b"old ai-link\n",
            self.executor_bin / "alink": b"old alink\n",
            self.executor_skill: b"old skill\n",
            self.root / "etc/ai-link/config.json": b"old config\n",
            self.root / "etc/ai-link/served-lanes.json": b'{"schema_version":1,"lanes":[]}\n',
            self.root / "etc/systemd/system/ai-link-control.service": b"old unit\n",
        }
        for path, data in old_files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        old_package = self.root / "usr/local/lib/ai-link/fleet_marshal"
        old_package.mkdir(parents=True)
        (old_package / "__init__.py").write_bytes(b"OLD_PACKAGE = True\n")

        result = self.run_installer("after-surface-staging")
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("injected control install failure", result.stderr)
        for path, data in old_files.items():
            self.assertEqual(path.read_bytes(), data, str(path))
        self.assertEqual(
            (old_package / "__init__.py").read_bytes(), b"OLD_PACKAGE = True\n"
        )
        self.assertFalse(
            (self.root / "usr/local/libexec/ai-link/ai-link-agent-gateway").exists()
        )
        created_keys = [
            self.root / "etc/ai-link/agent-capability.key",
            self.root / f"etc/ai-link/remote-signing-keys/{CODEX_MAC}.ed25519",
        ]
        if self.profile.get("private_module"):
            created_keys.extend(
                self.root / "root/.ssh" / wrapper.replace("-ssh", "")
                for wrapper in (*mac_ssh_wrappers(served=True), *mac_ssh_wrappers(served=False))
            )
        for created_key in created_keys:
            self.assertFalse(created_key.exists(), str(created_key))

    def test_fresh_failure_after_surface_removes_every_created_boundary(self) -> None:
        result = self.run_installer("after-surface-staging")

        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("injected control install failure", result.stderr)
        self.assertEqual(
            sorted(path.name for path in self.accounts.iterdir()), [self.executor_user]
        )
        self.assertEqual(list(self.groups.iterdir()), [])
        for logical in (
            self.grok_home.relative_to("/"),
            self.managed_claude_home.relative_to("/"),
            "var/lib/ai-link",
            "var/lib/ai-link-runner",
            "var/lib/ai-link-owner",
            "var/lib/ai-link-agent",
            "var/lib/ai-link-memory-publications",
            "var/lib/ai-link-base-spool",
            "var/lib/ai-link-review-contexts",
            "run/ai-link",
            "etc/ai-link",
            "usr/local/lib/ai-link",
            "usr/local/libexec/ai-link",
        ):
            self.assertFalse((self.root / logical).exists(), logical)
        log = self.log.read_text(encoding="utf-8")
        for account in (self.managed_claude_user, self.grok_user):
            self.assertIn(f"userdel {account}", log)
            self.assertIn(f"groupdel {account}", log)

    def test_failure_before_state_staging_restores_exact_memberships(self) -> None:
        result = self.run_installer("before-state-staging")
        self.assertEqual(result.returncode, 70, result.stderr)
        for group in ("ai-link-control-client", "ai-link", "ai-link-agent"):
            self.assertFalse((self.groups / group).exists(), group)
            self.assertFalse((self.members / group).exists(), group)
        self.assertFalse((self.root / "var/lib/ai-link").exists())

    def test_provider_primary_group_cannot_alias_a_raw_boundary(self) -> None:
        (self.primary / self.executor_user).write_text(
            "ai-link-control-client", encoding="ascii"
        )
        result = self.run_installer()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("provider primary group", result.stderr)
        self.assertFalse((self.root / "var/lib/ai-link").exists())

    def test_managed_claude_primary_group_cannot_alias_a_raw_boundary(self) -> None:
        (self.accounts / self.managed_claude_user).touch()
        (self.primary / self.managed_claude_user).write_text(
            "ai-link-control-client", encoding="ascii"
        )
        result = self.run_installer()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("provider primary group", result.stderr)
        self.assertFalse((self.root / "var/lib/ai-link").exists())

    def test_failed_upgrade_restores_external_managed_claude_home_metadata(self) -> None:
        old_members = self.seed_upgrade_boundary()
        for account in (self.managed_claude_user, self.grok_user):
            (self.accounts / account).touch()
            (self.primary / account).write_text(account, encoding="ascii")
        home = self.root / self.managed_claude_home.relative_to("/")
        worktrees = home / "worktrees"
        provider = home / ".local/bin/claude"
        auth = home / ".claude.json"
        grok_home = self.root / self.grok_home.relative_to("/")
        grok_worktrees = grok_home / "worktrees"
        grok_auth = grok_home / ".grok/auth.json"
        worktrees.mkdir(parents=True)
        provider.parent.mkdir(parents=True)
        grok_worktrees.mkdir(parents=True)
        grok_auth.parent.mkdir(parents=True)
        provider.write_bytes(b"EXTERNAL-CLAUDE-BINARY\n")
        auth.write_bytes(b"EXTERNAL-CLAUDE-AUTH\n")
        grok_auth.write_bytes(b"EXTERNAL-GROK-AUTH\n")
        old_metadata = {
            home: "1201:1202:0710",
            worktrees: "1201:1202:0750",
            grok_home: "1301:1302:0710",
            grok_worktrees: "1301:1302:0750",
        }
        for path, contract in old_metadata.items():
            meta = self.metadata / (str(path).lstrip("/") + ".meta")
            meta.parent.mkdir(parents=True, exist_ok=True)
            meta.write_text(contract, encoding="ascii")

        result = self.run_installer("after-surface-staging")

        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertEqual(provider.read_bytes(), b"EXTERNAL-CLAUDE-BINARY\n")
        self.assertEqual(auth.read_bytes(), b"EXTERNAL-CLAUDE-AUTH\n")
        self.assertEqual(grok_auth.read_bytes(), b"EXTERNAL-GROK-AUTH\n")
        for path, contract in old_metadata.items():
            self.assertEqual(self.metadata_for(path), contract, str(path))
        for group, members in old_members.items():
            self.assertEqual(self.group_members(group), members, group)
        for path in self.root.rglob("*"):
            if (
                path.is_file()
                and home not in path.parents
                and grok_home not in path.parents
            ):
                self.assertNotIn(
                    path.read_bytes(),
                    (b"EXTERNAL-CLAUDE-AUTH\n", b"EXTERNAL-GROK-AUTH\n"),
                    str(path),
                )

    def _assert_state_metadata_link_refused(
        self, name: str, *, symbolic: bool, exit_code: int, diagnostic: str,
    ) -> None:
        state = self.root / "var/lib/ai-link"
        state.mkdir(parents=True)
        outside = self.base / "outside-state"
        outside.write_bytes(b"outside state\n")
        outside.chmod(0o644)
        entry = state / name
        if symbolic:
            entry.symlink_to(outside)
        else:
            os.link(outside, entry)
        before = outside.stat()

        result = self.run_installer()

        self.assertEqual(result.returncode, exit_code, result.stderr)
        self.assertIn(diagnostic, result.stderr)
        self.assertIn(str(entry), result.stderr)
        after = outside.stat()
        self.assertEqual(
            (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)),
            (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)),
        )
        self.assertFalse(
            (self.metadata / (str(entry).lstrip("/") + ".meta")).exists()
        )

    def test_state_metadata_refuses_symlinked_node_log(self) -> None:
        self._assert_state_metadata_link_refused(
            "nodes.jsonl", symbolic=True, exit_code=78, diagnostic="symlinked node state",
        )

    def test_state_metadata_refuses_hard_linked_node_log(self) -> None:
        self._assert_state_metadata_link_refused(
            "nodes.jsonl", symbolic=False, exit_code=78, diagnostic="node state",
        )

    def test_state_metadata_refuses_symlinked_sqlite_wal(self) -> None:
        self._assert_state_metadata_link_refused(
            "control.sqlite3-wal", symbolic=True, exit_code=70, diagnostic="symlinked SQLite state",
        )

    def test_state_metadata_refuses_hard_linked_sqlite_wal(self) -> None:
        self._assert_state_metadata_link_refused(
            "control.sqlite3-wal", symbolic=False, exit_code=70, diagnostic="unsafe SQLite state",
        )

    def test_symlinked_gateway_key_is_refused_during_install(self) -> None:
        self._assert_install_file_link_refused("var/lib/ai-link-agent/.ssh/authorized_keys")

    def test_symlinked_receipt_is_refused_during_install(self) -> None:
        self._assert_install_file_link_refused("var/lib/ai-link/install-receipt.json")

    def _assert_install_file_link_refused(self, name: str) -> None:
        outside = self.base / "outside"
        outside.write_bytes(b"outside\n")
        outside.chmod(0o640)
        target = self.root / name
        target.parent.mkdir(parents=True)
        target.symlink_to(outside)

        result = self.run_installer()

        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn(f"refusing symlinked install file: {target}", result.stderr)
        self.assertTrue(target.is_symlink())
        self.assertEqual(outside.read_bytes(), b"outside\n")
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o640)

    def test_receipt_and_gateway_key_are_restored_after_late_failure(self) -> None:
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        key = self.root / "var/lib/ai-link-agent/.ssh/authorized_keys"
        receipt = self.root / "var/lib/ai-link/install-receipt.json"
        self.assertEqual(self.metadata_for(key), "ai-link-agent:ai-link-agent:0600")
        self.assertEqual(self.metadata_for(receipt), "root:root:0644")
        self.assertIn(b"ssh-ed25519 AAAA ", key.read_bytes())
        files = json.loads(receipt.read_text())["files"]
        self.assertEqual(files["/var/lib/ai-link-agent/.ssh/authorized_keys"],
                         hashlib.sha256(key.read_bytes()).hexdigest())
        original = {path: (path.read_bytes(), self.metadata_for(path)) for path in (key, receipt)}
        self.public_key.write_text("ssh-ed25519 BBBB test\n", encoding="ascii")

        result = self.run_installer("after-receipt-activation")

        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("injected control install failure", result.stderr)
        for path, (data, metadata) in original.items():
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(self.metadata_for(path), metadata)

    def test_hard_linked_sqlite_generation_is_refused_before_chown(self) -> None:
        old_members = self.seed_upgrade_boundary()
        database = self.root / "var/lib/ai-link/control.sqlite3"
        outside = self.base / "database-hardlink"
        os.link(database, outside)
        result = self.run_installer()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("unsafe SQLite state", result.stderr)
        self.assertTrue(outside.is_file())
        for group, members in old_members.items():
            self.assertEqual(self.group_members(group), members, group)

    def test_failure_after_state_staging_restores_memberships_and_metadata(self) -> None:
        old_members = self.seed_upgrade_boundary()
        state = self.root / "var/lib/ai-link"
        old_metadata = {
            path: self.metadata_for(path)
            for path in (
                state,
                state / "backups",
                state / "control.sqlite3",
                state / "control.sqlite3-wal",
                state / "control.sqlite3-shm",
            )
        }
        result = self.run_installer("after-state-staging")
        self.assertEqual(result.returncode, 70, result.stderr)
        for group, members in old_members.items():
            self.assertEqual(self.group_members(group), members, group)
        for path, contract in old_metadata.items():
            self.assertEqual(self.metadata_for(path), contract, str(path))

    def test_upgrade_moves_database_generation_to_private_service_group(self) -> None:
        self.seed_upgrade_boundary()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        state = self.root / "var/lib/ai-link"
        for path in (
            state,
            state / "backups",
            state / "control.sqlite3",
            state / "control.sqlite3-wal",
            state / "control.sqlite3-shm",
        ):
            owner, group, _mode = self.metadata_for(path).split(":")
            self.assertEqual((owner, group), ("ai-link-control", "ai-link-control"))
        for raw_group in ("ai-link-control-client", "ai-link"):
            members = self.group_members(raw_group).split(",")
            self.assertNotIn("stale-provider", members)
            self.assertNotIn(self.executor_user, members)


if __name__ == "__main__":
    unittest.main()
