"""Bounded registration workers preserve progress and exact task fences."""

import base64
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from .test_endpoints import load_pro_agent_relayd


class RegistrationPoolTests(unittest.TestCase):
    def test_partial_worker_start_failure_closes_listener_and_joins_peer(self):
        module = load_pro_agent_relayd()
        module.STOP.clear()
        original_start = threading.Thread.start

        def start(worker):
            if worker.name == "relay-registration-1":
                raise RuntimeError("fixture start failure")
            return original_start(worker)

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-pool-") as directory:
            manual, registration = Path(directory) / "manual", Path(directory) / "register"
            try:
                with patch.object(module.threading.Thread, "start", start):
                    with self.assertRaisesRegex(RuntimeError, "fixture start failure"):
                        module.serve(Mock(), manual_socket=manual,
                                     registration_socket=registration,
                                     socket_uid=os.getuid(), socket_gid=os.getgid())
            finally:
                module.STOP.clear()
            self.assertFalse(manual.exists() or registration.exists())
            self.assertFalse(any(
                worker.name.startswith("relay-registration-") and worker.is_alive()
                for worker in threading.enumerate()
            ))

    def test_blocked_registration_does_not_block_peer_and_shutdown_joins(self):
        module = load_pro_agent_relayd()
        module.STOP.clear()
        entered, release = threading.Event(), threading.Event()
        errors = []

        class Relay:
            def restore(self):
                pass

            def reconcile_databases(self):
                pass

            def register(self, raw, **_kwargs):
                if raw == b"slow\n":
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("blocked registration was not released")
                return {"ok": True}

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-pool-") as directory:
            manual, registration = Path(directory) / "manual", Path(directory) / "register"

            def run():
                try:
                    module.serve(
                        Relay(), manual_socket=manual, registration_socket=registration,
                        socket_uid=os.getuid(), socket_gid=os.getgid(),
                        credentials=lambda _connection: (os.getpid(), os.getuid(), 0),
                    )
                except Exception as error:
                    errors.append(error)

            with patch.object(module, "peer_audit_session", return_value=1):
                server = threading.Thread(target=run)
                server.start()
                slow = socket.socket(socket.AF_UNIX)
                try:
                    deadline = time.monotonic() + 3
                    while not registration.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    slow.settimeout(3)
                    slow.connect(str(registration))
                    slow.sendall(b"slow\n")
                    self.assertTrue(entered.wait(2))
                    with socket.socket(socket.AF_UNIX) as fast:
                        fast.settimeout(2)
                        fast.connect(str(registration))
                        fast.sendall(b"fast\n")
                        self.assertEqual(json.loads(fast.recv(4096)), {"ok": True})
                    self.assertFalse(release.is_set())
                finally:
                    module.STOP.set()
                    release.set()
                    slow.close()
                    server.join(timeout=6)
                    module.STOP.clear()
                self.assertFalse(server.is_alive())
                self.assertEqual(errors, [])
                self.assertFalse(registration.exists())
                self.assertFalse(manual.exists())
                self.assertFalse(any(
                    worker.name.startswith("relay-registration-") and worker.is_alive()
                    for worker in threading.enumerate()
                ))

    def test_busy_same_task_release_is_retryable_and_cannot_overtake_admit(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-store-") as directory, \
                patch.object(module, "kernel_boot_identity", return_value=b"11111111-1111-4111-8111-111111111111"), \
                patch.object(module, "process_start", return_value="birth"):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                relay = module.Relay(Mock(endpoint_uid=501), store)
                task_id = "task-11111111-1111-4111-8111-111111111111"
                launch = b"fixture-launch"
                payload = module.sha256(launch)
                common = dict(schema_version=1, endpoint_capability="fixture", project="fixture",
                              task_id=task_id, attempt=1, payload_sha256=payload,
                              write=False, read_only_base=None)
                admit = module.canonical_json(dict(common, op="admit",
                    launch=base64.b64encode(launch).decode("ascii"))) + b"\n"
                release_frame = module.canonical_json(dict(common, op="release")) + b"\n"
                entered, resume, release_started, released = (threading.Event() for _ in range(4))
                errors = []

                def verify(*_args, **_kwargs):
                    if threading.current_thread().name == "admit":
                        entered.set()
                        if not resume.wait(3):
                            raise AssertionError("admit fixture was not released")

                def invoke(raw, finished=None):
                    try:
                        relay.register(raw, peer_pid=os.getpid(), peer_uid=501,
                                       peer_audit_session_id=1)
                    except Exception as error:
                        errors.append(error)
                    finally:
                        if finished is not None:
                            finished.set()

                with patch.object(relay, "verify_endpoint", side_effect=verify), \
                        patch.object(module, "parse_managed_launch", return_value=(b"prompt", "token", {})):
                    first = threading.Thread(target=invoke, args=(admit,), name="admit")
                    second = threading.Thread(target=lambda: (release_started.set(),
                        invoke(release_frame, released)), name="release")
                    first.start()
                    self.assertTrue(entered.wait(2))
                    second.start()
                    self.assertTrue(release_started.wait(2))
                    self.assertTrue(released.wait(1), "busy task occupied a worker")
                    self.assertEqual(len(errors), 1)
                    self.assertIsInstance(errors.pop(), module.UnavailableError)
                    self.assertIsNone(store.managed(task_id))
                    resume.set()
                    first.join(timeout=3)
                    second.join(timeout=3)
                    relay.register(release_frame, peer_pid=os.getpid(), peer_uid=501,
                                   peer_audit_session_id=1)
                self.assertFalse(first.is_alive() or second.is_alive())
                self.assertEqual(errors, [])
                self.assertTrue(released.is_set())
                self.assertEqual(store.connection.execute(
                    "SELECT COUNT(*) FROM managed_bindings WHERE task_id=?", (task_id,)
                ).fetchone()[0], 0)
                self.assertEqual(relay.registration_locks, {})
            finally:
                store.close()

    def test_release_waits_until_bind_has_started_managed_socket(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-store-") as directory, \
                patch.object(module, "kernel_boot_identity", return_value=b"11111111-1111-4111-8111-111111111111"), \
                patch.object(module, "process_start", return_value="b" * 64):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                task_id, payload = "task-22222222-2222-4222-8222-222222222222", "a" * 64
                store.reserve(task_id=task_id, attempt=1, payload=payload,
                              project="fixture", token="token")
                relay = module.Relay(Mock(endpoint_uid=501), store,
                                     managed_socket_root=Path(directory) / "managed")
                frame = module.canonical_json(dict(
                    schema_version=1, op="bind", endpoint_capability="fixture",
                    project="fixture", task_id=task_id, attempt=1,
                    payload_sha256=payload, write=False, read_only_base=None,
                    provider_pid=5678, provider_start="b" * 64,
                )) + b"\n"
                bound, resume, released, started = (threading.Event() for _ in range(4))
                errors = []
                original_bind = store.bind

                def paused_bind(**kwargs):
                    row = original_bind(**kwargs)
                    bound.set()
                    if not resume.wait(3):
                        raise AssertionError("bind fixture was not released")
                    return row

                def invoke_bind():
                    try:
                        relay.register(frame, peer_pid=1234, peer_uid=501,
                                       peer_audit_session_id=1)
                    except Exception as error:
                        errors.append(error)

                def invoke_release():
                    try:
                        relay.release(task_id, (1, payload, "fixture"))
                    except Exception as error:
                        errors.append(error)
                    finally:
                        released.set()

                with patch.object(relay, "verify_endpoint"), \
                        patch.object(store, "bind", side_effect=paused_bind), \
                        patch.object(relay, "start_managed", side_effect=lambda _row: started.set()), \
                        patch.object(module, "process_uid", return_value=501), \
                        patch.object(module, "process_parent", return_value=999), \
                        patch.object(module, "descendant", return_value=True), \
                        patch.object(module, "process_audit_session", return_value=1), \
                        patch.object(module, "session_identity", return_value=(2, "b" * 64)):
                    first = threading.Thread(target=invoke_bind)
                    second = threading.Thread(target=invoke_release)
                    first.start()
                    self.assertTrue(bound.wait(2), repr(errors))
                    second.start()
                    self.assertFalse(released.wait(0.1), "release overtook socket binding")
                    resume.set()
                    first.join(timeout=3)
                    second.join(timeout=3)
                self.assertFalse(first.is_alive() or second.is_alive())
                self.assertEqual(errors, [])
                self.assertTrue(started.is_set() and released.is_set())
                self.assertIsNone(store.managed(task_id))
                self.assertEqual(relay.registration_locks, {})
            finally:
                store.close()

    def test_registration_frame_deadline_is_absolute(self):
        module = load_pro_agent_relayd()

        class Trickle:
            def settimeout(self, _remaining):
                pass

            def recv(self, _size):
                time.sleep(0.02)
                return b"x"

        with self.assertRaisesRegex(module.AiLinkError, "deadline expired"):
            module._read_line(Trickle(), 100, deadline=time.monotonic() + 0.01)

    def test_concurrent_same_task_replay_cannot_replace_active_binding(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-store-") as directory, \
                patch.object(module, "kernel_boot_identity", return_value=b"11111111-1111-4111-8111-111111111111"), \
                patch.object(module, "process_start", return_value="birth"):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                original = dict(task_id="task-fixture", attempt=1, payload="a" * 64,
                                project="fixture", token="original")
                store.reserve(**original)
                store.bind(task_id="task-fixture", attempt=1, payload="a" * 64,
                           pid=1234, start="birth", path=Path(directory) / "bound.sock",
                           uid=501, audit_session=12)
                gate = threading.Barrier(3)
                outcomes = []

                def reserve(values):
                    gate.wait()
                    try:
                        store.reserve(**values)
                        outcomes.append("replay")
                    except module.AiLinkError:
                        outcomes.append("conflict")

                replay = threading.Thread(target=reserve, args=(original,))
                conflict = threading.Thread(target=reserve, args=(dict(original, attempt=2, token="other"),))
                replay.start()
                conflict.start()
                gate.wait()
                replay.join(timeout=3)
                conflict.join(timeout=3)
                self.assertFalse(replay.is_alive() or conflict.is_alive())
                self.assertCountEqual(outcomes, ["replay", "conflict"])
                row = store.managed("task-fixture")
                self.assertEqual((row["attempt"], row["payload_sha256"], row["state"]),
                                 (1, "a" * 64, "active"))
            finally:
                store.close()

    def test_expired_or_stopping_registration_cannot_release_after_verify(self):
        module = load_pro_agent_relayd()
        module.STOP.clear()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-store-") as directory, \
                patch.object(module, "kernel_boot_identity", return_value=b"11111111-1111-4111-8111-111111111111"), \
                patch.object(module, "process_start", return_value="birth"):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                task_id, payload = "task-33333333-3333-4333-8333-333333333333", "a" * 64
                store.reserve(task_id=task_id, attempt=1, payload=payload,
                              project="fixture", token="token")
                relay = module.Relay(Mock(endpoint_uid=501), store)
                frame = module.canonical_json(dict(
                    schema_version=1, op="release", endpoint_capability="fixture",
                    project="fixture", task_id=task_id, attempt=1,
                    payload_sha256=payload, write=False, read_only_base=None,
                )) + b"\n"
                kwargs = dict(peer_pid=os.getpid(), peer_uid=501, peer_audit_session_id=1)
                with patch.object(relay, "verify_endpoint", side_effect=lambda *_a, **_k: time.sleep(0.02)):
                    with self.assertRaises(module.UnavailableError):
                        relay.register(frame, deadline=time.monotonic() + 0.01, **kwargs)
                self.assertEqual(store.connection.execute(
                    "SELECT COUNT(*) FROM managed_bindings WHERE task_id=?", (task_id,)
                ).fetchone()[0], 1)
                late_task = "task-66666666-6666-4666-8666-666666666666"
                launch = b"fixture-launch"
                admit = module.canonical_json(dict(
                    schema_version=1, op="admit", endpoint_capability="fixture",
                    project="fixture", task_id=late_task, attempt=1,
                    payload_sha256=module.sha256(launch), write=False,
                    read_only_base=None, launch=base64.b64encode(launch).decode("ascii"),
                )) + b"\n"
                with patch.object(relay, "verify_endpoint", side_effect=lambda *_a, **_k: time.sleep(0.02)):
                    with self.assertRaises(module.UnavailableError):
                        relay.register(admit, deadline=time.monotonic() + 0.01, **kwargs)
                self.assertEqual(store.connection.execute(
                    "SELECT COUNT(*) FROM managed_bindings WHERE task_id=?", (late_task,)
                ).fetchone()[0], 0)
                with patch.object(relay, "verify_endpoint", side_effect=lambda *_a, **_k: module.STOP.set()):
                    with self.assertRaises(module.UnavailableError):
                        relay.register(frame, deadline=time.monotonic() + 10, **kwargs)
                self.assertEqual(store.connection.execute(
                    "SELECT COUNT(*) FROM managed_bindings WHERE task_id=?", (task_id,)
                ).fetchone()[0], 1)
                # The deadline/STOP fence is server-only, not a new rule for
                # direct in-process calls.
                with patch.object(relay, "verify_endpoint"):
                    relay.register(frame, **kwargs)
                self.assertIsNone(store.managed(task_id))
            finally:
                module.STOP.clear()
                store.close()

    def test_closed_managed_listener_is_replaced_even_if_thread_is_alive(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-socket-") as directory:
            task_id = "task-44444444-4444-4444-8444-444444444444"
            row = {"task_id": task_id, "socket_path": str(Path(directory) / "managed.sock")}
            store = Mock()
            store.managed.return_value = row
            relay = module.Relay(Mock(endpoint_uid=os.getuid()), store)
            old = (Mock(), Mock(), Path(row["socket_path"]))
            old[0].fileno.return_value = -1
            old[1].is_alive.return_value = True
            relay.managed_servers[task_id] = old
            with patch.object(module.threading.Thread, "start"):
                relay.start_managed(row)
            current = relay.managed_servers[task_id]
            self.assertIsNot(current, old)
            self.assertGreaterEqual(current[0].fileno(), 0)
            current[0].close()

    def test_restore_skips_busy_task_and_retries_cleanup(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-store-") as directory, \
                patch.object(module, "kernel_boot_identity", return_value=b"11111111-1111-4111-8111-111111111111"), \
                patch.object(module, "process_start", return_value="birth"):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                task_id = "task-55555555-5555-4555-8555-555555555555"
                store.reserve(task_id=task_id, attempt=1, payload="a" * 64,
                              project="fixture", token="token")
                store.bind(task_id=task_id, attempt=1, payload="a" * 64,
                           pid=1234, start="birth", path=Path(directory) / "bound.sock",
                           uid=501, audit_session=12)
                relay = module.Relay(Mock(endpoint_uid=501), store)
                entered, resume = threading.Event(), threading.Event()

                def hold():
                    with relay._task_registration(task_id):
                        entered.set()
                        resume.wait(3)

                holder = threading.Thread(target=hold)
                holder.start()
                self.assertTrue(entered.wait(2))
                with patch.object(relay, "start_managed", side_effect=RuntimeError("fixture")), \
                        patch.object(module.os, "kill", side_effect=ProcessLookupError):
                    before = time.monotonic()
                    relay.restore()
                    self.assertLess(time.monotonic() - before, 0.5)
                    self.assertIsNotNone(store.managed(task_id))
                    resume.set()
                    holder.join(timeout=3)
                    relay.restore()
                    self.assertIsNone(store.managed(task_id))
                self.assertEqual(relay.registration_locks, {})
            finally:
                store.close()
