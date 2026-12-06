"""The two control surfaces identify slow requests and lock contention."""

import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.agent_protocol import build_request

from .test_control_plane import load_controld


class CenterLockObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.control = load_controld()
        self.lock = self.control._TimedControlLock()

    def frames(self, frames, handler):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(b"".join(frames))
            client.shutdown(socket.SHUT_WR)
            handler(server)
            with client.makefile("rb") as stream:
                return [json.loads(line) for line in stream]

    def test_hold_includes_nested_work_and_releases_on_exception(self):
        self.control._LOCK_OPERATION.name = "startup_projection"
        with patch.object(self.control.time, "monotonic", side_effect=[0, 0, 2]):
            with self.assertLogs(self.control.LOGGER) as logs:
                with self.assertRaisesRegex(ValueError, "fixture"):
                    with self.lock:
                        self.control._LOCK_OPERATION.name = "nested"
                        with self.lock:
                            raise ValueError("fixture")
        self.assertEqual(logs.output, [
            "WARNING:ai-link.controld:control lock held: op=startup_projection seconds=2.00",
        ])
        acquired = []

        def check_released():
            acquired.append(self.lock.acquire(blocking=False))
            if acquired[-1]:
                self.lock.release()

        thread = threading.Thread(target=check_released)
        thread.start()
        thread.join(timeout=2)
        self.assertEqual(acquired, [True])

    def test_wait_uses_waiters_operation_and_excludes_its_hold(self):
        trying = threading.Event()
        owner_clock = iter([0, 0, 1])
        waiter_clock = iter([0, 2, 3])
        owner = threading.current_thread()

        def monotonic():
            if threading.current_thread() == owner:
                return next(owner_clock)
            tick = next(waiter_clock)
            if tick == 0:
                trying.set()
            return tick

        def wait_for_lock():
            self.control._LOCK_OPERATION.name = "renew"
            with self.lock:
                pass

        thread = threading.Thread(target=wait_for_lock)
        with patch.object(self.control.time, "monotonic", side_effect=monotonic):
            with self.assertLogs(self.control.LOGGER) as logs:
                self.control._LOCK_OPERATION.name = "family_status"
                with self.lock:
                    thread.start()
                    self.assertTrue(trying.wait(timeout=2))
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
        self.assertEqual(logs.output, [
            "WARNING:ai-link.controld:control lock wait: op=renew seconds=2.00",
        ])

    def test_agent_request_reports_authenticated_principal_and_restores_context(self):
        def remote_request(request, *, peer_uid, principal, key):
            with self.lock:
                return {"ok": True}

        store = SimpleNamespace(
            remote_principal=lambda uid: "claude@remote-agent", remote_request=remote_request,
        )
        self.control._LOCK_OPERATION.name = "test_background"
        with patch.object(self.control.time, "monotonic", side_effect=[0, 0, 0, 2, 2, 2, 3]):
            with patch.object(self.control, "_peer_principal", return_value="local-agent"):
                with self.assertLogs(self.control.LOGGER) as logs:
                    responses = self.frames([
                        build_request("family_status", {"task_id": "private-payload"}),
                        b'{"op":"private-op"}\n',
                    ], lambda server: self.control.handle_agent(server, store, b"key", lambda _: 1000))
        self.assertTrue(responses[0]["ok"])
        self.assertFalse(responses[1]["ok"])
        self.assertEqual(logs.output, [
            "WARNING:ai-link.controld:control lock held: op=family_status seconds=2.00",
            "WARNING:ai-link.controld:slow agent request: op=family_status principal=claude@remote-agent seconds=2.00",
            "WARNING:ai-link.controld:slow agent request: op=unknown principal=local-agent seconds=1.00",
        ])
        self.assertEqual(self.control._LOCK_OPERATION.name, "test_background")

    def test_control_request_labels_lock_and_redacts_unknown_operation(self):
        def head():
            with self.lock:
                return {"seq": 0}

        store = SimpleNamespace(head=head)
        self.control._LOCK_OPERATION.name = "test_background"
        with patch.object(self.control.time, "monotonic", side_effect=[0, 0, 0, 2, 2, 2, 3]):
            with self.assertLogs(self.control.LOGGER) as logs:
                responses = self.frames([
                    b'{"op":"head"}\n', b'{"op":"private-op"}\n',
                ], lambda server: self.control.handle(server, store, resolve_uid=lambda _: 1000))
        self.assertEqual(responses[0], {"ok": True, "seq": 0})
        self.assertFalse(responses[1]["ok"])
        self.assertIn("control lock held: op=head seconds=2.00", logs.output[0])
        self.assertIn("slow control request: op=head role=unrestricted seconds=2.00", logs.output[1])
        self.assertIn("slow control request: op=unknown role=unrestricted seconds=1.00", logs.output[2])
        self.assertNotIn("private-op", "\n".join(logs.output))
        self.assertEqual(self.control._LOCK_OPERATION.name, "test_background")

    def test_projection_is_warmed_before_sockets_are_ready(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            root = Path(temp)
            store = self.control.ControlStore(root / "events.sqlite")
            self.addCleanup(store.close)
            socket_path = root / "control.sock"
            agent_path = root / "agent.sock"
            stop = threading.Event()
            stop.set()
            project = store._projection_unlocked

            def warm():
                self.assertFalse(socket_path.exists())
                self.assertFalse(agent_path.exists())
                self.assertEqual(self.control._LOCK_OPERATION.name, "startup_projection")
                return project()

            def ready():
                self.assertIsNotNone(store._projection_cache)

            with patch.object(self.control, "ControlStore", return_value=store), \
                 patch.object(self.control, "notify_systemd_ready"), \
                 patch.object(store, "_projection_unlocked", side_effect=warm) as replay:
                self.control.serve(
                    socket_path, store.path, resolve_uid=lambda _: 1000, stop=stop,
                    ready=SimpleNamespace(set=ready),
                    agent_socket_path=agent_path, agent_group_gid=os.getgid(), agent_key=b"key",
                )
            replay.assert_called_once()
