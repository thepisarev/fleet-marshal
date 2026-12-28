"""Lost gateway replies and stalled relay clients must not strand other bindings."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from contextlib import contextmanager
import socket
import threading
from unittest.mock import Mock, patch

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.registry import load_registry
from .harness import BASE_SHA, TempCase
from .test_endpoints import load_pro_agent_relayd
from .test_inherited_delegation import CODEX_PRINCIPAL, load_controld


class RelayRenewalTests(TempCase):
    def test_lost_reply_replays_only_immediate_successor_after_restart(self):
        module = load_controld()
        path = self.root / "control.sqlite3"
        registry = load_registry(self.registry_path)
        store = module.ControlStore(path, registry=registry)
        key = b"r" * 32
        with patch("fleet_marshal.agent_capability.time.time", return_value=1000):
            root = store.agent_submit_prepared(
                {"intent": dict(mode="review", target_agent="claude", repo="demo",
                                base_sha=BASE_SHA, standing_root=True, prompt="Review."),
                 "request_id": "areq-" + "a" * 32},
                peer_uid=1001, claims=None, key=key, source_principal=CODEX_PRINCIPAL,
            )
        task_id = root["task"]["task_id"]

        def renew(token):
            return store.agent_renew({"task_id": task_id}, key=key,
                                     principal=CODEX_PRINCIPAL, old_capability=token)

        old = root["agent_capability"]
        with patch("fleet_marshal.agent_capability.time.time", return_value=1_000_000):
            first = renew(old)
        store.close()
        store = module.ControlStore(path, registry=registry)
        self.addCleanup(store.close)
        expiry = json.loads(first)["claims"]["expires_at"]
        with patch("fleet_marshal.agent_capability.time.time", return_value=expiry - 1):
            self.assertEqual(renew(old), first)
        with patch("fleet_marshal.agent_capability.time.time", return_value=expiry + 1):
            fresh = renew(old)
            self.assertGreater(json.loads(fresh)["claims"]["expires_at"], expiry + 1)
            self.assertEqual(renew(old), fresh)
        # Different bytes with the same signed claims do not match the receipt.
        with self.assertRaises(ForbiddenError):
            renew(base64.b64encode(base64.b64decode(old) + b" ").decode("ascii"))
        encoded = base64.b64encode(fresh).decode("ascii")
        with patch("fleet_marshal.agent_capability.time.time", return_value=expiry + 2):
            second = renew(encoded)
            self.assertEqual(renew(encoded), second)
        with self.assertRaises(ForbiddenError):
            renew(old)
        store.append(event="task_cancelled", task_id=task_id,
                     payload={"reason": "cancelled", "cancelled_by": "owner"},
                     idempotency_key="owner-cancel", peer_uid=0, role="owner")
        with self.assertRaisesRegex(ForbiddenError, "inactive"):
            renew(encoded)

    def test_managed_renewal_after_lost_reply_and_offline_beyond_ttl(self):
        from .test_inherited_delegation import InheritedAuthorityTests

        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(host_id=CODEX_MAC, family_principal=CODEX_PRINCIPAL), Mock())
        store = load_controld().ControlStore(self.root / "managed.sqlite3")
        self.addCleanup(store.close)
        engine = self.engine()
        task = InheritedAuthorityTests.make_root(
            self, engine, source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, memory_policy="clean",
        )
        self.target_preflight(engine, task)
        engine.finalize_preauthorized(task.task_id)
        task = engine.claim(task.lane, task_id=task.task_id)
        replies = []
        key = b"k" * 32

        def forward(command, frame):
            request = json.loads(frame)
            self.assertEqual(request["op"], "renew")
            raw = store.agent_renew(request["request"], key=key, principal=CODEX_PRINCIPAL,
                                    old_capability=request["capability"])
            replies.append(raw)
            if len(replies) == 1:
                raise module.AiLinkError("lost reply")
            return module._response({"ok": True, "agent_capability": base64.b64encode(raw).decode()})

        with patch.object(store, "_projection_unlocked", return_value={task.task_id: task}), \
             patch.object(module, "forward", side_effect=forward), \
             patch.object(module.time, "time", return_value=1000) as clock:
            token = store.agent_mint({"task_id": task.task_id, "session_nonce": "d"*64}, key=key)
            params = dict(task_id=task.task_id, purpose="managed-provider",
                          token=base64.b64encode(token).decode())
            clock.return_value = json.loads(token)["claims"]["expires_at"] + 1
            with self.assertRaisesRegex(module.AiLinkError, "lost reply"):
                relay._rotate(**params)
            clock.return_value = json.loads(replies[0])["claims"]["expires_at"] + 1
            successor = relay._rotate(**params)
            self.assertEqual(successor, relay._rotate(**params))
            self.assertNotEqual(replies[0], replies[1])

    def test_blocked_renewals_serialize_by_binding_and_allow_release(self):
        module = load_pro_agent_relayd()
        with patch.object(module, "process_start", return_value="boot"), \
             patch.object(module, "kernel_boot_identity",
                          return_value=b"00000000-0000-4000-8000-000000000001"):
            store = module.RelayStore(self.root / "relay.sqlite3")
        self.addCleanup(store.close)
        relay = module.Relay(Mock(), store)
        task = "task-managed"
        store.reserve(task_id=task, attempt=1, payload="a"*64, project="demo", token="old")
        row = store.bind(task_id=task, attempt=1, payload="a"*64, pid=123, start="birth",
                         path=self.root / "managed.sock", uid=501, audit_session=123)
        with store.connection:
            store.connection.execute(
                "INSERT INTO manual_bindings VALUES (501,13,'start','root','other','hash','p',13,'req',0)"
            )
        manual = store.manual(501, 13, "start")
        blocked, release = threading.Event(), threading.Event()
        rotations = []

        def rotate(*, token, task_id, purpose):
            if token == "old":
                rotations.append(task_id)
                blocked.set()
                if not release.wait(5):
                    raise AssertionError("test renewal held too long")
                return "fresh"
            return token

        with patch.object(relay, "_rotate", side_effect=rotate), ThreadPoolExecutor(4) as pool:
            first = pool.submit(relay._renew_managed, row)
            try:
                self.assertTrue(blocked.wait(2))
                follower = pool.submit(relay._renew_managed, row)
                other = pool.submit(relay._renew_manual, manual, uid=501, sid=13, start="start")
                self.assertEqual(other.result(2)["token"], "other")
                pool.submit(relay.release, "unrelated").result(2)
                self.assertFalse(follower.done())
            finally:
                release.set()
            self.assertEqual(first.result(2)["token"], "fresh")
            self.assertEqual(follower.result(2)["token"], "fresh")
            self.assertEqual(rotations, [task])
            self.assertEqual(relay.registration_locks, {})

        def rebind(**kwargs):
            relay.release(task)
            store.reserve(task_id=task, attempt=1, payload="a"*64, project="demo", token="fresh")
            store.bind(task_id=task, attempt=1, payload="a"*64, pid=456, start="next",
                       path=self.root / "managed.sock", uid=501, audit_session=456)
            return "stale-response"

        with patch.object(relay, "_rotate", side_effect=rebind), self.assertRaises(module.AiLinkError):
            relay._renew_managed(first.result())
        self.assertEqual(store.managed(task)["token"], "fresh")

    @contextmanager
    def client_pair(self):
        server, client = socket.socketpair()
        with server, client:
            yield server, client

    def test_stalled_read_and_write_have_separate_budgets_for_both_sockets(self):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(endpoint_uid=501, manual_uid=501), Mock())
        relay.store.active.return_value = []
        relay.store.managed_session.return_value = False
        row = dict(provider_pid=123, provider_start="birth", task_id="managed")
        with patch.object(module, "LOCAL_FRAME_TIMEOUT", 0.05), \
             patch.object(module, "peer_credentials", return_value=(123, 501, 0)), \
             patch.object(module, "peer_audit_session", return_value=123), \
             patch.object(module, "descendant", return_value=True), \
             patch.object(module, "session_identity", return_value=(13, "birth")), \
             ThreadPoolExecutor(1) as pool:
            for managed in (True, False):
                relay.store.managed_audit_task.return_value = "managed" if managed else None
                with self.subTest(managed=managed), self.client_pair() as pair:
                    server, client = pair
                    client.sendall(b"{")
                    if managed:
                        result = pool.submit(relay._managed_connection, server, row)
                    else:
                        result = pool.submit(relay.manual_connection, server)
                    result.result(2)
                    self.assertIn(b'"ok":false', client.recv(1024))
            with self.client_pair() as pair:
                server, _ = pair
                server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
                pool.submit(module._send_local, server, b"x" * 2**20).result(2)
                self.assertAlmostEqual(server.gettimeout(), module.LOCAL_FRAME_TIMEOUT)
