"""Task-scoped broker reads preserve projection and capability isolation."""

from __future__ import annotations

import base64
import copy
import sqlite3
import threading
import time
from unittest import mock

from fleet_marshal.agent_capability import claims_for_standing_submitter, mint
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.ledger import Ledger, Store

from .harness import TempCase
from .test_control_plane import load_controld


class ControlProjectionSelectorTests(TempCase):
    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.path = self.root / "selector.sqlite3"
        self.store = self.module.ControlStore(self.path)
        self.addCleanup(self.store.close)
        self.engine_instance = self.engine()

    def prepared(self):
        task = self.submit(self.engine_instance).task
        return next(
            record for record in Ledger(Store(self.state_dir)).read_verified()
            if record["task_id"] == task.task_id and record["event"] == "task_prepared"
        )

    @staticmethod
    def append(store, record):
        store.append(
            event=record["event"], task_id=record["task_id"],
            payload=record["payload"], idempotency_key=record["idempotency_key"],
            peer_uid=501, role="unrestricted",
        )

    def test_selector_copies_only_target_and_preserves_public_isolation(self):
        first, second = self.prepared(), self.prepared()
        for record in (first, second):
            self.append(self.store, record)
        full = self.store.agent_states()
        copied_types = []
        deep_copy = copy.deepcopy

        def observe(value):
            copied_types.append(type(value))
            return deep_copy(value)

        with mock.patch.object(self.module.copy, "deepcopy", side_effect=observe):
            selected = self.store.agent_state(first["task_id"], required=True)
        self.assertEqual(selected, full[first["task_id"]])
        self.assertEqual(copied_types, [type(selected)])
        selected.packet["prompt"] = "selector mutation"
        full[first["task_id"]].packet["prompt"] = "public mutation"
        self.assertEqual(
            self.store.agent_state(first["task_id"], required=True).packet["prompt"],
            first["payload"]["packet"]["prompt"],
        )
        self.assertIsNone(self.store.agent_state("task-" + "z" * 36))
        with self.assertRaises(KeyError):
            self.store.agent_state("task-" + "z" * 36, required=True)

    def test_selector_sees_external_and_tentative_events_but_not_rollback(self):
        first, second = self.prepared(), self.prepared()
        self.append(self.store, first)
        other = self.module.ControlStore(self.path)
        self.addCleanup(other.close)
        self.append(other, second)
        self.assertEqual(self.store.agent_state(second["task_id"]).task_id, second["task_id"])
        third = self.prepared()
        with self.assertRaisesRegex(RuntimeError, "abort"):
            with self.store._write_transaction():
                self.append(self.store, third)
                self.assertEqual(self.store.agent_state(third["task_id"]).task_id, third["task_id"])
                raise RuntimeError("abort")
        self.assertIsNone(self.store.agent_state(third["task_id"]))

    def test_readonly_connection_selects_without_writing(self):
        record = self.prepared()
        self.append(self.store, record)
        connection = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA query_only=ON")
        readonly = self.module.ControlStore.__new__(self.module.ControlStore)
        readonly.connection = connection
        readonly.lock = threading.RLock()
        readonly._projection_cache = None
        readonly.agent_registry = None
        selected = readonly.agent_state(record["task_id"], required=True)
        self.assertEqual(selected.task_id, record["task_id"])
        selected.packet["prompt"] = "detached"
        self.assertEqual(
            readonly.agent_state(record["task_id"], required=True).packet["prompt"],
            record["payload"]["packet"]["prompt"],
        )
        self.assertEqual(self.store.head()["records"], 1)

    def test_empty_ordinary_session_scan_does_not_copy_projection(self):
        with mock.patch.object(
            self.store, "agent_states", side_effect=AssertionError("full copy")
        ):
            self.assertIsNone(
                self.store.ordinary_result_claims_for_peer(8110, principal=f"claude@{COORDINATOR}")
            )

    def test_family_status_borrows_for_access_but_detaches_nested_summary(self):
        first, second = self.prepared(), self.prepared()
        for record in (first, second):
            self.append(self.store, record)
        claims = {"task_id": first["task_id"]}
        unchanged = self.store.agent_states()
        with mock.patch.object(
            self.store, "agent_states", side_effect=AssertionError("full copy")
        ):
            response = self.store.agent_family_read(
                "family_status", {"task_id": first["task_id"]}, claims
            )
            with self.assertRaises(ForbiddenError):
                self.store.agent_family_read(
                    "family_status", {"task_id": second["task_id"]}, claims
                )
            with self.assertRaises(ForbiddenError):
                self.store.agent_family_read(
                    "family_status", {"task_id": "task-" + "z" * 36}, claims
                )
        self.assertEqual(response["task"]["task_id"], first["task_id"])
        self.assertEqual(self.store.agent_states(), unchanged)
        self.assertIsInstance(response["task"]["source_preflight"], dict)
        response["task"]["source_preflight"]["caller_mutation"] = True
        self.assertNotIn(
            "caller_mutation", self.store.agent_state(first["task_id"]).preflight
        )

    def test_exact_family_reads_only_follow_requested_lineage(self):
        records = [self.prepared() for _ in range(4)]
        for record in records:
            self.append(self.store, record)
        root, child, grandchild, foreign = (record["task_id"] for record in records)
        snapshot = self.store.agent_states()
        snapshot[child].packet["parent_task_id"] = root
        snapshot[grandchild].packet["parent_task_id"] = child
        snapshot[grandchild].inputs["message"] = {"text": "private reply"}

        class NoScan(dict):
            def items(self):
                raise AssertionError("read enumerated all tasks")

            def __iter__(self):
                raise AssertionError("read iterated over all tasks")

        claims = {"task_id": root}
        with mock.patch.object(self.store, "_projection_unlocked", return_value=NoScan(snapshot)), \
             mock.patch.object(self.store, "agent_states", side_effect=AssertionError("full copy")):
            request = {"task_id": grandchild}
            self.assertEqual(self.store.agent_family_read("family_status", request, claims)
                             ["task"]["task_id"], grandchild)
            message = self.store.agent_family_read("family_messages", request, claims)["messages"][0]
            self.assertEqual(message["text"], "private reply")
            message["text"] = "mutated by caller"
            for operation in ("family_status", "family_messages"):
                with self.assertRaises(ForbiddenError):
                    self.store.agent_family_read(operation, {"task_id": foreign}, claims)
        self.assertEqual(snapshot[grandchild].inputs["message"]["text"], "private reply")

        with mock.patch.object(self.store, "_projection_unlocked", return_value=snapshot):
            for recursive, expected in ((False, [child]), (True, sorted([child, grandchild]))):
                response = self.store.agent_family_read(
                    "children", {"task_id": root, "recursive": recursive}, claims,
                )
                self.assertEqual([row["task_id"] for row in response["children"]], expected)

    def test_agent_token_verification_borrows_only_private_map_and_keeps_denials(self):
        root = self.engine_instance.prepare(
            mode="review", repo="demo", target_host=COORDINATOR, base_sha="a" * 40,
            prompt="Review bounded code.", source_agent="codex", source_host=CODEX_MAC,
            target_agent="claude", scope=("ops",), delegation_origin="standing-policy",
            inherited_authorize_request_id="root-authority",
        ).task
        key = b"k" * 32
        claims = claims_for_standing_submitter(
            root, session_nonce="a" * 64, now=int(time.time()),
        )
        token = mint(claims, key)
        encoded = base64.b64encode(token).decode("ascii")
        private = {root.task_id: root}
        unchanged = copy.deepcopy(private)
        with mock.patch.object(self.store, "_projection_unlocked", return_value=private), \
             mock.patch.object(self.store, "agent_states", side_effect=AssertionError("full copy")), \
             mock.patch.object(self.module.copy, "deepcopy", side_effect=AssertionError("copy")):
            actual = self.module._agent_claims(
                {"capability": encoded}, self.store, key, principal=f"codex@{CODEX_MAC}"
            )
            self.assertEqual(actual, claims)
            self.assertIsNot(actual, root)
            with self.assertRaises(ForbiddenError):
                self.store.verify_agent_token(token, b"x" * 32, principal=f"codex@{CODEX_MAC}")
            with self.assertRaises(ForbiddenError):
                self.store.verify_agent_token(token, key, principal=f"claude@{COORDINATOR}")
            expired = dict(claims, expires_at=int(time.time()) - 1)
            with self.assertRaises(ForbiddenError):
                self.store.verify_agent_token(mint(expired, key), key, principal=f"codex@{CODEX_MAC}")
        self.assertEqual(private, unchanged)
