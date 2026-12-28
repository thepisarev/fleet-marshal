from __future__ import annotations

import json
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal.blobstore import BlobWireResponse, RequestReceiptStore
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import ConflictError, UsageError
from fleet_marshal.inventory import parse_inventory, render
from fleet_marshal.lanes import lane_for
from fleet_marshal.linux_node_catalog import LinuxNode
from fleet_marshal.owner_backend import BackendRequest, OwnerBackend, parse_backend_request
from fleet_marshal.owner_client import build_submit_request
from fleet_marshal.naming import task_branch
from fleet_marshal.owner_protocol import build_request, OwnerProtocolError
from fleet_marshal.owner_protocol import encode_request
from fleet_marshal.topology import build_topology, legacy_projection
from fleet_marshal.util import canonical_json, sha256

from .harness import BASE_SHA, REMOTE_HTTPS, TempCase


KEY = b"owner-test-key-32-bytes-minimum-value"
SOURCE_NODE = "node-a"


def source_report(root: Path, *, repo: str = "demo") -> dict:
    return {
        "ok": True,
        "host": SOURCE_NODE,
        "checked_at": "2026-08-12T12:00:00Z",
        "checks": [{"name": "source", "ok": True, "detail": ""}],
        "facts": {
            "repo": repo,
            "repo_path": str(root),
            "base_sha": BASE_SHA,
            "canonical_remote": "github.com/example/demo",
            "registered_identity": "github.com/example/demo",
            "base_sha_present": True,
            "worktree_dirty": False,
            "mode": "review",
        },
    }


class OwnerBackendTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        registry = json.loads(self.registry_path.read_text(encoding="utf-8"))
        registry["repositories"]["demo"]["hosts"][SOURCE_NODE] = {
            "path": str(self.root), "remote": REMOTE_HTTPS,
        }
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")

    def test_list_keeps_decisions_outside_recent_history(self):
        backend = self.backend()

        def state(i, status, *, question=False, authorized=False):
            return SimpleNamespace(
                created_at=i, status=status, mode="implement", run_authorization=authorized,
                open_questions=lambda: [object()] if question else [],
                summary=lambda: {"task_id": i, "status": status},
            )

        states = [state(0, "completed"), state(1, "awaiting_approval"), state(2, "prepared"),
                  state(3, "waiting"), state(4, "running", question=True),
                  state(5, "prepared", authorized=True)]
        states.extend(state(i, "completed") for i in range(6, 506))
        with patch.object(backend.engine, "snapshot", return_value=dict(enumerate(states))):
            listed = backend._list({"include_terminal": True})
            self.assertEqual([item["task_id"] for item in listed], [1, 2, 3, 4, *range(6, 506)])
            approvals = backend._list({"include_terminal": True, "state": "awaiting_approval"})
            self.assertEqual([item["task_id"] for item in approvals], [1])

    def test_cleanup_retry_is_terminal_cas_bound_and_idempotent(self):
        backend = self.backend()
        args = {'task_id': 'task-12345678-1234-4234-8234-123456789abc',
                'packet_sha256': 'a' * 64, 'expected_seq': 7, 'expected_status': 'completed'}
        for operation, method, key in (
            ("cleanup_retry", "retry_terminal_cleanup", lambda prefix: prefix + ":cleanup-retry"),
            ("salvage", "salvage_terminal_cleanup", lambda prefix: "salvage:" + prefix),
        ):
            state = SimpleNamespace(task_id=args['task_id'], packet_sha256=args['packet_sha256'],
                                    last_seq=7, status='completed', idempotency_keys=set(),
                                    summary=lambda: {'status': 'completed'})
            def retry(task_id, *, idempotency_prefix, expected_seq):
                self.assertEqual(expected_seq, state.last_seq)
                self.assertEqual(task_id, state.task_id)
                state.idempotency_keys.add(key(idempotency_prefix))
                state.last_seq += 1
                return state
            request = self.backend_request(build_request(operation, args=args))
            with patch.object(backend.engine, 'task', return_value=state), \
                 patch.object(backend.engine, method, side_effect=retry) as called:
                backend._dispatch(request)
                backend._dispatch(request)
                called.assert_called_once()
                with self.assertRaises(ConflictError):
                    backend._dispatch(self.backend_request(build_request(operation, args=args)))
            with self.assertRaises(OwnerProtocolError):
                build_request(operation, args={**args, 'expected_status': 'running'})

    def test_accept_result_is_exact_and_idempotent(self):
        backend = self.backend()
        binding = {"task_id": "task-12345678-1234-4234-8234-123456789abc",
                   "result_id": "r-12345678-123456789abcdef0"}
        state = SimpleNamespace(task_id=binding["task_id"],
                                results={binding["result_id"]: {}}, accepted_results={})
        def appended(**kwargs):
            state.accepted_results[binding["result_id"]] = kwargs["payload"]
        with patch.object(backend.engine, "task", return_value=state), \
             patch.object(backend.engine.control, "append", side_effect=appended) as append:
            request = self.backend_request(build_request("accept_result", args=binding))
            for _ in range(2):
                response = backend._dispatch(request)
                self.assertTrue(json.loads(response.body)["accepted"])
            append.assert_called_once()
            self.assertEqual(append.call_args.kwargs["idempotency_key"],
                             "accept:" + binding["result_id"])
            with self.assertRaises(UsageError):
                backend._dispatch(self.backend_request(build_request("accept_result", args={
                    **binding, "result_id": "r-aaaaaaaa-aaaaaaaaaaaaaaaa"})))

    def test_large_artifact_range_remains_bound_to_result(self):
        backend = self.backend()
        size = 100 * 1024 * 1024
        digest = "a" * 64
        args = {"task_id": "task-12345678-1234-4234-8234-123456789abc",
                "result_id": "r-12345678-123456789abcdef0", "path": "cover.png",
                "offset": size - 4, "length": 4}
        request = self.backend_request(build_request("artifact", args=args))
        backend.blobs = Mock()
        backend.blobs.get_range.return_value = BlobWireResponse(True, 0, None, digest, 4, b"tail", size)
        payload = {"artifacts": [{"path": "cover.png", "sha256": digest, "bytes": size}]}
        with patch.object(backend, "_result_payload", return_value=(None, payload)):
            self.assertEqual(backend._artifact(request).body, b"tail")
            backend.blobs.get_range.assert_called_once_with(digest, size - 4, 4)
            backend.blobs.get.assert_not_called()
            request.args["path"] = "other.png"
            with self.assertRaises(UsageError):
                backend._artifact(request)
            request.args["path"] = "cover.png"
            request.args["offset"] = size
            with self.assertRaises(UsageError):
                backend._artifact(request)
            request.args["offset"] = size - 4
            backend.blobs.get_range.return_value = BlobWireResponse(True, 0, None, digest, 4, b"tail", size + 1)
            with self.assertRaises(ConflictError):
                backend._artifact(request)

    def test_blocked_cleanup_pages_use_task_cursor_and_filter_before_paging(self):
        backend = self.backend()
        states = {}
        for i in range(7):
            task_id = f"task-{i:08x}-1234-4234-8234-123456789abc"
            states[task_id] = SimpleNamespace(task_id=task_id, repo="demo", lane=CODEX_MAC,
                is_terminal=True, terminal_cleanup={"state": "completed" if i == 0 else "blocked"})
        def page(args):
            request = self.backend_request(build_request("cleanup_blocked", args=args))
            return json.loads(backend._dispatch(request).body)
        with patch.object(backend.engine, "snapshot", return_value=states):
            first = page({})
            self.assertEqual(len(first["tasks"]), 5)
            self.assertEqual(first["next_after"], first["tasks"][-1]["task_id"])
            del states[first["next_after"]]
            last = page({"after": first["next_after"]})
            self.assertEqual([t["task_id"] for t in last["tasks"]], [max(states)])
            self.assertIsNone(last["next_after"])
        with self.assertRaises(OwnerProtocolError):
            build_request("cleanup_blocked", args={"after": "invalid"})

    def test_lanes_reads_only_broker_diagnostics_not_runner_files(self):
        from fleet_marshal.broker import BrokerBackend
        backend = self.backend()
        backend.engine.control = BrokerBackend(self.root / "unused.sock")
        report = {CODEX_MAC: {"failures": 3, "retry_after_seconds": 20}}
        with patch.object(backend.engine.control, "ping", return_value={"transport_cooldowns": report}), patch(
            "fleet_marshal.scheduler.reported_transport_cooldowns", side_effect=AssertionError("private file read")
        ):
            lane = next(item for item in backend._lanes() if item["lane"] == MAC_CODEX)
            self.assertEqual(lane["transport_cooldown"], report[CODEX_MAC])
            self.assertTrue(lane["transport_diagnostics_available"])
        with patch.object(backend.engine.control, "ping", return_value={}):
            self.assertTrue(all(not item["transport_diagnostics_available"] for item in backend._lanes()))

    def backend(self) -> OwnerBackend:
        return OwnerBackend(
            self.engine(),
            receipts=RequestReceiptStore(self.root / "owner-rpc"),
        )

    def submit_request(self, *, run_when_preflight_passes: bool = False):
        draft = {
            "repo": "demo",
            "base_sha": BASE_SHA,
            "source_host": SOURCE_NODE,
            "target_host": COORDINATOR,
            "target_agent": "claude",
            "source_agent": "owner",
            "mode": "review",
            "prompt": "review this exact revision",
        }
        return build_submit_request(
            draft,
            source_report(self.root),
            dedupe_key="one",
            run_when_preflight_passes=run_when_preflight_passes,
        )

    def backend_request(self, owner_request, *, recovery_only: bool = False) -> BackendRequest:
        frame = encode_request(owner_request, KEY)
        return BackendRequest(
            request_id=owner_request.request_id,
            request_sha256=sha256(frame),
            operation=owner_request.operation,
            recovery_only=recovery_only,
            recovery_probe=False,
            args=owner_request.args,
            body_storage="inline",
            body_sha256=owner_request.body_spec.sha256,
            body_bytes=owner_request.body_spec.bytes,
            content_type=owner_request.body_spec.content_type,
            body=owner_request.body,
        )

    def test_submit_is_durable_and_waits_for_separate_target_preflight(self) -> None:
        backend = self.backend()
        request = self.backend_request(self.submit_request())
        first = backend.handle(request)
        second = backend.handle(request)
        self.assertEqual(first, second)
        header, body = first.split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"])
        value = json.loads(body)
        self.assertEqual(value["status"], "prepared")
        self.assertEqual(value["phase"], "preflighting")
        self.assertEqual(value["source_preflight"]["host"], SOURCE_NODE)
        self.assertIsNone(value["target_preflight"])
        self.assertEqual(len(backend.engine.snapshot()), 1)

    def test_owner_codex_root_on_linux_has_no_delegation_authority(self) -> None:
        backend = self.backend()
        draft = json.loads(self.submit_request().body)["draft"]
        for host, lane, expected_lane in (
            (CODEX_LINUX, None, LINUX_CODEX),
            (CODEX_LINUX, LINUX_CODEX, LINUX_CODEX),
            (CODEX_MAC, MAC_CODEX, MAC_CODEX),
        ):
            with self.subTest(host=host, lane=lane):
                request = self.backend_request(build_submit_request(
                    {**draft, "target_agent": "codex", "target_host": host, "lane": lane},
                    source_report(self.root), dedupe_key=None,
                ))
                header, body = backend.handle(request).split(b"\n", 1)
                self.assertTrue(json.loads(header)["ok"], header)
                task = backend.engine.task(json.loads(body)["task_id"])
                self.assertEqual(task.lane, expected_lane)
                if host == CODEX_LINUX:
                    self.assertNotIn("delegation_authority", task.packet)
                    self.assertNotIn("delegation_submitter_role", task.packet)
                else:
                    self.assertEqual(task.packet["delegation_authority"]["origin"], "owner")

    def test_owner_reports_and_accepts_named_linux_lane_without_delegation(self):
        host = "lab-node"
        lane = lane_for("codex", host)
        inventory = json.loads(render(legacy_projection()))
        inventory["nodes"]["nd-" + "a" * 32] = {
            "profile": "codex-linux", "lane": lane, "host": host,
            "capacity": 1, "state": "active", "authority_epoch": 1,
            "instance_id": "in-" + "b" * 32, "exclusive_write": True,
            "routes": {"primary": {"transport": "ssh", "endpoint": host + "-ssh", "preference": 1}},
            "default_route": "primary", "fingerprints": [],
        }
        with patch("fleet_marshal.execution_routes.load_linux_nodes", return_value={host: LinuxNode(host)}):
            topology = build_topology(parse_inventory(inventory, source="owner test"))
        backend = self.backend()
        backend.engine.topology = topology
        request = self.backend_request(build_request("lanes", args={}))
        rows = json.loads(backend._dispatch(request).body)
        self.assertEqual({row["lane"] for row in rows}, set(topology.lanes))
        self.assertEqual(next(row["host"] for row in rows if row["lane"] == lane), host)

        draft = json.loads(self.submit_request().body)["draft"]
        request = self.backend_request(build_submit_request(
            {**draft, "target_agent": "codex", "target_host": host, "lane": lane},
            source_report(self.root), dedupe_key=None,
        ))
        header, body = backend.handle(request).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], header)
        task = backend.engine.task(json.loads(body)["task_id"])
        self.assertEqual(task.lane, lane)
        self.assertNotIn("delegation_authority", task.packet)

    def test_named_mac_submission_and_authority(self):
        from fleet_marshal.placement import ClaimAuthority
        from .test_control_plane import load_controld

        host = "lab-mac"
        lane = lane_for("codex", host)
        node_id = "nd-" + "a" * 32
        inventory = json.loads(render(legacy_projection()))
        inventory["nodes"][node_id] = {
            "profile": "codex-darwin", "lane": lane, "host": host,
            "capacity": 2, "state": "active", "authority_epoch": 1,
            "instance_id": "in-" + "b" * 32, "exclusive_write": True,
            "routes": {"primary": {"transport": "ssh", "endpoint": host + "-ssh", "preference": 1}},
            "default_route": "primary", "fingerprints": [],
        }
        with patch("fleet_marshal.execution_routes.load_linux_nodes", return_value={
            host: LinuxNode(host, platform="macos"),
        }):
            topology = build_topology(parse_inventory(inventory, source="owner test"))
            backend = self.backend()
            backend.engine.topology = topology
            draft = {**json.loads(self.submit_request().body)["draft"],
                     "target_agent": "codex", "target_host": host}

            tasks = []
            for mode in ("ask", "review"):
                report = source_report(self.root)
                report["facts"]["mode"] = mode
                request = self.backend_request(build_submit_request(
                    {**draft, "mode": mode}, report, dedupe_key=None,
                ))
                response = backend._dispatch(request)
                task = backend.engine.task(json.loads(response.body)["task_id"])
                self.assertEqual(task.lane, lane)
                self.assertNotIn("delegation_authority", task.packet)
                tasks.append(task)

            prepare = backend.engine.prepare
            kwargs = dict(repo="demo", base_sha=BASE_SHA, prompt="question",
                          source_host=SOURCE_NODE, target_agent="codex", target_host=host)
            with self.assertRaisesRegex(UsageError, "implement is disabled"):
                prepare(mode="implement", **kwargs)
            with self.assertRaisesRegex(UsageError, "family relay disabled"):
                prepare(mode="ask", delegation_origin="owner", **kwargs)
            with self.assertRaisesRegex(UsageError, "direct owner"):
                prepare(mode="ask", source_agent="claude", **kwargs)

            record = backend.engine.ledger.read_verified()[0]
            store = load_controld().ControlStore(self.root / "named-mac.sqlite3", topology=topology)
            self.addCleanup(store.close)
            with self.assertRaisesRegex(UsageError, "direct owner"):
                store.append(event="task_prepared", task_id=record["task_id"], payload=record["payload"],
                             idempotency_key=record["idempotency_key"], peer_uid=1001, role="agent")
            self.assertEqual(store.head()["records"], 0)

            self.assertEqual(topology.capacity(lane), 1)
            claims = ClaimAuthority(lambda: topology)
            old, new = tasks
            first = claims.decide(lane=lane, task_id=old.task_id, states={old.task_id: old})
            self.assertTrue(first.ok)
            old.route_binding = first.binding.to_payload()
            old.status = "running"
            self.assertFalse(claims.decide(lane=lane, task_id=new.task_id,
                                          states={old.task_id: old, new.task_id: new}).ok)

            from fleet_marshal.remote_capability import execution_payload

            registry = backend.engine.registry
            registry.repositories["demo"]["hosts"][host] = registry.host("demo", CODEX_MAC)
            old.status = "cancelling"
            old.attempt = 1
            old.cancellation = {"attempt": old.attempt}
            old.session = {"adapter": "heavy-codex", "session_id": old.task_id}
            with patch.object(store, "agent_state", return_value=old):
                digest = store.pro_service_digest({
                    "task_id": old.task_id, "attempt": old.attempt, "verb": "cancel",
                }, registry)
            self.assertEqual(digest, sha256(execution_payload(old, "codex")))

    def test_signed_dirty_read_source_preserves_exact_base_checks(self) -> None:
        for mode in ("ask", "review"):
            for mismatch in (None, "base_sha", "canonical_remote", "mode"):
                with self.subTest(mode=mode, mismatch=mismatch):
                    original = json.loads(self.submit_request().body)
                    draft = original["draft"]
                    draft["mode"] = mode
                    report = original["source_preflight"]["report"]
                    report["facts"].update(
                        mode=mode, worktree_dirty=True, source_snapshot_policy=None
                    )
                    if mismatch:
                        report["facts"][mismatch] = {
                            "base_sha": "b" * 40,
                            "canonical_remote": "github.com/other/repository",
                            "mode": "implement",
                        }[mismatch]
                    if mismatch == "base_sha":
                        with self.assertRaisesRegex(OwnerProtocolError, "base SHA"):
                            build_submit_request(draft, report, dedupe_key=None)
                        continue
                    request = build_submit_request(draft, report, dedupe_key=None)
                    header, body = self.backend().handle(
                        self.backend_request(request)
                    ).split(b"\n", 1)
                    self.assertEqual(json.loads(header)["ok"], mismatch is None, body)
                    if mismatch:
                        self.assertIn(b"signed source preflight", header)
                    if mismatch is None:
                        result = json.loads(body)
                        self.assertEqual(result["status"], "prepared")
                        self.assertIsNone(result["target_preflight"])
                        self.assertTrue(result["source_preflight"]["facts"]["worktree_dirty"])

    def test_signed_dirty_implementation_source_still_refused(self) -> None:
        original = json.loads(self.submit_request().body)
        draft = original["draft"]
        draft["mode"] = "implement"
        report = original["source_preflight"]["report"]
        request_id = "req-" + str(uuid.uuid4())
        report["facts"].update(
            mode="implement", worktree_dirty=True,
            branch=task_branch("task-" + request_id.removeprefix("req-")),
            source_snapshot_policy=None,
        )
        request = build_submit_request(draft, report, dedupe_key=None, request_id=request_id)
        header, body = self.backend().handle(self.backend_request(request)).split(b"\n", 1)
        self.assertFalse(json.loads(header)["ok"], body)
        self.assertIn(b"signed source preflight", header)
        report["facts"]["worktree_dirty"] = False
        request_id = "req-" + str(uuid.uuid4())
        report["facts"]["branch"] = task_branch("task-" + request_id.removeprefix("req-"))
        clean = build_submit_request(draft, report, dedupe_key=None, request_id=request_id)
        header, body = self.backend().handle(self.backend_request(clean)).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], header)

    def test_explicit_build_profile_reaches_auto_heavy_as_packet_review(self) -> None:
        dispatcher_lane = next(
            (lane["name"] for lane in PROFILE.lanes
             if lane["agent"] == "worker" and lane["host"] == "auto"),
            None,
        )
        if dispatcher_lane is None:
            self.skipTest("installation has no automatic Heavy build lane")
        backend = self.backend()
        draft = {
            "repo": "demo",
            "base_sha": BASE_SHA,
            "source_host": SOURCE_NODE,
            "target_host": "auto",
            "target_agent": "worker",
            "source_agent": "owner",
            "mode": "build",
            "execution_profile": "packet-review",
            "prompt": "true",
        }
        report = source_report(self.root)
        report["facts"]["mode"] = "build"
        owner_request = build_submit_request(draft, report, dedupe_key="build-once")
        request = self.backend_request(owner_request)
        header, body = backend.handle(request).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], body)
        value = json.loads(body)
        state = backend.engine.task(value["task_id"])
        self.assertEqual(value["status"], "prepared")
        self.assertEqual(value["lane"], dispatcher_lane)
        self.assertEqual(state.summary()["execution_profile"], "packet-review")
        self.assertNotIn(
            "execution_profile",
            state.packet,
            "the historical default remains omitted from durable packets",
        )

    def test_legacy_omitted_profile_still_prepares_as_packet_review(self) -> None:
        backend = self.backend()
        owner_request = self.submit_request()
        self.assertNotIn("execution_profile", json.loads(owner_request.body)["draft"])
        header, body = backend.handle(self.backend_request(owner_request)).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], body)
        value = json.loads(body)
        state = backend.engine.task(value["task_id"])
        self.assertEqual(state.summary()["execution_profile"], "packet-review")
        self.assertNotIn("execution_profile", state.packet)

    def test_owner_test_policy_reaches_the_prepared_packet(self) -> None:
        backend = self.backend()
        original = json.loads(self.submit_request().body)
        draft = {
            **original["draft"], "mode": "implement", "target_agent": "codex",
            "target_host": CODEX_MAC, "test_policy": "targeted-v1",
        }
        request_id = "req-" + str(uuid.uuid4())
        report = original["source_preflight"]["report"]
        report["facts"].update(
            mode="implement",
            branch=task_branch("task-" + request_id.removeprefix("req-")),
        )
        owner_request = build_submit_request(draft, report, dedupe_key=None, request_id=request_id)
        header, body = backend.handle(self.backend_request(owner_request)).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], header)
        state = backend.engine.task(json.loads(body)["task_id"])
        self.assertEqual(state.packet["test_policy"], "targeted-v1")

    def test_same_request_id_cannot_change_the_signed_execution_profile(self) -> None:
        backend = self.backend()
        request_id = "req-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        base_draft = {
            "repo": "demo",
            "base_sha": BASE_SHA,
            "source_host": SOURCE_NODE,
            "target_host": COORDINATOR,
            "target_agent": "claude",
            "source_agent": "owner",
            "mode": "review",
            "prompt": "review this exact revision",
        }
        first_draft = {**base_draft, "execution_profile": "packet-review"}
        second_draft = {**base_draft, "execution_profile": "investigate-readonly"}
        with patch(
            "fleet_marshal.owner_protocol.now_iso",
            return_value="2026-08-22T00:00:00Z",
        ):
            first_owner = build_submit_request(
                first_draft,
                source_report(self.root),
                dedupe_key=None,
                request_id=request_id,
            )
            second_owner = build_submit_request(
                second_draft,
                source_report(self.root),
                dedupe_key=None,
                request_id=request_id,
            )
        first = self.backend_request(first_owner)
        second = self.backend_request(second_owner)
        self.assertNotEqual(first.request_sha256, second.request_sha256)
        first_header = json.loads(backend.handle(first).split(b"\n", 1)[0])
        second_header = json.loads(backend.handle(second).split(b"\n", 1)[0])
        self.assertTrue(first_header["ok"])
        self.assertFalse(second_header["ok"])
        self.assertEqual(second_header["code"], 75)
        self.assertEqual(len(backend.engine.snapshot()), 1)

    def test_read_never_creates_backend_claim_or_receipt(self) -> None:
        backend = self.backend()
        request = self.backend_request(build_request("ping"))
        first = backend.handle(request)
        second = backend.handle(request)
        self.assertTrue(json.loads(first.split(b"\n", 1)[0])["ok"])
        self.assertEqual(first, second)
        self.assertEqual(
            [path for path in backend.receipts.root.rglob("*") if path.is_file()],
            [],
        )

    def test_owner_can_read_descendants_without_agent_capability(self) -> None:
        backend = self.backend()
        task_id = "task-12345678-1234-4234-8234-123456789abc"
        child = type(
            "Child",
            (),
            {"summary": lambda self: {"task_id": "task-child", "status": "completed"}},
        )()
        request = self.backend_request(
            build_request("children", {"task_id": task_id, "recursive": True})
        )
        with patch.object(backend.engine, "children", return_value=[child]) as children:
            header, body = backend.handle(request).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"])
        self.assertEqual(json.loads(body)["children"][0]["task_id"], "task-child")
        children.assert_called_once_with(task_id, recursive=True)
        self.assertEqual(
            [path for path in backend.receipts.root.rglob("*") if path.is_file()],
            [],
        )

    def test_owner_run_intent_is_durable_before_target_preflight(self) -> None:
        backend = self.backend()
        request = self.backend_request(
            self.submit_request(run_when_preflight_passes=True)
        )
        first = backend.handle(request)
        second = backend.handle(request)
        self.assertEqual(first, second)
        header, body = first.split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], header)
        value = json.loads(body)
        state = backend.engine.task(value["task_id"])
        self.assertEqual(state.status, "prepared")
        self.assertEqual(state.run_authorization["packet_sha256"], state.packet_sha256)
        self.assertEqual(state.run_authorization["request_id"], request.request_id)
        events = [
            record["event"]
            for record in backend.engine.ledger.read_verified()
            if record["task_id"] == state.task_id
        ]
        self.assertEqual(events.count("task_run_authorized"), 1)

    def test_claude_delegate_authorization_survives_owner_rpc(self) -> None:
        """The production owner socket must not drop delegated authority."""
        backend = self.backend()
        request_id = "req-2340efac-c3fc-4b92-892f-c8d7585b740a"
        task_id = "task-" + request_id.removeprefix("req-")
        draft = {
            "repo": "demo",
            "base_sha": BASE_SHA,
            "source_host": COORDINATOR,
            "target_host": CODEX_MAC,
            "target_agent": "codex",
            "source_agent": "claude",
            "mode": "implement",
            "lane": MAC_CODEX,
            "prompt": "implement this exact bounded change",
        }
        report = source_report(self.checkout)
        report["host"] = COORDINATOR
        report["facts"]["repo_path"] = str(self.checkout)
        report["facts"]["mode"] = "implement"
        report["facts"]["branch"] = task_branch(task_id)
        owner_request = build_submit_request(
            draft,
            report,
            dedupe_key=None,
            request_id=request_id,
            delegate_authorize=True,
        )
        request = self.backend_request(owner_request)
        with (
            patch.object(
                backend.engine,
                "delegate_authorize_when_ready",
                side_effect=AssertionError(
                    "owner RPC must authorize in the prepare transaction"
                ),
            ),
            patch("fleet_marshal.engine.now_iso", return_value="2026-08-18T06:00:00Z"),
        ):
            first = backend.handle(request)
        header, body = first.split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], header)
        value = json.loads(body)
        state = backend.engine.task(value["task_id"])
        self.assertEqual(state.status, "prepared")
        self.assertEqual(state.run_authorization["authorized_by"], "claude")
        self.assertEqual(value["run_authorization"], state.run_authorization)
        self.assertTrue(value["delegate_authorize"])
        events = [
            record["event"]
            for record in backend.engine.ledger.read_verified()
            if record["task_id"] == state.task_id
        ]
        self.assertEqual(events.count("task_delegated_authorized"), 1)

        # Losing the reply after both authority events commit must replay the
        # same task and the same single delegated-authorization event.
        backend.receipts._path(request.request_id).unlink()
        restarted = OwnerBackend(
            backend.engine,
            receipts=RequestReceiptStore(backend.receipts.root),
            claims=RequestReceiptStore(backend.claims.root),
        )
        # Force a different reconstructed packet created_at.  The owner
        # request is identical and the first task packet is already durable,
        # so recovery must bind delegated authority to that packet rather than
        # to the discarded reconstruction.  Without the explicit time shift
        # this test used to pass or fail depending on a one-second boundary.
        with patch("fleet_marshal.engine.now_iso", return_value="2026-08-18T06:00:01Z"):
            replay = restarted.handle(
                BackendRequest(**{**request.__dict__, "recovery_only": True})
            )
        replay_header, replay_body = replay.split(b"\n", 1)
        self.assertTrue(json.loads(replay_header)["ok"], replay_header)
        self.assertEqual(json.loads(replay_body)["task_id"], state.task_id)
        replay_events = [
            record["event"]
            for record in restarted.engine.ledger.read_verified()
            if record["task_id"] == state.task_id
        ]
        self.assertEqual(replay_events.count("task_prepared"), 1)
        self.assertEqual(replay_events.count("task_delegated_authorized"), 1)

    def test_delegated_shape_overrides_are_refused_before_task_creation(self) -> None:
        cases = (
            ("actor", {"source_agent": "owner"}, None),
            ("source-host", {"source_host": SOURCE_NODE}, None),
            ("target-host", {"target_host": COORDINATOR}, None),
            ("mode", {"mode": "review"}, None),
            ("lane", {"lane": COORDINATOR_CLAUDE}, None),
            ("fallback", {"fallback_lanes": [COORDINATOR_CLAUDE]}, None),
            ("provider", {"provider_policy": "fallback"}, None),
            ("memory", {"memory_policy": "project_readonly"}, None),
            ("priority", {"priority": 1}, None),
            ("attempts", {"max_attempts": 9}, None),
            ("dedupe", {}, "agent-selected-key"),
        )
        for label, overrides, dedupe_key in cases:
            with self.subTest(label=label):
                backend = self.backend()
                request_id = f"req-{uuid.uuid4()}"
                task_id = "task-" + request_id.removeprefix("req-")
                draft = {
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "source_host": COORDINATOR,
                    "target_host": CODEX_MAC,
                    "target_agent": "codex",
                    "source_agent": "claude",
                    "mode": "implement",
                    "lane": MAC_CODEX,
                    "prompt": "implement this exact bounded change",
                    **overrides,
                }
                report = source_report(self.checkout)
                report["host"] = draft["source_host"]
                report["facts"]["repo_path"] = str(self.checkout)
                report["facts"]["mode"] = draft["mode"]
                if draft["mode"] == "implement":
                    report["facts"]["branch"] = task_branch(task_id)
                owner_request = build_submit_request(
                    draft,
                    report,
                    dedupe_key=dedupe_key,
                    request_id=request_id,
                    delegate_authorize=True,
                )
                response = backend.handle(self.backend_request(owner_request))
                header = json.loads(response.split(b"\n", 1)[0])
                self.assertFalse(header["ok"], header)
                self.assertEqual(header["code"], 75)
                self.assertEqual(backend.engine.snapshot(), {})

    def test_request_id_reuse_with_different_fingerprint_is_refused(self) -> None:
        backend = self.backend()
        request = self.backend_request(self.submit_request())
        backend.handle(request)
        forged = BackendRequest(**{**request.__dict__, "request_sha256": "f" * 64})
        header = json.loads(backend.handle(forged).split(b"\n", 1)[0])
        self.assertFalse(header["ok"])
        self.assertEqual(header["code"], 75)
        self.assertEqual(len(backend.engine.snapshot()), 1)

    def test_crash_after_broker_commit_before_response_receipt_does_not_duplicate_task(self) -> None:
        backend = self.backend()
        request = self.backend_request(self.submit_request())
        first = backend.handle(request)
        self.assertTrue(json.loads(first.split(b"\n", 1)[0])["ok"])
        # Failure injection: authority mutation committed, reply publication was
        # lost.  The durable request claim remains and the exact request is
        # replayed after a process restart.
        backend.receipts._path(request.request_id).unlink()
        restarted = OwnerBackend(
            backend.engine,
            receipts=RequestReceiptStore(backend.receipts.root),
            claims=RequestReceiptStore(backend.claims.root),
        )
        replay = restarted.handle(
            BackendRequest(**{**request.__dict__, "recovery_only": True})
        )
        self.assertTrue(json.loads(replay.split(b"\n", 1)[0])["ok"])
        self.assertEqual(len(restarted.engine.snapshot()), 1)
        value = json.loads(replay.split(b"\n", 1)[1])
        self.assertEqual(value["task_id"], next(iter(restarted.engine.snapshot())))

    def test_expired_brand_new_mutation_cannot_claim_or_execute(self) -> None:
        backend = self.backend()
        request = self.backend_request(self.submit_request(), recovery_only=True)
        header = json.loads(backend.handle(request).split(b"\n", 1)[0])
        self.assertFalse(header["ok"])
        self.assertEqual(header["code"], 64)
        self.assertEqual(backend.engine.snapshot(), {})
        self.assertIsNone(backend.claims.get(request.request_id))
        self.assertIsNone(backend.receipts.get(request.request_id))

    def test_claim_before_dispatch_allows_only_exact_recovery(self) -> None:
        backend = self.backend()
        request = self.backend_request(self.submit_request(), recovery_only=True)
        backend.claims.remember(
            request.request_id, request.request_sha256, b"claimed"
        )
        header, body = backend.handle(request).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], body)
        self.assertEqual(len(backend.engine.snapshot()), 1)

        forged = BackendRequest(
            **{**request.__dict__, "request_sha256": "f" * 64}
        )
        refused = json.loads(backend.handle(forged).split(b"\n", 1)[0])
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["code"], 75)
        self.assertEqual(len(backend.engine.snapshot()), 1)

    def test_handoff_recovery_probe_proves_claim_without_dispatch_or_receipt(self) -> None:
        backend = self.backend()
        owner_request = self.submit_request()
        request = self.backend_request(owner_request, recovery_only=True)
        request = BackendRequest(
            **{
                **request.__dict__,
                "operation": "upload_handoff",
                "body_storage": "cas",
                "recovery_probe": True,
            }
        )
        backend.claims.remember(
            request.request_id, request.request_sha256, b"claimed"
        )
        header, body = backend.handle(request).split(b"\n", 1)
        decoded = json.loads(header)
        self.assertTrue(decoded["ok"], body)
        self.assertEqual(
            decoded["body"]["content_type"],
            "application/vnd.ai-link.recovery-claim+json",
        )
        self.assertEqual(
            json.loads(body), {"request_sha256": request.request_sha256}
        )
        self.assertEqual(backend.engine.snapshot(), {})
        self.assertIsNone(backend.receipts.get(request.request_id))

    def test_signed_alias_submission_has_one_canonical_task_identity(self) -> None:
        registry = json.loads(self.registry_path.read_text(encoding="utf-8"))
        registry["aliases"] = {"demo-alias": "demo", "second-demo-alias": "demo"}
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")
        backend = self.backend()
        draft = {
            "repo": "demo-alias",
            "base_sha": BASE_SHA,
            "source_host": SOURCE_NODE,
            "target_host": COORDINATOR,
            "target_agent": "claude",
            "source_agent": "owner",
            "mode": "review",
            "prompt": "review the canonical project",
        }
        request = self.backend_request(
            build_submit_request(
                draft,
                source_report(self.root, repo="demo-alias"),
                dedupe_key="alias",
            )
        )
        header, body = backend.handle(request).split(b"\n", 1)
        self.assertTrue(json.loads(header)["ok"], body)
        value = json.loads(body)
        self.assertEqual(
            value["source_preflight"]["facts"]["repo"], "demo-alias"
        )
        self.assertEqual(backend.engine.task(value["task_id"]).packet["repo"], "demo")

    def test_backend_frame_parser_binds_inline_bytes(self) -> None:
        request = self.submit_request()
        header = {
            "schema_version": 1,
            "request_id": request.request_id,
            "request_sha256": sha256(encode_request(request, KEY)),
            "operation": request.operation,
            "recovery_only": False,
            "recovery_probe": False,
            "args": request.args,
            "body_storage": "inline",
            "body": request.body_spec.to_json(),
            "wire_bytes": len(request.body),
        }
        parsed = parse_backend_request(canonical_json(header), request.body)
        self.assertEqual(parsed.body, request.body)
        with self.assertRaisesRegex(Exception, "hash"):
            parse_backend_request(canonical_json(header), request.body[:-1] + b"x")


if __name__ == "__main__":
    unittest.main()
