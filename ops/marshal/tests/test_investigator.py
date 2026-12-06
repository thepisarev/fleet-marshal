"""Regression coverage for the opt-in investigator capability boundary."""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX, root_grant
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.evidence import POLICIES, run
from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.investigator import (
    INVESTIGATE_READONLY,
    PACKET_REVIEW,
    profile_contains,
    validate_profile,
    validate_profile_contract,
)
from fleet_marshal.memory import MemoryResult
from fleet_marshal.prompts import build_investigation_packet
from fleet_marshal.remote_capability import (
    execution_payload,
    expected_remote_request,
    validate_mint_request,
)
from fleet_marshal.util import canonical_json, hash_object, sha256
from .harness import BASE_SHA, TempCase
from .test_endpoints import CODEX_ENDPOINT


ROOT = Path(__file__).resolve().parents[1]
ROOT_TASK = "task-11111111-1111-4111-8111-111111111111"
CHILD_TASK = "task-22222222-2222-4222-8222-222222222222"


def control_module():
    path = ROOT / "install" / "controld.py"
    spec = importlib.util.spec_from_file_location(
        "controld_investigator_test", path,
        loader=importlib.machinery.SourceFileLoader("controld_investigator_test", str(path)),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def relay_client_module():
    path = ROOT / "bin" / "ai-link-agent-relay"
    spec = importlib.util.spec_from_file_location(
        "agent_relay_investigator_test", path,
        loader=importlib.machinery.SourceFileLoader(
            "agent_relay_investigator_test", str(path)
        ),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def relay_daemon_module():
    path = ROOT / "install" / "pro-agent-relayd.py"
    spec = importlib.util.spec_from_file_location(
        "agent_relayd_investigator_test", path,
        loader=importlib.machinery.SourceFileLoader(
            "agent_relayd_investigator_test", str(path)
        ),
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class InvestigatorProfileTests(unittest.TestCase):
    def test_profile_is_explicit_and_descendants_only_narrow(self) -> None:
        self.assertFalse(profile_contains(PACKET_REVIEW, INVESTIGATE_READONLY))
        self.assertTrue(profile_contains(INVESTIGATE_READONLY, PACKET_REVIEW))
        with self.assertRaisesRegex(Exception, "read-only"):
            validate_profile(INVESTIGATE_READONLY, "implement")
        grant = root_grant(
            task_id=ROOT_TASK, origin="standing-policy", repo="demo",
            repo_identity="github.com/example-org/demo", scope=(),
            execution_profile=INVESTIGATE_READONLY, bounded_standing=True,
        )
        self.assertEqual(grant["allowed_execution_profiles"], [INVESTIGATE_READONLY])

    def test_profile_requires_exact_clean_scoped_mac_read_boundary(self) -> None:
        valid = {
            "mode": "review", "target_agent": "codex", "target_host": CODEX_MAC,
            "lane": MAC_CODEX, "scope": ["ops/marshal"],
            "memory_policy": "clean", "fallback_lanes": [],
            "provider_policy": "wait",
        }
        self.assertEqual(
            validate_profile_contract(INVESTIGATE_READONLY, **valid),
            INVESTIGATE_READONLY,
        )
        for field, value in (
            ("mode", "implement"),
            ("target_host", COORDINATOR), ("lane", COORDINATOR_CLAUDE),
            ("scope", []), ("memory_policy", "project_readonly"),
            ("fallback_lanes", [COORDINATOR_CLAUDE]),
        ):
            with self.subTest(field=field), self.assertRaises(Exception):
                validate_profile_contract(
                    INVESTIGATE_READONLY, **{**valid, field: value}
                )

    def test_prompt_and_remote_argv_bind_exact_readonly_profile_and_scope(self) -> None:
        packet = {
            "task_id": ROOT_TASK, "mode": "review", "repo": "demo",
            "repo_identity": "github.com/example-org/demo",
            "base_sha": BASE_SHA, "execution_profile": INVESTIGATE_READONLY,
            "scope": ["ops/marshal"], "prompt": "Inspect the scheduler contract.",
        }
        prompt = build_investigation_packet(packet, "a" * 64)
        self.assertIn(b"isolated repository worktree pinned to the exact base", prompt)
        self.assertIn(b"declared read scope: ops/marshal", prompt)
        self.assertIn(b"strictly read-only", prompt)
        self.assertIn(b"may delegate read-only analysis", prompt)
        self.assertNotIn(b"launch subagents,", prompt)
        adapter = CodexProAdapter()
        preflight = adapter.preflight_submission(
            "demo", ROOT_TASK, 1, "a" * 64, BASE_SHA, "review",
            "b" * 64, packet["repo_identity"], INVESTIGATE_READONLY,
        )
        self.assertEqual(preflight.argv[-1], INVESTIGATE_READONLY)
        start = adapter.start(
            "demo", ROOT_TASK, prompt, attempt=1,
            payload_sha256=sha256(prompt), write=False, base_sha=BASE_SHA,
            execution_profile=INVESTIGATE_READONLY,
        )
        self.assertEqual(
            start.argv[-3:], ("--read-only-base", BASE_SHA, INVESTIGATE_READONLY)
        )
        self.assertNotIn("--write", start.argv)

    def test_managed_relay_rechecks_the_exact_investigator_start_operands(self) -> None:
        client = relay_client_module()
        launch = b'{"exact":"managed launch"}'
        request = json.loads(client.registration(
            "admit",
            endpoint_capability="signed.endpoint.token",
            project="demo",
            task_id=ROOT_TASK,
            attempt=1,
            payload_sha256=sha256(launch),
            write=False,
            read_only_base=BASE_SHA,
            execution_profile=INVESTIGATE_READONLY,
            launch=launch,
        ))
        self.assertEqual(request["execution_profile"], INVESTIGATE_READONLY)

        daemon = relay_daemon_module()
        verifier = Path("/exact/verifier")
        config = daemon.RelayConfig(
            gateway_command=(),
            endpoint_verifier=verifier,
            endpoint_tasks_root=Path("/exact/tasks"),
            endpoint_uid=2001,
            manual_uid=2001,
            host_id="investigator-node",
            family_principal="codex@investigator-node",
        )
        relay = daemon.Relay(config, MagicMock())
        process = MagicMock()
        process.__enter__.return_value.wait.return_value = 0
        with patch.object(daemon.subprocess, "Popen", return_value=process) as invoked:
            relay.verify_endpoint(
                "signed.endpoint.token",
                project="demo",
                task_id=ROOT_TASK,
                attempt=1,
                payload="a" * 64,
                write=False,
                read_only_base=BASE_SHA,
                execution_profile=INVESTIGATE_READONLY,
            )
        self.assertEqual(
            invoked.call_args.args[0],
            [
                str(verifier), "codex", "investigator-node", "start", "signed.endpoint.token",
                "sha256:" + "a" * 64, "--", "demo", ROOT_TASK, "1", "a" * 64,
                "--read-only-base", BASE_SHA, INVESTIGATE_READONLY,
            ],
        )
        endpoint = CODEX_ENDPOINT.read_text()
        self.assertEqual(
            endpoint.count('--execution-profile "$execution_profile"'), 2
        )

    def test_database_evidence_is_read_only_and_sensitive_fixture_is_runtime_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "evidence.sqlite"
            connection = sqlite3.connect(database)
            connection.execute("CREATE TABLE facts (name TEXT)")
            connection.execute("INSERT INTO facts VALUES ('safe')")
            connection.commit()
            connection.close()
            policy = {"id": "test", "database": {"facts": str(database)}}
            with patch.dict(POLICIES, {"demo": policy}):
                receipt = run(
                    repo="demo", root_task_id=ROOT_TASK, task_id=CHILD_TASK,
                    attempt=1, profile=INVESTIGATE_READONLY, operation="database",
                    target="facts", query="SELECT name FROM facts",
                )
                self.assertEqual(receipt["result"], '[["safe"]]')
                for query in ("INSERT INTO facts VALUES ('no')", "SELECT 1; SELECT 2", "ATTACH DATABASE 'x' AS other"):
                    with self.assertRaises(ForbiddenError, msg=query):
                        run(
                            repo="demo", root_task_id=ROOT_TASK, task_id=CHILD_TASK,
                            attempt=1, profile=INVESTIGATE_READONLY, operation="database",
                            target="facts", query=query,
                        )

    def test_evidence_dedupe_uses_claimed_current_attempt_and_keeps_body_out_of_ledger(self) -> None:
        module = control_module()
        body = "safe evidence"
        receipt = {
            "schema_version": 1, "receipt_id": "ev-123", "root_task_id": ROOT_TASK,
            "task_id": CHILD_TASK, "attempt": 2, "profile": INVESTIGATE_READONLY,
            "policy_id": "test", "operation": "health", "target": "health",
            "request_sha256": sha256(canonical_json({"operation": "health", "target": "health", "query": None})),
            "result_sha256": hashlib.sha256(body.encode()).hexdigest(),
            "recorded_at": "2026-08-21T00:00:00Z", "result": body,
        }
        state = SimpleNamespace(
            task_id=CHILD_TASK, attempt=2, status="running", repo="demo",
            authority_root_task_id=ROOT_TASK, packet={"execution_profile": INVESTIGATE_READONLY},
            evidence_receipts={}, event_count=1, lease=None,
        )
        with tempfile.TemporaryDirectory() as directory:
            store = module.ControlStore(Path(directory) / "control.sqlite3")
            store.agent_states = lambda *_, **__: {CHILD_TASK: state}  # type: ignore[method-assign]
            store.agent_state = lambda task_id, **_: {CHILD_TASK: state}.get(task_id)  # type: ignore[method-assign]
            appended = {}

            def append(**kwargs):
                appended.update(kwargs)
                with store._write_transaction():
                    kwargs["post_insert"]({})
                return {"ok": True, "duplicate": False}

            store.append = append  # type: ignore[method-assign]
            with patch.object(module, "run_evidence", return_value=receipt) as evidence:
                answer = store.agent_evidence(
                    {"task_id": ROOT_TASK, "operation": "health", "target": "health", "query": None},
                    {"task_id": CHILD_TASK},
                )
            self.assertEqual(evidence.call_args.kwargs["task_id"], CHILD_TASK)
            self.assertEqual(appended["task_id"], CHILD_TASK)
            self.assertEqual(appended["payload"]["receipt"]["result"], "")
            self.assertEqual(answer["receipt"]["result"], body)
            state.evidence_receipts[receipt["receipt_id"]] = appended["payload"]["receipt"]
            with patch.object(module, "run_evidence") as should_not_run:
                replay = store.agent_evidence(
                    {"operation": "health", "target": "health", "query": None}, {"task_id": CHILD_TASK}
                )
            should_not_run.assert_not_called()
            self.assertTrue(replay["duplicate"])
            self.assertEqual(replay["receipt"]["result"], body)
            store.connection.close()


class InvestigatorEngineTests(TempCase):
    def test_remote_capability_binds_profile_on_preflight_and_readonly_start(self) -> None:
        engine = self.engine(executor_id="runner")
        task = engine.prepare(
            mode="review", repo="demo", source_host=COORDINATOR, target_host=CODEX_MAC,
            target_agent="codex", base_sha=BASE_SHA,
            prompt="Inspect the scheduler contract.",
            execution_profile=INVESTIGATE_READONLY, scope=["ops/marshal"],
            delegation_origin="owner",
            memory_policy="clean", fallback_lanes=[],
            worktree_root=self.worktree_root,
        ).task
        preflight = expected_remote_request(task, engine.registry, "preflight")
        self.assertEqual(preflight["operands"][-1], INVESTIGATE_READONLY)
        validate_mint_request(
            {key: preflight[key] for key in (
                "provider", "host", "endpoint", "verb", "task_id", "attempt",
                "operands", "payload_sha256",
            )},
            task,
            engine.registry,
        )

        running = self._running_investigation(engine, task)
        capability = b"bounded managed family capability"
        engine.control = object()
        engine.mint_managed_agent_capability = lambda *args, **kwargs: capability
        _prompt, actual_capability, launch = engine._codex_managed_launch(
            running, MemoryResult("clean", "disabled", "none", "policy clean")
        )
        self.assertEqual(actual_capability, capability)
        self.assertEqual(
            launch,
            execution_payload(
                running, "codex", managed_agent_capability=capability
            ),
        )
        start = expected_remote_request(running, engine.registry, "start")
        self.assertEqual(
            start["operands"][-3:],
            ["--read-only-base", BASE_SHA, INVESTIGATE_READONLY],
        )
        validate_mint_request(
            {key: start[key] for key in (
                "provider", "host", "endpoint", "verb", "task_id", "attempt",
                "operands", "payload_sha256",
            )},
            running,
            engine.registry,
        )

    def _running_investigation(self, engine, task):
        attempt = task.attempt + 1
        receipt = {
            "protocol_version": 1, "task_id": task.task_id, "attempt": attempt,
            "packet_sha256": task.packet_sha256, "base_sha": BASE_SHA,
            "mode": "review", "scope_sha256": hash_object(["ops/marshal"]),
            "repo_identity": task.packet["repo_identity"],
            "expected_repo_identity": task.packet["repo_identity"],
            "host": "node-a", "project": engine.remote_project(task),
            "branch": f"ai-link/{task.task_id.removeprefix('task-')}/attempt-1",
            "worktree": f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-1",
            "checked_at": engine._clock().astimezone().isoformat(timespec="seconds"),
            "endpoint_sha256": "e" * 64, "ok": True,
            "features": {"exact_base_import": 1, "investigate_readonly": 1},
            "execution_profile": INVESTIGATE_READONLY, "checks": {},
            "facts": {"repo_path": str(self.pro_checkout)},
        }
        engine.target_preflight(
            task.task_id,
            FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))
            }),
        )
        engine.approve(task.task_id, task.packet_sha256)
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._execution_tokens[claimed.task_id] = (
            str(claimed.lease["lease_id"]), str(claimed.lease["lease_owner"])
        )
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(claimed, memory)
        claimed = engine.task(task.task_id)
        engine._start_execution(
            claimed,
            engine.plan_for(claimed, memory),
            type("Executor", (), {"name": "fake"})(),
        )
        state = engine.task(task.task_id)
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": "heavy-codex", "session_id": state.task_id,
                "workdir": "demo", "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:investigator-test",
        )
        return engine.task(task.task_id)

    def test_target_receipt_and_execution_payload_are_profile_bound(self) -> None:
        engine = self.engine()
        task = engine.prepare(
            mode="review", repo="demo", source_host=COORDINATOR, target_host=CODEX_MAC,
            target_agent="codex", base_sha=BASE_SHA,
            prompt="Inspect the scheduler contract.",
            execution_profile=INVESTIGATE_READONLY, scope=["ops/marshal"],
            memory_policy="clean", fallback_lanes=[],
            worktree_root=self.worktree_root,
        ).task
        attempt = 1
        receipt = {
            "protocol_version": 1, "task_id": task.task_id, "attempt": attempt,
            "packet_sha256": task.packet_sha256, "base_sha": BASE_SHA,
            "mode": "review", "scope_sha256": hash_object(["ops/marshal"]),
            "repo_identity": task.packet["repo_identity"],
            "expected_repo_identity": task.packet["repo_identity"],
            "host": "node-a", "project": engine.remote_project(task),
            "branch": f"ai-link/{task.task_id.removeprefix('task-')}/attempt-1",
            "worktree": f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-1",
            "checked_at": engine._clock().astimezone().isoformat(timespec="seconds"),
            "endpoint_sha256": "e" * 64, "ok": True,
            "features": {"exact_base_import": 1, "investigate_readonly": 1},
            "execution_profile": INVESTIGATE_READONLY, "checks": {},
            "facts": {"repo_path": str(self.pro_checkout)},
        }
        encoded = canonical_json(receipt)
        outcome = engine.target_preflight(
            task.task_id,
            FakeExecutor(responses={"codex-target-preflight": CommandOutcome(0, encoded)}),
        )
        self.assertEqual(outcome.status, "awaiting_approval")
        other = self.engine()
        other_task = other.prepare(
            mode="review", repo="demo", source_host=COORDINATOR, target_host=CODEX_MAC,
            target_agent="codex", base_sha=BASE_SHA, prompt="Inspect another contract.",
            execution_profile=INVESTIGATE_READONLY, scope=["ops/marshal"],
            memory_policy="clean", fallback_lanes=[],
            worktree_root=self.worktree_root,
        ).task
        wrong = {**receipt, "task_id": other_task.task_id,
                 "packet_sha256": other_task.packet_sha256,
                 "branch": f"ai-link/{other_task.task_id.removeprefix('task-')}/attempt-1",
                 "worktree": f"/tmp/worktrees/{other_task.task_id.removeprefix('task-')}/attempt-1",
                 "execution_profile": "packet-review"}
        refused = other.target_preflight(
            other_task.task_id,
            FakeExecutor(responses={"codex-target-preflight": CommandOutcome(0, canonical_json(wrong))}),
        )
        self.assertIn(refused.status, {"refused", "failed"})
        self.assertIn("execution profile differs", refused.detail)

    def test_profile_is_packet_hashed_snapshotted_and_part_of_local_dedupe(self) -> None:
        engine = self.engine()
        task = engine.prepare(
            mode="review", repo="demo", target_host=COORDINATOR, target_agent="claude",
            base_sha=BASE_SHA, prompt="Inspect the captured incident evidence.",
            execution_profile=INVESTIGATE_READONLY, delegation_origin="owner",
            dedupe_key="incident-profile", worktree_root=self.worktree_root,
        ).task
        self.assertEqual(task.packet["execution_profile"], INVESTIGATE_READONLY)
        self.assertEqual(
            task.packet["delegation_authority"]["allowed_execution_profiles"],
            [INVESTIGATE_READONLY],
        )
        self.assertEqual(
            engine.snapshot()[task.task_id].summary()["execution_profile"], INVESTIGATE_READONLY
        )
        with self.assertRaisesRegex(Exception, "different content"):
            engine.prepare(
                mode="review", repo="demo", target_host=COORDINATOR, target_agent="claude",
                base_sha=BASE_SHA, prompt="Inspect the captured incident evidence.",
                execution_profile=PACKET_REVIEW, delegation_origin="owner",
                dedupe_key="incident-profile", worktree_root=self.worktree_root,
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
