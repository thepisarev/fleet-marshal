"""The immutable domestic delegation contract, independent of CLI aliases."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.adapters.base import FileInput
from fleet_marshal import cli as cli_module
from fleet_marshal.adapters.codex_pro import CodexProAdapter, MANAGED_LAUNCH_KIND
from fleet_marshal.adapters.kzc_claude import KzcClaudeAdapter as ClaudeSessionAdapter
from fleet_marshal.agent_capability import claims_for_standing_submitter, mint, verify
from fleet_marshal.agent_client import (
    AgentClient,
    cache_family_aliases,
    cached_capability,
    persist_capability,
)
from fleet_marshal.agent_protocol import build_request
from fleet_marshal.broker import ControlLedger
from fleet_marshal.config import DEFAULT_QUESTION_TTL
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import (
    COORDINATOR_CLAUDE,
    COORDINATOR_GROK,
    MAC_CODEX,
    MAX_DELEGATION_DEPTH,
    MAX_DESCENDANTS,
    assert_family_access,
    root_grant,
    validate_grant,
    validate_child,
)
from fleet_marshal.errors import AiLinkError, ConflictError, ForbiddenError, UnavailableError
from fleet_marshal.events import MAX_TARGET_PREFLIGHT_DEFERRALS, validate_packet
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS
from fleet_marshal.gates import FakeGate
from fleet_marshal.engine import Engine
from fleet_marshal.ledger import Store
from fleet_marshal.lanes import lane_for
from fleet_marshal.memory import ClaudeProjectMemory, MemoryResult
from fleet_marshal.kz_capability import (
    capability_request,
    delegated_base_transfer_allowed,
    execution_paths,
    expected_operands,
    expected_payload_sha256,
    managed_session_id,
    result_global_index,
)
from fleet_marshal.remote_capability import expected_remote_request
from fleet_marshal.results import Artifact, ResultStore
from fleet_marshal.registry import load_registry
from fleet_marshal.roles import FAMILY_AUTHORITY, authorize
from fleet_marshal.state import QUESTION_UNANSWERED, extend_projection, project
from fleet_marshal.util import canonical_json, hash_object, new_task_id, now_iso, sha256, sha256_text

from .harness import (
    BASE_SHA, CODEX_RESULT_PURPOSES, FAKE_PATCH, OTHER_SHA, PACKAGE_ROOT, TempCase, terminal_reply,
)
from .test_endpoints import (
    AGENT_GATEWAY,
    _CodexStartFixture as _EndpointCodexFixture,
)


FIXTURE_MANUAL_SESSION_NAMESPACE = "d" * 64
CLAUDE_PRINCIPAL = f"claude@{COORDINATOR}"
CODEX_PRINCIPAL = f"codex@{CODEX_MAC}"
GROK_PRINCIPAL = f"grok@{COORDINATOR}"
MAC_GROK_LANE = lane_for("grok", CODEX_MAC)
requires_coordinator_grok = unittest.skipUnless(
    COORDINATOR_GROK in LEGACY_ENDPOINTS, "coordinator Grok route is not installed"
)
COORDINATOR_WRAPPERS = {
    Path(route["wrapper"]).name for route in PROFILE.transports
    if route["host"] == COORDINATOR and route["transport"] == "local"
}


def _fixture_command_step(command):
    if Path(command.argv[0]).name in COORDINATOR_WRAPPERS:
        return command.argv[1]
    return command.purpose


def _coordinator_executor(responses):
    return FakeExecutor(handler=lambda command: responses.get(_fixture_command_step(command)))


def _fixture_source_attestation(draft):
    return {
        "ok": True,
        "host": draft["source_host"],
        "checked_at": now_iso(),
        "checks": [
            {"name": "fixture_registered_checkout", "ok": True, "detail": ""},
            {"name": "fixture_exact_base", "ok": True, "detail": ""},
        ],
        "facts": {
            "repo": draft["repo"],
            "repo_path": draft["repo_path"],
            "registered_identity": draft["repo_identity"],
            "canonical_remote": draft["repo_identity"],
            "base_sha": draft["base_sha"],
            "base_sha_present": True,
            "mode": draft["mode"],
            "branch": draft["branch"],
            "worktree_dirty": False,
        },
    }


def load_controld(*, pending_admissions=False):
    path = PACKAGE_ROOT / "install" / "controld.py"
    spec = importlib.util.spec_from_file_location("delegation_controld", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    original = module.ControlStore

    class FixtureControlStore(original):
        def __init__(self, *args, **kwargs):
            if not pending_admissions:
                kwargs.setdefault("agent_source_attestor", _fixture_source_attestation)
            super().__init__(*args, **kwargs)

        def agent_submit_prepared(self, request, **kwargs):
            if kwargs.get("claims") is None:
                kwargs.setdefault(
                    "manual_session_namespace",
                    FIXTURE_MANUAL_SESSION_NAMESPACE,
                )
            return super().agent_submit_prepared(request, **kwargs)

    module.ControlStore = FixtureControlStore
    return module


def load_agent_relay():
    path = PACKAGE_ROOT / "bin" / "ai-link-agent-relay"
    loader = importlib.machinery.SourceFileLoader(
        "delegation_agent_relay", str(path)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def load_mac_agent_relayd():
    path = PACKAGE_ROOT / "install" / "pro-agent-relayd.py"
    loader = importlib.machinery.SourceFileLoader(
        "delegation_mac_agent_relayd", str(path)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FakeCas:
    def put_file(self, path, *, expected_sha256):
        return self.put("artifact", path.read_bytes(), expected_sha256=expected_sha256)

    def __init__(self):
        self.values = {}
        self.gets = []

    def put(self, kind, data, *, expected_sha256):
        self.values[(kind, expected_sha256)] = data
        return SimpleNamespace(
            ok=True,
            sha256=expected_sha256,
            bytes=0,
            stored_bytes=len(data),
            body=b"",
            error=None,
        )

    def get(self, digest, kind):
        self.gets.append((kind, digest))
        data = self.values.get((kind, digest))
        return SimpleNamespace(
            ok=data is not None,
            sha256=digest,
            bytes=len(data or b""),
            stored_bytes=len(data or b""),
            body=data or b"",
            error=None,
        )


class StoreRunnerBackend:
    """Test-only runner facade over the exact authoritative ControlStore."""

    role = "runner"

    def __init__(self, store, key: bytes):
        self.store = store
        self.key = key

    def records(self, since=0):
        return self.store.records(since)

    def append(self, *, event, task_id, payload, idempotency_key, expected=None):
        response = self.store.append(
            event=event,
            task_id=task_id,
            payload=payload,
            idempotency_key=idempotency_key,
            peer_uid=0,
            expected=expected,
            role="runner",
        )
        return None if response["duplicate"] else response["record"]

    def reserve(self, *, dedupe_key, task_id, prompt_sha256):
        return self.store.reserve(
            dedupe_key=dedupe_key,
            task_id=task_id,
            prompt_sha256=prompt_sha256,
            role="runner",
        )

    def release(self, *, dedupe_key, task_id):
        self.store.release(dedupe_key=dedupe_key, task_id=task_id)

    def mint_agent_capability(self, request):
        return self.store.agent_mint(dict(request), key=self.key)


class InheritedAuthorityTests(TempCase):
    @staticmethod
    def managed_running_receipt(state, result_generation=None):
        generation = (
            len(state.results) + 1
            if result_generation is None
            else result_generation
        )
        exact = {
            "attempt": state.attempt,
            "result_generation": generation,
            "session_id": managed_session_id(state, generation),
            "state": "running",
            "task_id": state.task_id,
        }
        return canonical_json({**exact, "receipt_id": hash_object(exact)})

    @staticmethod
    def codex_acceptance(engine, task_id):
        state = engine.task(task_id)
        memory = MemoryResult(
            policy="clean",
            status="disabled",
            provider="none",
            reason="policy clean: repository instructions at the base SHA only",
        )
        _prompt, _capability, launch = engine._codex_managed_launch(state, memory)
        route = engine.execution_route(state)
        binding = route.binding_fields()
        binding["node_authority_epoch"] = binding.pop("authority_epoch")
        binding = {
            key: (None if value == "" else value) for key, value in binding.items()
        }
        plan = {
            "provider": "codex",
            "project": engine.remote_project(state),
            "task_id": task_id,
            "attempt": state.attempt,
            "payload_sha256": hashlib.sha256(launch).hexdigest(),
            "mode": "write" if state.mode == "implement" else "read-only",
            "binding": binding,
        }
        from fleet_marshal.investigator import MODEL_PROFILES
        profile = state.packet.get("execution_profile")
        model_identity = ({"execution_profile": profile, "model": MODEL_PROFILES[profile]}
                          if profile in MODEL_PROFILES else {})
        plan.update(model_identity)
        return {
            **model_identity,
            "state": "accepted",
            "task_id": task_id,
            "project": plan["project"],
            "attempt": state.attempt,
            "payload_sha256": plan["payload_sha256"],
            "plan_sha256": hash_object(plan),
            "acceptance_token": "c" * 64,
            "mode": plan["mode"],
            "host": "node-a",
            "capability": {
                **binding,
                "jti": "a" * 64,
                "token_sha256": "b" * 64,
                "lease_id": state.lease["lease_id"],
                "lease_owner": state.lease["lease_owner"],
            },
        }

    def codex_implement_executor(self, engine, task_id):
        patch_bytes = FAKE_PATCH.encode("utf-8")
        launch = None

        def handler(command):
            nonlocal launch
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b"{}")
            if command.purpose == "codex-start":
                launch = self.codex_acceptance(engine, task_id)
                return CommandOutcome(0, canonical_json(launch))
            if command.purpose in CODEX_RESULT_PURPOSES:
                state = engine.task(task_id)
                if launch is None:
                    launch = self.codex_acceptance(engine, task_id)
                from fleet_marshal.investigator import MODEL_PROFILES
                profile = state.packet.get("execution_profile")
                model_identity = ({"execution_profile": profile, "model": MODEL_PROFILES[profile]}
                                  if profile in MODEL_PROFILES else {})
                return terminal_reply(
                    command,
                    meta={
                        **model_identity,
                        "task_id": state.task_id,
                        "attempt": state.attempt,
                        "payload_sha256": launch["payload_sha256"],
                        "acceptance_token": launch["acceptance_token"],
                        "state": "done",
                        "exit_code": 0,
                        "mode": "write",
                        "base": state.packet["base_sha"],
                        "base_is_ancestor": True,
                        "worktree_dirty": False,
                        "commit": OTHER_SHA,
                        "branch": state.packet["branch"],
                        "branch_matches": True,
                        "commit_count": 1,
                        "single_non_merge_commit": True,
                        "exact_base_parent": True,
                        "scope_ok": True,
                        "scope_violations": [],
                        "changed_paths": ["ops/marshal/fleet_marshal/cli.py"],
                        "changed_paths_complete": True,
                        "changed_path_count": 1,
                        "committed_generated_paths": [],
                        "recovery_patch_complete": True,
                        "finalizer_preserved_patch": True,
                        "diff_sha256": hashlib.sha256(patch_bytes).hexdigest(),
                    },
                    final="Codex committed the exact scoped implementation.",
                    patch=FAKE_PATCH,
                    transport_stderr=b"provider output remains endpoint-private",
                )
            raise AssertionError(command.purpose)

        return FakeExecutor(handler=handler)

    def make_root(self, engine, **overrides):
        values = {
            "mode": "review",
            "repo": "demo",
            "target_host": COORDINATOR,
            "base_sha": BASE_SHA,
            "prompt": "Review the bounded source change.",
            "source_agent": "codex",
            "source_host": CODEX_MAC,
            "target_agent": "claude",
            "scope": ("ops",),
            "delegation_origin": "standing-policy",
            "inherited_authorize_request_id": "root-authority",
        }
        values.update(overrides)
        return engine.prepare(**values).task

    def child(self, engine, parent, *, index=1, **overrides):
        if parent.packet["target_agent"] == "claude":
            target_agent, target_host = "codex", CODEX_MAC
        else:
            target_agent, target_host = "claude", COORDINATOR
        if overrides.get("mode") == "implement":
            target_agent, target_host = "codex", CODEX_MAC
        values = {
            "mode": "review",
            "repo": parent.repo,
            "target_host": target_host,
            "base_sha": parent.packet["base_sha"],
            "prompt": f"Review generation {index}.",
            "source_agent": parent.packet["target_agent"],
            "source_host": parent.packet["target_host"],
            "target_agent": target_agent,
            "scope": ("ops/marshal",),
            "memory_policy": "clean",
            "parent_task_id": parent.task_id,
            "inherited_authorize_request_id": f"child-{index}",
        }
        values.update(overrides)
        return engine.prepare(**values).task

    def queued_child(self, engine, *, index=1, **overrides):
        root = self.make_root(
            engine,
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            memory_policy="clean",
            scope=("ops",),
        )
        child = self.child(engine, root, index=index, **overrides)
        self.target_preflight(engine, child)
        child = engine.finalize_preauthorized(child.task_id)
        return root, child

    def test_two_generations_are_authorized_and_linked_without_owner_approval(self):
        engine = self.engine()
        root = self.make_root(engine)
        child = self.child(engine, root, index=1)
        grandchild = self.child(engine, child, index=2)

        self.assertIsNone(root.approval)
        self.assertIsNone(child.approval)
        self.assertIsNone(grandchild.approval)
        self.assertEqual(grandchild.packet["delegation_depth"], 2)
        self.assertEqual(
            root.packet["delegation_authority"],
            grandchild.packet["delegation_authority"],
        )
        self.assertIn(child.task_id, engine.task(root.task_id).children)
        self.assertIn(grandchild.task_id, engine.task(child.task_id).children)
        family_ids = {root.task_id, child.task_id, grandchild.task_id}
        self.assertFalse(
            any(
                record["event"] == "task_approved" and record["task_id"] in family_ids
                for record in engine.ledger.read_verified()
            )
        )

    def test_inherited_coordinator_review_may_stream_its_exact_base_to_mac(self):
        for mode in ("ask", "review"):
            with self.subTest(mode=mode):
                engine = self.engine()
                task = self.make_root(
                    engine, mode=mode, source_agent="claude", source_host=COORDINATOR,
                    target_agent="codex", target_host=CODEX_MAC, memory_policy="clean",
                )
                self.assertEqual(task.packet["effect_class"], "repo_read_only")
                self.assertIsNone(task.packet["branch"])
                self.assertTrue(delegated_base_transfer_allowed(task))
                repo, _memory, _worktree = execution_paths(task, engine.registry)
                self.assertEqual(expected_operands(task, engine.registry, "export-base"), [
                    str(repo), task.task_id, "1", task.packet_sha256,
                    task.packet["base_sha"], task.packet["repo_identity"],
                ])
                self.assertEqual(
                    expected_remote_request(task, engine.registry, "import-base")["operands"],
                    [engine.remote_project(task), task.task_id, "1", task.packet_sha256,
                     task.packet["base_sha"], task.packet["repo_identity"]],
                )
                wrong_mode = replace(task, preflight={
                    **task.preflight,
                    "facts": {**task.preflight["facts"], "mode": "implement"},
                })
                self.assertFalse(delegated_base_transfer_allowed(wrong_mode))

    def test_owner_authorized_read_only_task_cannot_stream_its_base(self):
        engine = self.engine()
        task = engine.prepare(
            mode="ask", repo="demo", target_host=CODEX_MAC, base_sha=BASE_SHA,
            prompt="Inspect without inherited authority.", source_agent="claude",
            source_host=COORDINATOR, target_agent="codex", scope=("ops",),
            memory_policy="clean",
        ).task
        task = engine.authorize_when_ready(
            task.task_id, task.packet_sha256, request_id="owner-read-only",
        )
        self.assertEqual(task.run_authorization["authorized_by"], "owner")
        self.assertFalse(delegated_base_transfer_allowed(task))

    @requires_coordinator_grok
    def test_managed_claude_child_completes_a_coordinator_grok_review_without_owner_rpc(self):
        engine = self.engine()
        root = self.make_root(engine)
        child = self.child(
            engine,
            root,
            index=7,
            target_agent="grok",
            target_host=COORDINATOR,
            lane=COORDINATOR_GROK,
            prompt="Inspect the exact base and return a bounded peer review.",
        )
        self.target_preflight(engine, child)
        child = engine.finalize_preauthorized(child.task_id)
        child = engine.claim(COORDINATOR_GROK, task_id=child.task_id)
        result_file = canonical_json(
            {
                "schema_version": 2,
                "task_id": child.task_id,
                "packet_sha256": child.packet_sha256,
                "generation": 1,
                "status": "completed",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "Grok inspected the exact-base worktree; Claude's bounded change is sound.",
                "questions": [],
                "worker_receipts": [],
                "exit_code": 0,
                "changed_paths": [],
                "tests": [],
            }
        )
        executor = _coordinator_executor(
            {
                "grok-health": CommandOutcome(0, b"grok-4\n"),
                "prepare-review": CommandOutcome(
                    0, b'{"ok":true,"read_only":true}\n'
                ),
                "grok-run": CommandOutcome(0, result_file),
            },
        )

        outcome = engine.execute(child.task_id, executor)

        self.assertEqual(outcome.status, "completed", outcome.detail)
        completed = engine.task(child.task_id)
        persisted = completed.results[outcome.result_id]
        self.assertEqual(persisted["provenance"]["result_sha"], BASE_SHA)
        self.assertEqual(persisted["provenance"]["changed_paths"], [])
        loaded = engine.results.load(child.task_id, persisted)
        self.assertIn("Grok inspected", loaded["final"])
        self.assertIn(child.task_id, engine.task(root.task_id).children)
        self.assertEqual(
            engine.task(root.task_id).children[child.task_id]["status"],
            "completed",
        )
        self.assertFalse(
            any(
                record["event"] == "task_approved" and record["task_id"] == child.task_id
                for record in engine.ledger.read_verified()
            )
        )
        self.assertEqual(
            [_fixture_command_step(call) for call in executor.calls],
            ["grok-health", "prepare-review", "grok-run"],
        )
        self.assertTrue(
            all(Path(call.argv[0]).name in COORDINATOR_WRAPPERS for call in executor.calls)
        )

    def test_managed_coordinator_start_is_process_bound_before_session_and_polled_async(self):
        engine = self.engine()
        task = self.make_root(engine)
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        result_file = canonical_json(
            {
                "schema_version": 2,
                "task_id": task.task_id,
                "packet_sha256": task.packet_sha256,
                "generation": 1,
                "status": "completed",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "Claude completed after an asynchronous bound poll.",
                "questions": [],
                "worker_receipts": [],
                "exit_code": 0,
                "changed_paths": [],
                "tests": [],
            }
        )
        run_calls = 0

        def handler(command):
            nonlocal run_calls
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                run_calls += 1
                current = engine.task(task.task_id)
                if run_calls == 1:
                    self.assertIsNone(
                        current.session,
                        "ledger session must not precede the process-bound receipt",
                    )
                    return CommandOutcome(
                        0, self.managed_running_receipt(current)
                    )
                if run_calls == 2:
                    return CommandOutcome(66, b"", b"still running")
                return CommandOutcome(0, result_file)
            raise AssertionError(command.purpose)

        executor = FakeExecutor(handler=handler, name="live")
        first = engine.execute(task.task_id, executor)
        self.assertEqual(first.status, "running")
        self.assertEqual(
            engine.task(task.task_id).session["session_id"],
            managed_session_id(engine.task(task.task_id)),
        )
        second = engine.execute(task.task_id, executor)
        self.assertEqual(second.status, "running")
        third = engine.execute(task.task_id, executor)
        self.assertEqual(third.status, "completed", third.detail)
        self.assertEqual(run_calls, 3)
        self.assertEqual(
            [call.purpose for call in executor.calls],
            [
                "managed-claude-health", "prepare-review-context",
                "managed-claude-run", "prepare-review-context",
                "managed-claude-run", "prepare-review-context",
                "managed-claude-run",
            ],
        )
        starts = [
            record for record in engine.ledger.read_verified()
            if record["task_id"] == task.task_id
            and record["event"] == "session_started"
        ]
        self.assertEqual(len(starts), 1)

    def test_runner_restart_after_bound_receipt_repairs_session_without_second_launch(self):
        engine = self.engine(executor_id="runner-before-crash")
        task = self.make_root(engine)
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        run_receipts = 0

        def handler(command):
            nonlocal run_receipts
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"exists"}')
            if command.purpose == "managed-claude-run":
                run_receipts += 1
                return CommandOutcome(
                    0, self.managed_running_receipt(engine.task(task.task_id))
                )
            raise AssertionError(command.purpose)

        before = FakeExecutor(handler=handler, name="live")
        append = engine._append

        def crash_after_receipt(task_id, event, payload, idempotency_key):
            if event == "session_started":
                raise RuntimeError("fixture crash after broker receipt")
            return append(task_id, event, payload, idempotency_key)

        with mock.patch.object(engine, "_append", side_effect=crash_after_receipt):
            with self.assertRaisesRegex(RuntimeError, "after broker receipt"):
                engine.execute(task.task_id, before)
        stranded = engine.task(task.task_id)
        self.assertEqual(stranded.status, "running")
        self.assertIsNone(stranded.session)

        restarted = self.engine(executor_id="runner-before-crash")
        current = restarted.task(task.task_id)
        restarted._execution_tokens[current.task_id] = (
            str(current.lease["lease_id"]), str(current.lease["lease_owner"])
        )

        def adopted_handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"exists"}')
            if command.purpose == "managed-claude-run":
                return CommandOutcome(
                    0, self.managed_running_receipt(restarted.task(task.task_id))
                )
            raise AssertionError(command.purpose)

        after = FakeExecutor(handler=adopted_handler, name="live")
        recovered = restarted.execute(task.task_id, after)
        self.assertEqual(recovered.status, "running")
        self.assertEqual(
            restarted.task(task.task_id).session["session_id"],
            managed_session_id(restarted.task(task.task_id)),
        )
        starts = [
            record for record in restarted.ledger.read_verified()
            if record["task_id"] == task.task_id
            and record["event"] == "session_started"
        ]
        self.assertEqual(len(starts), 1)
        self.assertEqual(run_receipts, 1)
        self.assertEqual(
            [call.purpose for call in after.calls].count("managed-claude-run"), 1
        )

    def test_managed_question_answer_starts_exact_second_result_generation(self):
        engine = self.engine()
        task = self.make_root(
            engine,
            prompt="Review the exact change and ask once before concluding.",
            inherited_authorize_request_id="managed-question-generation-root",
        )
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id)

        def result_document(generation, status, report, questions):
            return canonical_json(
                {
                    "schema_version": 2,
                    "task_id": task.task_id,
                    "packet_sha256": task.packet_sha256,
                    "generation": generation,
                    "status": status,
                    "commit": None,
                    "branch": None,
                    "diff_sha256": None,
                    "report": report,
                    "questions": questions,
                    "worker_receipts": [],
                    "exit_code": 0,
                    "changed_paths": [],
                    "tests": [],
                }
            )

        run_calls = 0
        prepared_operands = []
        generation_two_prompts = []

        def handler(command):
            nonlocal run_calls
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                prepared_operands.append(list(command.argv[-12:]))
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                run_calls += 1
                current = engine.task(task.task_id)
                generation = len(current.results) + 1
                if generation == 2:
                    generation_two_prompts.append(command.stdin)
                if run_calls == 1:
                    return CommandOutcome(
                        0, self.managed_running_receipt(current, 1)
                    )
                if run_calls == 2:
                    return CommandOutcome(
                        0,
                        result_document(
                            1,
                            "question",
                            "One owner decision is required.",
                            [
                                {
                                    "kind": "clarification",
                                    "text": "Should the review include the compatibility note?",
                                }
                            ],
                        ),
                    )
                if run_calls == 3:
                    return CommandOutcome(
                        0, self.managed_running_receipt(current, 2)
                    )
                return CommandOutcome(
                    0,
                    result_document(
                        2,
                        "completed",
                        "Completed after applying the exact owner answer.",
                        [],
                    ),
                )
            raise AssertionError(command.purpose)

        executor = FakeExecutor(handler=handler, name="live")
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        asked = engine.execute(task.task_id, executor)
        self.assertEqual(asked.status, "waiting")
        waiting = engine.task(task.task_id)
        question = next(iter(waiting.questions.values()))
        prior_result = waiting.latest_result()
        self.assertIsNotNone(prior_result)
        prior_artifact = next(
            item for item in prior_result["artifacts"]
            if item["path"] == "result.json"
        )
        engine.answer(
            task.task_id,
            question.question_id,
            "Yes; include the compatibility note.",
        )
        reclaimed = engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        self.assertIsNotNone(reclaimed)
        resumed = engine.task(task.task_id)
        stale = self.managed_running_receipt(resumed, 1)
        with self.assertRaisesRegex(AiLinkError, "exact task"):
            engine._managed_kz_running_receipt(
                stale, resumed, managed_session_id(resumed, 2), 2
            )

        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        generation_two = engine.task(task.task_id)
        self.assertEqual(generation_two.session["result_generation"], 2)
        self.assertTrue(generation_two.questions[question.question_id].delivered_seq)
        completed = engine.execute(task.task_id, executor)
        self.assertEqual(completed.status, "completed", completed.detail)
        self.assertEqual(
            [int(operands[5]) for operands in prepared_operands], [1, 1, 2, 2]
        )
        for operands in prepared_operands[:2]:
            self.assertEqual(operands[7:], ["-", "-", "-", "-", "-"])
        for operands in prepared_operands[2:]:
            self.assertEqual(
                operands[7:],
                [
                    str(prior_result["attempt"]),
                    "1",
                    str(result_global_index(waiting, prior_result)),
                    prior_result["result_id"],
                    prior_artifact["sha256"],
                ],
            )
        self.assertEqual(len(generation_two_prompts), 2)
        self.assertEqual(generation_two_prompts[0], generation_two_prompts[1])
        self.assertIn(
            b"Review the exact change and ask once before concluding.",
            generation_two_prompts[0],
        )
        self.assertIn(
            b"Yes; include the compatibility note.", generation_two_prompts[0]
        )
        starts = [
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["task_id"] == task.task_id
            and record["event"] == "session_started"
        ]
        self.assertEqual(
            [item.get("result_generation", 1) for item in starts], [1, 2]
        )
        self.assertFalse(
            any(
                record["event"] == "task_approved"
                for record in engine.ledger.read_verified()
                if record["task_id"] == task.task_id
            )
        )

    @requires_coordinator_grok
    def test_managed_grok_question_answer_uses_a_new_bound_generation(self):
        engine = self.engine()
        task = self.make_root(
            engine,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="grok",
            target_host=COORDINATOR,
            prompt="Review with Grok and ask for one exact owner choice.",
            inherited_authorize_request_id="managed-grok-question-root",
        )
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_GROK, task_id=task.task_id)

        def document(generation, status, report, questions):
            return canonical_json(
                {
                    "schema_version": 2,
                    "task_id": task.task_id,
                    "packet_sha256": task.packet_sha256,
                    "generation": generation,
                    "status": status,
                    "commit": None,
                    "branch": None,
                    "diff_sha256": None,
                    "report": report,
                    "questions": questions,
                    "worker_receipts": [],
                    "exit_code": 0,
                    "changed_paths": [],
                    "tests": [],
                }
            )

        first = _coordinator_executor(
            {
                "grok-health": CommandOutcome(0, b"grok-4\n"),
                "prepare-review": CommandOutcome(
                    0, b'{"state":"created"}'
                ),
                "grok-run": CommandOutcome(
                    0,
                    document(
                        1,
                        "question",
                        "Grok needs the owner choice.",
                        [
                            {
                                "kind": "clarification",
                                "text": "Should Grok include the migration caveat?",
                            }
                        ],
                    ),
                ),
            },
        )
        self.assertEqual(engine.execute(task.task_id, first).status, "waiting")
        waiting = engine.task(task.task_id)
        identifier = next(iter(waiting.questions))
        engine.answer(task.task_id, identifier, "Include the migration caveat.")
        reclaimed = engine.claim(COORDINATOR_GROK, task_id=task.task_id)
        self.assertIsNotNone(reclaimed)
        second = _coordinator_executor(
            {
                "grok-health": CommandOutcome(0, b"grok-4\n"),
                "prepare-review": CommandOutcome(
                    0, b'{"state":"created"}'
                ),
                "grok-run": CommandOutcome(
                    0,
                    document(
                        2,
                        "completed",
                        "Grok completed with the owner caveat.",
                        [],
                    ),
                ),
            },
        )
        outcome = engine.execute(task.task_id, second)
        self.assertEqual(outcome.status, "completed", outcome.detail)
        run = next(call for call in second.calls if _fixture_command_step(call) == "grok-run")
        self.assertIn(b"Include the migration caveat.", run.stdin)
        self.assertEqual(
            [
                record["payload"].get("result_generation", 1)
                for record in engine.ledger.read_verified()
                if record["task_id"] == task.task_id
                and record["event"] == "session_started"
            ],
            [1, 2],
        )
        self.assertTrue(
            engine.task(task.task_id).questions[identifier].delivered_seq
        )

    @requires_coordinator_grok
    def test_existing_managed_grok_session_prepares_generation_before_poll(self):
        engine = self.engine()
        task = self.make_root(
            engine,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="grok",
            target_host=COORDINATOR,
            prompt="Poll an existing exact Grok review session.",
            inherited_authorize_request_id="managed-grok-existing-session",
        )
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_GROK, task_id=task.task_id)

        calls = 0

        def handler(command):
            nonlocal calls
            if _fixture_command_step(command) == "grok-health":
                return CommandOutcome(0, b"grok-4\n")
            if _fixture_command_step(command) == "prepare-review":
                return CommandOutcome(0, b'{"state":"exists"}')
            if _fixture_command_step(command) == "grok-run":
                calls += 1
                if calls == 1:
                    return CommandOutcome(
                        0, self.managed_running_receipt(engine.task(task.task_id))
                    )
                return CommandOutcome(66, b"", b"still running")
            raise AssertionError(command.purpose)

        executor = FakeExecutor(handler=handler, name="live")
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        before = len(executor.calls)
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        polled = [_fixture_command_step(call) for call in executor.calls[before:]]
        self.assertEqual(polled, ["prepare-review", "grok-run"])

    def test_slow_managed_coordinator_session_does_not_block_a_second_allowed_start(self):
        engine = self.engine()
        tasks = []
        for index in (1, 2):
            task = self.make_root(
                engine,
                prompt=f"Review independent non-overlapping change {index}.",
                inherited_authorize_request_id=f"async-root-{index}",
                scope=(f"ops/part-{index}",),
            )
            self.target_preflight(engine, task)
            task = engine.finalize_preauthorized(task.task_id)
            tasks.append(engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id))

        def handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                task_id = command.argv[-3]
                return CommandOutcome(
                    0, self.managed_running_receipt(engine.task(task_id))
                )
            raise AssertionError(command.purpose)

        executor = FakeExecutor(handler=handler, name="live")
        for task in tasks:
            self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertTrue(all(engine.task(task.task_id).session for task in tasks))
        self.assertEqual(
            [call.purpose for call in executor.calls].count("managed-claude-run"), 2
        )

    def test_managed_coordinator_cancellation_runs_while_bound_provider_is_slow(self):
        engine = self.engine()
        task = self.make_root(
            engine, inherited_authorize_request_id="async-cancel-root"
        )
        self.target_preflight(engine, task)
        task = engine.finalize_preauthorized(task.task_id)
        task = engine.claim(COORDINATOR_CLAUDE, task_id=task.task_id)

        def start_handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                return CommandOutcome(
                    0, self.managed_running_receipt(engine.task(task.task_id))
                )
            raise AssertionError(command.purpose)

        started = FakeExecutor(handler=start_handler, name="live")
        self.assertEqual(engine.execute(task.task_id, started).status, "running")
        engine.cancel(task.task_id, "cancel while provider is still working")
        cancelled = engine.reconcile_cancel(
            task.task_id,
            FakeExecutor(
                responses={"cancel-task": CommandOutcome(0, b'{"state":"stopped"}')}
            ),
        )
        self.assertEqual(cancelled.status, "cancelled")
        self.assertEqual(
            [call.purpose for call in started.calls].count("managed-claude-run"), 1
        )

    def test_mac_authored_coordinator_review_imports_missing_exact_base_then_queues(self):
        engine = self.engine()
        task = self.make_root(engine)
        self.assertTrue(
            engine._requires_target_preflight(task),
            (task.preflight, task.packet["source_host"], task.packet["target_host"], task.lane),
        )
        attempt = 1
        scope_sha = hash_object(list(task.packet["scope"]))

        def receipt(present):
            checks = [
                {"name": "repo_is_worktree", "ok": True, "detail": ""},
                {"name": "repo_root_matches", "ok": True, "detail": ""},
                {"name": "remote_matches_registry", "ok": True, "detail": ""},
                {"name": "base_sha_available", "ok": present, "detail": ""},
                {"name": "checkout_clean", "ok": True, "detail": ""},
                {"name": "read_only_mode_has_no_write_target", "ok": True, "detail": ""},
                {"name": "scope_paths_safe", "ok": True, "detail": ""},
            ]
            return canonical_json({
                "protocol_version": 1, "task_id": task.task_id, "attempt": attempt,
                "packet_sha256": task.packet_sha256, "base_sha": task.packet["base_sha"],
                "mode": task.mode, "scope_sha256": scope_sha,
                "repo_identity": task.packet["repo_identity"], "host": COORDINATOR,
                "checked_at": engine._clock().isoformat(timespec="seconds").replace("+00:00", "Z"),
                "endpoint_sha256": "e" * 64, "ok": present, "checks": checks,
                "facts": {"repo_path": str(self.checkout), "base_sha_present": present},
                "features": {"exact_base_import": 1},
            })

        preflights = iter((receipt(False), receipt(True)))
        pack_bytes = b"PACK exact fixture"

        def handler(command):
            if _fixture_command_step(command) == "preflight":
                return CommandOutcome(0, next(preflights))
            if command.purpose == "codex-export-base":
                assert command.stdout_file is not None
                command.stdout_file.path.parent.mkdir(parents=True, exist_ok=True)
                command.stdout_file.path.write_bytes(pack_bytes)
                command.stdout_file.path.chmod(0o600)
                return CommandOutcome(
                    0, stdout_file=FileInput(
                        command.stdout_file.path, len(pack_bytes), sha256(pack_bytes),
                        owner_uid=os.geteuid(), mode=0o600,
                    )
                )
            if _fixture_command_step(command) == "import-base":
                values = command.argv[-8:]
                return CommandOutcome(0, canonical_json({
                    "schema_version": 1, "state": "imported", "task_id": values[1],
                    "attempt": int(values[2]), "packet_sha256": values[3],
                    "base_sha": values[4], "repo_identity": values[5],
                    "pack_bytes": int(values[6]), "pack_sha256": values[7],
                    "pack_id": "c" * 40,
                    "quarantine_ref": f"refs/ai-link/import/{values[1].removeprefix('task-')}/attempt-{values[2]}",
                    "head_unchanged": True, "index_unchanged": True,
                    "worktree_unchanged": True, "closure_complete": True, "host": COORDINATOR,
                }))
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.target_preflight(task.task_id, executor)
        self.assertEqual(
            outcome.status, "queued",
            (outcome.detail, [call.purpose for call in executor.calls]),
        )
        self.assertEqual(
            [_fixture_command_step(call) for call in executor.calls],
            ["preflight", "codex-export-base", "import-base", "preflight"],
        )
        self.assertFalse((engine.store.root / "reverse-base-packs" / task.task_id / "attempt-1.pack").exists())

    def test_reverse_base_pack_is_removed_after_import_failure_or_bad_receipt(self):
        pack_bytes = b"PACK bounded cleanup fixture"
        for label, imported in (
            ("import-refused", CommandOutcome(70, b"")),
            ("malformed-receipt", CommandOutcome(0, b"not-json\n")),
        ):
            with self.subTest(label=label):
                engine = self.engine()
                task = self.make_root(engine)

                def handler(command):
                    if command.purpose == "codex-export-base":
                        command.stdout_file.path.parent.mkdir(parents=True, exist_ok=True)
                        command.stdout_file.path.write_bytes(pack_bytes)
                        command.stdout_file.path.chmod(0o600)
                        return CommandOutcome(
                            0,
                            stdout_file=FileInput(
                                command.stdout_file.path,
                                len(pack_bytes),
                                sha256(pack_bytes),
                                owner_uid=os.geteuid(),
                                mode=0o600,
                            ),
                        )
                    if _fixture_command_step(command) == "import-base":
                        return imported
                    raise AssertionError(command.purpose)

                error = UnavailableError if imported.exit_code else ConflictError
                with self.assertRaises(error):
                    engine._import_missing_kz_base(task, FakeExecutor(handler=handler))
                task_spool = engine.store.root / "reverse-base-packs" / task.task_id
                self.assertFalse(task_spool.exists())

    def test_reverse_base_pack_reaper_is_bounded_and_quota_fails_closed(self):
        engine = self.engine()
        spool = engine.store.root / "reverse-base-packs"
        stale_dir = spool / "task-11111111-1111-4111-8111-111111111111"
        stale_dir.mkdir(parents=True)
        stale = stale_dir / "attempt-1.pack"
        stale.write_bytes(b"abandoned")
        old = engine._clock().timestamp() - 25 * 60 * 60
        os.utime(stale, (old, old))
        prepared = engine._prepare_reverse_base_spool(
            "task-22222222-2222-4222-8222-222222222222", 1
        )
        self.assertFalse(stale.exists())
        prepared.rmdir()

        full_dir = spool / "task-33333333-3333-4333-8333-333333333333"
        full_dir.mkdir()
        with (full_dir / "attempt-1.pack").open("wb") as stream:
            stream.truncate(768 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(UnavailableError, "quota"):
            engine._prepare_reverse_base_spool(
                "task-44444444-4444-4444-8444-444444444444", 1
            )

    def test_codex_implement_alias_now_carries_the_general_root_authority(self):
        engine = self.engine()
        task = engine.prepare(
            mode="implement",
            repo="demo",
            target_host=CODEX_MAC,
            base_sha=BASE_SHA,
            prompt="Implement the bounded fix.",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            memory_policy="clean",
            delegate_authorize_request_id="legacy-alias",
            worktree_root=self.worktree_root,
        ).task
        self.assertEqual(task.run_authorization["policy"], "claude-codex-implement-v1")
        self.assertEqual(
            task.packet["delegation_authority"]["policy"],
            "domestic-inherited-v1",
        )
        self.assertIsNone(task.approval)

    def test_legacy_general_grant_missing_new_budget_fields_replays(self):
        grant = root_grant(
            task_id="task-12345678-1234-4234-8234-123456789abc",
            origin="owner",
            repo="demo",
            repo_identity="github.com/example-org/demo",
            scope=(),
        )
        for field in (
            "allowed_target_agents",
            "allowed_target_hosts",
            "allowed_lanes",
            "allowed_memory_policies",
            "max_attempts",
            "max_priority",
            "allowed_provider_policies",
            "allowed_fallback_lanes",
        ):
            grant.pop(field)
        self.assertIs(validate_grant(grant), grant)

    def test_coordinator_result_channel_is_server_derived_and_legacy_packets_replay(self):
        engine = self.engine()
        managed = self.make_root(engine)
        self.assertEqual(managed.packet["result_channel"], "broker-submit")
        legacy = engine.prepare(
            mode="review", repo="demo", target_host=COORDINATOR, base_sha=BASE_SHA,
            prompt="Owner-launched legacy Claude review.", source_agent="owner",
            source_host=CODEX_MAC, target_agent="claude", memory_policy="clean",
        ).task
        self.assertEqual(legacy.packet["result_channel"], "broker-submit")
        for state, expected_channel in (
            (managed, "broker-submit"),
            (legacy, "broker-submit"),
        ):
            old_packet = dict(state.packet)
            old_packet.pop("result_channel")
            self.assertIs(validate_packet(old_packet), old_packet)
            current_packet = state.packet
            try:
                # A projected rolling-upgrade packet has no new field, but the
                # root boundary must still derive and sign the exact channel,
                # attempt and generation operands used to migrate old disk
                # bindings safely.
                state.packet = old_packet
                operands = expected_operands(state, engine.registry, "prepare-review")
            finally:
                state.packet = current_packet
            self.assertEqual(
                operands[4:7], [str(state.attempt), "1", expected_channel]
            )
            self.assertEqual(operands[7:], ["-", "-", "-", "-", "-"])
        with self.assertRaisesRegex(AiLinkError, "server-derived provider boundary"):
            validate_packet({**managed.packet, "result_channel": "provider-file"})

    def test_legacy_general_grant_does_not_acquire_new_coordinator_grok_lane(self):
        engine = self.engine()
        parent = self.make_root(engine)
        child = dict(self.child(engine, parent).packet)
        grant = root_grant(
            task_id=parent.task_id,
            origin="standing-policy",
            repo="demo",
            repo_identity=parent.packet["repo_identity"],
            scope=(),
        )
        for field in (
            "allowed_target_agents",
            "allowed_target_hosts",
            "allowed_lanes",
            "allowed_memory_policies",
            "max_attempts",
            "max_priority",
            "allowed_provider_policies",
            "allowed_fallback_lanes",
            "allowed_effect_routes",
        ):
            grant.pop(field)
        validate_grant(grant)
        parent.packet["delegation_authority"] = grant
        child["delegation_authority"] = grant
        child.update(
            target_agent="grok", target_host=COORDINATOR, lane=COORDINATOR_GROK,
            effect_class="repo_read_only",
        )
        with self.assertRaisesRegex(ForbiddenError, "execution lane|technically contain"):
            validate_child(parent=parent, child_packet=child, states={parent.task_id: parent})

    def test_scope_repository_and_material_expansion_are_refused(self):
        engine = self.engine()
        root = self.make_root(engine, scope=("ops/marshal",))
        with self.assertRaises((AiLinkError, ForbiddenError)):
            self.child(engine, root, scope=("docs",))
        with self.assertRaises((AiLinkError, ForbiddenError)):
            self.child(engine, root, prompt="Perform a live deploy and restart the service")
        valid = self.child(engine, root, index=9)
        changed_repo = dict(valid.packet)
        changed_repo["repo"] = "another-repository"
        changed_repo["repo_identity"] = "github.com/example-org/another-repository"
        with self.assertRaises(ForbiddenError):
            validate_child(parent=root, child_packet=changed_repo, states=engine.snapshot())

    def test_writing_descendant_retains_test_policy_through_read_intermediary(self):
        engine = self.engine()
        root = self.make_root(
            engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, memory_policy="clean",
            test_policy="targeted-v1",
        )
        review = self.child(engine, root)
        self.assertNotIn("test_policy", review.packet)
        writing = self.child(engine, review, index=2, mode="implement")
        self.assertEqual(writing.packet["test_policy"], "targeted-v1")

        missing_policy = dict(writing.packet)
        del missing_policy["test_policy"]
        with self.assertRaisesRegex(ForbiddenError, "inherited test_policy"):
            validate_child(parent=review, child_packet=missing_policy, states=engine.snapshot())

    def test_depth_guard_is_separate_and_allows_eight_generations(self):
        engine = self.engine()
        parent = self.make_root(engine, scope=())
        for depth in range(1, MAX_DELEGATION_DEPTH + 1):
            parent = self.child(engine, parent, index=depth, scope=())
            self.assertEqual(parent.packet["delegation_depth"], depth)
        with self.assertRaises((AiLinkError, ForbiddenError)):
            self.child(engine, parent, index=MAX_DELEGATION_DEPTH + 1, scope=())

    def test_descendant_guard_allows_thirty_two_then_refuses(self):
        engine = self.engine()
        root = self.make_root(engine, scope=())
        for index in range(1, MAX_DESCENDANTS + 1):
            self.child(engine, root, index=index, scope=())
        self.assertEqual(len(engine.children(root.task_id)), MAX_DESCENDANTS)
        with self.assertRaises((AiLinkError, ForbiddenError)):
            self.child(engine, root, index=MAX_DESCENDANTS + 1, scope=())

    def test_child_capability_cannot_read_a_sibling_or_ancestor(self):
        engine = self.engine()
        root = self.make_root(engine)
        first = self.child(engine, root, index=1)
        second = self.child(engine, root, index=2)
        states = engine.snapshot()
        self.assertEqual(
            assert_family_access(states, first.task_id, first.task_id).task_id,
            first.task_id,
        )
        with self.assertRaises(ForbiddenError):
            assert_family_access(states, first.task_id, second.task_id)
        with self.assertRaises(ForbiddenError):
            assert_family_access(states, first.task_id, root.task_id)

    def test_only_overlapping_active_implement_siblings_are_scope_blocked(self):
        engine = self.engine()
        root = self.make_root(engine, scope=("ops",))
        active = self.child(
            engine,
            root,
            index=1,
            mode="implement",
            scope=("ops/first",),
        )
        disjoint = self.child(
            engine,
            root,
            index=2,
            mode="implement",
            scope=("ops/second",),
        )
        overlapping = self.child(
            engine,
            root,
            index=3,
            mode="implement",
            scope=("ops/first/nested",),
        )
        active.status = "running"
        self.assertEqual(
            engine._overlapping_implementations([active], disjoint), []
        )
        self.assertEqual(
            [item.task_id for item in engine._overlapping_implementations([active], overlapping)],
            [active.task_id],
        )

    def test_child_completion_is_durably_returned_on_the_parent_link(self):
        engine = self.engine()
        root = self.make_root(
            engine,
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            memory_policy="clean",
        )
        child = self.child(engine, root, index=1)
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child.task_id)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        assert claimed is not None
        outcome = engine.execute(
            claimed.task_id,
            self.coordinator_executor(writes_for=claimed),
        )
        self.assertEqual(outcome.status, "completed")
        link = engine.task(root.task_id).children[child.task_id]
        self.assertEqual(link["status"], "completed")
        self.assertEqual(link["result_id"], outcome.result_id)
        self.assertIsNotNone(link["completed_at"])
        provenance = engine.task(child.task_id).result["provenance"]
        self.assertEqual(provenance["base_sha"], BASE_SHA)
        self.assertEqual(provenance["result_sha"], BASE_SHA)
        self.assertEqual(provenance["changed_paths"], [])
        self.assertEqual(provenance["tests"], [])
        self.assertEqual(
            provenance,
            engine.task(child.task_id).latest_result()["provenance"],
        )

    def test_legacy_parent_provenance_without_authority_does_not_wedge_terminal_state(self):
        engine = self.engine()
        parent = self.make_root(engine)
        legacy = engine.prepare(
            mode="review",
            repo=parent.repo,
            target_host=COORDINATOR,
            base_sha=parent.packet["base_sha"],
            prompt="Historical parent provenance without inherited authority.",
            source_agent="owner",
            source_host=CODEX_MAC,
            target_agent="claude",
            scope=("ops/marshal",),
            memory_policy="clean",
            parent_task_id=parent.task_id,
        ).task
        self.assertNotIn("delegation_authority", legacy.packet)
        self.assertNotIn(legacy.task_id, engine.task(parent.task_id).children)

        cancelled = engine.cancel(legacy.task_id, "legacy fixture terminal transition")

        self.assertEqual(cancelled.status, "cancelled")
        self.assertNotIn(legacy.task_id, engine.task(parent.task_id).children)

    def test_refusal_interrupted_before_failure_notifies_parent_once(self):
        from fleet_marshal.scheduler import Scheduler

        engine = self.engine()
        parent = self.make_root(engine)
        child = self.child(engine, parent)
        with mock.patch.object(engine, "_finish_refusal", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                engine.target_preflight(child.task_id, FakeExecutor(responses={
                    "codex-target-preflight": CommandOutcome(0, b"{}"),
                }))
        refused = engine.task(child.task_id)
        self.assertFalse(refused.target_preflight["ok"])
        with self.assertRaises(ConflictError):
            engine.recover_target_preflight(child.task_id, expected_digest="0" * 64)
        scheduler = Scheduler(engine, lanes=[child.lane])
        scheduler.tick()
        scheduler.tick()
        self.assertEqual(engine.task(child.task_id).failure["stage"], "target_preflight")
        self.assertEqual(engine.task(parent.task_id).children[child.task_id]["status"], "failed")
        self.assertEqual(engine.recoverable_target_preflights(child.lane), [])
        self.assertEqual(sum(r["event"] == "task_child_completed"
                             for r in engine.ledger.read_verified()), 1)

    def test_rescue_reopens_parent_in_full_and_incremental_replay(self):
        self._check_rescue_delivery(success=True)

    def test_failed_rescue_closes_parent_without_duplicate_completion(self):
        self._check_rescue_delivery(success=False)

    def _check_rescue_delivery(self, *, success):
        engine = self.engine()
        parent = self.make_root(engine)
        child = self.child(engine, parent, mode="implement")
        self.target_preflight(engine, child)
        engine.claim(child.lane, task_id=child.task_id)
        executor = self.codex_implement_executor(engine, child.task_id)

        def park(command):
            if command.purpose == "codex-get":
                return CommandOutcome(75, b"", b"terminal snapshot freeze is busy; retry transfer only\n")
            return executor.run(command)

        engine.execute(child.task_id, FakeExecutor(handler=park))
        engine.reconcile_terminal_transfer(child.task_id, FakeExecutor(), retry_attempts=20)
        prefix = engine.ledger.read_verified()
        before = project(prefix)
        failed = before[child.task_id]
        self.assertEqual(before[parent.task_id].children[child.task_id]["status"], "failed")
        engine._append(child.task_id, "remote_terminal_transfer_pending",
                       dict(failed.terminal_transfer), "transfer-rescue:1")
        parked = engine.ledger.read_verified()
        reopened = extend_projection(before, parked[len(prefix):])
        self.assertEqual(reopened, project(parked))
        self.assertIsNone(reopened[parent.task_id].children[child.task_id]["completed_at"])
        self.assertIsNotNone(before[parent.task_id].children[child.task_id]["completed_at"])
        outcome = engine.reconcile_terminal_transfer(
            child.task_id, executor,
            retry_attempts=0 if success else 20,
        )
        self.assertEqual(engine.repair_child_completions(), [])
        records = engine.ledger.read_verified()
        self.assertEqual(sum(r["event"] == "task_child_completed" for r in records), 1)
        delivered = extend_projection(reopened, records[len(parked):])
        self.assertEqual(delivered, project(records))
        link = delivered[parent.task_id].children[child.task_id]
        self.assertEqual(link["status"], "completed" if success else "failed")
        self.assertIsNotNone(link["completed_at"])
        self.assertEqual(link["result_id"], outcome.result_id)
        self.assertEqual(link["result_sha256"], delivered[child.task_id].completion_link_sha256())
        self.assertIsNone(reopened[parent.task_id].children[child.task_id]["completed_at"])
        return engine, parent.task_id, child.task_id

    def test_retry_after_receipt_crash_and_queued_neighbor_both_progress(self):
        from fleet_marshal.scheduler import Scheduler, TickReport

        engine = self.engine()
        parent, child = self.queued_child(engine)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append("task_failed", child.task_id, {
                "reason": "fixture", "stage": "execution", "exit_code": 1,
                "result_id": None, "attempt": claimed.attempt,
            }, "failed-first")
        retried = engine.retry(child.task_id, "retry first attempt", priority=9).task
        with mock.patch.object(engine, "_ready_transition", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.target_preflight(engine, retried)
        self.assertTrue(engine.task(child.task_id).target_preflight["ok"])
        neighbor = self.child(engine, parent, index=2)
        self.target_preflight(engine, neighbor)
        scheduler = Scheduler(engine, lanes=[child.lane])
        with mock.patch.object(scheduler, "_execute") as execute:
            scheduler._drain_lane(child.lane, TickReport(started_at=now_iso()))
        self.assertIn("target-preflight-requeue:2:1", engine.task(child.task_id).idempotency_keys)
        self.assertEqual(engine.task(neighbor.task_id).status, "claimed")
        self.assertEqual(execute.call_args.args[0], neighbor.task_id)

    def test_retry_reopens_parent_completion_for_the_next_exact_attempt(self):
        engine = self.engine()
        parent, child = self.queued_child(engine)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        assert claimed is not None
        self.write_result_file(
            claimed, status="failed", commit=None, report="first attempt failed"
        )
        first = engine.execute(child.task_id, self.coordinator_executor())
        self.assertEqual(first.status, "failed")
        first_link = engine.task(parent.task_id).children[child.task_id]
        self.assertEqual(first_link["status"], "failed")
        self.assertEqual(first_link["attempt"], 1)
        self.assertIsNotNone(first_link["completed_at"])

        from .test_terminal_cleanup import TerminalCleanupTests
        receipt = TerminalCleanupTests._receipt(engine.task(child.task_id))
        cleanup = FakeExecutor(responses={"terminal-cleanup": CommandOutcome(0, receipt)})
        self.assertEqual(engine.reconcile_terminal_cleanup(child.task_id, cleanup).exit_code, 0)
        retried = engine.retry(child.task_id, "retry the exact inherited child").task
        self.assertEqual(retried.status, "prepared")
        reopened = engine.task(parent.task_id).children[child.task_id]
        self.assertEqual(reopened["status"], "prepared")
        self.assertEqual(reopened["attempt"], 2)
        self.assertIsNone(reopened["completed_at"])
        self.assertIsNone(reopened["result_id"])

        self.target_preflight(engine, retried)
        engine.finalize_preauthorized(child.task_id)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        assert claimed is not None
        self.write_result_file(
            claimed, status="failed", commit=None, report="second attempt also failed"
        )
        second = engine.execute(child.task_id, self.coordinator_executor())
        self.assertEqual(second.status, "failed")
        completed = engine.task(parent.task_id).children[child.task_id]
        self.assertEqual(completed["status"], "failed")
        self.assertEqual(completed["attempt"], 2)
        self.assertIsNone(completed["result_id"])
        completion_keys = [
            record["idempotency_key"]
            for record in engine.ledger.read_verified()
            if record["event"] == "task_child_completed"
            and record["payload"]["child_task_id"] == child.task_id
        ]
        self.assertEqual(len(completion_keys), 2)
        self.assertNotEqual(completion_keys[0], completion_keys[1])
        legacy_records = json.loads(json.dumps(engine.ledger.read_verified()))
        for record in legacy_records:
            if record["event"] == "task_child_completed":
                record["payload"].pop("attempt", None)
        replayed = project(legacy_records)
        self.assertEqual(
            replayed[parent.task_id].children[child.task_id]["attempt"], 2
        )

    def test_grant_bearing_terminal_child_without_link_remains_fail_closed(self):
        engine = self.engine()
        parent, child = self.queued_child(engine)
        engine.cancel(child.task_id, "fixture terminal child")
        with engine.ledger.transaction(True) as txn:
            projected_child = txn.task(child.task_id)
            del txn.task(parent.task_id).children[child.task_id]
            with self.assertRaisesRegex(ConflictError, "no durable parent link"):
                engine._record_child_completion_in_transaction(
                    txn, projected_child, require_link=True
                )

    def test_owner_cancellation_links_an_unstarted_child_once_at_the_control_boundary(self):
        """Owner cancellation must not try to append the runner-only suffix."""
        engine = self.engine()
        parent, child = self.queued_child(engine, mode="implement")
        controld = load_controld()
        authority = controld.ControlStore(
            self.root / "owner-cancel-child.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(authority.close)
        for record in engine.ledger.read_verified():
            authority.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0,
                role="unrestricted",
            )

        cancelled = authority.append(
            event="task_cancelled",
            task_id=child.task_id,
            payload={"reason": "owner stops queued child", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-unstarted-child",
            peer_uid=1000,
            role="owner",
        )
        self.assertEqual(cancelled["record"]["peer_role"], "owner")
        replay = authority.append(
            event="task_cancelled",
            task_id=child.task_id,
            payload={"reason": "owner stops queued child", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-unstarted-child",
            peer_uid=1000,
            role="owner",
        )
        self.assertTrue(replay["duplicate"])
        state = authority.agent_states()
        self.assertEqual(state[child.task_id].status, "cancelled")
        self.assertEqual(state[parent.task_id].children[child.task_id]["status"], "cancelled")
        completions = [
            record for record in authority.records()
            if record["event"] == "task_child_completed"
            and record["payload"]["child_task_id"] == child.task_id
        ]
        self.assertEqual(len(completions), 1)

        # Parent provenance can be absent in historical records.  The owner
        # decision remains durable and reports the bookkeeping gap instead of
        # rolling back the cancellation.
        known = {record["record_sha256"] for record in engine.ledger.read_verified()}
        orphan = self.approved(
            engine, mode="review", target_agent="claude", target_host=COORDINATOR,
            prompt="Historical root cancellation fixture.",
        ).task
        for record in engine.ledger.read_verified():
            if record["record_sha256"] not in known:
                authority.append(
                    event=record["event"], task_id=record["task_id"],
                    payload=record["payload"], idempotency_key=record["idempotency_key"],
                    peer_uid=0, role="unrestricted",
                )
        orphan_cancel = authority.append(
            event="task_cancelled", task_id=orphan.task_id,
            payload={"reason": "historical root has no parent", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-root-gap", peer_uid=1000, role="owner",
        )
        self.assertFalse(orphan_cancel["duplicate"])
        self.assertEqual(orphan_cancel["bookkeeping_gap"], "cancelled child has no parent link")
        self.assertEqual(authority.agent_states()[orphan.task_id].status, "cancelled")
        self.assertEqual(completions[0]["peer_role"], "runner")

    def test_owner_cancellation_dedupe_repairs_suffix_without_vetoing_terminal_record(self):
        engine = self.engine()
        parent, child = self.queued_child(engine, mode="implement")
        controld = load_controld()
        authority = controld.ControlStore(
            self.root / "owner-cancel-repair.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(authority.close)
        for record in engine.ledger.read_verified():
            authority.append(
                event=record["event"], task_id=record["task_id"],
                payload=record["payload"], idempotency_key=record["idempotency_key"],
                peer_uid=0, role="unrestricted",
            )
        original = authority._record_owner_cancelled_child_completion
        authority._record_owner_cancelled_child_completion = lambda _task_id: None
        cancelled = authority.append(
            event="task_cancelled", task_id=child.task_id,
            payload={"reason": "lost suffix fixture", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-lost-suffix", peer_uid=1000, role="owner",
        )
        self.assertFalse(cancelled["duplicate"])
        authority._record_owner_cancelled_child_completion = original
        replay = authority.append(
            event="task_cancelled", task_id=child.task_id,
            payload={"reason": "lost suffix fixture", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-lost-suffix", peer_uid=1000, role="owner",
        )
        self.assertTrue(replay["duplicate"])
        self.assertIsNone(replay["bookkeeping_gap"])
        completions = [
            record for record in authority.records()
            if record["event"] == "task_child_completed"
            and record["payload"]["child_task_id"] == child.task_id
        ]
        self.assertEqual(len(completions), 1)

    def test_managed_claude_to_codex_implement_completes_and_family_reads_result(self):
        """Exercise the real macOS adapter/result path, then the bounded family proxy."""
        engine = self.engine()
        root = self.make_root(
            engine,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="claude",
            target_host=COORDINATOR,
            scope=("ops",),
        )
        child = self.child(
            engine,
            root,
            index=41,
            mode="implement",
            target_agent="codex",
            target_host=CODEX_MAC,
            scope=("ops/marshal",),
            prompt="Implement the exact scoped delegation fix and commit it once.",
        )
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child.task_id)
        claimed = engine.claim(MAC_CODEX, task_id=child.task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        patch_bytes = FAKE_PATCH.encode("utf-8")

        def acceptance() -> dict:
            state = engine.task(child.task_id)
            memory = MemoryResult(
                policy="clean",
                status="disabled",
                provider="none",
                reason="policy clean: repository instructions at the base SHA only",
            )
            _prompt, _capability, launch = engine._codex_managed_launch(state, memory)
            route = engine.execution_route(state)
            binding = route.binding_fields()
            binding["node_authority_epoch"] = binding.pop("authority_epoch")
            binding = {
                key: (None if value == "" else value) for key, value in binding.items()
            }
            plan = {
                "provider": "codex",
                "project": engine.remote_project(state),
                "task_id": state.task_id,
                "attempt": state.attempt,
                "payload_sha256": hashlib.sha256(launch).hexdigest(),
                "mode": "write",
                "binding": binding,
            }
            return {
                "state": "accepted",
                "task_id": state.task_id,
                "project": plan["project"],
                "attempt": state.attempt,
                "payload_sha256": plan["payload_sha256"],
                "plan_sha256": hash_object(plan),
                "acceptance_token": "c" * 64,
                "mode": "write",
                "host": "node-a",
                "capability": {
                    **binding,
                    "jti": "a" * 64,
                    "token_sha256": "b" * 64,
                    "lease_id": state.lease["lease_id"],
                    "lease_owner": state.lease["lease_owner"],
                },
            }

        def codex(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b"{}")
            if command.purpose == "codex-start":
                return CommandOutcome(0, canonical_json(acceptance()))
            if command.purpose in CODEX_RESULT_PURPOSES:
                state = engine.task(child.task_id)
                launch = acceptance()
                return terminal_reply(
                    command,
                    meta={
                        "task_id": state.task_id,
                        "attempt": state.attempt,
                        "payload_sha256": launch["payload_sha256"],
                        "acceptance_token": launch["acceptance_token"],
                        "state": "done",
                        "exit_code": 0,
                        "mode": "write",
                        "base": BASE_SHA,
                        "base_is_ancestor": True,
                        "worktree_dirty": False,
                        "commit": OTHER_SHA,
                        "branch": state.packet["branch"],
                        "branch_matches": True,
                        "commit_count": 1,
                        "single_non_merge_commit": True,
                        "exact_base_parent": True,
                        "scope_ok": True,
                        "scope_violations": [],
                        "changed_paths": ["ops/marshal/fleet_marshal/cli.py"],
                        "changed_paths_complete": True,
                        "changed_path_count": 1,
                        "committed_generated_paths": [],
                        "recovery_patch_complete": True,
                        "finalizer_preserved_patch": True,
                        "diff_sha256": hashlib.sha256(patch_bytes).hexdigest(),
                    },
                    final="Codex committed the exact scoped implementation.",
                    patch=FAKE_PATCH,
                    transport_stderr=b"provider output remains endpoint-private",
                )
            raise AssertionError(command.purpose)

        with mock.patch.object(
            engine.control,
            "mint_agent_capability",
            return_value=b'{"server":"held managed family capability"}\n',
        ):
            outcome = engine.execute(child.task_id, FakeExecutor(handler=codex))
        self.assertEqual(outcome.status, "completed", outcome.detail)
        completed = engine.task(child.task_id)
        self.assertEqual(completed.result["result_sha"], OTHER_SHA)
        self.assertEqual(
            engine.task(root.task_id).children[child.task_id]["status"], "completed"
        )

        # Re-project the immutable broker events after the runner cache is no
        # longer authoritative, and serve only the exact CAS-bound streams.
        controld = load_controld()
        cas = FakeCas()
        broker = controld.ControlStore(
            self.root / "claude-family-read.sqlite3",
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(broker.close)
        for record in engine.ledger.read_verified():
            broker.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0,
                role="unrestricted",
            )
        stored = completed.latest_result()
        loaded = engine.results.load(child.task_id, stored)
        for name in ("stdout", "stderr", "final"):
            specification = stored["blobs"][name]
            cas.values[("result", specification["sha256"])] = loaded[name].encode(
                "utf-8"
            )
        family = broker.agent_family_read(
            "family_result", {"task_id": child.task_id}, {"task_id": root.task_id}
        )
        self.assertIn("exact scoped implementation", family["result"]["final"])
        self.assertEqual(family["result"]["provenance"]["result_sha"], OTHER_SHA)
        self.assertFalse(
            any(
                record["event"] in {"approval_requested", "task_approved"}
                and record["task_id"] == child.task_id
                for record in broker.records()
            )
        )

    def test_active_claude_ancestor_attaches_review_and_remediation_to_completed_results(self):
        """Parent lineage names results; immutable submitter provenance names Claude."""
        controld = load_controld()
        key = b"ancestor-family-key-material" * 2
        cas = FakeCas()
        authority = controld.ControlStore(
            self.root / "ancestor-family.sqlite3",
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(authority.close)
        backend = StoreRunnerBackend(authority, key)
        engine = Engine(
            store=Store(self.root / "ancestor-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=load_registry(self.registry_path),
            git=self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "ancestor integration capacity"),
            blob_client=cas,
            executor_id="ancestor-integration-runner",
        )
        root_response = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": "claude",
                    "prompt": "Coordinate the scoped implementation and inspect its result.",
                    "scope": ["ops/marshal"],
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "standing_root": True,
                },
                "request_id": "areq-" + "5" * 32,
            },
            peer_uid=1001,
            claims=None,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        root_id = root_response["task"]["task_id"]
        self.target_preflight(engine, engine.task(root_id))
        engine.finalize_preauthorized(root_id)
        self.assertIsNotNone(engine.claim(COORDINATOR_CLAUDE, task_id=root_id))
        running = engine.execute(root_id, self.coordinator_executor(active=True))
        self.assertEqual(running.status, "running", running.detail)
        root_state = engine.task(root_id)
        managed_claude = controld.agent_claims_for_state(
            root_state, session_nonce="5" * 64, ttl_seconds=600
        )

        implementation = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "implement",
                    "target_agent": "codex",
                    "prompt": "Implement and commit the exact scoped core fix.",
                    "parent_task_id": root_id,
                    "dedupe_key": "ancestor-implementation",
                },
                "request_id": "areq-" + "6" * 32,
            },
            peer_uid=1001,
            claims=managed_claude,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        implement_id = implementation["task"]["task_id"]
        self.target_preflight(engine, engine.task(implement_id))
        engine.finalize_preauthorized(implement_id)
        self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=implement_id))
        implemented = engine.execute(
            implement_id, self.codex_implement_executor(engine, implement_id)
        )
        self.assertEqual(implemented.status, "completed", implemented.detail)
        self.assertEqual(engine.task(implement_id).result["result_sha"], OTHER_SHA)

        review = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": "claude",
                    "prompt": "Review the exact completed implementation commit.",
                    "parent_task_id": implement_id,
                    "dedupe_key": "ancestor-review",
                },
                "request_id": "areq-" + "7" * 32,
            },
            peer_uid=1001,
            claims=managed_claude,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        review_id = review["task"]["task_id"]
        review_state = engine.task(review_id)
        self.assertEqual(review_state.packet["parent_task_id"], implement_id)
        self.assertEqual(review_state.packet["base_sha"], OTHER_SHA)
        self.assertEqual(
            review_state.packet["delegation_submitter_task_id"], root_id
        )
        self.assertEqual(
            review_state.packet["delegation_submitter_role"], "ancestor-coordinator"
        )
        self.target_preflight(engine, review_state)
        engine.finalize_preauthorized(review_id)
        claimed_review = engine.claim(COORDINATOR_CLAUDE, task_id=review_id)
        self.assertIsNotNone(claimed_review)
        reviewed = engine.execute(
            review_id, self.coordinator_executor(writes_for=claimed_review)
        )
        self.assertEqual(reviewed.status, "completed", reviewed.detail)

        remediation = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "implement",
                    "target_agent": "codex",
                    "prompt": "Apply the review remediation at the exact reviewed commit.",
                    "parent_task_id": review_id,
                    "dedupe_key": "ancestor-remediation",
                },
                "request_id": "areq-" + "8" * 32,
            },
            peer_uid=1001,
            claims=managed_claude,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        remediation_state = engine.task(remediation["task"]["task_id"])
        self.assertEqual(remediation_state.packet["parent_task_id"], review_id)
        self.assertEqual(remediation_state.packet["base_sha"], OTHER_SHA)
        self.assertEqual(remediation_state.packet["source_agent"], "claude")
        self.assertEqual(remediation_state.packet["delegation_depth"], 3)

        family = authority.agent_family_read(
            "family_result", {"task_id": implement_id}, managed_claude
        )
        self.assertIn("exact scoped implementation", family["result"]["final"])
        self.assertEqual(family["result"]["provenance"]["result_sha"], OTHER_SHA)
        family_ids = {root_id, implement_id, review_id, remediation_state.task_id}
        self.assertFalse(
            any(
                record["event"] in {"approval_requested", "task_approved"}
                and record["task_id"] in family_ids
                for record in authority.records()
            )
        )

        root_state = engine.task(root_id)
        authority.append(
            event="task_cancel_requested",
            task_id=root_id,
            payload={
                "reason": "owner cancelled coordinator authority",
                "cancelled_by": "owner",
                "attempt": root_state.attempt,
                "lane": root_state.lane,
            },
            idempotency_key="owner-cancel-coordinator",
            peer_uid=0,
            role="owner",
        )
        with self.assertRaisesRegex(ForbiddenError, "inactive|cancelled"):
            authority.agent_submit_prepared(
                {
                    "intent": {
                        "mode": "review",
                        "target_agent": "claude",
                        "prompt": "This follow-up must remain refused.",
                        "parent_task_id": review_id,
                    },
                    "request_id": "areq-" + "9" * 32,
                },
                peer_uid=1001,
                claims=managed_claude,
                key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )

    def test_no_key_descendant_request_id_is_sticky_after_terminal_lost_reply(self):
        """One request id stays one child/launch; a fresh id is intentional."""
        controld = load_controld()
        key = b"request-sticky-family-key" * 2
        cas = FakeCas()
        authority = controld.ControlStore(
            self.root / "request-sticky-family.sqlite3",
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(authority.close)
        backend = StoreRunnerBackend(authority, key)
        engine = Engine(
            store=Store(self.root / "request-sticky-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=load_registry(self.registry_path),
            git=self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "request sticky integration capacity"),
            blob_client=cas,
            executor_id="request-sticky-runner",
        )
        root = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": "claude",
                    "prompt": "Coordinate one exact implementation.",
                    "scope": ["ops/marshal"],
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "standing_root": True,
                },
                "request_id": "areq-" + "1" * 32,
            },
            peer_uid=1001,
            claims=None,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        root_id = root["task"]["task_id"]
        claims = controld._agent_claims(
            {"capability": root["agent_capability"]},
            authority,
            key,
            principal=CLAUDE_PRINCIPAL,
        )
        intent = {
            "mode": "implement",
            "target_agent": "codex",
            "prompt": "Implement the exact scoped request once.",
            "parent_task_id": root_id,
        }
        request = {"intent": intent, "request_id": "areq-" + "2" * 32}

        # Discard the response, execute the child to terminal, and retry only
        # after the ephemeral endpoint admission row can no longer help.
        first = authority.agent_submit_prepared(
            request,
            peer_uid=1001,
            claims=claims,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        child_id = first["task"]["task_id"]
        child = engine.task(child_id)
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child_id)
        self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=child_id))
        executor = self.codex_implement_executor(engine, child_id)
        completed = engine.execute(child_id, executor)
        self.assertEqual(completed.status, "completed", completed.detail)

        replay = authority.agent_submit_prepared(
            request,
            peer_uid=1001,
            claims=claims,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertFalse(replay["created"])
        self.assertEqual(replay["task"]["task_id"], child_id)
        self.assertEqual(replay["task"]["status"], "completed")
        self.assertEqual(
            sum(command.purpose == "codex-start" for command in executor.calls), 1
        )
        with self.assertRaisesRegex(ForbiddenError, "different (?:standing intent|content)"):
            authority.agent_submit_prepared(
                {
                    "intent": {**intent, "prompt": "Changed bytes under one request id."},
                    "request_id": request["request_id"],
                },
                peer_uid=1001,
                claims=claims,
                key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )

        distinct = authority.agent_submit_prepared(
            {"intent": intent, "request_id": "areq-" + "3" * 32},
            peer_uid=1001,
            claims=claims,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertTrue(distinct["created"])
        self.assertNotEqual(distinct["task"]["task_id"], child_id)
        first_records = [
            record for record in authority.records()
            if record["task_id"] == child_id
        ]
        self.assertEqual(
            sum(record["event"] == "task_prepared" for record in first_records), 1
        )
        self.assertEqual(
            sum(
                record["event"] == "task_child_linked"
                and record["payload"]["child_task_id"] == child_id
                for record in authority.records()
            ),
            1,
        )

    def test_reap_repairs_a_lost_completion_suffix_after_success_failure_and_cancel(self):
        cases = ("completed", "failed", "cancelled")
        for index, terminal in enumerate(cases, 1):
            with self.subTest(terminal=terminal):
                engine = self.engine()
                root, child = self.queued_child(engine, index=index)
                with mock.patch.object(
                    engine, "_record_child_completion_in_transaction", return_value=False
                ):
                    if terminal == "cancelled":
                        engine.cancel(child.task_id, "fixture cancellation")
                    else:
                        claimed = engine.claim(child.lane, task_id=child.task_id)
                        assert claimed is not None
                        if terminal == "failed":
                            self.write_result_file(
                                claimed,
                                status="failed",
                                commit=None,
                                report="fixture failure",
                            )
                            outcome = engine.execute(
                                child.task_id,
                                self.coordinator_executor(),
                            )
                            self.assertEqual(outcome.status, "failed")
                        else:
                            outcome = engine.execute(
                                child.task_id,
                                self.coordinator_executor(writes_for=claimed),
                            )
                            self.assertEqual(outcome.status, "completed")
                self.assertIsNone(
                    engine.task(root.task_id).children[child.task_id]["completed_at"]
                )
                engine.reap()
                link = engine.task(root.task_id).children[child.task_id]
                self.assertEqual(link["status"], terminal)
                self.assertIsNotNone(link["completed_at"])
                before = len(engine.ledger.read_verified())
                engine.reap()
                self.assertEqual(len(engine.ledger.read_verified()), before)

    def test_refusal_exhaustion_and_claim_drift_each_complete_the_parent_link(self):
        # Semantic target refusal.
        engine = self.engine()
        root = self.make_root(
            engine,
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            memory_policy="clean",
            scope=("ops",),
        )
        refused = self.child(engine, root, index=11, preflight_host=CODEX_MAC)
        receipt = engine._unsupported_target_receipt(
            refused,
            refused.attempt + 1,
            hash_object(list(refused.packet["scope"])),
            "fixture resource refusal",
        )
        with mock.patch.object(
            engine, "_record_child_completion_in_transaction", return_value=False
        ):
            outcome = engine.target_preflight(
                refused.task_id,
                _coordinator_executor(
                    {"preflight": CommandOutcome(0, canonical_json(receipt))}
                ),
            )
        self.assertEqual(outcome.status, "failed")
        engine.reap()
        self.assertEqual(
            engine.task(root.task_id).children[refused.task_id]["status"], "failed"
        )

        # Operational preflight outage exhausts its bounded retry window.
        exhausted = self.child(engine, root, index=12, preflight_host=CODEX_MAC)
        unavailable = _coordinator_executor(
            {"preflight": CommandOutcome(69, b"", b"offline")}
        )
        with mock.patch.object(
            engine, "_record_child_completion_in_transaction", return_value=False
        ):
            for _ in range(MAX_TARGET_PREFLIGHT_DEFERRALS + 1):
                outcome = engine.target_preflight(exhausted.task_id, unavailable)
        self.assertEqual(outcome.status, "failed")
        engine.reap()
        self.assertEqual(
            engine.task(root.task_id).children[exhausted.task_id]["status"], "failed"
        )

        # Claim-time repository drift is another direct terminal transaction.
        drifted = self.child(engine, root, index=13)
        self.target_preflight(engine, drifted)
        engine.finalize_preauthorized(drifted.task_id)
        with mock.patch.object(engine, "_drift", return_value="fixture checkout drift"), mock.patch.object(
            engine, "_record_child_completion_in_transaction", return_value=False
        ):
            claimed = engine.claim(drifted.lane, task_id=drifted.task_id)
        assert claimed is not None
        self.assertEqual(claimed.status, "failed")
        engine.reap()
        self.assertEqual(
            engine.task(root.task_id).children[drifted.task_id]["status"], "failed"
        )

    def test_nonoverlap_uses_capacity_while_overlap_stays_durably_queued(self):
        # This fixture gate represents two available isolated endpoint slots;
        # the independent scope lock still has to reject the overlapping third.
        engine = self.engine(gate=FakeGate(True, "two fixture endpoint slots"))
        root = self.make_root(
            engine,
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            memory_policy="clean",
            scope=("ops",),
        )
        children = []
        for index, scope in enumerate(
            (("ops/one",), ("ops/two",), ("ops/one/nested",)), 1
        ):
            child = self.child(
                engine,
                root,
                index=20 + index,
                mode="implement",
                scope=scope,
            )
            self.target_preflight(engine, child)
            children.append(engine.finalize_preauthorized(child.task_id))
        first = engine.claim(children[0].lane, task_id=children[0].task_id)
        second = engine.claim(children[1].lane, task_id=children[1].task_id)
        blocked = engine.claim(children[2].lane, task_id=children[2].task_id)
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertIsNone(blocked)
        blocked_state = engine.task(children[2].task_id)
        self.assertEqual(blocked_state.status, "queued")
        self.assertEqual(
            blocked_state.scope_blocks[-1]["conflicting_task_ids"],
            [children[0].task_id],
        )

    def test_expired_unanswered_child_releases_overlapping_implementation(self):
        self._check_expired_unanswered_child(has_session=False)

    def test_expired_unanswered_child_retains_overlap_until_provider_stops(self):
        self._check_expired_unanswered_child(has_session=True)

    def _check_expired_unanswered_child(self, *, has_session):
        engine = self.engine()
        root, child = self.queued_child(engine, mode="implement", scope=("ops/one",))
        other = self.child(engine, root, index=2, mode="implement", scope=("ops/one/nested",))
        self.target_preflight(engine, other)
        engine.finalize_preauthorized(other.task_id)
        claimed = engine.claim(child.lane, task_id=child.task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append("execution_started", child.task_id, {
                "lease_id": claimed.lease["lease_id"], "attempt": claimed.attempt,
                "executor": "live", "plan_sha256": "d" * 64,
            }, "expiry-start")
            if has_session:
                txn.append("session_started", child.task_id, {
                    "adapter": "heavy-codex", "session_id": child.task_id, "workdir": "demo",
                    "executor": "live", "plan_sha256": "d" * 64,
                }, "expiry-session")
            txn.append("question_raised", child.task_id, {
                "question_id": "q-0123456789abcdef", "kind": "clarification",
                "asked_by": "codex", "text": "Which implementation?",
            }, "expiry-question")
        self.assertIsNone(engine.claim(other.lane, task_id=other.task_id))
        waiting = engine.task(child.task_id)
        question = waiting.questions["q-0123456789abcdef"]
        if not has_session:
            # Readers still use the original cutoff to replay the legacy event.
            legacy_boundary = dt.datetime.fromisoformat(waiting.updated_at.replace("Z", "+00:00")) + dt.timedelta(days=7)
            self.assertFalse(waiting.waiting_expiry_due(legacy_boundary))
            legacy_later = legacy_boundary + dt.timedelta(seconds=1)
            waiting.lease = {"expires_at": (legacy_later + dt.timedelta(minutes=1)).isoformat()}
            self.assertFalse(waiting.waiting_expiry_due(legacy_later))
            waiting.lease = None
            question.answer = "Continue"
            self.assertFalse(waiting.waiting_expiry_due(legacy_later))
        boundary = dt.datetime.fromisoformat(question.asked_at.replace("Z", "+00:00")) + dt.timedelta(
            seconds=DEFAULT_QUESTION_TTL
        )
        now = boundary - dt.timedelta(seconds=1)
        engine = self.engine(clock=lambda: now)
        engine.question_ttl = DEFAULT_QUESTION_TTL
        with mock.patch("fleet_marshal.ledger.now_iso", side_effect=lambda: now.isoformat()):
            engine.reap()
            self.assertEqual(engine.task(child.task_id).status, "waiting")
            self.assertIsNone(engine.claim(other.lane, task_id=other.task_id))
            now = boundary
            self.assertIn(child.task_id, engine.reap())
            self.assertNotIn(child.task_id, engine.reap())
            if has_session:
                self.assertEqual(engine.task(child.task_id).status, "cancelling")
                self.assertIsNone(engine.claim(other.lane, task_id=other.task_id))
                executor = FakeExecutor(responses={"codex-cancel": CommandOutcome(0, b'{"state":"cancelled"}')})
                with mock.patch.object(engine, "_recorded_memory"), mock.patch.object(
                    engine, "_codex_managed_launch", return_value=(b"", None, b"launch")
                ):
                    self.assertEqual(engine.reconcile_cancel(child.task_id, executor).status, "cancelled")
            self.assertIsNotNone(engine.claim(other.lane, task_id=other.task_id))
        cancelled = engine.task(child.task_id)
        self.assertEqual(cancelled.status, "cancelled")
        self.assertEqual(cancelled.cancellation["reason"], QUESTION_UNANSWERED)
        self.assertEqual(cancelled.cancellation["cancelled_by"], "expiry")
        self.assertEqual(cancelled.cancellation["remote_state"], "cancelled" if has_session else "absent")
        self.assertEqual(engine.task(root.task_id).children[child.task_id]["status"], "cancelled")

    def test_resource_gate_refusal_keeps_child_queued_without_any_launch_or_fallback(self):
        engine = self.engine(gate=FakeGate(False, "fixture resource health refusal"))
        root, child = self.queued_child(
            engine,
            index=31,
            mode="implement",
            scope=("ops/only",),
        )
        self.assertIsNone(engine.claim(child.lane, task_id=child.task_id))
        durable = engine.task(child.task_id)
        self.assertEqual(durable.status, "queued")
        self.assertEqual(durable.attempt, 0)
        self.assertIsNone(durable.session)
        events = [
            record["event"]
            for record in engine.ledger.read_verified()
            if record["task_id"] == child.task_id
        ]
        self.assertNotIn("task_claimed", events)
        self.assertNotIn("session_started", events)
        self.assertNotIn("task_reassigned", events)
        self.assertIsNone(
            engine.task(root.task_id).children[child.task_id]["completed_at"]
        )


@unittest.skipUnless(sys.platform == "darwin", "macOS endpoint contract targets Darwin")
class ManagedMacToCoordinatorFamilyBlackBoxTests(_EndpointCodexFixture):
    """The macOS sandbox reaches one real broker family without the owner client."""

    def _start_agent_surface(self, controld, store, key: bytes) -> Path:
        path = self.root / "control-agent.sock"
        # The production gateway reaches agent.sock as the ai-link-agent
        # forced-command account. Model that account with a separate UID
        # because the black-box test runs under the developer's UID.
        gateway_uid = os.geteuid() + 1_000_000
        real_getpwuid = controld.pwd.getpwuid

        def getpwuid(uid):
            if uid == gateway_uid:
                return SimpleNamespace(pw_name="ai-link-agent")
            return real_getpwuid(uid)

        account_patch = mock.patch.object(controld.pwd, "getpwuid", side_effect=getpwuid)
        account_patch.start()
        self.addCleanup(account_patch.stop)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(16)
        server.settimeout(0.2)
        stop = threading.Event()

        def serve() -> None:
            while not stop.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(
                    target=controld.handle_agent,
                    args=(connection, store, key, lambda _connection: gateway_uid),
                    daemon=True,
                ).start()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def close() -> None:
            stop.set()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wake:
                    wake.connect(str(path))
            except OSError:
                pass
            thread.join(timeout=2)
            server.close()
            try:
                path.unlink()
            except FileNotFoundError:
                pass

        self.addCleanup(close)
        return path

    def test_managed_codex_mac_consults_real_coordinator_claude_and_reads_cas_result_offline(self):
        """The managed macOS launch continues without a reply from the owner client."""
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        remote = "https://github.com/example/demo.git"
        self.registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "repositories": {
                        "demo": {
                            "hosts": {
                                COORDINATOR: {"path": str(self.checkout), "remote": remote},
                                CODEX_MAC: {"path": str(self.repo), "remote": remote},
                            }
                        }
                    },
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        controld = load_controld()
        family_key = b"real-mac-to-coordinator-family-key-material" * 2
        cas = FakeCas()
        authority = controld.ControlStore(
            self.root / "real-mac-to-coordinator.sqlite3",
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(authority.close)
        backend = StoreRunnerBackend(authority, family_key)
        engine = Engine(
            store=Store(self.root / "real-mac-to-coordinator-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=load_registry(self.registry_path),
            git=self.fake_git(
                commits={base},
                head=base,
                default_branch_head=base,
                ancestry={base: {base}},
                patch="",
                changed_files=[],
            ),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "real macOS-to-coordinator family capacity"),
            blob_client=cas,
            executor_id="real-mac-to-coordinator-runner",
        )
        root_response = authority.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": "codex",
                    "prompt": "Coordinate one exact coordinator peer review from managed Codex.",
                    "scope": ["README.md"],
                    "repo": "demo",
                    "base_sha": base,
                    "standing_root": True,
                },
                "request_id": "areq-" + "4" * 32,
            },
            peer_uid=os.geteuid(),
            claims=None,
            key=family_key,
            source_principal=CODEX_PRINCIPAL,
        )
        root = engine.task(root_response["task"]["task_id"])
        self.directory = (
            self.endpoint_root / "tasks" / root.task_id / "attempt-1"
        )
        self.target_preflight(engine, root)
        engine.finalize_preauthorized(root.task_id)
        claimed_root = engine.claim(root.lane, task_id=root.task_id)
        self.assertIsNotNone(claimed_root)
        memory = MemoryResult(
            policy="clean",
            status="disabled",
            provider="none",
            reason="policy clean: exact base only",
        )
        _prompt, family_token, launch = engine._codex_managed_launch(
            claimed_root, memory
        )
        self.assertIsNotNone(family_token)

        agent_socket = self._start_agent_surface(controld, authority, family_key)
        self._start_root_agent_relay(
            gateway_command=(
                sys.executable,
                str(AGENT_GATEWAY),
                "--socket",
                str(agent_socket),
            )
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "probe.family").write_text("real family flow\n", encoding="ascii")
        errors: list[BaseException] = []
        child_outcomes = []
        provider_packets: list[bytes] = []

        def run_coordinator_child() -> None:
            try:
                ready = self.directory / "family.provider.ready"
                readiness_deadline = time.monotonic() + 45
                while time.monotonic() < readiness_deadline:
                    children = engine.children(root.task_id)
                    if children or ready.is_file():
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError(
                        "managed macOS provider never reached its family-ready handoff"
                    )
                deadline = time.monotonic() + 20
                child = None
                while time.monotonic() < deadline:
                    children = engine.children(root.task_id)
                    if children:
                        child = children[0]
                        break
                    time.sleep(0.02)
                if child is None:
                    diagnostics = {}
                    for name in (
                        "family.flow.json",
                        "family.provider.ready",
                        "managed.environment.json",
                        "daemon.log",
                        "agent-relay.log",
                        "meta.json",
                    ):
                        path = self.directory / name
                        if path.is_file():
                            diagnostics[name] = path.read_text(
                                encoding="utf-8", errors="replace"
                            )[-4000:]
                    raise AssertionError(
                        "managed macOS submission created no broker child: "
                        + json.dumps(diagnostics, sort_keys=True)
                    )
                self.target_preflight(engine, child)
                child = engine.finalize_preauthorized(child.task_id)
                claimed = engine.claim(child.lane, task_id=child.task_id)
                if claimed is None:
                    raise AssertionError("Coordinator Claude child was not claimable")
                child_outcomes.append(
                    engine.execute(
                        claimed.task_id, self.coordinator_executor(writes_for=claimed)
                    )
                )
                flow_path = self.directory / "family.flow.json"
                packet_path = self.directory / "packet.txt"
                capture_deadline = time.monotonic() + 10
                while time.monotonic() < capture_deadline:
                    if flow_path.is_file() and packet_path.is_file():
                        provider_packets.append(packet_path.read_bytes())
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError(
                        "provider packet was not capturable before terminal cleanup"
                    )
            except BaseException as error:  # noqa: BLE001 - returned to test thread
                errors.append(error)

        runner = threading.Thread(target=run_coordinator_child, daemon=True)
        runner.start()
        started = self._run(
            "start",
            "demo",
            root.task_id,
            "1",
            sha256(launch),
            "--read-only-base",
            base,
            stdin=launch,
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=45)
        runner.join(timeout=20)
        self.assertFalse(runner.is_alive(), "Coordinator family runner did not finish")
        if errors:
            raise errors[0]
        self.assertEqual(len(child_outcomes), 1)
        self.assertEqual(child_outcomes[0].status, "completed")
        flow = json.loads((self.directory / "family.flow.json").read_text())
        self.assertEqual(flow["consult_exit"], 0, flow)
        self.assertEqual(flow["get_exit"], 0, flow)
        self.assertIn("Rewrote the comparator", flow["get_stdout"])
        child_id = flow["child"]
        child = engine.task(child_id)
        self.assertEqual(child.packet["parent_task_id"], root.task_id)
        self.assertEqual(child.status, "completed")
        self.assertIsNotNone(child.result)
        stored = child.results[child.result["result_id"]]
        self.assertTrue(stored["blobs"])
        self.assertTrue(
            all(
                ("result", blob["sha256"]) in cas.values
                for blob in stored["blobs"].values()
            )
        )
        self.assertEqual(engine.task(root.task_id).children[child_id]["status"], "completed")
        self.assertFalse(
            any(
                record["event"] in {"approval_requested", "task_approved"}
                and record["task_id"] == child_id
                for record in authority.records()
            )
        )
        self.assertFalse(flow["capability_exposed"])
        self.assertEqual(len(provider_packets), 1)
        self.assertNotIn(
            base64.b64encode(family_token),
            provider_packets[0],
        )
        # The bytes above were captured while the provider packet still
        # existed. Terminal cleanup independently removes both that prompt and
        # the server-held family bearer.
        private_paths = tuple(
            self.directory / name
            for name in ("packet.txt", "agent-capability", "managed-prompt.txt")
        )
        cleanup_deadline = time.monotonic() + 10
        while time.monotonic() < cleanup_deadline and any(
            path.exists() for path in private_paths
        ):
            time.sleep(0.02)
        self.assertTrue(
            all(not path.exists() for path in private_paths),
            "terminal cleanup retained provider prompt or family bearer",
        )


class ManagedLaunchAndCacheTests(TempCase):
    def test_mac_launch_envelope_binds_prompt_and_capability_under_one_hash(self):
        packet = b"exact provider prompt\n"
        token = b'{"signed":"family"}\n'
        launch = CodexProAdapter.launch_payload(
            packet,
            task_id="task-11111111-1111-4111-8111-111111111111",
            attempt=1,
            agent_capability=token,
        )
        document = json.loads(launch)
        self.assertEqual(document["kind"], MANAGED_LAUNCH_KIND)
        self.assertEqual(base64.b64decode(document["prompt"]["body"]), packet)
        self.assertEqual(base64.b64decode(document["agent_capability"]), token)
        self.assertNotIn(b"exact provider prompt", canonical_json(document))

    def test_standing_capability_cache_is_private_and_expiry_checked(self):
        engine = self.engine()
        state = InheritedAuthorityTests.make_root(self, engine)
        claims = claims_for_standing_submitter(
            state,
            session_nonce="a" * 64,
            now=int(time.time()),
        )
        encoded = base64.b64encode(mint(claims, b"k" * 32)).decode("ascii")
        path = persist_capability(self.state_dir, state.task_id, encoded)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(cached_capability(self.state_dir, state.task_id), encoded)
        self.assertNotIn(encoded, str(path))

        expired = dict(claims)
        expired["expires_at"] = int(time.time()) - 1
        expired_encoded = base64.b64encode(mint(expired, b"k" * 32)).decode("ascii")
        with self.assertRaises(AiLinkError):
            persist_capability(self.root / "expired", state.task_id, expired_encoded)

    def test_server_bound_transport_ignores_stale_cache_and_refuses_bearer_files(self):
        engine = self.engine()
        state = InheritedAuthorityTests.make_root(self, engine)
        claims = claims_for_standing_submitter(
            state, session_nonce="a" * 64, now=int(time.time())
        )
        encoded = base64.b64encode(mint(claims, b"k" * 32)).decode("ascii")
        path = persist_capability(self.state_dir, state.task_id, encoded)
        configured = SimpleNamespace(
            agent={"transport": "unix", "socket": "/run/ai-link/agent.sock", "server_bound": True},
            state_dir=self.state_dir,
        )
        args = SimpleNamespace(capability=None)
        with mock.patch.object(cli_module, "load_config", return_value=configured), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(
                cli_module._agent_capability(args, task_id=state.task_id)
            )
            os.environ["AI_LINK_TASK_CAPABILITY"] = str(path)
            with self.assertRaisesRegex(AiLinkError, "server-bound"):
                cli_module._agent_capability(args, task_id=state.task_id)
        args.capability = str(path)
        with mock.patch.object(cli_module, "load_config", return_value=configured), \
             mock.patch.dict(os.environ, {}, clear=True), \
             self.assertRaisesRegex(AiLinkError, "server-bound"):
            cli_module._agent_capability(args, task_id=state.task_id)

    def test_mac_relay_registration_sends_family_bearer_only_to_root_admission(self):
        relay = load_agent_relay()
        task_id = "task-11111111-1111-4111-8111-111111111111"
        launch = b'{"exact":"managed launch"}'
        payload = sha256(launch)
        admitted = json.loads(relay.registration(
            "admit",
            endpoint_capability="signed.endpoint.token",
            project="demo",
            task_id=task_id,
            attempt=1,
            payload_sha256=payload,
            write=False,
            launch=launch,
        ))
        self.assertEqual(base64.b64decode(admitted["launch"]), launch)
        self.assertEqual(admitted["endpoint_capability"], "signed.endpoint.token")
        bound = json.loads(relay.registration(
            "bind",
            endpoint_capability="signed.endpoint.token",
            project="demo",
            task_id=task_id,
            attempt=1,
            payload_sha256=payload,
            write=False,
            provider_pid=os.getpid(),
            provider_start="a" * 64,
        ))
        self.assertNotIn("launch", bound)
        self.assertNotIn("agent_capability", bound)
        self.assertEqual(bound["provider_pid"], os.getpid())

    def test_mac_relay_client_accepts_one_bounded_root_response(self):
        relay = load_agent_relay()
        socket_path = Path(f"/tmp/ai-link-relay-test-{os.getpid()}.sock")
        try:
            socket_path.unlink()
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(socket_path))
        server.listen(1)
        prompt = b"sanitized provider prompt\n"

        def answer():
            connection, _ = server.accept()
            with connection:
                raw = connection.makefile("rb").readline()
                self.assertEqual(json.loads(raw)["op"], "admit")
                connection.sendall(canonical_json({
                    "ok": True,
                    "prompt": base64.b64encode(prompt).decode("ascii"),
                    "prompt_sha256": sha256(prompt),
                }) + b"\n")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        response = relay.call(socket_path, canonical_json({"op": "admit"}) + b"\n")
        self.assertEqual(base64.b64decode(response["prompt"]), prompt)
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        server.close()
        socket_path.unlink()


class MacRootRelaySessionTests(TempCase):
    ROOT_A = "task-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    ROOT_B = "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    def setUp(self):
        super().setUp()
        self.daemon = load_mac_agent_relayd()
        real_process_start = self.daemon.process_start
        self.boot_identity = mock.patch.object(
            self.daemon, "process_start",
            side_effect=lambda pid: "0" * 64 if pid == 1 else real_process_start(pid),
        )
        self.boot_identity.start()
        self.addCleanup(self.boot_identity.stop)
        self.gateway = self.root / "manual-gateway.py"
        self.gateway.write_text(
            "import base64,json,sys\n"
            "value=json.load(sys.stdin)\n"
            "cap=value.get('capability')\n"
            "if cap:\n"
            " token=json.loads(base64.b64decode(cap))\n"
            " root=token['claims']['root_task_id']\n"
            " requested=value.get('request',{}).get('task_id') or root\n"
            " if requested not in (root,):\n"
            "  print(json.dumps({'ok':False,'error':'unrelated family'}))\n"
            " elif value.get('op') == 'family_result':\n"
            "  print(json.dumps({'ok':True,'task_id':requested,'result':{'result_id':'r-00000000-0000000000000001','final':'manual macOS result','stdout':'','stderr':''},'completion':{'result_id':'r-00000000-0000000000000001'}}))\n"
            " else:\n"
            "  print(json.dumps({'ok':True,'task':{'task_id':requested},'bound_root':root}))\n"
            "else:\n"
            " prompt=value['request']['intent']['prompt']\n"
            " namespace=value.get('server_session_namespace','')\n"
            " if prompt == 'identical-root':\n"
            "  root=('task-'+namespace[:8]+'-'+namespace[8:12]+'-4'+namespace[13:16]+'-8'+namespace[17:20]+'-'+namespace[20:32])\n"
            f" else: root={self.ROOT_A!r} if prompt == 'root-a' else {self.ROOT_B!r}\n"
            f" claims={{'purpose':'standing-submitter','principal':{CODEX_PRINCIPAL!r},"
            "'task_id':root,'root_task_id':root,'attempt':0,'expires_at':4102444800}\n"
            " token={'schema_version':1,'kind':'ai-link-task-family','claims':claims,'mac':'a'*64}\n"
            " raw=(json.dumps(token,sort_keys=True,separators=(',',':'))+'\\n').encode()\n"
            " encoded=base64.b64encode(raw).decode()\n"
            " print(json.dumps({'ok':True,'task':{'task_id':root},'agent_capability':encoded}))\n",
            encoding="utf-8",
        )
        self.gateway.chmod(0o700)
        self.config = self.daemon.RelayConfig(
            gateway_command=(sys.executable, str(self.gateway)),
            endpoint_verifier=self.root / "unused-verifier",
            endpoint_tasks_root=self.root / "tasks",
            endpoint_uid=os.geteuid(),
            manual_uid=os.geteuid(),
        )
        self.store_path = self.root / "relay.sqlite3"
        self.store = self.daemon.RelayStore(self.store_path)
        self.relay = self.daemon.Relay(
            self.config, self.store, managed_socket_root=self.root / "managed"
        )
        self.addCleanup(self.store.close)

    def test_managed_relay_retries_a_live_provider_after_uncertain_process_scan(self):
        """A transient tombstone scan cannot silently destroy a live relay."""
        task_id = "task-77777777-7777-4777-8777-777777777777"
        row = {
            "task_id": task_id,
            "provider_pid": 7001,
            "provider_start": "7" * 64,
            "attempt": 1,
            "payload_sha256": "a" * 64,
            "project": "fixture",
        }

        class ClosingServer:
            def __init__(self):
                self.accepts = 0
                self.closed = False

            def accept(self):
                self.accepts += 1
                raise socket.timeout()

            def fileno(self):
                return -1 if self.closed else 10

            def close(self):
                self.closed = True

        server = ClosingServer()
        self.relay.managed_servers[task_id] = (server, None, self.root / "absent-managed.sock")
        with mock.patch.object(
            self.daemon, "provider_alive", side_effect=[True, True, False]
        ) as live, mock.patch.object(
            self.relay,
            "_remember_managed_descendant_sessions",
            side_effect=[AiLinkError("transient process inventory"), None],
        ) as scanned, mock.patch.object(
            self.daemon.STOP, "wait"
        ) as waited, mock.patch.object(
            self.store, "release"
        ) as released:
            self.relay._serve_managed(
                server, row, self.root / "absent-managed.sock"
            )

        self.assertEqual(scanned.call_count, 2)
        self.assertGreaterEqual(live.call_count, 3)
        waited.assert_called_once_with(0.5)
        self.assertEqual(server.accepts, 1)
        self.assertTrue(server.closed)
        released.assert_called_once_with(task_id, (1, "a" * 64, "fixture"))

    def call_manual(
        self, *, pid: int, sid: int, start: str, frame: bytes,
        audit_session: int | None = None,
    ):
        server, client = socket.socketpair()
        with mock.patch.object(
            self.daemon, "peer_credentials", return_value=(pid, os.geteuid(), os.getegid())
        ), mock.patch.object(
            self.daemon, "session_identity", return_value=(sid, start)
        ), mock.patch.object(
            self.daemon,
            "peer_audit_session",
            return_value=sid if audit_session is None else audit_session,
        ):
            thread = threading.Thread(
                target=self.relay.manual_connection, args=(server,), daemon=True
            )
            thread.start()
            try:
                try:
                    client.sendall(frame)
                except BrokenPipeError:
                    pass
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                raw = client.makefile("rb").readline()
            finally:
                client.close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        return json.loads(raw)

    @staticmethod
    def standing_frame(prompt: str, index: str) -> bytes:
        request_id = "areq-" + index * 32
        return build_request(
            "submit_prepared",
            {
                "request_id": request_id,
                "intent": {
                    "mode": "review",
                    "target_agent": "claude",
                    "prompt": prompt,
                    "standing_root": True,
                    "repo": "demo",
                    "base_sha": "a" * 40,
                },
            },
            request_id=request_id,
        )

    @staticmethod
    def managed_launch(task_id: str) -> tuple[bytes, str]:
        token = canonical_json({
            "schema_version": 1,
            "kind": "ai-link-task-family",
            "claims": {
                "purpose": "managed-provider",
                "principal": CODEX_PRINCIPAL,
                "provider": "codex",
                "host": CODEX_MAC,
                "task_id": task_id,
                "root_task_id": task_id,
                "attempt": 1,
                "expires_at": 4_102_444_800,
            },
            "mac": "a" * 64,
        }) + b"\n"
        launch = CodexProAdapter.launch_payload(
            b"exact managed provider prompt\n",
            task_id=task_id,
            attempt=1,
            agent_capability=token,
        )
        return launch, sha256(launch)

    def register_frame(
        self, operation: str, task_id: str, payload: str, **extra
    ) -> bytes:
        value = {
            "schema_version": 1,
            "op": operation,
            "endpoint_capability": "signed.endpoint.token",
            "project": "demo",
            "task_id": task_id,
            "attempt": 1,
            "payload_sha256": payload,
            "write": False,
            "read_only_base": None,
            **extra,
        }
        return canonical_json(value) + b"\n"

    def test_same_uid_manual_sessions_are_server_bound_isolated_and_restart_safe(self):
        first = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=self.standing_frame("root-a", "1"),
        )
        second = self.call_manual(
            pid=os.getpid(), sid=202, start="2" * 64,
            frame=self.standing_frame("root-b", "2"),
        )
        self.assertEqual(first["task"]["task_id"], self.ROOT_A)
        self.assertEqual(second["task"]["task_id"], self.ROOT_B)
        self.assertTrue(first["server_bound"])
        self.assertNotIn("agent_capability", first)
        self.assertNotIn("agent_capability", second)

        own = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        unrelated = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=build_request("family_status", {"task_id": self.ROOT_B}),
        )
        self.assertTrue(own["ok"])
        self.assertFalse(unrelated["ok"])
        completed = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=build_request("family_result", {"task_id": self.ROOT_A}),
        )
        self.assertTrue(completed["ok"])
        self.assertEqual(completed["result"]["final"], "manual macOS result")
        self.assertEqual(completed["completion"]["result_id"], completed["result"]["result_id"])

        self.store.close()
        self.store = self.daemon.RelayStore(self.store_path)
        self.addCleanup(self.store.close)
        self.relay = self.daemon.Relay(
            self.config, self.store, managed_socket_root=self.root / "managed"
        )
        after_restart = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        reused_sid = self.call_manual(
            pid=os.getpid(), sid=101, start="9" * 64,
            audit_session=90909,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        self.assertTrue(after_restart["ok"])
        self.assertFalse(reused_sid["ok"])
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.store_path) + suffix)
            if path.exists():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_manual_relay_forwards_exact_accept_result_with_root_bearer(self):
        self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64,
            frame=self.standing_frame("root-a", "1"),
        )
        request = {"task_id": self.ROOT_A,
                   "result_id": "r-12345678-1234567890abcdef"}
        with mock.patch.object(self.daemon, "forward", wraps=self.daemon.forward) as forwarded:
            response = self.call_manual(
                pid=os.getpid(), sid=101, start="1" * 64,
                frame=build_request("family_accept_result", request),
            )
        self.assertTrue(response["ok"])
        frame = json.loads(forwarded.call_args.args[1])
        self.assertEqual(frame["op"], "family_accept_result")
        self.assertEqual(frame["request"], request)
        self.assertEqual(
            json.loads(base64.b64decode(frame["capability"]))["claims"]["root_task_id"],
            self.ROOT_A,
        )

    def test_manual_standing_root_lost_reply_recovers_with_a_fresh_request_id(self):
        """The private relay binding, not a CLI process, owns admission recovery."""
        first = self.call_manual(
            pid=os.getpid(), sid=707, start="7" * 64, audit_session=70_707,
            frame=self.standing_frame("root-a", "1"),
        )
        self.assertEqual(first["task"]["task_id"], self.ROOT_A)

        # Model a caller that lost the final response and starts a fresh
        # friendly CLI process in the same kernel audit session. Transport
        # request ids differ, while the canonical standing intent is exact.
        recovered = self.call_manual(
            pid=os.getpid(), sid=808, start="8" * 64, audit_session=70_707,
            frame=self.standing_frame("root-a", "2"),
        )
        self.assertEqual(recovered["task"]["task_id"], self.ROOT_A)
        self.assertIs(recovered["created"], False)
        self.assertTrue(recovered["server_bound"])
        self.assertNotIn("agent_capability", recovered)

        changed = self.call_manual(
            pid=os.getpid(), sid=909, start="9" * 64, audit_session=70_707,
            frame=self.standing_frame("root-b", "3"),
        )
        self.assertFalse(changed["ok"])
        self.assertIn("another root", changed["error"])
        roots = self.store.connection.execute(
            "SELECT root_task_id FROM manual_bindings WHERE audit_session=?",
            (70_707,),
        ).fetchall()
        self.assertEqual([row["root_task_id"] for row in roots], [self.ROOT_A])

    def test_identical_manual_intent_is_namespaced_by_root_held_audit_session(self):
        incoming = self.standing_frame("identical-root", "1")
        with mock.patch.object(
            self.daemon, "forward", wraps=self.daemon.forward
        ) as forwarded:
            first = self.call_manual(
                pid=os.getpid(), sid=501, start="1" * 64,
                audit_session=50_001, frame=incoming,
            )
            second = self.call_manual(
                pid=os.getpid(), sid=502, start="2" * 64,
                audit_session=50_002,
                frame=self.standing_frame("identical-root", "2"),
            )
        self.assertTrue(first["ok"], first)
        self.assertTrue(second["ok"], second)
        first_root = first["task"]["task_id"]
        second_root = second["task"]["task_id"]
        self.assertNotEqual(first_root, second_root)
        namespaces = []
        for call in forwarded.call_args_list:
            frame = json.loads(call.args[1])
            if frame.get("op") == "submit_prepared":
                namespaces.append(frame["server_session_namespace"])
        self.assertEqual(len(namespaces), 2)
        self.assertNotEqual(namespaces[0], namespaces[1])
        self.assertNotIn(b"server_session_namespace", incoming)

        # A fresh CLI process in the first audit session recovers its exact
        # root even though SID/start and transport request ID changed.
        recovered = self.call_manual(
            pid=os.getpid(), sid=503, start="3" * 64,
            audit_session=50_001,
            frame=self.standing_frame("identical-root", "3"),
        )
        self.assertFalse(recovered["created"])
        self.assertEqual(recovered["task"]["task_id"], first_root)

        # A provider cannot preselect or discover the root-held namespace.
        forged = json.loads(self.standing_frame("identical-root", "4"))
        forged["server_session_namespace"] = "f" * 64
        refused = self.call_manual(
            pid=os.getpid(), sid=504, start="4" * 64,
            audit_session=50_004,
            frame=canonical_json(forged) + b"\n",
        )
        self.assertFalse(refused["ok"])
        self.assertIn("cannot supply", refused["error"])

        # A later independent audit session is a new authority namespace even
        # for byte-identical intent (including after an older family expires
        # or is cancelled on the coordinator).
        later = self.call_manual(
            pid=os.getpid(), sid=505, start="5" * 64,
            audit_session=50_005,
            frame=self.standing_frame("identical-root", "5"),
        )
        self.assertNotIn(later["task"]["task_id"], {first_root, second_root})

    def test_manual_audit_namespace_is_opaque_and_relay_restart_stable(self):
        first = self.store.manual_session_namespace(
            uid=os.geteuid(), audit_session=61_001
        )
        unrelated = self.store.manual_session_namespace(
            uid=os.geteuid(), audit_session=61_002
        )
        secret = self.store.connection.execute(
            "SELECT value FROM relay_secrets"
            " WHERE name='manual-session-namespace'"
        ).fetchone()["value"]
        self.assertIsInstance(secret, bytes)
        self.assertEqual(len(secret), 32)
        self.assertNotEqual(first, unrelated)
        self.assertNotIn(secret.hex(), first)

        self.store.close()
        self.store = self.daemon.RelayStore(self.store_path)
        self.addCleanup(self.store.close)
        self.relay = self.daemon.Relay(
            self.config, self.store, managed_socket_root=self.root / "managed"
        )
        self.assertEqual(
            self.store.manual_session_namespace(
                uid=os.geteuid(), audit_session=61_001
            ),
            first,
        )

    def test_more_than_sixty_four_sequential_dead_manual_sessions_reap_safely(self):
        managed_task = "task-99999999-9999-4999-8999-999999999999"
        self.store.remember_managed_audit_session(
            uid=os.geteuid(), audit_session=999_999, task_id=managed_task
        )
        current_audit = [10_000]
        with mock.patch.object(
            self.daemon,
            "live_audit_sessions",
            side_effect=lambda _uid: {current_audit[0]},
        ):
            for index in range(70):
                if index == 32:
                    self.store.close()
                    self.store = self.daemon.RelayStore(self.store_path)
                    self.addCleanup(self.store.close)
                    self.relay = self.daemon.Relay(
                        self.config, self.store, managed_socket_root=self.root / "managed"
                    )
                current_audit[0] = 10_000 + index
                response = self.call_manual(
                    pid=os.getpid(),
                    sid=20_000 + index,
                    start=f"{index + 1:064x}",
                    audit_session=current_audit[0],
                    frame=self.standing_frame("root-a", "a"),
                )
                self.assertTrue(response["ok"], response)

        count = self.store.connection.execute(
            "SELECT COUNT(*) FROM manual_bindings"
        ).fetchone()[0]
        self.assertLess(count, self.daemon.MAX_BINDINGS)
        self.assertEqual(
            self.store.managed_audit_task(
                uid=os.geteuid(), audit_session=999_999
            ),
            managed_task,
        )
        last = self.call_manual(
            pid=os.getpid(),
            sid=20_069,
            start=f"{70:064x}",
            audit_session=10_069,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        self.assertTrue(last["ok"], last)

    def test_sixty_four_concurrent_live_manual_sessions_survive_restart_and_block_capacity(self):
        live_audits = {30_000 + index for index in range(self.daemon.MAX_BINDINGS)}
        with mock.patch.object(
            self.daemon, "forward", wraps=self.daemon.forward
        ) as forwarded:
            for index, audit_session in enumerate(sorted(live_audits)):
                response = self.call_manual(
                    pid=os.getpid(),
                    sid=40_000 + index,
                    start=f"{index + 1:064x}",
                    audit_session=audit_session,
                    frame=self.standing_frame("root-a", "b"),
                )
                self.assertTrue(response["ok"], response)
            self.assertEqual(forwarded.call_count, self.daemon.MAX_BINDINGS)

            self.store.close()
            self.store = self.daemon.RelayStore(self.store_path)
            self.addCleanup(self.store.close)
            self.relay = self.daemon.Relay(
                self.config, self.store, managed_socket_root=self.root / "managed"
            )
            with mock.patch.object(
                self.daemon, "live_audit_sessions", return_value=live_audits | {99_999}
            ):
                refused = self.call_manual(
                    pid=os.getpid(),
                    sid=99_999,
                    start="f" * 64,
                    audit_session=99_999,
                    frame=self.standing_frame("root-b", "c"),
                )
            self.assertFalse(refused["ok"])
            self.assertIn("binding guard", refused["error"])
            self.assertEqual(forwarded.call_count, self.daemon.MAX_BINDINGS)
        count = self.store.connection.execute(
            "SELECT COUNT(*) FROM manual_bindings"
        ).fetchone()[0]
        self.assertEqual(count, self.daemon.MAX_BINDINGS)

    def test_managed_endpoint_requires_distinct_audit_session_and_preserves_manual_sessions(self):
        manual_before = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64, audit_session=111,
            frame=self.standing_frame("root-a", "1"),
        )
        self.assertTrue(manual_before["ok"])

        managed_id = "task-22222222-2222-4222-8222-222222222222"
        launch, payload = self.managed_launch(managed_id)
        common_patches = (
            mock.patch.object(self.relay, "verify_endpoint"),
            mock.patch.object(self.daemon, "process_uid", return_value=os.geteuid()),
            mock.patch.object(self.daemon, "process_start", return_value="b" * 64),
            mock.patch.object(self.daemon, "process_parent", return_value=9000),
            mock.patch.object(self.daemon, "descendant", return_value=True),
            mock.patch.object(self.daemon, "session_identity", return_value=(202, "2" * 64)),
            mock.patch.object(self.relay, "start_managed"),
        )
        with common_patches[0], common_patches[1], common_patches[2], \
             common_patches[3], common_patches[4], common_patches[5], \
             common_patches[6], mock.patch.object(
                 self.daemon, "process_audit_session", return_value=222
             ):
            admitted = self.relay.register(
                self.register_frame("admit", managed_id, payload, launch=base64.b64encode(launch).decode("ascii")),
                peer_pid=1002,
                peer_uid=os.geteuid(),
                peer_audit_session_id=222,
            )
            self.assertTrue(admitted["managed"])
            bound = self.relay.register(
                self.register_frame(
                    "bind", managed_id, payload,
                    provider_pid=1001, provider_start="b" * 64,
                ),
                peer_pid=1002,
                peer_uid=os.geteuid(),
                peer_audit_session_id=222,
            )
            self.assertEqual(bound["provider_pid"], 1001)

        concurrent_manual = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64, audit_session=111,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        self.assertTrue(concurrent_manual["ok"])
        self.relay.release(managed_id)
        manual_after = self.call_manual(
            pid=os.getpid(), sid=101, start="1" * 64, audit_session=111,
            frame=build_request("family_status", {"task_id": self.ROOT_A}),
        )
        independent_after = self.call_manual(
            pid=os.getpid(), sid=303, start="3" * 64, audit_session=333,
            frame=self.standing_frame("root-b", "3"),
        )
        detached_managed = self.call_manual(
            pid=os.getpid(), sid=404, start="4" * 64, audit_session=222,
            frame=self.standing_frame("root-b", "4"),
        )
        self.assertTrue(manual_after["ok"])
        self.assertEqual(independent_after["task"]["task_id"], self.ROOT_B)
        self.assertFalse(detached_managed["ok"])
        self.assertIn("managed provider audit session", detached_managed["error"])

        collision_id = "task-55555555-5555-4555-8555-555555555555"
        collision_launch, collision_payload = self.managed_launch(collision_id)
        with mock.patch.object(self.relay, "verify_endpoint"), \
             mock.patch.object(self.daemon, "process_uid", return_value=os.geteuid()), \
             mock.patch.object(self.daemon, "process_start", return_value="c" * 64), \
             mock.patch.object(self.daemon, "process_parent", return_value=9000), \
             mock.patch.object(self.daemon, "descendant", return_value=True), \
             mock.patch.object(self.daemon, "session_identity", return_value=(505, "5" * 64)), \
             mock.patch.object(self.daemon, "process_audit_session", return_value=111), \
             mock.patch.object(self.relay, "start_managed"):
            self.relay.register(
                self.register_frame(
                    "admit", collision_id, collision_payload,
                    launch=base64.b64encode(collision_launch).decode("ascii"),
                ),
                peer_pid=1004,
                peer_uid=os.geteuid(),
                peer_audit_session_id=111,
            )
            with self.assertRaisesRegex(AiLinkError, "established manual audit session"):
                self.relay.register(
                    self.register_frame(
                        "bind", collision_id, collision_payload,
                        provider_pid=1003, provider_start="c" * 64,
                    ),
                    peer_pid=1004,
                    peer_uid=os.geteuid(),
                    peer_audit_session_id=111,
                )
        self.assertIsNone(self.store.managed(collision_id))
        state = self.store.connection.execute(
            "SELECT state FROM managed_bindings WHERE task_id=?", (collision_id,)
        ).fetchone()["state"]
        self.assertEqual(state, "reserved")

    def test_managed_provider_cannot_escape_through_manual_socket(self):
        try:
            self.daemon.process_start(os.getpid())
        except AiLinkError:
            self.skipTest("relay process identity requires ps visibility for this PID namespace")
        token = "fixture"
        task_id = "task-11111111-1111-4111-8111-111111111111"
        self.store.reserve(
            task_id=task_id,
            attempt=1,
            payload="a" * 64,
            project="demo",
            token=token,
        )
        self.store.bind(
            task_id=task_id,
            attempt=1,
            payload="a" * 64,
            pid=os.getpid(),
            start=self.daemon.process_start(os.getpid()),
            path=self.root / "unused.sock",
            uid=os.geteuid(),
            audit_session=303,
        )
        refused = self.call_manual(
            pid=os.getpid(), sid=303, start="3" * 64,
            frame=self.standing_frame("root-a", "3"),
        )
        self.assertFalse(refused["ok"])
        self.assertIn("managed provider", refused["error"])

    def test_detached_managed_helper_stays_fenced_after_release_and_restart(self):
        try:
            self.daemon.process_start(os.getpid())
        except AiLinkError:
            self.skipTest("relay descendant inventory requires ps visibility for this PID namespace")
        helper = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os,time; print(os.getpid(), flush=True); time.sleep(15)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        def stop_helper():
            if helper.poll() is None:
                try:
                    os.killpg(helper.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                helper.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(helper.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                helper.wait(timeout=5)
            if helper.stdout is not None:
                helper.stdout.close()
            if helper.stderr is not None:
                helper.stderr.close()

        self.addCleanup(stop_helper)
        self.assertEqual(int(helper.stdout.readline().strip()), helper.pid)
        child_sid, child_start = self.daemon.session_identity(helper.pid)
        sessions = self.daemon.managed_descendant_sessions(
            os.getpid(), self.daemon.process_start(os.getpid()), os.geteuid()
        )
        self.assertIn((child_sid, child_start), sessions)
        task_id = "task-33333333-3333-4333-8333-333333333333"
        self.store.remember_managed_session(
            uid=os.geteuid(), sid=child_sid, start=child_start, task_id=task_id
        )
        managed_audit_session = 80808
        self.store.remember_managed_audit_session(
            uid=os.geteuid(),
            audit_session=managed_audit_session,
            task_id=task_id,
        )
        self.store.release(task_id)

        refused = self.call_manual(
            pid=helper.pid,
            sid=child_sid,
            start=child_start,
            audit_session=managed_audit_session,
            frame=self.standing_frame("root-a", "5"),
        )
        self.assertFalse(refused["ok"])
        self.assertIn("managed provider audit session", refused["error"])

        self.store.close()
        self.store = self.daemon.RelayStore(self.store_path)
        self.addCleanup(self.store.close)
        self.relay = self.daemon.Relay(
            self.config, self.store, managed_socket_root=self.root / "managed"
        )
        after_restart = self.call_manual(
            pid=helper.pid,
            sid=child_sid,
            start=child_start,
            audit_session=managed_audit_session,
            frame=self.standing_frame("root-a", "6"),
        )
        self.assertFalse(after_restart["ok"])
        self.assertIn("managed provider audit session", after_restart["error"])
        reused_pid_identity = self.call_manual(
            pid=helper.pid,
            sid=child_sid,
            start="f" * 64,
            audit_session=90909,
            frame=self.standing_frame("root-a", "7"),
        )
        self.assertTrue(reused_pid_identity["ok"])

    @unittest.skipUnless(sys.platform == "darwin", "Darwin audit-token boundary")
    def test_double_fork_and_new_setsid_after_release_keep_managed_audit_taint(self):
        task_id = "task-77777777-7777-4777-8777-777777777777"
        pair_a, pair_b = socket.socketpair()
        try:
            managed_audit_session = self.daemon.peer_audit_session(pair_a)
        finally:
            pair_a.close()
            pair_b.close()
        self.store.remember_managed_audit_session(
            uid=os.geteuid(),
            audit_session=managed_audit_session,
            task_id=task_id,
        )
        self.store.release(task_id)

        socket_path = Path(f"/tmp/ai-link-audit-{os.getpid()}.sock")
        socket_path.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        listener.listen(1)
        listener.settimeout(3)
        self.addCleanup(listener.close)
        self.addCleanup(socket_path.unlink, missing_ok=True)
        ready = self.root / "detached.ready"
        released = self.root / "detached.release"
        frame = self.standing_frame("root-a", "8")
        code = (
            "import os,pathlib,socket,sys,time\n"
            "if os.fork(): os._exit(0)\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            f"release=pathlib.Path({str(released)!r})\n"
            "while not release.exists(): time.sleep(0.01)\n"
            "os.setsid()\n"
            "if os.fork(): os._exit(0)\n"
            "time.sleep(0.1)\n"
            "connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
            f"connection.connect({str(socket_path)!r})\n"
            f"connection.sendall({frame!r})\n"
            "connection.shutdown(socket.SHUT_WR)\n"
            "sys.stdout.buffer.write(connection.makefile('rb').readline())\n"
        )
        escaped = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(ready.exists(), "detached helper did not reach release fence")
        released.write_text("released", encoding="ascii")
        connection, _ = listener.accept()
        observed = self.daemon.peer_audit_session(connection)
        self.assertEqual(observed, managed_audit_session)
        thread = threading.Thread(
            target=self.relay.manual_connection, args=(connection,), daemon=True
        )
        thread.start()
        stdout, stderr = escaped.communicate(timeout=10)
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(escaped.returncode, 0, stderr.decode(errors="replace"))
        refused = json.loads(stdout)
        self.assertFalse(refused["ok"])
        self.assertIn("managed provider audit session", refused["error"])

    def test_root_relay_rotates_server_held_manual_and_managed_tokens_past_ttl(self):
        try:
            self.daemon.process_start(os.getpid())
        except AiLinkError:
            self.skipTest("relay token rotation requires ps visibility for this PID namespace")
        def token(task_id, purpose, expires_at, *, attempt=0):
            claims = {
                "purpose": purpose,
                "principal": CODEX_PRINCIPAL,
                "task_id": task_id,
                "root_task_id": task_id,
                "attempt": attempt,
                "expires_at": expires_at,
            }
            if purpose == "managed-provider":
                claims.update({"provider": "codex", "host": CODEX_MAC})
            document = {
                "schema_version": 1,
                "kind": "ai-link-task-family",
                "claims": claims,
                "mac": ("a" if expires_at < 100 else "b") * 64,
            }
            return base64.b64encode(canonical_json(document) + b"\n").decode("ascii")

        expired_manual = token(self.ROOT_A, "standing-submitter", 1)
        fresh_manual = token(self.ROOT_A, "standing-submitter", 4_102_444_800)
        # Establish the root/session through the public manual surface, then
        # replace its root-held token with an expired but still signed-shape
        # fixture. Neither value is ever returned to the caller.
        self.call_manual(
            pid=os.getpid(), sid=404, start="4" * 64,
            frame=self.standing_frame("root-a", "4"),
        )
        bound = self.store.manual(os.geteuid(), 404, "4" * 64)
        self.store.rotate_manual(
            uid=os.geteuid(), sid=404, start="4" * 64,
            old_token=str(bound["token"]), new_token=expired_manual,
        )
        forwarded = []

        def manual_forward(_command, frame):
            value = json.loads(frame)
            forwarded.append(value)
            if value["op"] == "renew":
                self.assertEqual(value["capability"], expired_manual)
                return canonical_json(
                    {"ok": True, "agent_capability": fresh_manual}
                ) + b"\n"
            self.assertEqual(value["capability"], fresh_manual)
            return canonical_json(
                {"ok": True, "task": {"task_id": self.ROOT_A}}
            ) + b"\n"

        with mock.patch.object(self.daemon, "forward", side_effect=manual_forward):
            response = self.call_manual(
                pid=os.getpid(), sid=404, start="4" * 64,
                frame=build_request("family_status", {"task_id": self.ROOT_A}),
            )
        self.assertTrue(response["ok"])
        self.assertNotIn("agent_capability", response)
        self.assertEqual([item["op"] for item in forwarded], ["renew", "family_status"])
        self.assertEqual(
            self.store.manual(os.geteuid(), 404, "4" * 64)["token"],
            fresh_manual,
        )

        managed_id = "task-11111111-1111-4111-8111-111111111111"
        expired_managed = token(
            managed_id, "managed-provider", 1, attempt=1
        )
        fresh_managed = token(
            managed_id, "managed-provider", 4_102_444_800, attempt=1
        )
        self.store.reserve(
            task_id=managed_id,
            attempt=1,
            payload="c" * 64,
            project="demo",
            token=expired_managed,
        )
        self.store.bind(
            task_id=managed_id,
            attempt=1,
            payload="c" * 64,
            pid=os.getpid(),
            start=self.daemon.process_start(os.getpid()),
            path=self.root / "managed-token.sock",
            uid=os.geteuid(),
            audit_session=505,
        )

        def managed_forward(_command, frame):
            value = json.loads(frame)
            self.assertEqual(value["op"], "renew")
            self.assertEqual(value["capability"], expired_managed)
            return canonical_json(
                {"ok": True, "agent_capability": fresh_managed}
            ) + b"\n"

        with mock.patch.object(self.daemon, "forward", side_effect=managed_forward):
            renewed = self.relay._renew_managed(self.store.managed(managed_id))
        self.assertEqual(renewed["token"], fresh_managed)


class FamilyCasProxyTests(TempCase):
    def test_full_range_frame_survives_relay_subprocess_and_socket(self):
        from fleet_marshal.agent_protocol import MAX_RESPONSE_BYTES, parse_response
        import sys
        relay = load_mac_agent_relayd()
        artifact = self.state.results[self.result_id]["artifacts"][0]
        data = b"x" * (4 * 1024 * 1024)
        artifact["bytes"] = len(data)
        artifact["sha256"] = sha256(data)
        request = {"task_id": self.state.task_id, "result_id": self.result_id,
                   "path": artifact["path"], "offset": 0, "length": len(data)}
        reply = SimpleNamespace(ok=True, sha256=artifact["sha256"], stored_bytes=len(data), body=data)
        with mock.patch.object(self.cas, "get_range", create=True, return_value=reply):
            result = self.control.agent_family_read("family_artifact", request, self.claims)
        frame = relay._response({"ok": True, **result})
        self.assertGreater(len(frame), 1024 * 1024)
        # Real subprocess pipes and socket framing, without privileged process
        # identity setup. This tests transport size, not relay authorization.
        forwarded = relay.forward((sys.executable, "-c",
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"), frame)
        server, client = socket.socketpair()
        server.settimeout(3)
        client.settimeout(3)
        def send():
            with server:
                server.sendall(forwarded)
        worker = threading.Thread(target=send)
        worker.start()
        try:
            parsed = parse_response(relay._read_line(client, MAX_RESPONSE_BYTES))
        finally:
            client.close()
            worker.join(4)
        self.assertFalse(worker.is_alive())
        self.assertEqual(base64.b64decode(parsed["body"]), data)
        self.assertEqual(parsed["result_id"], self.result_id)

    def setUp(self):
        super().setUp()
        self.controld = load_controld()
        self.cas = FakeCas()
        self.control = self.controld.ControlStore(
            self.root / "control.sqlite3", agent_blobs=self.cas
        )
        self.addCleanup(self.control.close)
        engine = self.engine()
        self.state = InheritedAuthorityTests.make_root(self, engine)
        payload = ResultStore(
            self.root / "discarded-runner-cache", blob_client=self.cas
        ).persist(
            task_id=self.state.task_id,
            attempt=1,
            index=1,
            lane=self.state.lane,
            executor="fixture",
            model="fixture",
            exit_code=0,
            started_at="2026-08-19T12:00:00Z",
            finished_at="2026-08-19T12:01:00Z",
            prompt_sha256=self.state.packet["prompt_sha256"],
            stdout=b"review stdout\n",
            stderr=b"",
            final="review final",
            artifacts=[Artifact("reports/review.md", b"# durable review\n")],
            base_sha=BASE_SHA,
            result_sha=BASE_SHA,
            changed_paths=[],
            tests=[{"command": "python3 -m unittest", "status": "passed", "detail": "1 test"}],
        )
        self.state.results[payload["result_id"]] = payload
        self.state.result_seq[payload["result_id"]] = 1
        self.state.result = {
            "result_id": payload["result_id"],
            "result_sha": None,
            "branch": None,
            "diff_sha256": None,
            "report_sha256": sha256(b"review final"),
            "exit_code": 0,
            "memory_disclosure": "none",
            "receipt_ids": [],
            "provenance": payload["provenance"],
        }
        self.control.agent_states = lambda *_, **__: {self.state.task_id: self.state}
        self.control.agent_state = lambda task_id, **_: {self.state.task_id: self.state}.get(task_id)
        self.control._projection_unlocked = lambda: {self.state.task_id: self.state}
        self.claims = {"task_id": self.state.task_id}
        self.result_id = payload["result_id"]

    def test_artifact_reads_copy_only_authorized_task_and_detach_metadata(self):
        original = self.controld.copy.deepcopy
        copied = []
        def detached(value, *args, **kwargs):
            copied.append(value)
            return original(value, *args, **kwargs)
        request = {"task_id": self.state.task_id, "result_id": self.result_id}
        with mock.patch.object(self.control, "agent_states", side_effect=AssertionError("full copy")), \
             mock.patch.object(self.controld.copy, "deepcopy", side_effect=detached):
            result = self.control.agent_family_read("family_artifacts", request, self.claims)
        self.assertEqual(len(copied), 1)
        self.assertIs(copied[0], self.state)
        result["artifacts"][0]["path"] = "mutated"
        self.assertNotEqual(self.state.results[self.result_id]["artifacts"][0]["path"], "mutated")
        with self.assertRaises(AiLinkError):
            self.control.agent_family_read("family_artifacts", request, {"task_id": "task-foreign"})

    def test_expired_bytes_explain_retention_on_result_and_both_artifact_routes(self):
        from fleet_marshal.blobstore import RETENTION_EXPIRED
        reply = SimpleNamespace(ok=False, error=RETENTION_EXPIRED, body=b"")
        request = {"task_id": self.state.task_id, "result_id": self.result_id}
        artifact = {**request, "path": "reports/review.md"}
        self.state.accepted_results[self.result_id] = {}
        with mock.patch.object(self.cas, "get", return_value=reply), mock.patch.object(
                self.cas, "get_range", create=True, return_value=reply):
            for operation, args in (("family_result", request), ("family_artifact", artifact),
                                    ("family_artifact", {**artifact, "offset": 0, "length": 1})):
                with self.subTest(operation=operation, args=args), self.assertRaisesRegex(
                        ForbiddenError, RETENTION_EXPIRED):
                    self.control.agent_family_read(operation, args, self.claims)

    def test_ranges_keep_family_result_and_size_binding(self):
        artifact = self.state.results[self.result_id]["artifacts"][0]
        size = 100 * 1024 * 1024
        artifact["bytes"] = size
        request = {"task_id": self.state.task_id, "result_id": self.result_id,
                   "path": artifact["path"], "offset": size - 4, "length": 4}
        reply = SimpleNamespace(ok=True, sha256=artifact["sha256"], stored_bytes=size, body=b"tail")
        with mock.patch.object(self.cas, "get_range", create=True, return_value=reply) as fetch:
            result = self.control.agent_family_read("family_artifact", request, self.claims)
            self.assertEqual(base64.b64decode(result["body"]), b"tail")
            self.assertEqual(result["total_bytes"], size)
            self.assertEqual(result["offset"], size - 4)
            fetch.assert_called_once_with(artifact["sha256"], size - 4, 4)
            for changed in ({"offset": -1}, {"offset": True}, {"length": True},
                            {"offset": size}, {"length": 4 * 1024 * 1024 + 1},
                            {"path": "other.png"}, {"result_id": "r-00000000-0000000000000000"}):
                with self.subTest(changed=changed), self.assertRaises(AiLinkError):
                    self.control.agent_family_read("family_artifact", {**request, **changed}, self.claims)
            self.assertEqual(fetch.call_count, 1)
            reply.body = b"x" * (4 * 1024 * 1024)
            request.update(offset=0, length=len(reply.body))
            result = self.control.agent_family_read("family_artifact", request, self.claims)
            self.assertEqual(base64.b64decode(result["body"]), reply.body)
            reply.stored_bytes += 1
            with self.assertRaises(AiLinkError):
                self.control.agent_family_read("family_artifact", request, self.claims)

    def test_remote_utf8_result_is_reassembled_from_bounded_pinned_pages(self):
        text = ('текст😀\x01' * 200000)
        calls = []
        def fetch(operation, request, **kwargs):
            calls.append(dict(request))
            page = self.control.agent_family_read(operation, request, self.claims)
            self.assertLess(len(json.dumps(page).encode()), 4 * 1024 * 1024)
            return page
        client = SimpleNamespace(server_bound=True, call=fetch)
        args = SimpleNamespace(task_id=self.state.task_id, result_id=None, part=None, json=True)
        with mock.patch.object(self.control, '_agent_blob', return_value=text.encode()), \
             mock.patch.object(cli_module, '_agent_client', return_value=client), \
             mock.patch.object(cli_module, '_agent_capability', return_value=None), \
             mock.patch.object(cli_module, 'emit') as emit:
            cli_module.command_agent_get(args)
        result = emit.call_args.args[0]['result']
        self.assertEqual([result[p] for p in ('stdout', 'stderr', 'final')], [text] * 3)
        self.assertGreater(len(calls), 3)
        self.assertTrue(all(c['result_id'] == self.result_id for c in calls[1:]))

    def test_result_and_artifact_bytes_are_proxied_from_exact_cas_bindings(self):
        result = self.control.agent_family_read(
            "family_result", {"task_id": self.state.task_id}, self.claims
        )
        self.assertEqual(result["result"]["final"], "review final")
        self.assertEqual(result["result"]["provenance"]["base_sha"], BASE_SHA)
        self.assertEqual(result["result"]["provenance"]["result_sha"], BASE_SHA)
        self.assertEqual(result["result"]["provenance"]["changed_paths"], [])
        self.assertEqual(result["result"]["provenance"]["tests"][0]["status"], "passed")
        artifact = self.control.agent_family_read(
            "family_artifact",
            {
                "task_id": self.state.task_id,
                "result_id": self.result_id,
                "path": "reports/review.md",
            },
            self.claims,
        )
        self.assertEqual(base64.b64decode(artifact["body"]), b"# durable review\n")
        self.assertTrue(self.cas.gets)

    def test_arbitrary_digest_path_and_generation_are_not_cas_operations(self):
        before = list(self.cas.gets)
        for request in (
            {"task_id": self.state.task_id, "path": "../secret"},
            {
                "task_id": self.state.task_id,
                "result_id": "r-00000000-0000000000000000",
                "path": "reports/review.md",
            },
            {"task_id": self.state.task_id, "path": "not-in-manifest"},
        ):
            with self.assertRaises((AiLinkError, ForbiddenError)):
                self.control.agent_family_read("family_artifact", request, self.claims)
        self.assertEqual(self.cas.gets, before)

    def test_family_proxy_does_not_rescan_persisted_content(self):
        token = canonical_json(
            {
                "schema_version": 1,
                "kind": "ai-link-task-family",
                "claims": {
                    "capability_id": "ac-" + "1" * 32,
                    "session_nonce": "2" * 64,
                },
                "mac": "3" * 64,
            }
        )
        result = self.state.results[self.result_id]
        artifact = result["artifacts"][0]
        old_key = ("artifact", artifact["sha256"])
        self.cas.values.pop(old_key)
        artifact["sha256"] = sha256(token)
        artifact["bytes"] = len(token)
        self.cas.values[("artifact", artifact["sha256"])] = token
        with self.subTest(policy="owner-disabled-content-scanning"):
            self.control.agent_family_read(
                "family_artifact",
                {
                    "task_id": self.state.task_id,
                    "result_id": self.result_id,
                    "path": artifact["path"],
                },
                self.claims,
            )


class ManagedProviderResultTests(TempCase):
    def test_canonical_claude_uid_is_classified_by_exact_managed_binding(self):
        controld = load_controld()
        claims = {"principal": CLAUDE_PRINCIPAL, "task_id": "task-bound"}
        store = SimpleNamespace(
            deployment=controld.ControlDeployment(
                coordinator_host=COORDINATOR, standing_account="agent"
            ),
            explicit_deployment=True,
            managed_claims_for_peer=mock.Mock(
                side_effect=lambda pid: claims if pid == 4242 else None
            ),
        )
        with mock.patch.object(
            controld.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="agent")
        ):
            principal, managed, observed = controld._provider_peer_context(
                store, 4242, 2001
            )
            self.assertEqual(principal, CLAUDE_PRINCIPAL)
            self.assertTrue(managed)
            self.assertIs(observed, claims)

            principal, managed, observed = controld._provider_peer_context(
                store, 4243, 2001
            )
            self.assertEqual(principal, CLAUDE_PRINCIPAL)
            self.assertFalse(managed)
            self.assertIsNone(observed)
        self.assertEqual(store.managed_claims_for_peer.call_args_list, [mock.call(4242), mock.call(4243)])

    def test_ordinary_claude_result_tool_is_bound_to_one_exact_provider_process(self):
        controld = load_controld()
        engine = self.engine()
        approved = self.approved(
            engine,
            mode="review",
            target_agent="claude",
            target_host=COORDINATOR,
            prompt="Review through the ordinary owner-approved Claude lane.",
        )
        state = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertEqual(state.packet["result_channel"], "broker-submit")
        root = self.root / "ordinary-provider-results"
        root.mkdir()
        os.chown(root, -1, os.getegid())
        root.chmod(0o710)
        store = controld.ControlStore(
            self.root / "ordinary-provider-result.sqlite3",
            review_result_root=root,
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.append(
                event=record["event"], task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0, role="unrestricted",
            )
        claimed = store.agent_states()[state.task_id]
        store.append(
            event="memory_snapshot_recorded",
            task_id=state.task_id,
            payload=engine._memory_for(state).to_payload(),
            idempotency_key="ordinary-result-memory",
            peer_uid=0,
            role="runner",
        )
        claimed = store.agent_states()[state.task_id]
        store.append(
            event="execution_started",
            task_id=state.task_id,
            payload={
                "lease_id": claimed.lease["lease_id"],
                "executor": "fake",
                "attempt": claimed.attempt,
                "plan_sha256": "5" * 64,
            },
            idempotency_key="ordinary-result-execution-started",
            peer_uid=0,
            role="runner",
        )
        state = store.agent_states()[state.task_id]
        start_operands = expected_operands(state, engine.registry, "start")
        reserved = store.kz_begin(
            capability_request(
                state=state,
                registry=engine.registry,
                verb="start",
                operands=start_operands,
                payload=b"",
            ),
            engine.registry,
            b"k" * 32,
        )
        self.assertTrue(reserved["ordinary_result_provider"])
        self.assertEqual(reserved["result_generation"], 1)
        self.assertNotIn("managed_agent", reserved)
        bound = store.kz_bind(
            {
                "task_id": state.task_id,
                "attempt": state.attempt,
                "nonce": reserved["nonce"],
                "session_id": "s-ordinary-review",
                "result_generation": 1,
                "provider_pid": 8100,
                "provider_start": "3" * 64,
                "provider_cgroup": "4" * 64,
            }
        )
        self.assertFalse(bound["duplicate"])
        self.assertFalse(bound["upgraded"])
        # The installed predecessor bound ordinary Claude sessions without a
        # process identity. A rolling upgrade attaches the exact live process
        # once; it does not start or reparent a provider.
        with store.connection:
            store.connection.execute(
                "UPDATE kz_sessions SET provider_pid=NULL,provider_start=NULL,"
                " provider_cgroup=NULL,provider_audit_session=NULL WHERE task_id=?",
                (state.task_id,),
            )
        upgraded = store.kz_bind(
            {
                "task_id": state.task_id,
                "attempt": state.attempt,
                "nonce": reserved["nonce"],
                "session_id": "s-ordinary-review",
                "result_generation": 1,
                "provider_pid": 8100,
                "provider_start": "3" * 64,
                "provider_cgroup": "4" * 64,
            }
        )
        self.assertTrue(upgraded["upgraded"])
        self.assertFalse(upgraded["duplicate"])
        with mock.patch.object(
            controld, "_process_descends_from", return_value=True
        ):
            claims = store.ordinary_result_claims_for_peer(
                8110, principal=CLAUDE_PRINCIPAL
            )
        self.assertEqual(claims["purpose"], "ordinary-provider-result")
        self.assertEqual(claims["task_id"], state.task_id)
        request = {
            "status": "completed",
            "report": "Ordinary Claude completed the exact read-only review.",
            "exit_code": 0,
            "questions": [],
            "tests": [],
        }
        backing = root / state.task_id / "generations" / "attempt-1-generation-1"
        task_binding = {
            "schema_version": 1,
            "base_sha": state.packet["base_sha"],
            "repo": str(load_registry(self.registry_path).host("demo", COORDINATOR)["path"]),
            "task_id": state.task_id,
            "worktree": str(engine.execution_workdir(state)),
            "provider": "claude",
            "result_channel": "broker-submit",
        }
        (root / state.task_id).mkdir()
        (root / state.task_id).chmod(0o710)
        (root / state.task_id / "binding.json").write_bytes(
            canonical_json(task_binding) + b"\n"
        )
        os.chmod(root / state.task_id / "binding.json", 0o640)
        (root / state.task_id / "generations").mkdir()
        (root / state.task_id / "generations").chmod(0o710)
        backing.mkdir(mode=0o1730)
        os.chmod(backing, 0o1730)
        leaf_binding = {
            "schema_version": 1,
            "task_id": state.task_id,
            "packet_sha256": state.packet_sha256,
            "attempt": 1,
            "result_generation": 1,
            "result_channel": "broker-submit",
            "base_sha": state.packet["base_sha"],
            "repo": task_binding["repo"],
            "worktree": task_binding["worktree"],
        }
        (backing / "binding.json").write_bytes(canonical_json(leaf_binding) + b"\n")
        os.chmod(backing / "binding.json", 0o640)
        # Lost replies may race as separate agent.sock connection threads.
        # Identical ordinary submissions, including the pre-upgrade form with
        # no task_id, must converge on one immutable generation receipt.
        start_publish = threading.Barrier(3)
        ordinary_responses = []
        ordinary_errors = []

        def publish_ordinary():
            try:
                start_publish.wait()
                ordinary_responses.append(
                    store.agent_provider_result(dict(request), claims)
                )
            except Exception as error:  # pragma: no cover - asserted below
                ordinary_errors.append(error)

        ordinary_threads = [
            threading.Thread(target=publish_ordinary) for _index in range(2)
        ]
        for thread in ordinary_threads:
            thread.start()
        start_publish.wait()
        for thread in ordinary_threads:
            thread.join(3)
            self.assertFalse(thread.is_alive())
        self.assertEqual(ordinary_errors, [])
        self.assertEqual(len(ordinary_responses), 2)
        self.assertEqual(
            ordinary_responses[0]["sha256"], ordinary_responses[1]["sha256"]
        )
        response = ordinary_responses[0]
        document = (backing / "result.json").read_bytes()
        self.assertEqual(response["sha256"], sha256(document))
        parsed = json.loads(document)
        self.assertEqual(parsed["task_id"], state.task_id)
        self.assertEqual(parsed["generation"], 1)
        with self.assertRaisesRegex(ForbiddenError, "differs"):
            store.agent_provider_result(
                {**request, "task_id": new_task_id()}, claims
            )
        with mock.patch.object(
            controld, "_process_descends_from", return_value=False
        ):
            self.assertIsNone(
                store.ordinary_result_claims_for_peer(
                    8999, principal=CLAUDE_PRINCIPAL
                )
            )
        self.assertEqual(store.records()[-1]["task_id"], state.task_id)

        def invoke(frame, *, peer_pid, descendant):
            server, client = socket.socketpair()
            thread = threading.Thread(
                target=controld.handle_agent,
                args=(
                    server,
                    store,
                    b"k" * 32,
                    lambda _connection: (peer_pid, 4242, 4242),
                ),
                daemon=True,
            )
            with mock.patch.object(
                controld, "_standing_principal", return_value=CLAUDE_PRINCIPAL
            ), mock.patch.object(
                controld, "_managed_only_peer", return_value=False
            ), mock.patch.object(
                controld, "_process_descends_from", return_value=descendant
            ):
                thread.start()
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = json.loads(client.makefile("rb").readline())
                client.close()
                thread.join(3)
            self.assertFalse(thread.is_alive())
            return response

        served = invoke(
            build_request("provider_result", request),
            peer_pid=8110,
            descendant=True,
        )
        self.assertTrue(served["ok"])
        self.assertEqual(served["sha256"], response["sha256"])

        # Exercise the installed stdio MCP process, not just an in-process
        # frame. A rolling ordinary Claude session has no task environment; the
        # Unix peer process binding is the sole task selector at controld.
        socket_path = self.root / "ordinary-result-agent.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        listener.listen(1)
        environment = {
            key: value for key, value in os.environ.items()
            if key not in {"AI_LINK_TASK_ID", "AI_LINK_TASK_CAPABILITY"}
        }
        environment["AI_LINK_AGENT_SOCKET"] = str(socket_path)
        tool_call = {
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "submit_result",
                "arguments": {
                    "status": request["status"],
                    "report": request["report"],
                    "exit_code": request["exit_code"],
                    "questions": request["questions"],
                    "tests": request["tests"],
                },
            },
        }
        # Bind the subprocess to this checkout. An older system package can
        # otherwise fail at import and leave the test waiting on accept().
        listener.settimeout(10)
        process = subprocess.Popen(
            [sys.executable, "-c",
             "import fleet_marshal, runpy, sys; runpy.run_path(sys.argv[1], run_name='__main__')",
             str(PACKAGE_ROOT / "bin" / "ai-link-family-mcp")],
            cwd=PACKAGE_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )
        self.assertIsNotNone(process.stdin)
        process.stdin.write(canonical_json(tool_call) + b"\n")
        process.stdin.close()
        accepted, _address = listener.accept()
        with mock.patch.object(
            controld, "_standing_principal", return_value=CLAUDE_PRINCIPAL
        ), mock.patch.object(
            controld, "_managed_only_peer", return_value=False
        ), mock.patch.object(
            controld, "_process_descends_from", return_value=True
        ):
            server_thread = threading.Thread(
                target=controld.handle_agent,
                args=(
                    accepted,
                    store,
                    b"k" * 32,
                    lambda _connection: (process.pid, 4242, 4242),
                ),
                daemon=True,
            )
            server_thread.start()
            server_thread.join(3)
        listener.close()
        self.assertFalse(server_thread.is_alive())
        self.assertIsNotNone(process.stdout)
        self.assertIsNotNone(process.stderr)
        tool_stdout = process.stdout.read()
        tool_stderr = process.stderr.read()
        process.stdout.close()
        process.stderr.close()
        self.assertEqual(process.wait(timeout=3), 0, tool_stderr)
        tool_response = json.loads(tool_stdout)
        self.assertFalse(tool_response["result"].get("isError", False))
        tool_value = json.loads(tool_response["result"]["content"][0]["text"])
        self.assertEqual(tool_value["task_id"], state.task_id)
        self.assertEqual(tool_value["generation"], 1)

        result_process_family_read = invoke(
            build_request("family_status", {"task_id": state.task_id}),
            peer_pid=8110,
            descendant=True,
        )
        self.assertFalse(result_process_family_read["ok"])
        self.assertIn("result-only authority", result_process_family_read["error"])
        other_session = invoke(
            build_request("provider_result", request),
            peer_pid=8999,
            descendant=False,
        )
        self.assertFalse(other_session["ok"])
        self.assertIn("exact active provider session", other_session["error"])

        store.append(
            event="session_started",
            task_id=state.task_id,
            payload={
                "adapter": ClaudeSessionAdapter.name,
                "session_id": "s-ordinary-review",
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": "5" * 64,
                "executor": "fake",
            },
            idempotency_key="ordinary-result-session-started",
            peer_uid=0,
            role="runner",
        )
        ordinary_running = store.agent_states()[state.task_id]
        inspect_operands = expected_operands(
            ordinary_running, engine.registry, "inspect"
        )
        inspected = store.kz_begin(
            capability_request(
                state=ordinary_running,
                registry=engine.registry,
                verb="inspect",
                operands=inspect_operands,
                payload=b"",
            ),
            engine.registry,
            b"k" * 32,
        )
        self.assertTrue(inspected["ordinary_result_provider"])
        self.assertEqual(inspected["result_generation"], 1)
        self.assertNotIn("managed_agent", inspected)
        backend = StoreRunnerBackend(store, b"k" * 32)
        runner = Engine(
            store=Store(self.root / "ordinary-provider-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=engine.registry,
            git=self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "ordinary exact result fixture"),
            blob_client=FakeCas(),
            executor_id=engine.executor_id,
        )
        completed = runner.execute(
            state.task_id,
            FakeExecutor(
                responses={
                    "prepare-review-context": CommandOutcome(
                        0, b'{"state":"exists"}'
                    ),
                    "inspect-session": CommandOutcome(
                        0, b'{"id":"s-ordinary-review","active":true}'
                    ),
                    "read-result": CommandOutcome(0, document),
                }
            ),
        )
        self.assertEqual(completed.status, "completed", completed.detail)
        durable = runner.task(state.task_id)
        self.assertIsNotNone(durable.result)
        persisted = durable.results[completed.result_id]
        self.assertEqual(
            runner.results.load(state.task_id, persisted)["final"], request["report"]
        )

    def test_read_only_provider_publishes_final_only_through_server_boundary(self):
        controld = load_controld()
        root = self.root / "review-results"
        root.mkdir()
        os.chown(root, -1, os.getegid())
        root.chmod(0o710)
        engine = self.engine()
        state = InheritedAuthorityTests.make_root(self, engine)
        state.status = "running"
        state.attempt = 1
        self.assertEqual(state.packet["result_channel"], "broker-submit")
        repo_path, worktree = expected_operands(
            state, engine.registry, "prepare-review"
        )[:2]
        context = root / state.task_id
        context.mkdir(mode=0o710)
        os.chmod(context, 0o710)
        task_binding = {
            "schema_version": 1,
            "base_sha": state.packet["base_sha"],
            "repo": repo_path,
            "task_id": state.task_id,
            "worktree": worktree,
            "provider": "claude",
            "result_channel": "broker-submit",
        }
        (context / "binding.json").write_bytes(canonical_json(task_binding) + b"\n")
        os.chmod(context / "binding.json", 0o640)
        generations = context / "generations"
        generations.mkdir(mode=0o710)
        os.chmod(generations, 0o710)

        def generation_backing(attempt, generation):
            backing = generations / f"attempt-{attempt}-generation-{generation}"
            backing.mkdir(mode=0o1730)
            os.chmod(backing, 0o1730)
            binding = {
                "schema_version": 1,
                "task_id": state.task_id,
                "packet_sha256": state.packet_sha256,
                "attempt": attempt,
                "result_generation": generation,
                "result_channel": "broker-submit",
                "base_sha": state.packet["base_sha"],
                "repo": repo_path,
                "worktree": worktree,
            }
            (backing / "binding.json").write_bytes(canonical_json(binding) + b"\n")
            os.chmod(backing / "binding.json", 0o640)
            return backing

        backing = generation_backing(1, 1)
        store = controld.ControlStore(
            self.root / "managed-result.sqlite3",
            review_result_root=root,
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        store.agent_states = lambda *_, **__: {state.task_id: state}
        store.agent_state = lambda task_id, **_: {state.task_id: state}.get(task_id)
        claims = {
            "purpose": "managed-provider", "task_id": state.task_id,
            "principal": CLAUDE_PRINCIPAL, "attempt": 1,
            "packet_sha256": state.packet_sha256,
        }
        request = {
            "task_id": state.task_id, "status": "completed",
            "report": "Reviewed the exact commit; no findings.", "exit_code": 0,
            "questions": [],
            "tests": [{"command": "read exact source", "status": "passed", "detail": "clean"}],
        }
        # Differing first publications race from real threads. Exactly one is
        # accepted; the loser observes the immutable bytes after the directory
        # lock and cannot replace them.
        rival_request = {**request, "report": "A conflicting concurrent result."}
        start_publish = threading.Barrier(3)
        managed_outcomes = []
        first_rename_waiting = threading.Event()
        competing_rename_seen = threading.Event()
        rename_guard = threading.Lock()
        rename_calls = 0
        real_rename = controld.os.rename

        def fenced_rename(*args, **kwargs):
            # Deterministically expose the historical check-then-rename race:
            # without the directory flock a second thread reaches rename and
            # wakes the first, after which both calls report success and one
            # silently overwrites the other. With the lock the first merely
            # waits briefly and the second later compares immutable bytes.
            nonlocal rename_calls
            with rename_guard:
                rename_calls += 1
                ordinal = rename_calls
            if ordinal == 1:
                first_rename_waiting.set()
                competing_rename_seen.wait(0.15)
            else:
                competing_rename_seen.set()
            return real_rename(*args, **kwargs)

        def publish_managed(label, candidate):
            start_publish.wait()
            try:
                managed_outcomes.append(
                    (label, store.agent_provider_result(candidate, claims), None)
                )
            except Exception as error:  # pragma: no cover - asserted below
                managed_outcomes.append((label, None, error))

        managed_threads = [
            threading.Thread(target=publish_managed, args=("first", request)),
            threading.Thread(target=publish_managed, args=("rival", rival_request)),
        ]
        with mock.patch.object(controld.os, "rename", side_effect=fenced_rename):
            for thread in managed_threads:
                thread.start()
            start_publish.wait()
            for thread in managed_threads:
                thread.join(3)
                self.assertFalse(thread.is_alive())
        self.assertTrue(first_rename_waiting.is_set(), managed_outcomes)
        self.assertFalse(competing_rename_seen.is_set())
        self.assertEqual(rename_calls, 1)
        successes = [item for item in managed_outcomes if item[1] is not None]
        failures = [item for item in managed_outcomes if item[2] is not None]
        self.assertEqual(len(successes), 1, managed_outcomes)
        self.assertEqual(len(failures), 1, managed_outcomes)
        self.assertIsInstance(failures[0][2], ForbiddenError)
        winner = successes[0][0]
        request = request if winner == "first" else rival_request
        first = successes[0][1]
        second = store.agent_provider_result(request, claims)
        self.assertEqual(first["sha256"], second["sha256"])
        document = json.loads((backing / "result.json").read_text())
        self.assertEqual(document["task_id"], state.task_id)
        self.assertEqual(document["packet_sha256"], state.packet_sha256)
        self.assertEqual(document["changed_paths"], [])
        self.assertIsNone(document["commit"])
        self.assertEqual(document["report"], request["report"])
        with self.assertRaisesRegex(ForbiddenError, "different result bytes"):
            store.agent_provider_result(rival_request if winner == "first" else {
                **request, "report": "different terminal bytes"
            }, claims)
        with self.assertRaises((AiLinkError, ForbiddenError)):
            store.agent_provider_result(
                {key: value for key, value in request.items() if key != "task_id"},
                claims,
            )
        with self.assertRaises(ForbiddenError):
            store.agent_provider_result(request, {**claims, "purpose": "standing-submitter"})

        # A retry/result round has a distinct immutable backing. It cannot
        # overwrite generation one even when the task and packet are unchanged.
        state.results["r-fixture-generation-one"] = {
            "result_id": "r-fixture-generation-one",
            "lane": state.lane,
            "attempt": 1,
        }
        state.result_seq["r-fixture-generation-one"] = 1
        state.attempt = 2
        second_backing = generation_backing(2, 2)
        second_request = {**request, "report": "Second exact attempt result."}
        second_claims = {**claims, "attempt": 2}
        published = store.agent_provider_result(second_request, second_claims)
        self.assertEqual(published["generation"], 2)
        self.assertEqual(
            json.loads((second_backing / "result.json").read_text())["report"],
            "Second exact attempt result.",
        )
        self.assertEqual(
            json.loads((backing / "result.json").read_text())["report"],
            request["report"],
        )

class AgentBackendStandingRootTests(TempCase):
    def _answered_managed_coordinator_control(self, suffix):
        """Return a broker with generation one questioned and owner-answered."""
        controld = load_controld()
        source = self.engine()
        task = InheritedAuthorityTests.make_root(
            self,
            source,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="claude",
            target_host=COORDINATOR,
            memory_policy="clean",
            inherited_authorize_request_id=f"answered-managed-{suffix}",
        )
        self.target_preflight(source, task)
        task = source.finalize_preauthorized(task.task_id)
        task = source.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        question_result = canonical_json(
            {
                "schema_version": 2,
                "task_id": task.task_id,
                "packet_sha256": task.packet_sha256,
                "generation": 1,
                "status": "question",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "One exact answer is required.",
                "questions": [
                    {
                        "kind": "clarification",
                        "text": "Should the compatibility note be included?",
                    }
                ],
                "worker_receipts": [],
                "exit_code": 0,
                "changed_paths": [],
                "tests": [],
            }
        )
        outcome = source.execute(
            task.task_id,
            FakeExecutor(
                responses={
                    "managed-claude-health": CommandOutcome(0, b'{"claude_rc":0}'),
                    "prepare-review-context": CommandOutcome(0, b'{"state":"created"}'),
                    "managed-claude-run": CommandOutcome(0, question_result),
                },
                name="fake",
            ),
        )
        self.assertEqual(outcome.status, "waiting")
        waiting = source.task(task.task_id)
        identifier = next(iter(waiting.questions))
        source.answer(task.task_id, identifier, "Yes; include it.")
        reclaimed = source.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        self.assertIsNotNone(reclaimed)
        assert reclaimed is not None and reclaimed.lease is not None
        with source.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                task.task_id,
                {
                    "lease_id": reclaimed.lease["lease_id"],
                    "executor": "fake",
                    "attempt": reclaimed.attempt,
                    "plan_sha256": "0" * 64,
                },
                f"test-generation-two-start:{reclaimed.claims}",
            )

        store = controld.ControlStore(
            self.root / f"answered-managed-{suffix}.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        for record in source.ledger.read_verified():
            store.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0,
                role="unrestricted",
            )
        current = store.agent_states()[task.task_id]
        with store.connection:
            store.connection.execute(
                "INSERT INTO kz_sessions"
                " (task_id,attempt,state,nonce,session_id,request_sha256,"
                " result_generation,agent_capability,provider_pid,provider_start,"
                " provider_cgroup,provider_audit_session,launcher_pid,launcher_start,"
                " launcher_cgroup,created_at,bound_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    current.task_id,
                    current.attempt,
                    "bound",
                    "a" * 64,
                    managed_session_id(current, 1),
                    "b" * 64,
                    1,
                    "server-held-family-capability",
                    7101,
                    "c" * 64,
                    "d" * 64,
                    70001,
                    7100,
                    "e" * 64,
                    "f" * 64,
                    now_iso(),
                    now_iso(),
                ),
            )
        operands = expected_operands(current, source.registry, "claude-run")
        request = capability_request(
            state=current,
            registry=source.registry,
            verb="claude-run",
            operands=operands,
            payload=b"",
            stream_sha256=expected_payload_sha256(current, "claude-run"),
        )
        return controld, source, store, current, request

    def test_managed_coordinator_generation_two_reservation_adopts_or_recovers_exactly_once(self):
        controld, source, store, state, request = self._answered_managed_coordinator_control(
            "generation-two"
        )
        inspect_operands = expected_operands(state, source.registry, "inspect")
        inspected = store.kz_begin(
            capability_request(
                state=state,
                registry=source.registry,
                verb="inspect",
                operands=inspect_operands,
                payload=b"",
            ),
            source.registry,
            b"k" * 32,
        )
        self.assertNotIn(
            "ordinary_result_provider",
            inspected,
            "a rolling managed row must retain its audit-bound identity",
        )
        launcher = (7200, "1" * 64, "2" * 64)
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            store, "_kz_exact_process_alive", return_value=False
        ):
            started = store.kz_begin(
                request, source.registry, b"k" * 32, peer_pid=7200
            )
        self.assertEqual(started["action"], "start")
        self.assertEqual(started["result_generation"], 2)
        self.assertTrue(started["continued"])
        row = store.connection.execute(
            "SELECT state,result_generation,session_id FROM kz_sessions"
            " WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        ).fetchone()
        self.assertEqual(row, ("pending", 2, None))

        session_id = managed_session_id(state, 2)
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ):
            bound = store.kz_bind(
                {
                    "task_id": state.task_id,
                    "attempt": state.attempt,
                    "nonce": started["nonce"],
                    "session_id": session_id,
                    "result_generation": 2,
                    "provider_pid": 7300,
                    "provider_start": "3" * 64,
                    "provider_cgroup": "4" * 64,
                    "provider_audit_session": 70002,
                },
                peer_pid=7200,
            )
        self.assertFalse(bound["duplicate"])

        # Uncertain procfs identity never grants another launch.
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            store, "_kz_exact_process_alive", return_value=None
        ):
            deferred = store.kz_begin(
                request, source.registry, b"k" * 32, peer_pid=7200
            )
        self.assertEqual(deferred["action"], "pending")
        self.assertTrue(deferred["inspection_deferred"])

        # The provider is already bound but the runner lost the receipt before
        # appending generation-two session provenance. Restart adopts it.
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            store, "_kz_exact_process_alive", return_value=True
        ):
            adopted = store.kz_begin(
                request, source.registry, b"k" * 32, peer_pid=7200
            )
        self.assertEqual(adopted["action"], "existing")
        self.assertTrue(adopted["adopt_session"])
        self.assertEqual(adopted["session_id"], session_id)
        self.assertEqual(adopted["result_generation"], 2)

        backend = StoreRunnerBackend(store, b"k" * 32)
        restarted = Engine(
            store=Store(self.root / "generation-two-restarted-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=source.registry,
            git=self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "generation-two restart capacity"),
            blob_client=FakeCas(),
            executor_id=source.executor_id,
        )

        def adopt_handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"exists"}')
            if command.purpose == "managed-claude-run":
                return CommandOutcome(
                    0,
                    InheritedAuthorityTests.managed_running_receipt(
                        restarted.task(state.task_id), 2
                    ),
                )
            raise AssertionError(command.purpose)

        resumed = restarted.execute(
            state.task_id, FakeExecutor(handler=adopt_handler, name="live")
        )
        self.assertEqual(resumed.status, "running")
        self.assertEqual(
            restarted.task(state.task_id).session["result_generation"], 2
        )
        self.assertEqual(
            store.connection.execute(
                "SELECT COUNT(*) FROM kz_sessions WHERE task_id=?",
                (state.task_id,),
            ).fetchone()[0],
            1,
        )

        # A separate definitely-dead bound generation rearms the same row,
        # never a second reservation/provider identity.
        _module, dead_source, dead_store, dead_state, dead_request = (
            self._answered_managed_coordinator_control("generation-two-dead")
        )
        with mock.patch.object(
            dead_store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            dead_store, "_kz_exact_process_alive", return_value=False
        ):
            dead_started = dead_store.kz_begin(
                dead_request, dead_source.registry, b"k" * 32, peer_pid=7200
            )
        with mock.patch.object(
            dead_store, "_kz_process_identity", return_value=launcher
        ):
            dead_store.kz_bind(
                {
                    "task_id": dead_state.task_id,
                    "attempt": dead_state.attempt,
                    "nonce": dead_started["nonce"],
                    "session_id": managed_session_id(dead_state, 2),
                    "result_generation": 2,
                    "provider_pid": 7600,
                    "provider_start": "9" * 64,
                    "provider_cgroup": "a" * 64,
                    "provider_audit_session": 70004,
                },
                peer_pid=7200,
            )
        with mock.patch.object(
            dead_store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            dead_store, "_kz_exact_process_alive", return_value=False
        ):
            recovered = dead_store.kz_begin(
                dead_request, dead_source.registry, b"k" * 32, peer_pid=7200
            )
        self.assertEqual(recovered["action"], "start")
        self.assertEqual(recovered["result_generation"], 2)
        self.assertEqual(
            dead_store.connection.execute(
                "SELECT COUNT(*) FROM kz_sessions WHERE task_id=?",
                (dead_state.task_id,),
            ).fetchone()[0],
            1,
        )

    def test_managed_coordinator_cancel_fences_current_server_generation_not_stale_ledger_session(self):
        def cancel(store, source, state, label):
            store.append(
                event="task_cancel_requested",
                task_id=state.task_id,
                payload={
                    "reason": label,
                    "cancelled_by": "owner",
                    "attempt": state.attempt,
                    "lane": state.lane,
                },
                idempotency_key=f"cancel-{label}",
                peer_uid=0,
                role="owner",
            )
            cancelling = store.agent_states()[state.task_id]
            operands = expected_operands(
                cancelling, source.registry, "cancel-task"
            )
            request = capability_request(
                state=cancelling,
                registry=source.registry,
                verb="cancel-task",
                operands=operands,
                payload=b"",
            )
            return store.kz_begin(request, source.registry, b"k" * 32)

        # A generation-two reservation can exist before the provider fork. Its
        # nonce is the exact fence even though ledger.session still names gen1.
        _module, source, pending_store, state, request = (
            self._answered_managed_coordinator_control("cancel-pending-generation-two")
        )
        launcher = (7400, "5" * 64, "6" * 64)
        with mock.patch.object(
            pending_store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            pending_store, "_kz_exact_process_alive", return_value=False
        ):
            pending_store.kz_begin(
                request, source.registry, b"k" * 32, peer_pid=7400
            )
        pending = cancel(
            pending_store, source, state, "pending-generation-two"
        )
        self.assertEqual(pending["reservation_state"], "pending")
        self.assertEqual(pending["result_generation"], 2)

        # A bound gen2 whose start receipt was lost must return that provider,
        # not the stale gen1 session id carried by the ledger capability.
        _module, source, bound_store, state, request = (
            self._answered_managed_coordinator_control("cancel-bound-generation-two")
        )
        with mock.patch.object(
            bound_store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            bound_store, "_kz_exact_process_alive", return_value=False
        ):
            started = bound_store.kz_begin(
                request, source.registry, b"k" * 32, peer_pid=7400
            )
        gen2_session = managed_session_id(state, 2)
        with mock.patch.object(
            bound_store, "_kz_process_identity", return_value=launcher
        ):
            bound_store.kz_bind(
                {
                    "task_id": state.task_id,
                    "attempt": state.attempt,
                    "nonce": started["nonce"],
                    "session_id": gen2_session,
                    "result_generation": 2,
                    "provider_pid": 7500,
                    "provider_start": "7" * 64,
                    "provider_cgroup": "8" * 64,
                    "provider_audit_session": 70003,
                },
                peer_pid=7400,
            )
        bound = cancel(bound_store, source, state, "bound-generation-two")
        self.assertEqual(bound["reservation_state"], "bound")
        self.assertEqual(bound["result_generation"], 2)
        self.assertEqual(bound["session_id"], gen2_session)
        self.assertEqual(bound["provider_process"]["pid"], 7500)

        # With no gen2 reservation, the original gen1 provider remains the
        # exact cancellation target.
        _module, source, gen1_store, state, _request = (
            self._answered_managed_coordinator_control("cancel-bound-generation-one")
        )
        generation_one = cancel(
            gen1_store, source, state, "bound-generation-one"
        )
        self.assertEqual(generation_one["reservation_state"], "bound")
        self.assertEqual(generation_one["result_generation"], 1)
        self.assertEqual(
            generation_one["session_id"], managed_session_id(state, 1)
        )

    @staticmethod
    def prepared_payload(engine, task_id):
        return next(
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["task_id"] == task_id and record["event"] == "task_prepared"
        )

    def test_raw_agent_role_cannot_write_general_inherited_authority(self):
        with self.assertRaises(ForbiddenError):
            authorize("agent", "task_inherited_authorized")
        with self.assertRaises(ForbiddenError):
            authorize("agent", "task_delegated_authorized")
        with self.assertRaises(ForbiddenError):
            authorize("agent", "task_child_linked")
        authorize(FAMILY_AUTHORITY, "task_inherited_authorized")
        with self.assertRaises(ForbiddenError):
            authorize(FAMILY_AUTHORITY, "task_approved")

    def test_production_serve_passes_peer_pid_while_uid_only_fixture_stays_supported(self):
        controld = load_controld()
        control_socket = self.root / "serve-control.sock"
        agent_socket = self.root / "serve-agent.sock"
        ready = threading.Event()
        stop = threading.Event()
        handled = threading.Event()
        observed = []
        exact_peer = (424242, os.getuid(), os.getgid())

        def spy(connection, _store, _key, resolver):
            with connection:
                observed.append(resolver(connection))
            handled.set()

        with mock.patch.object(controld, "peer_credentials_supported", return_value=True), mock.patch.object(
            controld, "socket_peer_credentials", return_value=exact_peer
        ), mock.patch.object(controld, "handle_agent", side_effect=spy), mock.patch.object(
            controld, "notify_systemd_ready", return_value=False
        ):
            thread = threading.Thread(
                target=controld.serve,
                args=(control_socket, self.root / "serve.sqlite3"),
                kwargs={
                    "ready": ready,
                    "stop": stop,
                    "agent_socket_path": agent_socket,
                    "agent_key": b"k" * 32,
                    "agent_group_gid": os.getgid(),
                },
                daemon=True,
            )
            thread.start()
            self.assertTrue(ready.wait(3))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(agent_socket))
            self.assertTrue(handled.wait(3))
            stop.set()
            thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(observed, [exact_peer])

        store = controld.ControlStore(self.root / "uid-only.sqlite3")
        self.addCleanup(store.close)
        server, client = socket.socketpair()
        thread = threading.Thread(
            target=controld.handle_agent,
            args=(server, store, b"k" * 32, lambda _connection: os.getuid()),
            daemon=True,
        )
        thread.start()
        client.sendall(build_request("ping", {}))
        response = json.loads(client.makefile("rb").readline())
        client.close()
        thread.join(3)
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["surface"], "task-family")

    def test_only_the_forced_command_account_maps_to_mac_codex(self):
        controld = load_controld()
        with mock.patch.object(
            controld.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="agent")
        ), self.assertRaisesRegex(ForbiddenError, "no installed standing"):
            controld._standing_principal(501)
        with mock.patch.object(
            controld.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="ai-link-agent")
        ):
            self.assertEqual(controld._standing_principal(502), CODEX_PRINCIPAL)

    def test_coordinator_reservation_and_managed_capability_mint_roll_back_together(self):
        controld = load_controld()
        source = self.engine()
        state = InheritedAuthorityTests.make_root(
            self,
            source,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="claude",
            target_host=COORDINATOR,
            memory_policy="clean",
        )
        self.target_preflight(source, state)
        source.finalize_preauthorized(state.task_id)
        claimed = source.claim(COORDINATOR_CLAUDE, task_id=state.task_id)
        assert claimed is not None
        outcome = source.execute(
            state.task_id,
            FakeExecutor(
                responses={"managed-claude-health": CommandOutcome(69, b"", b"offline")}
            ),
        )
        self.assertEqual(outcome.status, "running")
        running = source.task(state.task_id)
        self.assertIsNone(running.session)

        store = controld.ControlStore(
            self.root / "atomic-coordinator-mint.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        for record in source.ledger.read_verified():
            store.append(
                event=record["event"], task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0, role="unrestricted",
            )
        operands = expected_operands(running, source.registry, "claude-run")
        request = capability_request(
            state=running,
            registry=source.registry,
            verb="claude-run",
            operands=operands,
            payload=b"",
            stream_sha256=expected_payload_sha256(running, "claude-run"),
        )
        store.connection.execute(
            "CREATE TRIGGER fail_kz_reservation BEFORE INSERT ON kz_sessions "
            "BEGIN SELECT RAISE(ABORT, 'fixture reservation failure'); END"
        )
        store.connection.commit()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture reservation failure"):
            store.kz_begin(request, source.registry, b"k" * 32)
        self.assertEqual(
            store.connection.execute("SELECT count(*) FROM kz_sessions").fetchone()[0], 0
        )
        self.assertEqual(
            store.connection.execute("SELECT count(*) FROM agent_capabilities").fetchone()[0], 0
        )

    @unittest.skipUnless(MAC_GROK_LANE in LEGACY_ENDPOINTS, "remote macOS Grok route is not installed")
    def test_mac_grok_diagnostic_uses_real_coordinator_lane_generations_in_control_store(self):
        """A cross-lane diagnostic cannot consume coordinator provider generations."""
        controld = load_controld()
        source = self.engine()
        task = InheritedAuthorityTests.make_root(
            self,
            source,
            source_agent="codex",
            source_host=CODEX_MAC,
            target_agent="grok",
            target_host=CODEX_MAC,
            lane=MAC_GROK_LANE,
            fallback_lanes=(COORDINATOR_CLAUDE,),
            provider_policy="fallback",
            memory_policy="clean",
            inherited_authorize_request_id="real-control-fallback-generation",
        )
        self.target_preflight(source, task)
        task = source.finalize_preauthorized(task.task_id)
        task = source.claim(MAC_GROK_LANE, task_id=task.task_id)
        quota = canonical_json(
            {
                "version": "0.2.118",
                "version_rc": 0,
                "models": "You have reached your credit limit",
                "models_rc": 1,
            }
        )
        deferred = source.execute(
            task.task_id,
            FakeExecutor(
                responses={"grok-remote-health": CommandOutcome(0, quota)}
            ),
        )
        self.assertEqual(deferred.status, "queued")
        self.assertEqual(source.task(task.task_id).lane, COORDINATOR_CLAUDE)
        self.target_preflight(source, source.task(task.task_id))
        fallback = source.claim(COORDINATOR_CLAUDE, task_id=task.task_id)
        self.assertIsNotNone(fallback)
        assert fallback is not None
        unavailable = source.execute(
            task.task_id,
            FakeExecutor(
                responses={
                    "managed-claude-health": CommandOutcome(69, b"", b"offline")
                }
            ),
        )
        self.assertEqual(unavailable.status, "running")
        running = source.task(task.task_id)
        self.assertIsNone(running.session)
        self.assertEqual(len(running.results), 1)
        self.assertEqual(running.active_lane_result_generation(), 1)
        # The coordinator capability must bind the same Claude worktree that
        # the runner selected after the Grok diagnostic fell back.
        self.assertEqual(running.active_provider_identity(), ("claude", COORDINATOR))
        worktree = execution_paths(running, source.registry)[2]
        self.assertEqual(worktree, source.execution_workdir(running))
        self.assertEqual(
            worktree.parts[-3:],
            ("worktrees", "ai-link-review", running.task_id.removeprefix("task-")),
        )

        store = controld.ControlStore(
            self.root / "real-control-fallback-generation.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)

        def sync() -> None:
            for record in source.ledger.read_verified():
                store.append(
                    event=record["event"],
                    task_id=record["task_id"],
                    payload=record["payload"],
                    idempotency_key=record["idempotency_key"],
                    peer_uid=0,
                    role="unrestricted",
                )

        sync()
        controlled = store.agent_states()[task.task_id]
        prepare_operands = expected_operands(
            controlled, source.registry, "prepare-review"
        )
        self.assertEqual(prepare_operands[-5:], ["-", "-", "-", "-", "-"])
        prepared = store.kz_begin(
            capability_request(
                state=controlled,
                registry=source.registry,
                verb="prepare-review",
                operands=prepare_operands,
                payload=b"",
            ),
            source.registry,
            b"k" * 32,
        )
        self.assertEqual(prepared["action"], "allow")

        run_operands = expected_operands(controlled, source.registry, "claude-run")
        self.assertEqual(run_operands[-1], "1")
        run_request = capability_request(
            state=controlled,
            registry=source.registry,
            verb="claude-run",
            operands=run_operands,
            payload=b"",
            stream_sha256=expected_payload_sha256(controlled, "claude-run"),
        )
        launcher = (8100, "1" * 64, "2" * 64)
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ):
            started = store.kz_begin(
                run_request, source.registry, b"k" * 32, peer_pid=8100
            )
        self.assertEqual(started["action"], "start")
        self.assertEqual(started["result_generation"], 1)
        session_id = managed_session_id(controlled, 1)
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ):
            store.kz_bind(
                {
                    "task_id": controlled.task_id,
                    "attempt": controlled.attempt,
                    "nonce": started["nonce"],
                    "session_id": session_id,
                    "result_generation": 1,
                    "provider_pid": 8200,
                    "provider_start": "3" * 64,
                    "provider_cgroup": "4" * 64,
                    "provider_audit_session": 80001,
                },
                peer_pid=8100,
            )
        session_payload = {
            "adapter": ClaudeSessionAdapter.name,
            "session_id": session_id,
            "workdir": str(execution_paths(controlled, source.registry)[2]),
            "plan_sha256": "5" * 64,
            "executor": "fake",
            "result_generation": 1,
        }
        with source.ledger.transaction(True) as transaction:
            transaction.append(
                "session_started",
                controlled.task_id,
                session_payload,
                f"session:{controlled.claims}:generation-1",
            )
        sync()
        controlled = store.agent_states()[task.task_id]
        result_operands = expected_operands(controlled, source.registry, "result")
        self.assertEqual(result_operands[-1], "1")
        result_allowed = store.kz_begin(
            capability_request(
                state=controlled,
                registry=source.registry,
                verb="result",
                operands=result_operands,
                payload=b"",
            ),
            source.registry,
            b"k" * 32,
        )
        self.assertEqual(result_allowed["action"], "allow")

        encoded_capability = store.connection.execute(
            "SELECT token FROM agent_capabilities WHERE task_id=? AND attempt=?"
            " AND purpose='managed-provider' AND principal=?",
            (controlled.task_id, controlled.attempt, CLAUDE_PRINCIPAL),
        ).fetchone()
        self.assertIsNotNone(encoded_capability)
        assert encoded_capability is not None
        claims = verify(
            base64.b64decode(encoded_capability[0], validate=True),
            b"k" * 32,
            states=store.agent_states(),
            principal=CLAUDE_PRINCIPAL,
        )
        descendant_request = {
            "request_id": "fallback-claude-consults-codex",
            "intent": {
                "mode": "review",
                "target_agent": "codex",
                "prompt": "Review the exact fallback findings.",
                "scope": ["ops/marshal"],
            },
        }
        child_response = store.agent_submit_prepared(
            descendant_request,
            peer_uid=0,
            claims=claims,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        child = store.agent_states()[child_response["task"]["task_id"]]
        self.assertEqual(child.packet["parent_task_id"], controlled.task_id)
        self.assertEqual(child.packet["source_agent"], "claude")
        self.assertEqual(child.packet["source_host"], COORDINATOR)
        self.assertEqual(
            child.packet["delegation_depth"],
            controlled.packet["delegation_depth"] + 1,
        )
        self.assertEqual(child.packet["scope"], ["ops/marshal"])
        self.assertFalse(
            any(
                record["event"] == "task_approved"
                and record["task_id"] == child.task_id
                for record in store.records()
            )
        )
        with self.assertRaisesRegex(
            ForbiddenError, "authenticated submitting principal differs"
        ):
            store.agent_submit_prepared(
                {
                    **descendant_request,
                    "request_id": "unrelated-grok-cannot-use-fallback-claude",
                },
                peer_uid=0,
                claims=claims,
                key=b"k" * 32,
                source_principal=GROK_PRINCIPAL,
            )

        question = canonical_json(
            {
                "schema_version": 2,
                "task_id": controlled.task_id,
                "packet_sha256": controlled.packet_sha256,
                "generation": 1,
                "status": "question",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "Coordinator Claude needs one exact answer.",
                "questions": [
                    {
                        "kind": "clarification",
                        "text": "Include the fallback compatibility note?",
                    }
                ],
                "worker_receipts": [],
                "exit_code": 0,
                "changed_paths": [],
                "tests": [],
            }
        )
        questioned = source.execute(
            controlled.task_id,
            FakeExecutor(
                responses={
                    "prepare-review-context": CommandOutcome(
                        0, b'{"state":"exists"}'
                    ),
                    "managed-claude-run": CommandOutcome(0, question),
                }
            ),
        )
        self.assertEqual(questioned.status, "waiting")
        waiting = source.task(controlled.task_id)
        identifier = next(iter(waiting.questions))
        self.assertEqual(waiting.questions[identifier].asked_by, "claude")
        source.answer(controlled.task_id, identifier, "Yes; include it.")
        reclaimed = source.claim(COORDINATOR_CLAUDE, task_id=controlled.task_id)
        self.assertIsNotNone(reclaimed)
        assert reclaimed is not None and reclaimed.lease is not None
        with source.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                controlled.task_id,
                {
                    "lease_id": reclaimed.lease["lease_id"],
                    "executor": "fake",
                    "attempt": reclaimed.attempt,
                    "plan_sha256": "0" * 64,
                },
                f"test-generation-two-start:{reclaimed.claims}",
            )
        sync()

        continued = store.agent_states()[controlled.task_id]
        self.assertEqual(len(continued.results), 2)
        self.assertEqual(continued.active_lane_result_generation(), 2)
        previous = continued.latest_active_lane_result()
        assert previous is not None
        prepare_two = expected_operands(
            continued, source.registry, "prepare-review"
        )
        self.assertEqual(
            prepare_two[-5:],
            [
                str(previous["attempt"]),
                "1",
                str(result_global_index(continued, previous)),
                previous["result_id"],
                next(
                    item["sha256"]
                    for item in previous["artifacts"]
                    if item["path"] == "result.json"
                ),
            ],
        )
        self.assertEqual(
            store.kz_begin(
                capability_request(
                    state=continued,
                    registry=source.registry,
                    verb="prepare-review",
                    operands=prepare_two,
                    payload=b"",
                ),
                source.registry,
                b"k" * 32,
            )["action"],
            "allow",
        )
        run_two = expected_operands(continued, source.registry, "claude-run")
        self.assertEqual(run_two[-1], "2")
        run_two_request = capability_request(
            state=continued,
            registry=source.registry,
            verb="claude-run",
            operands=run_two,
            payload=b"",
            stream_sha256=expected_payload_sha256(continued, "claude-run"),
        )
        with mock.patch.object(
            store, "_kz_process_identity", return_value=launcher
        ), mock.patch.object(
            store, "_kz_exact_process_alive", return_value=False
        ):
            generation_two = store.kz_begin(
                run_two_request, source.registry, b"k" * 32, peer_pid=8100
            )
        self.assertEqual(generation_two["action"], "start")
        self.assertEqual(generation_two["result_generation"], 2)
        self.assertTrue(generation_two["continued"])

    def test_dedicated_managed_claude_identity_has_no_standing_root_path(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "managed-claude-no-standing.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        request_id = "areq-" + "d" * 32
        frame = build_request(
            "submit_prepared",
            {
                "request_id": request_id,
                "intent": {
                    "mode": "review",
                    "target_agent": "codex",
                    "prompt": "Attempt a standing root from managed Claude.",
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "standing_root": True,
                },
            },
            request_id=request_id,
        )
        server, client = socket.socketpair()
        with mock.patch.object(
            controld, "_standing_principal", return_value=CLAUDE_PRINCIPAL
        ), mock.patch.object(
            controld, "_managed_only_peer", return_value=True
        ), mock.patch.object(
            store, "managed_claims_for_peer", return_value=None
        ):
            thread = threading.Thread(
                target=controld.handle_agent,
                args=(server, store, b"k" * 32, lambda _connection: (4242, 2002, 2002)),
                daemon=True,
            )
            thread.start()
            client.sendall(frame)
            client.shutdown(socket.SHUT_WR)
            response = json.loads(client.makefile("rb").readline())
            client.close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertFalse(response["ok"])
        self.assertIn("managed-only provider", response["error"])
        self.assertEqual(store.records(), [])

    def test_production_admission_uses_host_receipt_before_any_ledger_event(self):
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "pending-source.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        request = {
            "intent": {
                "mode": "review",
                "target_agent": "codex",
                "prompt": "Review the exact registered commit.",
                "repo": "demo",
                "base_sha": BASE_SHA,
                "standing_root": True,
                "dedupe_key": "endpoint-attested-root",
            },
            "request_id": "areq-" + "a" * 32,
        }
        with mock.patch.object(
            controld, "SubprocessGit", side_effect=AssertionError("service opened checkout")
        ):
            pending = store.agent_submit_prepared(
                request,
                peer_uid=1001,
                claims=None,
                key=b"k" * 32,
                source_principal=CLAUDE_PRINCIPAL,
            )
        self.assertTrue(pending["admission_pending"])
        self.assertEqual(store.records(), [])
        claimed = store.agent_admission_claim(source_host=COORDINATOR)
        self.assertIsNotNone(claimed)
        packet = claimed["packet_draft"]
        attestation = _fixture_source_attestation(
            {
                **packet,
                "source_host": COORDINATOR,
                "repo_path": str(load_registry(self.registry_path).host("demo", COORDINATOR)["path"]),
                "repo_identity": packet["repo_identity"],
            }
        )
        completed = store.agent_admission_complete(
            task_id=packet["task_id"],
            claim_nonce=claimed["claim_nonce"],
            attestation=attestation,
        )
        self.assertFalse(completed["duplicate"])
        self.assertEqual(
            [record["event"] for record in store.records()],
            ["task_prepared", "task_inherited_authorized"],
        )
        replay = store.agent_submit_prepared(
            request,
            peer_uid=1001,
            claims=None,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertFalse(replay["created"])
        self.assertEqual(replay["task"]["task_id"], packet["task_id"])
        self.assertIn("agent_capability", replay)

    def test_deferred_and_stale_source_claims_yield_to_independent_intents(self):
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "source-fairness.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)

        def submit(suffix):
            return store.agent_submit_prepared(
                {
                    "intent": {
                        "mode": "review", "target_agent": "codex",
                        "prompt": f"Review independent {suffix}.", "repo": "demo",
                        "base_sha": BASE_SHA, "standing_root": True,
                        "dedupe_key": f"source-fair-{suffix}",
                    },
                    "request_id": "areq-" + {"first": "a", "second": "b", "third": "c"}[suffix] * 32,
                },
                peer_uid=1001, claims=None, key=b"k" * 32,
                source_principal=CLAUDE_PRINCIPAL,
            )["task"]["task_id"]

        created = {submit("first"), submit("second")}
        claim_first = store.agent_admission_claim(source_host=COORDINATOR)
        first = claim_first["task_id"]
        second = next(iter(created - {first}))
        store.agent_admission_defer(
            task_id=first, claim_nonce=claim_first["claim_nonce"], detail="offline",
        )
        claim_second = store.agent_admission_claim(source_host=COORDINATOR)
        self.assertEqual(claim_second["task_id"], second)
        self.assertIsNone(store.agent_admission_claim(source_host=COORDINATOR))
        store.agent_admission_refuse(
            task_id=second, claim_nonce=claim_second["claim_nonce"], detail="denied",
        )
        self.assertEqual(store.records(), [], "a denied source must not create a ledger task")

        # The existing timestamp also ages a deferred retry without a new
        # table, and stale 300-second claims rotate behind newer work.
        store.connection.execute(
            "UPDATE agent_admissions SET claimed_at='2000-01-01T00:00:00Z' WHERE task_id=?",
            (first,),
        )
        claim_first = store.agent_admission_claim(source_host=COORDINATOR)
        self.assertEqual(claim_first["task_id"], first)
        third = submit("third")
        store.connection.execute(
            "UPDATE agent_admissions SET claimed_at='2000-01-01T00:00:00Z' WHERE task_id=?",
            (first,),
        )
        self.assertEqual(store.agent_admission_claim(source_host=COORDINATOR)["task_id"], third)
        self.assertEqual(store.records(), [])

    def test_deferred_source_claim_reopens_after_five_second_cooldown(self):
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "source-cooldown.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        response = store.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review", "target_agent": "codex",
                    "prompt": "Retry one unavailable source.", "repo": "demo",
                    "base_sha": BASE_SHA, "standing_root": True,
                    "dedupe_key": "source-cooldown",
                },
                "request_id": "areq-" + "d" * 32,
            },
            peer_uid=1001, claims=None, key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        task_id = response["task"]["task_id"]
        epoch = int(time.time())

        def clock(seconds):
            instant = epoch + seconds
            stamp = dt.datetime.fromtimestamp(
                instant, dt.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            return mock.patch.object(controld.time, "time", return_value=instant), \
                mock.patch.object(controld, "now_iso", return_value=stamp)

        time_patch, iso_patch = clock(0)
        with time_patch, iso_patch:
            first = store.agent_admission_claim(source_host=COORDINATOR)
            self.assertEqual(first["task_id"], task_id)
            store.agent_admission_defer(
                task_id=task_id, claim_nonce=first["claim_nonce"], detail="offline",
            )
            self.assertIsNone(store.agent_admission_claim(source_host=COORDINATOR))
        time_patch, iso_patch = clock(6)
        with time_patch, iso_patch:
            self.assertEqual(store.agent_admission_claim(source_host=COORDINATOR)["task_id"], task_id)
        self.assertEqual(store.records(), [])

    def test_manual_root_lost_pending_reply_recovers_by_exact_intent_without_client_id(self):
        """A fresh friendly invocation binds the one late-attested root."""
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "pending-standing-recovery.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        intent = {
            "mode": "review",
            "target_agent": "claude",
            "prompt": "Review this exact registered commit after my client times out.",
            "repo": "demo",
            "base_sha": BASE_SHA,
            "standing_root": True,
        }
        first = store.agent_submit_prepared(
            {"intent": intent, "request_id": "areq-" + "1" * 32},
            peer_uid=1001,
            claims=None,
            key=b"l" * 32,
            source_principal=CODEX_PRINCIPAL,
        )
        first_id = first["task"]["task_id"]
        self.assertTrue(first["admission_pending"])
        claimed = store.agent_admission_claim(source_host=CODEX_MAC)
        packet = claimed["packet_draft"]
        store.agent_admission_complete(
            task_id=first_id,
            claim_nonce=claimed["claim_nonce"],
            attestation=_fixture_source_attestation(
                {
                    **packet,
                    "source_host": CODEX_MAC,
                    "repo_path": str(
                        load_registry(self.registry_path).host("demo", CODEX_MAC)["path"]
                    ),
                    "repo_identity": packet["repo_identity"],
                }
            ),
        )

        recovered = store.agent_submit_prepared(
            {"intent": intent, "request_id": "areq-" + "2" * 32},
            peer_uid=1001,
            claims=None,
            key=b"l" * 32,
            source_principal=CODEX_PRINCIPAL,
        )
        self.assertFalse(recovered["created"])
        self.assertEqual(recovered["task"]["task_id"], first_id)
        self.assertIn("agent_capability", recovered)
        records = store.records()
        self.assertEqual(
            sum(
                record["event"] == "task_prepared" and record["task_id"] == first_id
                for record in records
            ),
            1,
        )
        self.assertEqual(len(store.agent_states()), 1)

    def test_semantic_source_refusal_is_durable_without_task_or_authorization(self):
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "refused-source.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        request = {
            "intent": {
                "mode": "review",
                "target_agent": "claude",
                "prompt": "Review a claimed SHA.",
                "repo": "demo",
                "base_sha": "f" * 40,
                "standing_root": True,
                "dedupe_key": "fake-source-sha",
            },
            "request_id": "areq-" + "b" * 32,
        }
        response = store.agent_submit_prepared(
            request,
            peer_uid=1001,
            claims=None,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        claimed = store.agent_admission_claim(source_host=COORDINATOR)
        refused = store.agent_admission_refuse(
            task_id=response["task"]["task_id"],
            claim_nonce=claimed["claim_nonce"],
            detail="request A: registered endpoint has no exact commit",
        )
        self.assertEqual(refused["state"], "refused")
        self.assertEqual(store.records(), [])
        replay = store.agent_submit_prepared(
            request,
            peer_uid=1001,
            claims=None,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertFalse(replay["admission_pending"])
        self.assertEqual(replay["task"]["status"], "refused")
        self.assertIn("request A", replay["refusal"])

        request_b = {**request, "request_id": "areq-" + "c" * 32}
        rearmed_b = store.agent_submit_prepared(
            request_b,
            peer_uid=1001,
            claims=None,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertTrue(rearmed_b["admission_pending"])
        self.assertTrue(rearmed_b["rearmed"])
        self.assertEqual(rearmed_b["task"]["task_id"], response["task"]["task_id"])
        claimed_b = store.agent_admission_claim(source_host=COORDINATOR)
        store.agent_admission_refuse(
            task_id=response["task"]["task_id"],
            claim_nonce=claimed_b["claim_nonce"],
            detail="request B: endpoint policy still refuses the commit",
        )

        # Rearming B changed the mutable current request key. Both historical
        # generations must nevertheless remain independently sticky.
        replay_a = store.agent_submit_prepared(
            request, peer_uid=1001, claims=None, key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        replay_b = store.agent_submit_prepared(
            request_b, peer_uid=1001, claims=None, key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertFalse(replay_a["admission_pending"])
        self.assertFalse(replay_b["admission_pending"])
        self.assertIn("request A", replay_a["refusal"])
        self.assertIn("request B", replay_b["refusal"])

        request_c = {**request, "request_id": "areq-" + "e" * 32}
        rearmed_c = store.agent_submit_prepared(
            request_c,
            peer_uid=1001,
            claims=None,
            key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertTrue(rearmed_c["admission_pending"])
        self.assertTrue(rearmed_c["rearmed"])
        self.assertEqual(rearmed_c["task"]["task_id"], response["task"]["task_id"])
        history = store.connection.execute(
            "SELECT request_key,detail FROM agent_admission_refusals WHERE task_id=?",
            (response["task"]["task_id"],),
        ).fetchall()
        self.assertEqual(len(history), 2)
        self.assertIn("request A", history[0][1])
        self.assertIn("request B", history[1][1])
        with self.assertRaisesRegex(
            ForbiddenError, "different (?:standing intent|content)"
        ):
            store.agent_submit_prepared(
                {
                    "intent": {
                        **request["intent"],
                        "prompt": "Changed bytes may not rearm the refused task.",
                    },
                    "request_id": "areq-" + "d" * 32,
                },
                peer_uid=1001,
                claims=None,
                key=b"k" * 32,
                source_principal=CLAUDE_PRINCIPAL,
            )
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(
                pool.map(lambda _index: store.agent_admission_claim(source_host=COORDINATOR), range(2))
            )
        self.assertEqual(sum(item is not None for item in claims), 1)
        winning_claim = next(item for item in claims if item is not None)
        packet = winning_claim["packet_draft"]
        store.agent_admission_complete(
            task_id=response["task"]["task_id"],
            claim_nonce=winning_claim["claim_nonce"],
            attestation=_fixture_source_attestation(
                {
                    **packet,
                    "repo_path": str(
                        load_registry(self.registry_path).host("demo", COORDINATOR)["path"]
                    ),
                    "repo_identity": packet["repo_identity"],
                }
            ),
        )
        # Admission deletes the mutable row. Historical A/B replies still
        # resolve to their exact refusal rather than the later durable task.
        admitted_replay_a = store.agent_submit_prepared(
            request, peer_uid=1001, claims=None, key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        admitted_replay_b = store.agent_submit_prepared(
            request_b, peer_uid=1001, claims=None, key=b"k" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertIn("request A", admitted_replay_a["refusal"])
        self.assertIn("request B", admitted_replay_b["refusal"])
        self.assertFalse(admitted_replay_a["admission_pending"])
        self.assertFalse(admitted_replay_b["admission_pending"])

    def test_refused_admission_generation_guard_is_finite_and_replay_sticky(self):
        controld = load_controld(pending_admissions=True)
        store = controld.ControlStore(
            self.root / "refusal-generation-guard.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        intent = {
            "mode": "review",
            "target_agent": "claude",
            "prompt": "Review one exact unavailable commit under a bounded retry history.",
            "repo": "demo",
            "base_sha": "f" * 40,
            "standing_root": True,
            "dedupe_key": "bounded-refusal-history",
        }
        task_id = None
        requests = []
        for generation in range(MAX_DESCENDANTS):
            request = {
                "intent": intent,
                "request_id": f"bounded-refusal-generation-{generation}",
            }
            requests.append(request)
            response = store.agent_submit_prepared(
                request, peer_uid=1001, claims=None, key=b"g" * 32,
                source_principal=CLAUDE_PRINCIPAL,
            )
            if task_id is None:
                task_id = response["task"]["task_id"]
            self.assertEqual(response["task"]["task_id"], task_id)
            self.assertTrue(response["admission_pending"])
            if generation:
                self.assertTrue(response["rearmed"])
            claimed = store.agent_admission_claim(source_host=COORDINATOR)
            self.assertIsNotNone(claimed)
            store.agent_admission_refuse(
                task_id=task_id,
                claim_nonce=claimed["claim_nonce"],
                detail=f"semantic refusal generation {generation}",
            )

        history_count = store.connection.execute(
            "SELECT COUNT(DISTINCT request_key) FROM agent_admission_refusals"
            " WHERE task_id=? AND source_principal=?",
            (task_id, CLAUDE_PRINCIPAL),
        ).fetchone()[0]
        self.assertEqual(history_count, MAX_DESCENDANTS)
        with self.assertRaisesRegex(ForbiddenError, "refusal history guard"):
            store.agent_submit_prepared(
                {
                    "intent": intent,
                    "request_id": "bounded-refusal-generation-overflow",
                },
                peer_uid=1001, claims=None, key=b"g" * 32,
                source_principal=CLAUDE_PRINCIPAL,
            )
        self.assertEqual(
            store.connection.execute(
                "SELECT COUNT(*) FROM agent_admission_refusals WHERE task_id=?",
                (task_id,),
            ).fetchone()[0],
            MAX_DESCENDANTS,
        )
        oldest = store.agent_submit_prepared(
            requests[0], peer_uid=1001, claims=None, key=b"g" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        newest = store.agent_submit_prepared(
            requests[-1], peer_uid=1001, claims=None, key=b"g" * 32,
            source_principal=CLAUDE_PRINCIPAL,
        )
        self.assertIn("generation 0", oldest["refusal"])
        self.assertIn(f"generation {MAX_DESCENDANTS - 1}", newest["refusal"])
        self.assertEqual(store.records(), [])

    def test_raw_control_agent_cannot_activate_or_link_a_crafted_legacy_packet(self):
        controld = load_controld()
        engine = self.engine()
        task = engine.prepare(
            mode="implement",
            repo="demo",
            target_host=CODEX_MAC,
            base_sha=BASE_SHA,
            prompt="Implement the bounded fix.",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            memory_policy="clean",
            delegate_authorize_request_id="crafted-legacy",
            worktree_root=self.worktree_root,
        ).task
        records = [
            record for record in engine.ledger.read_verified() if record["task_id"] == task.task_id
        ]
        store = controld.ControlStore(self.root / "raw-agent.sqlite3")
        self.addCleanup(store.close)
        prepared = next(record for record in records if record["event"] == "task_prepared")
        with self.assertRaisesRegex(ForbiddenError, "cannot carry inherited"):
            store.append(
                event="task_prepared",
                task_id=task.task_id,
                payload=prepared["payload"],
                idempotency_key="raw-prepare",
                peer_uid=1001,
                role="agent",
            )
        self.assertEqual(store.records(), [])
        store.append(
            event="task_prepared", task_id=task.task_id,
            payload=prepared["payload"], idempotency_key="owner-prepare",
            peer_uid=0, role="owner",
        )
        legacy = next(
            record for record in records if record["event"] == "task_delegated_authorized"
        )
        with self.assertRaises(ForbiddenError):
            store.append(
                event="task_delegated_authorized",
                task_id=task.task_id,
                payload=legacy["payload"],
                idempotency_key="raw-authorize",
                peer_uid=1001,
                role="agent",
            )
        with self.assertRaises(ForbiddenError):
            store.append(
                event="task_child_linked",
                task_id=task.task_id,
                payload={},
                idempotency_key="raw-link",
                peer_uid=1001,
                role="agent",
            )
        self.assertEqual([record["event"] for record in store.records()], ["task_prepared"])

    def test_dot_standing_root_normalizes_repository_before_signing(self):
        registry = json.loads(self.registry_path.read_text())
        registry["aliases"] = {"project": "demo"}
        self.registry_path.write_text(json.dumps(registry))
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "standing-dot.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)
        request = {
            "intent": {
                "mode": "dot", "target_agent": "codex", "prompt": "Личный вопрос?",
                "repo": "PROJECT", "base_sha": BASE_SHA, "standing_root": True,
            },
            "request_id": "areq-" + "1" * 32,
        }
        kwargs = dict(peer_uid=1001, claims=None, key=b"k" * 32, source_principal=CODEX_PRINCIPAL)
        first = store.agent_submit_prepared(request, **kwargs)
        request["intent"]["repo"] = "demo"
        replay = store.agent_submit_prepared(request, **kwargs)
        self.assertEqual(first["task"]["repo"], "demo")
        self.assertEqual(first["task"]["task_id"], replay["task"]["task_id"])

    def test_standing_root_returns_one_replay_stable_capability_off_ledger(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "standing.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)
        request = {
            "intent": {
                "mode": "review", "target_agent": "claude", "target_host": COORDINATOR,
                "prompt": "Review the bounded source change.", "scope": ["ops"],
                "repo": "demo", "base_sha": BASE_SHA, "standing_root": True,
                "dedupe_key": "stable-standing-root",
            },
            "request_id": "areq-" + "1" * 32,
        }
        key = b"authority-key-material" * 2
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            first = store.agent_submit_prepared(
                request, peer_uid=1001, claims=None, key=key,
                source_principal=CODEX_PRINCIPAL,
            )
            replay = store.agent_submit_prepared(
                request, peer_uid=1001, claims=None, key=key,
                source_principal=CODEX_PRINCIPAL,
            )
        self.assertTrue(first["created"])
        self.assertFalse(replay["created"])
        self.assertEqual(first["agent_capability"], replay["agent_capability"])
        self.assertNotIn("agent_capability", first["task"])
        self.assertNotIn(
            first["agent_capability"],
            json.dumps(store.records(), sort_keys=True),
        )
        claims = controld._agent_claims(
            {"capability": first["agent_capability"]},
            store,
            key,
            principal=CODEX_PRINCIPAL,
        )
        self.assertEqual(claims["purpose"], "standing-submitter")
        self.assertEqual(claims["task_id"], first["task"]["task_id"])

    def test_expired_standing_root_token_rotates_without_changing_grant_and_cancel_fences_it(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "standing-renew.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"r" * 32
        request = {
            "intent": {
                "mode": "review",
                "target_agent": "claude",
                "prompt": "Review the exact registered commit.",
                "repo": "demo",
                "base_sha": BASE_SHA,
                "standing_root": True,
            },
            "request_id": "areq-" + "a" * 32,
        }
        with mock.patch("fleet_marshal.agent_capability.time.time", return_value=1_000):
            root = store.agent_submit_prepared(
                request,
                peer_uid=1001,
                claims=None,
                key=key,
                source_principal=CODEX_PRINCIPAL,
            )
        task_id = root["task"]["task_id"]
        old = root["agent_capability"]
        grant = dict(store.agent_states()[task_id].packet["delegation_authority"])
        with self.assertRaisesRegex(ForbiddenError, "expired"):
            controld._agent_claims(
                {"capability": old}, store, key, principal=CODEX_PRINCIPAL
            )

        rotated = store.agent_renew(
            {"task_id": task_id},
            key=key,
            principal=CODEX_PRINCIPAL,
            old_capability=old,
        )
        encoded = base64.b64encode(rotated).decode("ascii")
        claims = controld._agent_claims(
            {"capability": encoded}, store, key, principal=CODEX_PRINCIPAL
        )
        self.assertNotEqual(encoded, old)
        self.assertEqual(claims["task_id"], task_id)
        self.assertEqual(claims["root_task_id"], task_id)
        self.assertEqual(claims["purpose"], "standing-submitter")
        self.assertEqual(
            store.agent_states()[task_id].packet["delegation_authority"], grant
        )

        store.append(
            event="task_cancelled",
            task_id=task_id,
            payload={"reason": "owner cancelled authority", "cancelled_by": "owner"},
            idempotency_key="owner-cancel-renewal",
            peer_uid=0,
            role="owner",
        )
        with self.assertRaisesRegex(ForbiddenError, "inactive"):
            store.agent_renew(
                {"task_id": task_id},
                key=key,
                principal=CODEX_PRINCIPAL,
                old_capability=encoded,
            )

    def test_mac_gateway_namespace_scopes_identical_standing_root_dedupe(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "mac-session-namespaced-roots.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"p" * 32

        def exchange(frame: bytes):
            server, client = socket.socketpair()
            with mock.patch.object(
                controld, "_standing_principal", return_value=CODEX_PRINCIPAL
            ), mock.patch.object(
                controld, "_managed_only_peer", return_value=False
            ):
                thread = threading.Thread(
                    target=controld.handle_agent,
                    args=(server, store, key, lambda _connection: os.geteuid()),
                    daemon=True,
                )
                thread.start()
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = json.loads(client.makefile("rb").readline())
                client.close()
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            return response

        def root_frame(request_digit: str, namespace: str | None):
            request_id = "areq-" + request_digit * 32
            frame = json.loads(build_request(
                "submit_prepared",
                {
                    "request_id": request_id,
                    "intent": {
                        "mode": "review",
                        "target_agent": "claude",
                        "prompt": "Byte-identical manual macOS standing assignment.",
                        "repo": "demo",
                        "base_sha": BASE_SHA,
                        "standing_root": True,
                    },
                },
                request_id=request_id,
            ))
            if namespace is not None:
                frame["server_session_namespace"] = namespace
            return canonical_json(frame) + b"\n"

        missing = exchange(root_frame("1", None))
        self.assertFalse(missing["ok"])
        self.assertIn("omitted", missing["error"])
        malformed = json.loads(root_frame("1", "1" * 64))
        malformed["server_session_namespace"] = "caller-selected"
        self.assertFalse(exchange(canonical_json(malformed) + b"\n")["ok"])

        first = exchange(root_frame("2", "2" * 64))
        recovered = exchange(root_frame("3", "2" * 64))
        second = exchange(root_frame("4", "4" * 64))
        self.assertTrue(first["created"])
        self.assertFalse(recovered["created"])
        self.assertEqual(recovered["task"]["task_id"], first["task"]["task_id"])
        self.assertNotEqual(second["task"]["task_id"], first["task"]["task_id"])

        store.append(
            event="task_cancelled",
            task_id=first["task"]["task_id"],
            payload={"reason": "fixture cancellation", "cancelled_by": "owner"},
            idempotency_key="cancel-mac-session-root",
            peer_uid=0,
            role="owner",
        )
        future = exchange(root_frame("5", "5" * 64))
        self.assertTrue(future["created"])
        self.assertNotIn(
            future["task"]["task_id"],
            {first["task"]["task_id"], second["task"]["task_id"]},
        )

    def test_coordinator_manual_process_session_holds_root_without_a_provider_bearer(self):
        controld = load_controld()
        store_path = self.root / "coordinator-manual.sqlite3"
        cas = FakeCas()
        store = controld.ControlStore(
            store_path,
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(store.close)
        key = b"k" * 32
        binding = (7001, "a" * 64, "b" * 64)

        def exchange(frame: bytes, current_binding=binding):
            server, client = socket.socketpair()
            with mock.patch.object(
                store, "_manual_process_binding", return_value=current_binding
            ), mock.patch.object(
                controld, "_standing_principal", return_value=CLAUDE_PRINCIPAL
            ), mock.patch.object(
                controld, "_managed_only_peer", return_value=False
            ), mock.patch.object(
                controld, "SubprocessGit", side_effect=lambda: self.fake_git()
            ):
                thread = threading.Thread(
                    target=controld.handle_agent,
                    args=(server, store, key, lambda _connection: (7101, 1001, 1001)),
                    daemon=True,
                )
                thread.start()
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = json.loads(client.makefile("rb").readline())
                client.close()
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            return response

        request_id = "areq-" + "9" * 32
        root = exchange(build_request(
            "submit_prepared",
            {
                "request_id": request_id,
                "intent": {
                    "mode": "review",
                    "target_agent": "claude",
                    "prompt": "Review the bounded source change.",
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "standing_root": True,
                },
            },
            request_id=request_id,
        ))
        self.assertTrue(root["ok"], root)
        self.assertTrue(root["server_bound"])
        self.assertNotIn("agent_capability", root)
        root_id = root["task"]["task_id"]
        status = exchange(build_request("family_status", {"task_id": root_id}))
        self.assertTrue(status["ok"])

        # Result bytes are durable in CAS, not in the manual session or its
        # response cache.  Project the terminal suffix after the provider has
        # completed and prove the same server-bound manual session can read it.
        completed = store.agent_states()[root_id]
        payload = ResultStore(
            self.root / "discarded-coordinator-manual-runner-cache", blob_client=cas
        ).persist(
            task_id=root_id,
            attempt=1,
            index=1,
            lane=completed.lane,
            executor="fixture",
            model="fixture",
            exit_code=0,
            started_at="2026-08-20T10:00:00Z",
            finished_at="2026-08-20T10:01:00Z",
            prompt_sha256=completed.packet["prompt_sha256"],
            stdout=b"",
            stderr=b"",
            final="manual coordinator result",
            artifacts=[],
            base_sha=BASE_SHA,
            result_sha=BASE_SHA,
            changed_paths=[],
            tests=[
                {
                    "command": "read registered source",
                    "status": "passed",
                    "detail": "exact base",
                }
            ],
        )
        completed.status = "completed"
        completed.results[payload["result_id"]] = payload
        completed.result_seq[payload["result_id"]] = 1
        completed.result = {
            "result_id": payload["result_id"],
            "result_sha": None,
            "branch": None,
            "diff_sha256": None,
            "report_sha256": sha256(b"manual coordinator result"),
            "exit_code": 0,
            "memory_disclosure": "none",
            "receipt_ids": [],
            "provenance": payload["provenance"],
        }
        with mock.patch.object(store, "agent_states", return_value={root_id: completed}), \
             mock.patch.object(store, "_projection_unlocked", return_value={root_id: completed}):
            result = exchange(build_request("family_result", {"task_id": root_id}))
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"]["final"], "manual coordinator result")
        self.assertEqual(result["result"]["provenance"]["result_sha"], BASE_SHA)
        self.assertTrue(cas.gets)

        reused = exchange(
            build_request("family_status", {"task_id": root_id}),
            (7001, "c" * 64, "b" * 64),
        )
        self.assertTrue(reused["ok"], reused)

    def test_parallel_manual_claude_sessions_share_audit_but_not_family_authority(self):
        """PID/start + exact provider scope, not user-manager audit, owns a root."""
        controld = load_controld()
        store_path = self.root / "parallel-manual-claude.sqlite3"
        store = controld.ControlStore(
            store_path,
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"m" * 32

        def exchange(frame: bytes, binding: tuple[int, str, str]):
            server, client = socket.socketpair()
            with mock.patch.object(
                store, "_manual_process_binding", return_value=binding
            ), mock.patch.object(
                store,
                "managed_claims_for_peer",
                return_value=None,
            ), mock.patch.object(
                controld, "_standing_principal", return_value=CLAUDE_PRINCIPAL
            ), mock.patch.object(
                controld, "_managed_only_peer", return_value=False
            ), mock.patch.object(
                controld,
                "_linux_audit_session",
                side_effect=AssertionError(
                    "ordinary Claude authority must not inspect shared audit identity"
                ),
            ):
                thread = threading.Thread(
                    target=controld.handle_agent,
                    args=(server, store, key, lambda _connection: (7101, 1001, 1001)),
                    daemon=True,
                )
                thread.start()
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = json.loads(client.makefile("rb").readline())
                client.close()
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            return response

        def standing(prompt: str, digit: str, binding: tuple[int, str, str]):
            request_id = "areq-" + digit * 32
            response = exchange(
                build_request(
                    "submit_prepared",
                    {
                        "request_id": request_id,
                        "intent": {
                            "mode": "review",
                            "target_agent": "codex",
                            "prompt": prompt,
                            "repo": "demo",
                            "base_sha": BASE_SHA,
                            "standing_root": True,
                        },
                    },
                    request_id=request_id,
                ),
                binding,
            )
            self.assertTrue(response["ok"], response)
            self.assertTrue(response["server_bound"])
            return response["task"]["task_id"]

        # Model two live Claude scopes underneath one user manager. Their audit ID
        # is intentionally unavailable/shared; only these exact process-scope
        # triples participate in authority lookup.
        first_binding = (7001, "a" * 64, "1" * 64)
        second_binding = (7002, "b" * 64, "2" * 64)
        identical_prompt = "Byte-identical standing work from an independent Claude unit."
        first = standing(identical_prompt, "1", first_binding)
        recovered_first = standing(identical_prompt, "6", first_binding)
        self.assertEqual(recovered_first, first)
        second = standing(identical_prompt, "2", second_binding)
        self.assertNotEqual(first, second)
        with self.assertRaises(controld.sqlite3.IntegrityError):
            store.connection.execute(
                "INSERT INTO agent_manual_bindings"
                " (peer_uid,principal,session_id,session_start,session_cgroup,"
                " session_audit_id,binding_version,root_task_id,created_at,repo)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    1001,
                    CLAUDE_PRINCIPAL,
                    7999,
                    "f" * 64,
                    first_binding[2],
                    0,
                    2,
                    second,
                    now_iso(),
                    "demo",
                ),
            )
        store.connection.rollback()
        self.assertTrue(
            exchange(build_request("family_status", {"task_id": first}), first_binding)["ok"]
        )
        self.assertTrue(
            exchange(build_request("family_status", {"task_id": second}), second_binding)["ok"]
        )
        for binding, unrelated in (
            (first_binding, second),
            (second_binding, first),
        ):
            refused = exchange(
                build_request("family_status", {"task_id": unrelated}), binding
            )
            self.assertFalse(refused["ok"])

        # setsid() and a subsequent double-fork change PID-session identity,
        # but not the Claude unit's cgroup.  Both descendants retain the first
        # family's bounded view and cannot mint a second standing root.
        for rebound in (
            (7101, "c" * 64, first_binding[2]),
            (7201, "d" * 64, first_binding[2]),
        ):
            continued = exchange(
                build_request("family_status", {"task_id": first}), rebound
            )
            self.assertTrue(continued["ok"], continued)
            self.assertFalse(
                exchange(
                    build_request("family_status", {"task_id": second}), rebound
                )["ok"]
            )
        task_count = len(store.agent_states())
        second_root_request_id = "areq-" + "6" * 32
        second_same_unit = exchange(
            build_request(
                "submit_prepared",
                {
                    "request_id": second_root_request_id,
                    "intent": {
                        "mode": "review",
                        "target_agent": "codex",
                        "prompt": "Try to mint another root after setsid and double-fork.",
                        "repo": "demo",
                        "base_sha": BASE_SHA,
                        "standing_root": True,
                    },
                },
                request_id=second_root_request_id,
            ),
            (7201, "d" * 64, first_binding[2]),
        )
        self.assertTrue(second_same_unit["ok"], second_same_unit)
        self.assertEqual(len(store.agent_states()), task_count + 1)
        self.assertTrue(exchange(build_request("family_status", {"task_id": first}), first_binding)["ok"])

        # A helper moved into a sibling systemd scope loses both bindings. It
        # cannot select an existing root as parent, though domestic policy may
        # let that genuinely separate manual scope establish its own root.
        sibling_binding = (7001, "a" * 64, "3" * 64)
        for unrelated in (first, second):
            self.assertFalse(
                exchange(
                    build_request("family_status", {"task_id": unrelated}),
                    sibling_binding,
                )["ok"]
            )
        child_request_id = "areq-" + "3" * 32
        forged_parent = exchange(
            build_request(
                "submit_prepared",
                {
                    "request_id": child_request_id,
                    "intent": {
                        "mode": "review",
                        "target_agent": "claude",
                        "prompt": "Try to attach under another Claude family.",
                        "parent_task_id": first,
                    },
                },
                request_id=child_request_id,
            ),
            sibling_binding,
        )
        self.assertFalse(forged_parent["ok"])
        sibling = standing("Independent sibling-scope root.", "4", sibling_binding)
        self.assertNotIn(sibling, {first, second})

        # The broker may restart while both provider scopes remain live.  The
        # cgroup fence survives PID/session churn; a genuinely sequential Claude invocation
        # unit has a distinct cgroup and may establish its own root.
        store.close()
        store = controld.ControlStore(
            store_path,
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        self.assertTrue(
            exchange(build_request("family_status", {"task_id": first}), first_binding)["ok"]
        )
        self.assertTrue(
            exchange(build_request("family_status", {"task_id": second}), second_binding)["ok"]
        )
        restarted_process = (7001, "e" * 64, first_binding[2])
        self.assertTrue(
            exchange(
                build_request("family_status", {"task_id": first}), restarted_process
            )["ok"]
        )
        sequential_binding = (7301, "f" * 64, "4" * 64)
        self.assertFalse(
            exchange(build_request("family_status", {"task_id": first}), sequential_binding)[
                "ok"
            ]
        )
        store.append(
            event="task_cancelled",
            task_id=first,
            payload={"reason": "fixture owner cancellation", "cancelled_by": "owner"},
            idempotency_key="cancel-first-identical-manual-root",
            peer_uid=0,
            role="owner",
        )
        sequential = standing(identical_prompt, "5", sequential_binding)
        self.assertNotIn(sequential, {first, second, sibling})
        for operation in ("family_status", "family_messages", "family_rescue"):
            recovered = exchange(build_request(operation, {"task_id": first}), first_binding)
            self.assertTrue(recovered["ok"], recovered)
            self.assertFalse(exchange(build_request(operation, {"task_id": first}), second_binding)["ok"])
        missing = exchange(build_request("family_artifacts", {"task_id": first}), first_binding)
        self.assertIn("task has no persisted result", missing["error"])
        with mock.patch.object(store, "_manual_process_binding", return_value=first_binding), \
             mock.patch.object(store, "agent_states", side_effect=AssertionError("full history copy")):
            self.assertIsNone(store.manual_claims_for_peer(7001, 1001, principal=CLAUDE_PRINCIPAL, target_task_id=first))
            self.assertEqual(store.manual_claims_for_peer(7001, 1001, principal=CLAUDE_PRINCIPAL)["task_id"],
                             second_same_unit["task"]["task_id"])
        # Cancellation must release the original, still-running Claude scope
        # too, not only a newly opened terminal/cgroup.
        replacement = standing("Continue after owner cancellation.", "6", first_binding)
        self.assertNotIn(replacement, {first, second, sibling, sequential})

    def test_manual_process_binding_uses_the_peer_scope_not_shared_audit_or_root_scope(self):
        controld = load_controld()
        root_start = "a" * 64
        root_cgroup = "b" * 64
        peer_cgroup = "c" * 64
        with mock.patch.object(
            controld.os, "getsid", return_value=7001
        ), mock.patch.object(
            controld,
            "_proc_identity",
            side_effect=[
                (1, root_start, root_cgroup),
                (7001, "d" * 64, peer_cgroup),
            ],
        ), mock.patch.object(
            controld, "_process_descends_from", return_value=True
        ), mock.patch.object(
            controld,
            "_linux_audit_session",
            side_effect=AssertionError("manual process binding inspected audit ID"),
        ):
            self.assertEqual(
                controld.ControlStore._manual_process_binding(7101),
                (7001, root_start, peer_cgroup),
            )

    def test_ordinary_manual_claude_ignores_the_managed_only_audit_namespace(self):
        """Distinct UIDs let ordinary Claude avoid the managed provider's audit identity."""
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "coordinator-separate-manual-managed.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        managed_cgroup = "c" * 64
        with store.connection:
            store.connection.execute(
                "INSERT INTO kz_sessions"
                " (task_id,attempt,state,nonce,session_id,request_sha256,"
                " agent_capability,provider_pid,provider_start,provider_cgroup,"
                " provider_audit_session,created_at,bound_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "task-11111111-1111-4111-8111-111111111111",
                    1,
                    "bound",
                    "n" * 64,
                    "s-terminal-managed",
                    "r" * 64,
                    "server-held-token",
                    7000,
                    "p" * 64,
                    managed_cgroup,
                    77_777,
                    now_iso(),
                    now_iso(),
                ),
            )
        # `claude-ai-link` remains fenced by the managed audit row. Ordinary
        # Claude reaches this separate method and never asks for an audit
        # ID at all, so an unset/shared user-manager value cannot collide.
        manual = (9101, "f" * 64, "9" * 64)
        with mock.patch.object(
            store, "_manual_process_binding", return_value=manual
        ), mock.patch.object(
            controld,
            "_linux_audit_session",
            side_effect=AssertionError("manual Claude inspected managed audit identity"),
        ):
            self.assertIsNone(
                store.manual_claims_for_peer(9102, 1001, principal=CLAUDE_PRINCIPAL)
            )

    def test_conflict_diagnostic_tolerates_corrupt_pending_draft(self):
        import ast
        controld = load_controld()
        tree = ast.parse(Path(controld.__file__).read_text())
        from fleet_marshal.investigator import matches_model
        helpers = [node for node in ast.walk(tree)
                   if isinstance(node, ast.FunctionDef) and node.name in {'owned_packet', 'changed_fields'}]
        self.assertEqual(len(helpers), 2)
        connection = mock.Mock()
        namespace = {'json': json, 'states': {}, 'packet': {'prompt_sha256': 'new'},
                     'matches_model': matches_model, 'model': None,
                     'self': SimpleNamespace(connection=connection)}
        exec(compile(ast.Module(body=helpers, type_ignores=[]), str(controld.__file__), 'exec'), namespace)
        for raw in (None, '{broken', '[1]', '"text"', '42', '{}'):
            with self.subTest(raw=raw):
                connection.execute.return_value.fetchone.return_value = (raw,)
                self.assertEqual(namespace['changed_fields']('task-owned'), 'unavailable')
        connection.execute.return_value.fetchone.return_value = ('{"prompt_sha256":"private-old-value"}',)
        self.assertEqual(namespace['changed_fields']('task-owned'), 'prompt_sha256')

    def test_concurrent_agent_dedupe_and_lost_reply_produce_one_exact_root(self):
        controld = load_controld()
        intent = {
            "mode": "review", "target_agent": "claude", "target_host": COORDINATOR,
            "prompt": "Review the bounded source change.", "scope": ["ops"],
            "repo": "demo", "base_sha": BASE_SHA, "standing_root": True,
            "dedupe_key": "concurrent-family-root",
        }
        requests = tuple(
            {"intent": intent, "request_id": "areq-" + digit * 32}
            for digit in ("1", "2")
        )
        store = controld.ControlStore(
            self.root / "concurrent-agent.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)

        def submit(request):
            return store.agent_submit_prepared(
                request,
                peer_uid=1001,
                claims=None,
                key=b"k" * 32,
                source_principal=CODEX_PRINCIPAL,
            )

        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(submit, requests))
        task_ids = {response["task"]["task_id"] for response in responses}
        self.assertEqual(len(task_ids), 1)
        self.assertEqual(sum(bool(response["created"]) for response in responses), 1)
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            replay = submit(requests[0])
        self.assertFalse(replay["created"])
        self.assertIn(replay["task"]["task_id"], task_ids)
        states = store.agent_states()
        self.assertEqual(set(states), task_ids)

        conflicting = {**intent, "prompt": "Different bytes under the same dedupe identity."}
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            with self.assertRaises(ForbiddenError) as refused:
                submit({"intent": conflicting, "request_id": "areq-" + "3" * 32})
        self.assertIn(next(iter(task_ids)), str(refused.exception))
        self.assertIn('prompt', str(refused.exception))
        self.assertNotIn(conflicting['prompt'], str(refused.exception))
        self.assertEqual(set(store.agent_states()), task_ids)

    def test_family_dedupe_remains_sticky_after_terminal_child_and_fresh_request_id(self):
        """A lost reply after fast completion must not create another child."""
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "terminal-family-dedupe.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"d" * 32
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            root = store.agent_submit_prepared(
                {
                    "intent": {
                        "mode": "review",
                        "target_agent": "codex",
                        "prompt": "Coordinate one durable review.",
                        "repo": "demo",
                        "base_sha": BASE_SHA,
                        "standing_root": True,
                    },
                    "request_id": "areq-" + "a" * 32,
                },
                peer_uid=1001,
                claims=None,
                key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )
        claims = controld._agent_claims(
            {"capability": root["agent_capability"]},
            store,
            key,
            principal=CLAUDE_PRINCIPAL,
        )
        intent = {
            "mode": "review",
            "target_agent": "claude",
            "prompt": "Review the exact completed implementation bytes.",
            "parent_task_id": root["task"]["task_id"],
            "dedupe_key": "lost-terminal-child-reply",
        }

        # The first response is deliberately discarded.  Model a child that
        # reaches a terminal state before its submitting agent retries.
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            first = store.agent_submit_prepared(
                {"intent": intent, "request_id": "areq-" + "b" * 32},
                peer_uid=1001,
                claims=claims,
                key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )
        child_id = first["task"]["task_id"]
        matching = store.agent_family_read("children", {
            "task_id": root["task"]["task_id"], "recursive": True,
            "search": "exact completed implementation bytes",
        }, claims)
        self.assertEqual([item["task_id"] for item in matching["children"]], [child_id])
        recovery = {"task_id": root["task"]["task_id"], "recursive": True,
                    "request_id": "areq-" + "b" * 32, "submitted_by_caller": True}
        self.assertEqual(store.agent_family_read("children", recovery, claims)["children"][0]
                         ["submission_request_id"], "areq-" + "b" * 32)
        self.assertEqual(store.agent_family_read("children", recovery,
                         {**claims, "principal": CODEX_PRINCIPAL})["children"], [])
        self.assertEqual(store.agent_family_read("children", {
            "task_id": root["task"]["task_id"], "search": "absent phrase",
        }, claims)["children"], [])
        store.append(
            event="task_failed",
            task_id=child_id,
            payload={
                "reason": "deterministic terminal fixture",
                "stage": "provider",
                "exit_code": 70,
                "result_id": None,
                "attempt": 0,
            },
            idempotency_key="terminal-before-retry",
            peer_uid=0,
            role="unrestricted",
        )

        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            replay = store.agent_submit_prepared(
                {"intent": intent, "request_id": "areq-" + "c" * 32},
                peer_uid=1001,
                claims=claims,
                key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )
        self.assertFalse(replay["created"])
        self.assertEqual(replay["task"]["task_id"], child_id)
        self.assertEqual(replay["task"]["status"], "failed")
        records = store.records()
        self.assertEqual(
            sum(
                record["event"] == "task_prepared" and record["task_id"] == child_id
                for record in records
            ),
            1,
        )
        self.assertEqual(
            sum(
                record["event"] == "task_child_linked"
                and record["payload"]["child_task_id"] == child_id
                for record in records
            ),
            1,
        )

        # The live parent protects the terminal child's admission history.
        from fleet_marshal.control_compaction import compact_control
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        plan = compact_control(store.path, execute=True, now=later)
        self.assertEqual(plan["recovery_tasks"][child_id], "retained_family")
        self.assertFalse(plan["executed"])
        self.assertEqual(store.agent_family_read("children", recovery, claims)["children"][0]
                         ["submission_request_id"], "areq-" + "b" * 32)
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            replay = store.agent_submit_prepared(
                {"intent": intent, "request_id": "areq-" + "e" * 32},
                peer_uid=1001, claims=claims, key=key, source_principal=CLAUDE_PRINCIPAL,
            )
        self.assertFalse(replay["created"])
        self.assertEqual(replay["task"]["task_id"], child_id)
        self.assertEqual(replay["task"]["status"], "failed")

        changed = {**intent, "prompt": "Different bytes under the sticky identity."}
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            with self.assertRaisesRegex(ForbiddenError, "different content") as conflict:
                store.agent_submit_prepared(
                    {"intent": changed, "request_id": "areq-" + "d" * 32},
                    peer_uid=1001,
                    claims=claims,
                    key=key,
                    source_principal=CLAUDE_PRINCIPAL,
                )
        self.assertIn(child_id, str(conflict.exception))
        self.assertIn("prompt_sha256", str(conflict.exception))
        self.assertNotIn(changed["prompt"], str(conflict.exception))

    def test_manual_root_token_reads_children_but_cannot_impersonate_an_active_one(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "manual-family.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)
        key = b"m" * 32
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            root_response = store.agent_submit_prepared(
                {"intent": {
                    "mode": "review", "target_agent": "codex", "prompt": "root",
                    "scope": ["ops"], "repo": "demo", "base_sha": BASE_SHA,
                    "standing_root": True, "dedupe_key": "manual-root",
                }, "request_id": "areq-" + "4" * 32},
                peer_uid=1001, claims=None, key=key,
                source_principal=CODEX_PRINCIPAL,
            )
        root_id = root_response["task"]["task_id"]
        encoded = root_response["agent_capability"]
        standing_claims = controld._agent_claims(
            {"capability": encoded},
            store,
            key,
            principal=CODEX_PRINCIPAL,
        )
        created = []
        for index in (5, 6):
            with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
                response = store.agent_submit_prepared(
                    {"intent": {
                        "mode": "review", "target_agent": "codex",
                        "prompt": f"generation {index}", "scope": ["ops/marshal"],
                        "parent_task_id": root_id, "dedupe_key": f"manual-{index}",
                    }, "request_id": "areq-" + str(index) * 32},
                    peer_uid=1001, claims=standing_claims, key=key,
                    source_principal=CODEX_PRINCIPAL,
                )
            created.append(response["task"]["task_id"])

        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            with self.assertRaisesRegex(ForbiddenError, "completed descendant"):
                store.agent_submit_prepared(
                    {"intent": {
                        "mode": "review", "target_agent": "claude",
                        "prompt": "impersonated grandchild",
                        "parent_task_id": created[0],
                    }, "request_id": "areq-" + "7" * 32},
                    peer_uid=1001, claims=standing_claims, key=key,
                    source_principal=CODEX_PRINCIPAL,
                )

        persist_capability(self.state_dir, root_id, encoded)
        cache_family_aliases(
            self.state_dir, created, encoded
        )
        for task_id in (root_id, *created):
            self.assertEqual(cached_capability(self.state_dir, task_id), encoded)

        visible = store.agent_family_read(
            "children",
            {"task_id": root_id, "recursive": True},
            standing_claims,
        )
        self.assertEqual(
            {task["task_id"] for task in visible["children"]},
            set(created),
        )
        # A terminal root must still authenticate the submitting session for its live children.
        store.append(event="task_failed", task_id=root_id, payload={
            "reason": "fixture failure", "stage": "provider", "exit_code": 70,
            "result_id": None, "attempt": 0,
        }, idempotency_key="terminal-root", peer_uid=0, role="runner")
        from fleet_marshal.control_compaction import compact_control
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        plan = compact_control(store.path, execute=True, now=later)
        self.assertEqual(plan["recovery_tasks"][root_id], "retained_family")
        standing_claims = controld._agent_claims(
            {"capability": encoded}, store, key, principal=CODEX_PRINCIPAL,
        )
        leaf = store.agent_family_read(
            "family_status", {"task_id": created[-1]}, standing_claims
        )
        self.assertEqual(leaf["task"]["task_id"], created[-1])
        with self.assertRaises(ForbiddenError):
            controld._agent_claims(
                {"capability": encoded},
                store,
                key,
                principal=CLAUDE_PRINCIPAL,
            )

    def test_mac_relay_bearer_reads_family_despite_gateway_peer_pid(self):
        """The coordinator forced-command PID must preserve the macOS relay bearer."""
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "mac-relay-family-read.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"r" * 32
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            root = store.agent_submit_prepared(
                {"intent": {
                    "mode": "review", "target_agent": "codex", "prompt": "root",
                    "scope": ["ops/marshal"], "repo": "demo", "base_sha": BASE_SHA,
                    "standing_root": True, "dedupe_key": "mac-relay-family-read",
                }, "request_id": "areq-" + "a" * 32},
                peer_uid=1001, claims=None, key=key,
                source_principal=CODEX_PRINCIPAL,
            )
        task_id = root["task"]["task_id"]
        frame = build_request(
            "family_status", {"task_id": task_id},
            capability=root["agent_capability"],
        )
        server, client = socket.socketpair()
        gateway_uid = os.geteuid() + 1_000_000
        real_getpwuid = controld.pwd.getpwuid

        def getpwuid(uid):
            if uid == gateway_uid:
                return SimpleNamespace(pw_name="ai-link-agent")
            return real_getpwuid(uid)

        with mock.patch.object(controld.pwd, "getpwuid", side_effect=getpwuid):
            thread = threading.Thread(
                target=controld.handle_agent,
                args=(
                    server,
                    store,
                    key,
                    lambda _connection: (424242, gateway_uid, gateway_uid),
                ),
                daemon=True,
            )
            thread.start()
            client.sendall(frame)
            client.shutdown(socket.SHUT_WR)
            response = json.loads(client.makefile("rb").readline())
            client.close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["task"]["task_id"], task_id)

    def test_descendant_omitted_scope_inherits_and_explicit_empty_cannot_widen(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "scope-inherit.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)
        key = b"s" * 32
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            root = store.agent_submit_prepared(
                {"intent": {
                    "mode": "review", "target_agent": "codex", "prompt": "root",
                    "scope": ["ops/marshal"], "repo": "demo", "base_sha": BASE_SHA,
                    "standing_root": True,
                }, "request_id": "areq-" + "7" * 32},
                peer_uid=1001, claims=None, key=key, source_principal=CODEX_PRINCIPAL,
            )
        claims = controld._agent_claims(
            {"capability": root["agent_capability"]}, store, key, principal=CODEX_PRINCIPAL
        )
        base_intent = {
            "mode": "review", "target_agent": "codex", "prompt": "child",
            "parent_task_id": root["task"]["task_id"],
        }
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            inherited = store.agent_submit_prepared(
                {"intent": base_intent, "request_id": "areq-" + "8" * 32},
                peer_uid=1001, claims=claims, key=key, source_principal=CODEX_PRINCIPAL,
            )
        self.assertEqual(inherited["task"]["scope"], ["ops/marshal"])
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            with self.assertRaises(ForbiddenError):
                store.agent_submit_prepared(
                    {
                        "intent": {**base_intent, "scope": []},
                        "request_id": "areq-" + "9" * 32,
                    },
                    peer_uid=1001, claims=claims, key=key,
                    source_principal=CODEX_PRINCIPAL,
                )

    def test_standing_coordinator_can_follow_up_only_at_its_exact_root(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "standing-coordinator.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"c" * 32
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            root = store.agent_submit_prepared(
                {"intent": {
                    "mode": "implement", "target_agent": "codex",
                    "prompt": "Implement the scoped fix.", "scope": ["ops"],
                    "repo": "demo", "base_sha": BASE_SHA, "standing_root": True,
                }, "request_id": "areq-" + "c" * 32},
                peer_uid=1001, claims=None, key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )
        root_id = root["task"]["task_id"]
        claims = controld._agent_claims(
            {"capability": root["agent_capability"]}, store, key,
            principal=CLAUDE_PRINCIPAL,
        )
        with mock.patch.object(controld, "SubprocessGit", side_effect=lambda: self.fake_git()):
            child = store.agent_submit_prepared(
                {"intent": {
                    "mode": "review", "target_agent": "claude",
                    "prompt": "Review the implementation result.",
                    "parent_task_id": root_id,
                }, "request_id": "areq-" + "d" * 32},
                peer_uid=1001, claims=claims, key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )
        child_state = store.agent_states()[child["task"]["task_id"]]
        self.assertEqual(child_state.packet["source_agent"], "claude")
        self.assertEqual(
            child_state.packet["delegation_submitter_role"], "standing-coordinator"
        )
        self.assertEqual(
            child_state.run_authorization["submitted_by_principal"], CLAUDE_PRINCIPAL
        )
        with self.assertRaisesRegex(ForbiddenError, "completed descendant"):
            store.agent_submit_prepared(
                {"intent": {
                    "mode": "review", "target_agent": "codex",
                    "prompt": "Forge a grandchild.",
                    "parent_task_id": child_state.task_id,
                }, "request_id": "areq-" + "e" * 32},
                peer_uid=1001, claims=claims, key=key,
                source_principal=CLAUDE_PRINCIPAL,
            )

    def test_claude_managed_child_creates_an_exact_peer_grandchild_without_owner_approval(self):
        self._assert_managed_child_creates_peer_grandchild("claude", "codex")

    @requires_coordinator_grok
    def test_grok_managed_child_creates_an_exact_peer_grandchild_without_owner_approval(self):
        self._assert_managed_child_creates_peer_grandchild("grok", "claude")

    def _assert_managed_child_creates_peer_grandchild(self, child_agent, grandchild_agent):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "recursive-family.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"g" * 32
        root = store.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": "codex",
                    "prompt": "Create the domestic review family.",
                    "scope": ["ops/marshal"],
                    "repo": "demo",
                    "base_sha": BASE_SHA,
                    "standing_root": True,
                    "dedupe_key": "recursion-root",
                },
                "request_id": "areq-" + "1" * 32,
            },
            peer_uid=1001,
            claims=None,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        root_id = root["task"]["task_id"]
        coordinator = controld._agent_claims(
            {"capability": root["agent_capability"]},
            store,
            key,
            principal=CLAUDE_PRINCIPAL,
        )
        child = store.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": child_agent,
                    "prompt": "Inspect the exact-base change and consult a peer if needed.",
                    "parent_task_id": root_id,
                    "dedupe_key": "recursion-child",
                },
                "request_id": "areq-" + "2" * 32,
            },
            peer_uid=1001,
            claims=coordinator,
            key=key,
            source_principal=CLAUDE_PRINCIPAL,
        )
        child_id = child["task"]["task_id"]
        child_state = store.agent_states()[child_id]
        child_principal = f"{child_agent}@{COORDINATOR}"
        managed = {
            "purpose": "managed-provider",
            "task_id": child_id,
            "root_task_id": root_id,
            "principal": child_principal,
            "attempt": child_state.attempt,
            "packet_sha256": child_state.packet_sha256,
        }
        grandchild = store.agent_submit_prepared(
            {
                "intent": {
                    "mode": "review",
                    "target_agent": grandchild_agent,
                    "prompt": "Review the managed child's exact-base findings.",
                    "parent_task_id": child_id,
                    "dedupe_key": "recursion-grandchild",
                },
                "request_id": "areq-" + "3" * 32,
            },
            peer_uid=1002,
            claims=managed,
            key=key,
            source_principal=child_principal,
        )
        grandchild_id = grandchild["task"]["task_id"]
        states = store.agent_states()
        self.assertEqual(states[child_id].packet["parent_task_id"], root_id)
        self.assertEqual(states[child_id].packet["delegation_depth"], 1)
        self.assertEqual(states[grandchild_id].packet["parent_task_id"], child_id)
        self.assertEqual(states[grandchild_id].packet["delegation_depth"], 2)
        self.assertEqual(states[grandchild_id].packet["source_agent"], child_agent)
        self.assertEqual(
            states[grandchild_id].packet["delegation_submitter_role"],
            "managed-provider",
        )
        self.assertIn(child_id, states[root_id].children)
        self.assertIn(grandchild_id, states[child_id].children)
        family = {root_id, child_id, grandchild_id}
        self.assertFalse(
            any(
                record["event"] == "task_approved" and record["task_id"] in family
                for record in store.records()
            )
        )
        with self.assertRaisesRegex(ForbiddenError, "immutable submitter task"):
            store.agent_submit_prepared(
                {
                    "intent": {
                        "mode": "review",
                        "target_agent": "codex",
                        "prompt": "Impersonate the managed child.",
                        "parent_task_id": child_id,
                    },
                    "request_id": "areq-" + "4" * 32,
                },
                peer_uid=1001,
                claims=managed,
                key=key,
                source_principal=CODEX_PRINCIPAL,
            )

    def test_inherited_implementation_is_confined_to_mac_codex(self):
        controld = load_controld()
        store = controld.ControlStore(
            self.root / "effect-route.sqlite3", registry=load_registry(self.registry_path)
        )
        self.addCleanup(store.close)
        for target in ("claude", "grok"):
            with self.subTest(target=target):
                with mock.patch.object(
                    controld, "SubprocessGit", side_effect=lambda: self.fake_git()
                ):
                    with self.assertRaisesRegex(ForbiddenError, f"isolated Codex {CODEX_MAC.capitalize()} route"):
                        store.agent_submit_prepared(
                            {"intent": {
                                "mode": "implement", "target_agent": target,
                                "prompt": "bounded source edit", "repo": "demo",
                                "base_sha": BASE_SHA, "standing_root": True,
                            }, "request_id": "areq-" + ("a" if target == "claude" else "b") * 32},
                            peer_uid=1001, claims=None, key=b"e" * 32,
                            source_principal=CODEX_PRINCIPAL,
                        )
        self.assertEqual(store.records(), [])


if __name__ == "__main__":
    unittest.main()
