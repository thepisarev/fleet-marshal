"""Focused contract tests for the fixed Spark implementation profile."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stderr

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.adapters.codex_pro import (
    SPARK_MODEL_RECEIPT,
    CodexProAdapter,
)
from fleet_marshal.cli import build_parser
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX, grant_value, root_grant, validate_grant
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS
from fleet_marshal.investigator import (
    INVESTIGATE_READONLY,
    PACKET_REVIEW,
    SPARK_APPLY,
    profile_contains,
    validate_profile_contract,
)
from fleet_marshal.memory import MemoryResult
from fleet_marshal.prompts import build_envelope
from fleet_marshal.remote_capability import (
    expected_remote_request,
    mint,
    validate_mint_request,
    verify,
)
from fleet_marshal.util import hash_object, sha256

from .harness import BASE_SHA, CODEX_RESULT_PURPOSES, PACKAGE_ROOT, TempCase, terminal_reply
from .test_endpoints import (
    CODEX_ENDPOINT,
    install_test_codex_endpoint,
    signing_material,
)
from .test_pro_start_lifecycle import ProStartLifecycleCase


TASK_ID = "task-33333333-3333-4333-8333-333333333333"


def mint_request(expected: dict) -> dict:
    return {
        field: expected[field]
        for field in (
            "provider", "host", "endpoint", "verb", "task_id", "attempt",
            "operands", "payload_sha256",
        )
    }


class SparkApplyContractTests(TempCase):
    def spark(self, engine, **overrides):
        values = {
            "mode": "implement",
            "repo": "demo",
            "target_host": CODEX_MAC,
            "target_agent": "codex",
            "base_sha": BASE_SHA,
            "prompt": "Apply only the approved comparator correction.",
            "execution_profile": SPARK_APPLY,
            "scope": ["src/report.ts"],
            "memory_policy": "clean",
            "provider_policy": "wait",
            "fallback_lanes": [],
            "worktree_root": self.worktree_root,
        }
        values.update(overrides)
        return engine.prepare(**values).task

    def receipt(self, engine, task, *, profile=SPARK_APPLY, model=SPARK_MODEL_RECEIPT):
        attempt = task.attempt + 1
        return {
            "protocol_version": 1,
            "task_id": task.task_id,
            "attempt": attempt,
            "packet_sha256": task.packet_sha256,
            "base_sha": task.packet["base_sha"],
            "mode": task.mode,
            "scope_sha256": hash_object(list(task.packet["scope"])),
            "repo_identity": task.packet["repo_identity"],
            "expected_repo_identity": task.packet["repo_identity"],
            "host": "node-a",
            "project": engine.remote_project(task),
            "branch": f"ai-link/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
            "worktree": f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
            "checked_at": engine._clock().astimezone().isoformat(timespec="seconds"),
            "endpoint_sha256": "e" * 64,
            "ok": True,
            "features": {"exact_base_import": 1, "spark_apply": 1},
            "execution_profile": profile,
            "model": model,
            "checks": {},
            "facts": {"repo_path": str(self.pro_checkout)},
        }

    def preflight(self, engine, task, **overrides):
        receipt = {**self.receipt(engine, task), **overrides}
        return engine.target_preflight(
            task.task_id,
            FakeExecutor(
                responses={
                    "codex-target-preflight": CommandOutcome(
                        0,
                        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode(),
                    )
                }
            ),
        )

    def approved_spark(self, engine):
        task = self.spark(engine)
        self.assertEqual(self.preflight(engine, task).status, "awaiting_approval")
        return engine.approve(task.task_id, task.packet_sha256).task

    def running_spark(self, engine):
        approved = self.approved_spark(engine)
        state = engine.claim(MAC_CODEX, task_id=approved.task_id)
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("Executor", (), {"name": "fake"})()
        )
        state = engine.task(state.task_id)
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": "heavy-codex",
                "session_id": state.task_id,
                "workdir": "demo",
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:spark-test",
        )
        return engine.task(state.task_id)

    def test_historical_omitted_profile_keeps_packet_and_regular_start_argv(self):
        engine = self.engine()
        task = engine.prepare(
            mode="implement", repo="demo", target_host=CODEX_MAC, target_agent="codex",
            base_sha=BASE_SHA, prompt="Apply the regular bounded change.",
            memory_policy="clean", worktree_root=self.worktree_root,
        ).task
        self.assertNotIn("execution_profile", task.packet)
        packet = b"regular packet"
        command = CodexProAdapter().start(
            "demo", task.task_id, packet,
            attempt=1, payload_sha256=sha256(packet), write=True,
        )
        self.assertEqual(command.argv[-1], "--write")
        self.assertNotIn(SPARK_APPLY, command.argv)
        self.assertNotIn(SPARK_MODEL_RECEIPT, command.argv)
        endpoint = CODEX_ENDPOINT.read_text(encoding="utf-8")
        self.assertIn('model="gpt-5.6-sol"', endpoint)

    def test_valid_spark_packet_binds_approval_signed_operands_and_fixed_receipt(self):
        engine = self.engine(executor_id="runner-a")
        task = self.spark(engine)
        self.assertEqual(task.packet["execution_profile"], SPARK_APPLY)
        preflight = expected_remote_request(task, engine.registry, "preflight")
        self.assertEqual(preflight["operands"][-1], SPARK_APPLY)
        self.assertEqual(self.preflight(engine, task).status, "awaiting_approval")
        approved = engine.approve(task.task_id, task.packet_sha256).task
        self.assertEqual(approved.approval["packet_sha256"], task.packet_sha256)
        running = self.running_spark(self.engine(executor_id="runner-b"))
        expected = expected_remote_request(running, engine.registry, "start")
        self.assertEqual(expected["operands"][-2:], ["--write", SPARK_APPLY])
        request = mint_request(expected)
        claims = validate_mint_request(request, running, engine.registry)
        key, allowed = signing_material(self.root / "spark-signing", CODEX_MAC)
        token = mint(claims, key)
        verified = verify(
            token, allowed, provider="codex", host=CODEX_MAC, verb="start",
            operands=request["operands"], payload_sha256=request["payload_sha256"],
        )
        self.assertEqual(verified["packet_sha256"], running.packet_sha256)
        self.assertEqual(verified["operands_sha256"], hash_object(request["operands"]))
        self.assertEqual(self.receipt(engine, task)["model"], SPARK_MODEL_RECEIPT)

    def test_unknown_or_raw_model_is_rejected_by_cli_control_remote_and_adapter(self):
        for value in ("unknown-profile", SPARK_MODEL_RECEIPT):
            with self.subTest(boundary="cli", value=value), redirect_stderr(
                io.StringIO()
            ), self.assertRaises(SystemExit):
                build_parser().parse_args(
                    [
                        "submit", "--mode", "implement", "--execution-profile", value,
                        "--base-sha", BASE_SHA, "--prompt", "bounded",
                    ]
                )
            with self.subTest(boundary="control", value=value), self.assertRaisesRegex(
                AiLinkError, "known execution profile"
            ):
                validate_profile_contract(
                    value, mode="implement", target_agent="codex", target_host=CODEX_MAC,
                    lane=MAC_CODEX, scope=["src"], memory_policy="clean",
                    fallback_lanes=[], provider_policy="wait",
                )
            with self.subTest(boundary="adapter", value=value), self.assertRaisesRegex(
                AiLinkError, "unsupported Codex execution profile"
            ):
                CodexProAdapter().start(
                    "demo", TASK_ID, b"packet", attempt=1,
                    payload_sha256=sha256(b"packet"), write=True,
                    execution_profile=value,
                )
            completed = subprocess.run(
                [
                    sys.executable, str(PACKAGE_ROOT / "bin/ai-link-remote"),
                    "codex", LEGACY_ENDPOINTS[MAC_CODEX], "preflight", "demo", TASK_ID, "1",
                    "d" * 64, BASE_SHA, "implement", "e" * 64,
                    "github.com/example/demo", value,
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 64)
            self.assertIn(b"unknown Codex execution profile", completed.stderr)

        spec = importlib.util.spec_from_file_location(
            "controld_spark_boundary", PACKAGE_ROOT / "install/controld.py"
        )
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        store = module.ControlStore(
            self.root / "spark-control.sqlite3", registry=self.engine().registry
        )
        self.addCleanup(store.close)
        for value in ("unknown-profile", SPARK_MODEL_RECEIPT):
            with self.subTest(boundary="control-store", value=value), self.assertRaisesRegex(
                AiLinkError, "known execution profile"
            ):
                store.agent_submit_prepared(
                    {
                        "request_id": f"spark-boundary-{value}",
                        "intent": {
                            "mode": "implement",
                            "execution_profile": value,
                            "target_agent": "codex",
                            "target_host": CODEX_MAC,
                            "prompt": "Apply the exact bounded plan.",
                            "scope": ["src/report.ts"],
                            "standing_root": True,
                            "repo": "demo",
                            "base_sha": BASE_SHA,
                        },
                    },
                    peer_uid=os.getuid(),
                    claims=None,
                    key=b"fixture-control-key",
                    source_principal=f"codex@{CODEX_MAC}",
                    manual_session_namespace="f" * 64,
                )
        self.assertEqual(store.agent_states(), {})

        # Provider policy is not an agent-authoritative field. In particular a
        # Spark intent cannot smuggle fallback while the profile validator is
        # fed hard-coded safe literals.
        with self.assertRaises(AiLinkError):
            store.agent_submit_prepared(
                {
                    "request_id": "spark-provider-fallback",
                    "intent": {
                        "mode": "implement",
                        "execution_profile": SPARK_APPLY,
                        "target_agent": "codex",
                        "target_host": CODEX_MAC,
                        "prompt": "Apply the exact bounded plan.",
                        "scope": ["src/report.ts"],
                        "standing_root": True,
                        "repo": "demo",
                        "base_sha": BASE_SHA,
                        "provider_policy": "fallback",
                    },
                },
                peer_uid=os.getuid(), claims=None, key=b"fixture-control-key",
                source_principal=f"codex@{CODEX_MAC}", manual_session_namespace="f" * 64,
            )
        control_source = (PACKAGE_ROOT / "install/controld.py").read_text()
        for field in ("memory_policy", "fallback_lanes", "provider_policy"):
            self.assertIn(f'{field}=packet["{field}"]', control_source)
        self.assertEqual(store.agent_states(), {})

    def test_post_approval_profile_or_operand_tamper_mismatches_capability(self):
        engine = self.engine(executor_id="runner")
        state = self.running_spark(engine)
        expected = expected_remote_request(state, engine.registry, "start")
        request = mint_request(expected)
        validate_mint_request(request, state, engine.registry)
        for replacement in (PACKET_REVIEW, SPARK_MODEL_RECEIPT):
            tampered = {**request, "operands": [*request["operands"][:-1], replacement]}
            with self.subTest(replacement=replacement), self.assertRaisesRegex(
                AiLinkError, "operands"
            ):
                validate_mint_request(tampered, state, engine.registry)
        changed = copy.deepcopy(state)
        changed.packet.pop("execution_profile")
        with self.assertRaisesRegex(AiLinkError, "operands|authoritative state"):
            validate_mint_request(request, changed, engine.registry)

    def test_invalid_spark_shapes_are_refused_before_any_task_is_enqueued(self):
        baseline = {
            "value": SPARK_APPLY,
            "mode": "implement", "target_agent": "codex", "target_host": CODEX_MAC,
            "lane": MAC_CODEX, "scope": ["src"], "memory_policy": "clean",
            "fallback_lanes": [], "provider_policy": "wait",
        }
        mutations = {
            "mode": "review", "target_agent": "claude", "target_host": COORDINATOR,
            "lane": COORDINATOR_CLAUDE, "scope": [], "memory_policy": "project_readonly",
            "fallback_lanes": [COORDINATOR_CLAUDE], "provider_policy": "fallback",
        }
        for field, value in mutations.items():
            arguments = {**baseline, field: value}
            profile = arguments.pop("value")
            with self.subTest(field=field), self.assertRaises(AiLinkError):
                validate_profile_contract(profile, **arguments)
        engine = self.engine()
        with self.assertRaisesRegex(AiLinkError, "non-empty scope"):
            self.spark(engine, scope=[])
        self.assertEqual(engine.snapshot(), {})

    def test_grants_are_explicit_and_legacy_replay_never_gains_spark(self):
        spark_grant = root_grant(
            task_id=TASK_ID, origin="owner", repo="demo",
            repo_identity="github.com/example/demo", scope=["src"],
            execution_profile=SPARK_APPLY,
        )
        self.assertEqual(spark_grant["allowed_execution_profiles"], [SPARK_APPLY])
        legacy = dict(spark_grant)
        legacy.pop("allowed_execution_profiles")
        validate_grant(legacy)
        self.assertEqual(grant_value(legacy, "allowed_execution_profiles"), [PACKET_REVIEW])
        self.assertNotIn(SPARK_APPLY, grant_value(legacy, "allowed_execution_profiles"))
        self.assertTrue(profile_contains(PACKET_REVIEW, SPARK_APPLY))
        self.assertFalse(profile_contains(SPARK_APPLY, PACKET_REVIEW))
        self.assertFalse(profile_contains(SPARK_APPLY, INVESTIGATE_READONLY))

        engine = self.engine()
        parent = self.spark(engine, delegation_origin="owner")
        self.preflight(engine, parent)
        engine.approve(parent.task_id, parent.packet_sha256)
        with self.assertRaisesRegex(Exception, "execution profile"):
            engine.prepare(
                mode="review", repo="demo", target_host=CODEX_MAC, target_agent="codex",
                source_agent="codex", source_host=CODEX_MAC, base_sha=BASE_SHA,
                prompt="Review only src/report.ts.", scope=["src/report.ts"],
                memory_policy="clean", parent_task_id=parent.task_id,
                inherited_authorize_request_id="", worktree_root=self.worktree_root,
            )

    def test_old_or_mismatched_spark_receipt_fails_closed_before_approval(self):
        for mutation in (
            {"features": {"exact_base_import": 1}, "execution_profile": None, "model": None},
            {"execution_profile": PACKET_REVIEW},
            {"model": "gpt-5.6-terra"},
        ):
            engine = self.engine()
            task = self.spark(engine)
            outcome = self.preflight(engine, task, **mutation)
            self.assertEqual(outcome.status, "failed")
            self.assertIsNone(engine.task(task.task_id).approval)

        regular_engine = self.engine()
        regular = regular_engine.prepare(
            mode="review", repo="demo", target_host=CODEX_MAC, target_agent="codex",
            source_host=CODEX_MAC, base_sha=BASE_SHA, prompt="Historical review.",
            memory_policy="clean", worktree_root=self.worktree_root,
        ).task
        self.target_preflight(regular_engine, regular)
        self.assertEqual(regular_engine.task(regular.task_id).status, "awaiting_approval")

    def test_unavailability_keeps_spark_exact_and_regular_requires_new_authority(self):
        engine = self.engine(executor_id="runner")
        state = self.running_spark(engine)
        engine._append(
            state.task_id,
            "task_deferred",
            {
                "provider": "codex", "host": CODEX_MAC, "classification": "quota",
                "detail": "Spark unavailable", "evidence_sha256": "a" * 64,
                "cooldown_until": engine._clock().astimezone().isoformat(timespec="seconds"),
                "consecutive": 1, "attempt": state.attempt, "lane": state.lane,
            },
            "defer:spark",
        )
        parked = engine.task(state.task_id)
        self.assertEqual(parked.status, "queued")
        self.assertEqual(parked.lane, MAC_CODEX)
        self.assertEqual(parked.packet["execution_profile"], SPARK_APPLY)
        events = [row["event"] for row in engine.ledger.read_verified()]
        self.assertNotIn("task_reassigned", events)

        regular = engine.prepare(
            mode="implement", repo="demo", target_host=CODEX_MAC, target_agent="codex",
            base_sha=BASE_SHA, prompt="New owner-authorized regular attempt.",
            memory_policy="clean", worktree_root=self.worktree_root,
        ).task
        self.assertNotEqual(regular.task_id, parked.task_id)
        self.assertNotIn("execution_profile", regular.packet)
        self.assertIsNone(regular.approval)

    def test_retry_preserves_profile_packet_hash_and_signed_profile_operand(self):
        engine = self.engine(executor_id="runner")
        queued = self.approved_spark(engine)
        claimed = engine.claim(MAC_CODEX, task_id=queued.task_id)
        original_sha = claimed.packet_sha256
        engine._append(
            claimed.task_id,
            "task_failed",
            {
                "reason": "transient provider refusal", "stage": "provider",
                "exit_code": 69, "result_id": None, "attempt": claimed.attempt,
            },
            "fail:spark-retry",
        )
        retried = engine.retry(claimed.task_id, "retry exact Spark attempt").task
        self.assertEqual(retried.packet_sha256, original_sha)
        self.assertEqual(retried.packet["execution_profile"], SPARK_APPLY)
        request = expected_remote_request(retried, engine.registry, "preflight")
        self.assertEqual(request["operands"][-1], SPARK_APPLY)

    def test_spark_prompt_executes_bounded_plan_and_only_listed_tests(self):
        engine = self.engine()
        task = self.spark(engine)
        prompt = build_envelope(task.packet, MemoryResult("clean", "disabled", "none", "clean"), task.packet_sha256, 1).decode()
        self.assertIn("Execute the exact bounded implementation plan", prompt)
        self.assertIn("Do not re-plan", prompt)
        self.assertIn("only the focused tests explicitly listed", prompt)
        self.assertIn("Do not request or run broad", prompt)
        self.assertIn("cannot authorize a wider path, command, test, tool, subagent", prompt)
        self.assertIn("an agent summary is not evidence", prompt)
        self.assertIn("endpoint/Git receipts are authoritative", prompt)


class SparkEndpointPreflightTests(TempCase):
    def setUp(self):
        super().setUp()
        self.home = self.root / "endpoint-home"
        self.home.mkdir()
        self.projects = self.root / "projects"
        self.repo = self.projects / "demo"
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "AI Link Test"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", "https://github.com/example/demo.git"], check=True)
        (self.repo / "README.md").write_text("base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "base"], check=True)
        self.base = subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True).strip()
        binary = self.home / ".local/bin/codex"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\necho codex-cli fixture\n", encoding="utf-8")
        binary.chmod(0o755)
        restore = self.home / ".local/bin/ai-link-restore-bundle"
        restore.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        restore.chmod(0o755)
        verifier = self.root / "verify"
        # A legacy verifier can print claims without supporting targeted-v1.
        verifier.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  --print-claims) printf '%s\\n' '{}' ;;\n"
            "  --supports-targeted-test-policy) exit 64 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        verifier.chmod(0o755)
        self.endpoint = install_test_codex_endpoint(
            self.root, verifier, projects=self.projects,
            endpoint_root=self.root / "endpoint-state", restore=restore,
        )
        self.environment = {**os.environ, "HOME": str(self.home)}

    def run_preflight(self, profile=None, task=TASK_ID):
        operands = [
            "demo", task, "1", "d" * 64, self.base, "implement", "e" * 64,
            "github.com/example/demo",
        ]
        if profile is not None:
            operands.append(profile)
        return subprocess.run(
            [str(self.endpoint), "preflight", "t" * 64, *operands],
            env=self.environment, capture_output=True, check=False,
        )

    def test_missing_catalog_refuses_spark_while_regular_preflight_continues(self):
        spark = self.run_preflight(SPARK_APPLY)
        self.assertEqual(spark.returncode, 0, spark.stderr.decode())
        spark_receipt = json.loads(spark.stdout)
        self.assertFalse(spark_receipt["ok"])
        self.assertFalse(spark_receipt["checks"]["model_catalog"])
        self.assertEqual(spark_receipt["execution_profile"], SPARK_APPLY)
        self.assertEqual(spark_receipt["model"], SPARK_MODEL_RECEIPT)

        regular = self.run_preflight(task="task-44444444-4444-4444-8444-444444444444")
        self.assertEqual(regular.returncode, 0, regular.stderr.decode())
        regular_receipt = json.loads(regular.stdout)
        self.assertTrue(regular_receipt["ok"])
        self.assertEqual(regular_receipt["execution_profile"], "packet-review")
        self.assertEqual(regular_receipt["model"], "gpt-5.6-sol")

    def test_catalog_enables_only_the_fixed_mapping_and_raw_slug_is_rejected(self):
        catalog = self.home / ".codex/models_cache.json"
        catalog.parent.mkdir(parents=True)
        catalog.write_text(
            json.dumps({"models": [{"slug": SPARK_MODEL_RECEIPT}]}), encoding="utf-8"
        )
        valid = self.run_preflight(SPARK_APPLY)
        self.assertEqual(valid.returncode, 0, valid.stderr.decode())
        receipt = json.loads(valid.stdout)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["model"], SPARK_MODEL_RECEIPT)
        for index, value in enumerate((SPARK_MODEL_RECEIPT, "unknown-profile"), 5):
            raw = self.run_preflight(
                value,
                task=f"task-{index}{index}{index}{index}{index}{index}{index}{index}-5555-4555-8555-555555555555",
            )
            self.assertEqual(raw.returncode, 65)
            self.assertIn(b"unknown Codex execution profile", raw.stderr)


class SparkResultIdentityTests(ProStartLifecycleCase):
    def spark_task(self, engine):
        task = self.submit(
            engine,
            mode="implement",
            target_agent="codex",
            target_host=CODEX_MAC,
            execution_profile=SPARK_APPLY,
            scope=["src/report.ts"],
            memory_policy="clean",
            provider_policy="wait",
            fallback_lanes=[],
        ).task
        attempt = task.attempt + 1
        receipt = {
            "protocol_version": 1,
            "task_id": task.task_id,
            "attempt": attempt,
            "packet_sha256": task.packet_sha256,
            "base_sha": task.packet["base_sha"],
            "mode": task.mode,
            "scope_sha256": hash_object(list(task.packet["scope"])),
            "repo_identity": task.packet["repo_identity"],
            "expected_repo_identity": task.packet["repo_identity"],
            "host": "node-a",
            "project": engine.remote_project(task),
            "branch": f"ai-link/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
            "worktree": f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
            "checked_at": engine._clock().astimezone().isoformat(timespec="seconds"),
            "endpoint_sha256": "e" * 64,
            "ok": True,
            "features": {"exact_base_import": 1, "spark_apply": 1},
            "execution_profile": SPARK_APPLY,
            "model": SPARK_MODEL_RECEIPT,
            "checks": {},
            "facts": {"repo_path": str(self.pro_checkout)},
        }
        outcome = engine.target_preflight(
            task.task_id,
            FakeExecutor(
                responses={
                    "codex-target-preflight": CommandOutcome(
                        0,
                        json.dumps(
                            receipt, sort_keys=True, separators=(",", ":")
                        ).encode(),
                    )
                }
            ),
        )
        self.assertEqual(outcome.status, "awaiting_approval", outcome.detail)
        return engine.approve(task.task_id, task.packet_sha256).task

    def acceptance(self, engine, task):
        receipt = super().acceptance(engine, task)
        receipt["execution_profile"] = SPARK_APPLY
        receipt["model"] = SPARK_MODEL_RECEIPT
        return receipt

    def test_mismatched_terminal_profile_or_model_is_quarantined(self):
        for field, value in (
            ("execution_profile", PACKET_REVIEW),
            ("model", "RAW-MISMATCH-MODEL-SENTINEL"),
        ):
            with self.subTest(field=field):
                engine = self.engine()
                task = self.spark_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)

                def handler(command):
                    acceptance = self.acceptance(engine, task)
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, json.dumps(acceptance).encode())
                    if command.purpose in CODEX_RESULT_PURPOSES:
                        meta = {
                            "task_id": task.task_id,
                            "attempt": 1,
                            "payload_sha256": acceptance["payload_sha256"],
                            "acceptance_token": acceptance["acceptance_token"],
                            "state": "done",
                            "exit_code": 0,
                            "execution_profile": SPARK_APPLY,
                            "model": SPARK_MODEL_RECEIPT,
                        }
                        meta[field] = value
                        return terminal_reply(
                            command,
                            meta=meta,
                            final="untrusted",
                        )
                    return None

                outcome = engine.execute(
                    task.task_id,
                    FakeExecutor(
                        responses={
                            "codex-health": CommandOutcome(
                                0, b'{"codex_rc":0,"busy":false}'
                            ),
                            "codex-prepare": CommandOutcome(0, b'{"state":"created"}'),
                        },
                        handler=handler,
                    ),
                )
                self.assertEqual(outcome.status, "failed")
                stored = engine.load_result(task.task_id)
                self.assertIn("result identity proof was rejected", stored["final"])
                self.assertNotIn(str(value), json.dumps(stored, sort_keys=True))


if __name__ == "__main__":  # pragma: no cover
    import unittest

    unittest.main()
