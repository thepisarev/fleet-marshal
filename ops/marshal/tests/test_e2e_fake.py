"""Fake end-to-end flows.

These drive the whole protocol through fake adapters: no Claude session, no SSH,
no worker, no Codex. They prove the orchestration, the boundaries and the
recorded evidence; they are explicitly *not* a live end-to-end run, which stays
gated behind an operator-run live checklist.
"""

from __future__ import annotations

import hashlib
import json
import os
import resource
import sys
import tracemalloc
import unittest
from dataclasses import replace
from pathlib import Path

from fleet_marshal.adapters import CommandOutcome, FakeExecutor, LiveExecutor, PlanExecutor
from fleet_marshal.adapters.base import Command, FileInput, build_command
from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.adapters.kzc_claude import ALLOWED, FORBIDDEN, KzcClaudeAdapter as ClaudeAdapter, session_title
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import AiLinkError, ControlTransportError, NotEnabledError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS, legacy_route
from fleet_marshal.prompts import build_review_packet
from fleet_marshal.resultfile import parse_result_file
from fleet_marshal.util import hash_object, sha256_text

from .harness import CODEX_RESULT_PURPOSES, OTHER_SHA, TempCase, terminal_reply


COORDINATOR_BIN = Path(INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]].wrapper).name
MAC_ENDPOINT = LEGACY_ENDPOINTS[MAC_CODEX]


def rss_bytes(who: int) -> int:
    value = resource.getrusage(who).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


def file_sha256(path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class CodexToClaudeFlowTests(TempCase):
    """Codex on a macOS node asks Claude on the coordinator to implement a change."""

    def test_the_whole_flow_from_a_codex_request_to_a_persisted_commit(self):
        engine = self.engine()
        submitted = self.submit(
            engine,
            source_agent="codex",
            source_host="node-a",
            target_host=COORDINATOR,
            prompt="Implement pagination for the advisor list.",
        )
        task = submitted.task
        self.assertEqual(task.status, "prepared")

        # A Codex-triggered run cannot start without the owner.
        engine.request_approval(task.task_id, requested_by="codex")
        self.assertEqual(engine.task(task.task_id).status, "awaiting_approval")
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE))

        engine.approve(task.task_id, task.packet_sha256)
        claimed = engine.claim(COORDINATOR_CLAUDE)
        self.assertEqual(claimed.task_id, task.task_id)

        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "completed")

        final = engine.task(task.task_id)
        self.assertEqual(final.result["result_sha"], OTHER_SHA)
        self.assertEqual(final.result["branch"], task.packet["branch"])
        self.assertEqual(final.session["adapter"], ClaudeAdapter.name)
        stored = engine.load_result(task.task_id)
        self.assertIn("regression test", stored["final"])

    def test_the_prompt_is_delivered_on_stdin_and_never_as_an_argument(self):
        engine = self.engine()
        hostile = "Fix $(id) `whoami`; rm -rf / --no-preserve-root\nand a second line"
        claimed = self.claimed(engine, prompt=hostile)
        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)

        delivery = [call for call in executor.calls if call.purpose == "deliver-prompt"]
        self.assertEqual(len(delivery), 1)
        command = delivery[0]
        self.assertEqual(list(command.argv[:2]), [COORDINATOR_BIN, "deliver"])
        self.assertIsNotNone(command.stdin)
        self.assertIn(hostile, command.stdin.decode("utf-8"))
        for item in command.argv:
            self.assertNotIn("rm -rf", item)
            self.assertNotIn("$(", item)
            self.assertNotIn("\n", item)

    def test_no_command_can_stop_or_interrupt_a_live_session(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)
        issued = {tuple(call.argv) for call in executor.calls}
        for argv in issued:
            self.assertNotIn("stop", argv)
            self.assertNotIn("interrupt", argv)
            self.assertNotIn("kill", argv)
        for forbidden in (
            "stop",
            "interrupt",
            "attach",
            "key",
            "control-send",
            "accept-workspace-trust",
            "classify-tui",
        ):
            with self.assertRaises(AiLinkError):
                build_command(
                    "hostile",
                    [COORDINATOR_BIN, forbidden, "s-1"],
                    verb=forbidden,
                    allowlist=ALLOWED,
                    forbidden=FORBIDDEN,
                )

    def test_the_session_title_is_derived_from_the_task_id(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)
        start = [call for call in executor.calls if call.purpose == "start-session"][0]
        # The coordinator-side agent derives the title from the task ID.
        self.assertEqual(list(start.argv[:2]), [COORDINATOR_BIN, "start"])
        self.assertIn(claimed.task_id, start.argv)
        self.assertIn(claimed.packet["worktree"], start.argv)
        self.assertEqual(session_title(claimed.task_id), f"ai-link-{claimed.task_id[5:]}")

    def test_terminal_output_is_never_the_authority_for_a_result(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        # The session claims success on the terminal, but writes no result file.
        executor = self.coordinator_executor()
        executor.responses["inspect-session"] = CommandOutcome(
            0, b'{"active":false,"status":"completed","result":"all done, merged to main"}'
        )
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        self.assertIn(
            "ended without writing", engine.task(claimed.task_id).failure["reason"]
        )

    def test_a_result_file_bound_to_another_packet_is_refused(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        target = self.write_result_file(claimed)
        value = json.loads(target.read_text())
        value["packet_sha256"] = "f" * 64
        target.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(AiLinkError) as raised:
            engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertIn("bound to a different packet", str(raised.exception))

    def test_an_implement_result_without_a_commit_is_refused(self):
        with self.assertRaises(AiLinkError) as raised:
            parse_result_file(
                json.dumps(
                    {
                        "schema_version": 2,
                        "task_id": "task-00000000-0000-4000-8000-000000000000",
                        "packet_sha256": "0" * 64,
                        "generation": 1,
                        "status": "completed",
                        "commit": None,
                        "branch": "ai-link/x",
                        "diff_sha256": None,
                        "report": "done",
                        "questions": [],
                        "worker_receipts": [],
                        "exit_code": 0,
                    }
                ).encode(),
                task_id="task-00000000-0000-4000-8000-000000000000",
                packet_sha256="0" * 64,
                mode="implement",
                generation=1,
            )
        self.assertIn("must return the commit", str(raised.exception))

    def test_legacy_result_without_provenance_fields_still_parses(self):
        value = {
            "schema_version": 2,
            "task_id": "task-00000000-0000-4000-8000-000000000000",
            "packet_sha256": "0" * 64,
            "generation": 1,
            "status": "completed",
            "commit": None,
            "branch": None,
            "diff_sha256": None,
            "report": "review complete",
            "questions": [],
            "worker_receipts": [],
            "exit_code": 0,
        }
        parsed = parse_result_file(
            json.dumps(value).encode(),
            task_id=value["task_id"],
            packet_sha256=value["packet_sha256"],
            mode="review",
            generation=1,
        )
        self.assertEqual(parsed["changed_paths"], [])
        self.assertEqual(parsed["tests"], [])


class QuestionFlowTests(TempCase):
    def test_a_destructive_request_becomes_a_waiting_question(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(
            claimed,
            status="question",
            commit=None,
            questions=[
                {
                    "kind": "destructive_request",
                    "text": "The fix needs a migration that drops advisor_cache. Proceed?",
                }
            ],
        )
        outcome = engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(outcome.status, "waiting")

        state = engine.task(claimed.task_id)
        self.assertEqual(state.status, "waiting")
        self.assertEqual(len(state.open_questions()), 1)
        question = state.open_questions()[0]
        self.assertEqual(question.kind, "destructive_request")

        # The diagnostics from the interrupted round are already durable.
        self.assertIn("advisor_cache", engine.load_result(claimed.task_id)["final"])

        engine.answer(claimed.task_id, question.question_id, "No. Keep the table, add an index.")
        resumed = engine.task(claimed.task_id)
        self.assertEqual(resumed.status, "queued")
        self.assertEqual(resumed.questions[question.question_id].answer[:3], "No.")

        # Questions release provider capacity.  The answer-driven reclaim
        # adopts the preserved attempt before the existing session is polled.
        reclaimed = engine.claim(COORDINATOR_CLAUDE, task_id=claimed.task_id)
        self.assertIsNotNone(reclaimed)
        assert reclaimed is not None
        self.assertEqual(reclaimed.attempt, claimed.attempt)

        executor = self.coordinator_executor()
        resumed_poll = engine.execute(claimed.task_id, executor)
        self.assertEqual(resumed_poll.status, "running")
        # The answer was delivered on stdin, to the existing session.
        deliveries = [call for call in executor.calls if call.purpose == "deliver-prompt"]
        self.assertEqual(len(deliveries), 1)
        self.assertIn("The owner answered", deliveries[0].stdin.decode("utf-8"))
        self.assertIn("result generation 2", deliveries[0].stdin.decode("utf-8"))

        self.write_result_file(claimed, generation=2)
        final_executor = self.coordinator_executor()
        final = engine.execute(claimed.task_id, final_executor)
        self.assertEqual(final.status, "completed")
        self.assertEqual(
            [call for call in final_executor.calls if call.purpose == "deliver-prompt"], []
        )
        self.assertIn("Keep the table", deliveries[0].stdin.decode("utf-8"))
        # No second session was created for the resumed round.
        self.assertEqual(
            [call for call in executor.calls if call.purpose == "start-session"], []
        )
        self.assertEqual(len(engine.task(claimed.task_id).results), 2)

    def test_a_completion_with_open_questions_is_impossible(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(
            claimed,
            status="question",
            commit=None,
            questions=[{"kind": "clarification", "text": "Which branch should this target?"}],
        )
        engine.execute(claimed.task_id, self.coordinator_executor())
        state = engine.task(claimed.task_id)
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(AiLinkError):
                txn.append(
                    "task_completed",
                    claimed.task_id,
                    {
                        "result_id": state.latest_result()["result_id"],
                        "result_sha": None,
                        "branch": None,
                        "diff_sha256": None,
                        "report_sha256": sha256_text("x"),
                        "exit_code": 0,
                        "memory_disclosure": "none",
                        "receipt_ids": [],
                    },
                    "sneaky:1",
                )


class ClaudeToCodexFlowTests(TempCase):
    """Claude on the coordinator asks Codex on the macOS node for an independent review."""

    def review_task(self, engine, **overrides):
        values = dict(
            mode="review",
            prompt="Review this comparator change for correctness and races.",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_agent="claude",
            source_host=COORDINATOR,
            memory_policy="clean",
        )
        values.update(overrides)
        outcome = self.submit(engine, **values)
        self.target_preflight(engine, outcome.task)
        engine.approve(outcome.task.task_id, outcome.task.packet_sha256)
        return engine.claim(MAC_CODEX)

    def codex_executor(
        self, task, final="1. The comparator is not stable. ...", exit_code=0, **extra
    ):
        """The durable endpoint's answers, as `ai-link-remote` would return them."""
        packet = build_review_packet(task.packet, task.packet_sha256)
        project = task.target_preflight["binding_facts"]["project"]
        binding = legacy_route(MAC_CODEX).binding_fields()
        binding["node_authority_epoch"] = binding.pop("authority_epoch")
        binding = {key: (None if value == "" else value) for key, value in binding.items()}
        capability = {
            "jti": "a" * 64,
            "token_sha256": "b" * 64,
            "lease_id": task.lease["lease_id"],
            "lease_owner": task.lease["lease_owner"],
            **binding,
        }
        plan = {
            "provider": "codex",
            "project": project,
            "task_id": task.task_id,
            "attempt": task.attempt,
            "payload_sha256": hashlib.sha256(packet).hexdigest(),
            "mode": "read-only",
            "binding": {
                key: capability[key]
                for key in (
                    "endpoint", "node_id", "instance_id", "lane", "profile",
                    "target_agent", "inventory_generation", "route_generation",
                    "node_authority_epoch",
                )
            },
        }
        acceptance = {
            "state": "accepted",
            "task_id": task.task_id,
            "project": project,
            "attempt": task.attempt,
            "payload_sha256": hashlib.sha256(packet).hexdigest(),
            "plan_sha256": hash_object(plan),
            "acceptance_token": "e" * 64,
            "mode": "read-only",
            "host": "node-a",
            "capability": capability,
        }
        identity = {
            "task_id": task.task_id,
            "attempt": task.attempt,
            "payload_sha256": hashlib.sha256(packet).hexdigest(),
            "acceptance_token": "e" * 64,
        }
        meta = {
            **identity,
            "acceptance": acceptance,
            "mode": "read-only",
            "exit_code": exit_code,
            "started_at": "2026-08-12T12:00:00Z",
            "finished_at": "2026-08-12T12:05:00Z",
        }

        responses = {
            "codex-health": CommandOutcome(0, b'{"codex_rc":0,"busy":false}'),
            # The endpoint's own answer to "is it still going?" — the poll that
            # keeps a detached run from being started twice.
            "codex-start": CommandOutcome(0, json.dumps(acceptance).encode()),
            "codex-status": CommandOutcome(
                0, json.dumps({"state": "running", "acceptance": acceptance}).encode()
            ),
        }
        responses.update(extra)

        def endpoint(command):
            if command.purpose in CODEX_RESULT_PURPOSES and command.purpose not in responses:
                return terminal_reply(command, meta=meta, final=final, transport_stderr=b"endpoint diagnostic\n")
            return None

        return FakeExecutor(responses=responses, handler=endpoint)

    def test_a_review_runs_through_the_durable_endpoint_and_is_persisted(self):
        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(claimed)
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "completed")
        stored = engine.load_result(claimed.task_id)
        self.assertIn("not stable", stored["final"])

        start = [call for call in executor.calls if call.purpose == "codex-start"][0]
        self.assertEqual(list(start.argv[:4]), ["ai-link-remote", "codex", MAC_ENDPOINT, "start"])
        self.assertIn("Review this comparator", start.stdin.decode("utf-8"))
        # The manifest and chunks read the macOS node's persisted result.
        self.assertIn("codex-get", [call.purpose for call in executor.calls])

    def test_broker_reply_lost_after_acceptance_does_not_restart_codex(self):
        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(claimed)
        original = engine._record_provider_acceptance
        def lost_reply(*args, **kwargs):
            original(*args, **kwargs)
            raise ControlTransportError("lost broker reply after acceptance")
        engine._record_provider_acceptance = lost_reply
        with self.assertRaises(ControlTransportError):
            engine.execute(claimed.task_id, executor)
        state = engine.task(claimed.task_id)
        self.assertTrue(state.prompt_accepted)
        self.assertEqual(state.status, "running")
        self.assertFalse(state.results)
        engine._record_provider_acceptance = original
        engine.execute(claimed.task_id, executor)
        self.assertEqual(engine.task(claimed.task_id).status, "completed")
        self.assertEqual(engine.task(claimed.task_id).attempt, claimed.attempt)
        self.assertEqual(sum(c.purpose == "codex-start" for c in executor.calls), 1)

    def test_the_endpoint_is_told_the_directory_name_not_the_repository_name(self):
        """The checkout directory can differ from the registry name."""
        renamed = self.root / "sample-checkout"
        registry = json.loads(self.registry_path.read_text())
        host = registry["repositories"]["demo"]["hosts"][CODEX_MAC]
        Path(host["path"]).rename(renamed)
        host["path"] = str(renamed)
        self.registry_path.write_text(json.dumps(registry))

        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(claimed)
        engine.execute(claimed.task_id, executor)
        start = [call for call in executor.calls if call.purpose == "codex-start"][0]
        self.assertIn("sample-checkout", start.argv)
        self.assertNotIn("demo", start.argv, "the repository name is not a directory name")

    def test_the_review_never_opens_a_raw_ssh_path(self):
        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(claimed)
        engine.execute(claimed.task_id, executor)
        for call in executor.calls:
            self.assertEqual(tuple(call.argv[:3]), ("ai-link-remote", "codex", MAC_ENDPOINT))
            for item in call.argv[3:]:
                self.assertNotIn("ssh", item)
                self.assertNotIn(";", item)

    def test_a_broken_transport_is_recovered_from_endpoint_storage(self):
        """`start` loses its connection; `get` still returns the finished answer."""
        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(
            claimed,
            final="the finished review",
            **{"codex-start": CommandOutcome(255, b"", b"client_loop: send disconnect")},
        )
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "completed")
        self.assertIn("the finished review", engine.load_result(claimed.task_id)["final"])

    def test_an_accepted_task_without_a_persisted_result_keeps_running(self):
        engine = self.engine()
        claimed = self.review_task(engine)
        executor = self.codex_executor(
            claimed,
            **{
                "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                "codex-get": CommandOutcome(69, b"", b"no persisted result"),
            }
        )
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "running")
        self.assertEqual(engine.task(claimed.task_id).status, "running")
        with self.assertRaises(AiLinkError):
            engine.load_result(claimed.task_id)

        completed = self.codex_executor(
            claimed, final="finished after the disconnect"
        )
        completed.responses["codex-health"] = CommandOutcome(75, b"", b"network down")
        final = engine.execute(claimed.task_id, completed)
        self.assertEqual(final.status, "completed")
        purposes = [call.purpose for call in completed.calls]
        self.assertNotIn("codex-health", purposes)
        self.assertNotIn("codex-start", purposes)
        self.assertIn("finished after the disconnect", engine.load_result(claimed.task_id)["final"])

    def test_codex_implementation_on_macos_runs_through_the_durable_endpoint(self):
        adapter = CodexProAdapter()
        task_id = "task-00000000-0000-4000-8000-000000000000"
        plan = adapter.describe_plan(
            mode="implement",
            packet=b"implement the fix",
            project="demo",
            task_id=task_id,
            base_sha="a" * 40,
        )
        self.assertIsNone(plan.pending_extension)
        self.assertEqual(
            [step.purpose for step in plan.commands()],
            ["codex-health", "codex-prepare", "codex-start", "codex-get"],
        )
        prepare = [step for step in plan.commands() if step.purpose == "codex-prepare"][0]
        self.assertEqual(prepare.argv[-1], "a" * 40)
        start = [step for step in plan.commands() if step.purpose == "codex-start"][0]
        self.assertIn("--write", start.argv)
        self.assertEqual(start.stdin, b"implement the fix")
        self.assertIn(hashlib.sha256(b"implement the fix").hexdigest(), start.argv)
        for command in plan.commands():
            self.assertEqual(tuple(command.argv[:3]), ("ai-link-remote", "codex", MAC_ENDPOINT))
            for token in command.argv[3:]:
                for forbidden in ("ssh", "merge", "push", "rebase", ";", "&&"):
                    self.assertNotIn(forbidden, token)

    def test_a_codex_write_result_must_be_vouched_for_by_the_endpoint(self):
        adapter = CodexProAdapter()
        good = {
            "mode": "write",
            "base": "a" * 40,
            "base_is_ancestor": True,
            "worktree_dirty": False,
            "commit": "b" * 40,
            "branch_matches": True,
            "single_non_merge_commit": True,
            "exact_base_parent": True,
            "scope_ok": True,
            "scope_violations": [],
            "commit_count": 1,
            "changed_paths": ["src/fix.py"],
            "changed_paths_complete": True,
            "changed_path_count": 1,
            "committed_generated_paths": [],
            "recovery_patch_complete": True,
            "finalizer_preserved_patch": True,
            "diff_sha256": "d" * 64,
        }
        self.assertEqual(adapter.verify_write_result(good, base_sha="a" * 40)["commit"], "b" * 40)
        self.assertEqual(adapter.verify_write_result(good, base_sha="a" * 40, scope=["src"]), good)
        for scope in ([], ["sr"], ["other"]):
            with self.subTest(scope=scope), self.assertRaisesRegex(AiLinkError, "approved scope"):
                adapter.verify_write_result(good, base_sha="a" * 40, scope=scope)
        for broken, expected in (
            ({**good, "base": "c" * 40}, "not the approved"),
            ({**good, "base_is_ancestor": False}, "does not descend"),
            ({**good, "worktree_dirty": True}, "uncommitted changes"),
            ({**good, "commit": ""}, "no usable commit"),
            ({**good, "commit": "a" * 40}, "base unchanged"),
            ({**good, "mode": "read-only"}, "expected a writing result"),
            ({**good, "branch_matches": False}, "task branch"),
            ({**good, "commit_count": 2}, "commit count"),
            ({**good, "single_non_merge_commit": False}, "non-merge commit"),
            ({**good, "exact_base_parent": False}, "approved base"),
            ({**good, "scope_ok": False}, "approved scope"),
            ({**good, "scope_violations": ["outside.txt"]}, "out-of-scope"),
            ({**good, "recovery_patch_complete": False}, "truncated"),
            ({**good, "finalizer_preserved_patch": False}, "changed the preserved"),
            ({**good, "committed_generated_paths": ["__pycache__/x.pyc"]}, "bytecode"),
            ({**good, "changed_paths": []}, "changed-path evidence"),
            ({**good, "changed_paths_complete": False}, "changed-path evidence"),
            ({**good, "changed_path_count": 2}, "changed-path evidence"),
            ({**good, "changed_paths": ["z.py", "a.py"]}, "changed-path evidence"),
            ({**good, "diff_sha256": "bad"}, "patch digest"),
        ):
            with self.assertRaises(AiLinkError) as raised:
                adapter.verify_write_result(broken, base_sha="a" * 40)
            self.assertIn(expected, str(raised.exception))

    def test_a_codex_handoff_restore_is_bound_to_archive_bundle_and_exact_bytes(self):
        adapter = CodexProAdapter()
        task_id = "task-00000000-0000-4000-8000-000000000000"
        document = b'{"schema_version":1}'
        document_sha = hashlib.sha256(document).hexdigest()
        command = adapter.restore_bundle(
            "demo",
            task_id,
            2,
            "a" * 64,
            document,
            archive_sha256="b" * 64,
            bundle_sha256="c" * 64,
            bundle_document_sha256=document_sha,
        )
        self.assertEqual(
            list(command.argv[-3:]), ["b" * 64, "c" * 64, document_sha]
        )
        self.assertEqual(command.stdin, document)
        with self.assertRaises(AiLinkError):
            adapter.restore_bundle(
                "demo",
                task_id,
                2,
                "a" * 64,
                document,
                archive_sha256="b" * 64,
                bundle_sha256="c" * 64,
                bundle_document_sha256="d" * 64,
            )

    def test_a_codex_result_is_bound_to_the_exact_remote_attempt(self):
        adapter = CodexProAdapter()
        task_id = "task-00000000-0000-4000-8000-000000000000"
        payload_sha = "a" * 64
        good = {
            "task_id": task_id,
            "attempt": 2,
            "payload_sha256": payload_sha,
            "acceptance_token": "b" * 64,
        }
        self.assertIs(
            adapter.verify_endpoint_identity(
                good, task_id=task_id, attempt=2, payload_sha256=payload_sha
            ),
            good,
        )
        for field, value in (
            ("task_id", "task-11111111-1111-4111-8111-111111111111"),
            ("attempt", 1),
            ("payload_sha256", "c" * 64),
            ("acceptance_token", "short"),
        ):
            with self.assertRaises(AiLinkError, msg=field):
                adapter.verify_endpoint_identity(
                    {**good, field: value},
                    task_id=task_id,
                    attempt=2,
                    payload_sha256=payload_sha,
                )

    def test_a_disconnect_is_recovered_by_manifest_not_by_re_running(self):
        adapter = CodexProAdapter()
        task_id = "task-00000000-0000-4000-8000-000000000000"
        payload_sha = hashlib.sha256(b"packet").hexdigest()
        fetch = adapter.fetch_manifest("demo", task_id, 1, payload_sha)
        self.assertEqual(
            list(fetch.argv),
            [
                "ai-link-remote", "codex", MAC_ENDPOINT, "manifest", "demo",
                task_id, "1", payload_sha, "1",
            ],
        )
        self.assertIsNone(fetch.stdin, "manifest must never re-send the packet")


class ExecutorBoundaryTests(TempCase):
    def test_transient_broker_failure_preserves_the_same_attempt(self):
        for method in ("plan_for", "_drive"):
            with self.subTest(method=method):
                engine = self.engine()
                claimed = self.claimed(engine)
                executor = self.coordinator_executor()
                original = getattr(engine, method)
                def unavailable(*_args):
                    raise ControlTransportError("control service did not answer within 20.0s")
                setattr(engine, method, unavailable)
                with self.assertRaises(ControlTransportError):
                    engine.execute(claimed.task_id, executor)
                state = engine.task(claimed.task_id)
                self.assertEqual(state.status, "claimed" if method == "plan_for" else "running")
                self.assertNotIn(claimed.task_id, engine._execution_tokens)
                self.assertFalse(state.results)
                self.assertEqual(state.attempt, claimed.attempt)
                setattr(engine, method, original)
                self.write_result_file(claimed)
                engine.execute(claimed.task_id, executor)
                self.assertEqual(engine.task(claimed.task_id).status, "completed")
                self.assertEqual(engine.task(claimed.task_id).attempt, claimed.attempt)

    def test_claimed_setup_failure_persists_a_result_before_failing(self):
        engine = self.engine()
        claimed = self.claimed(engine)

        def refuse_plan(_state, _memory):
            raise AiLinkError("synthetic setup refusal")

        engine.plan_for = refuse_plan  # type: ignore[method-assign]
        with self.assertRaises(AiLinkError):
            engine.execute(claimed.task_id, FakeExecutor())
        state = engine.task(claimed.task_id)
        self.assertEqual(state.status, "failed")
        self.assertEqual(len(state.results), 1)
        self.assertIn("synthetic setup refusal", engine.load_result(claimed.task_id)["final"])

    def test_the_default_executor_refuses_to_run_anything(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        with self.assertRaises(NotEnabledError) as raised:
            engine.execute(claimed.task_id, PlanExecutor())
        self.assertIn("plan-only executor refuses", str(raised.exception))

    def test_the_live_executor_only_reaches_the_adapter_binaries(self):
        executor = LiveExecutor()
        self.assertEqual(
            executor.BINARIES, (COORDINATOR_BIN, "heavy", "git", "ai-link-remote", "grok")
        )
        # The scheduler can reach the coordinator agent but cannot run a shell
        # or invoke the old session launcher directly.
        for hostile in ("sh", "bash", "ssh", "python3", "rm", "kzc", "sudo"):
            with self.assertRaises(AiLinkError):
                executor.resolve(hostile)

    def test_the_live_environment_is_rebuilt_rather_than_inherited(self):
        executor = LiveExecutor()
        environment = executor.environment()
        self.assertEqual(
            sorted(environment),
            [
                "DBUS_SESSION_BUS_ADDRESS",
                "HOME",
                "LANG",
                "LC_ALL",
                "PATH",
                "TERM",
                "XDG_RUNTIME_DIR",
            ],
        )

    def test_file_stdin_streams_a_large_sparse_document_with_bounded_python_memory(self):
        source = self.root / "large.pack"
        # A sparse file forces the verifier and child process to handle the
        # full byte count of a large handoff archive.
        size = 512_027_841
        descriptor = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            os.ftruncate(descriptor, size)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        # os.open(…, mode) is still filtered through the invoking process'
        # umask.  Release checks deliberately run correctly under a strict
        # 0077 operator umask, so make the receipt's promised mode explicit.
        source.chmod(0o640)
        info = source.stat()
        digest = file_sha256(source)
        command = Command(
            "streaming-fixture",
            ("git", "-c"),
            stdin_file=FileInput(
                source,
                size,
                digest,
                owner_uid=info.st_uid,
                group_gid=info.st_gid,
                mode=0o640,
            ),
            timeout=60,
        )
        executor = LiveExecutor(binaries={"git": "/usr/bin/wc"})
        self_rss_before = rss_bytes(resource.RUSAGE_SELF)
        child_rss_before = rss_bytes(resource.RUSAGE_CHILDREN)
        tracemalloc.start()
        try:
            outcome = executor.run(command)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(outcome.exit_code, 0, outcome.stderr)
        self.assertEqual(int(outcome.stdout.strip()), size)
        self.assertLess(peak, 16 * 1024 * 1024)
        self.assertLess(
            rss_bytes(resource.RUSAGE_SELF) - self_rss_before,
            64 * 1024 * 1024,
        )
        self.assertLess(
            rss_bytes(resource.RUSAGE_CHILDREN) - child_rss_before,
            64 * 1024 * 1024,
        )

    def test_file_stdin_refuses_symlink_hardlink_truncation_and_digest_drift(self):
        source = self.root / "exact.pack"
        source.write_bytes(b"exact pack bytes")
        source.chmod(0o640)
        info = source.stat()
        source_digest = file_sha256(source)
        exact = FileInput(
            source,
            info.st_size,
            source_digest,
            owner_uid=info.st_uid,
            group_gid=info.st_gid,
            mode=0o640,
        )
        executor = LiveExecutor(binaries={"git": "/usr/bin/wc"})
        for label, candidate in (
            ("digest", replace(exact, sha256="0" * 64)),
            ("size", replace(exact, bytes=exact.bytes + 1)),
        ):
            with self.subTest(label=label), self.assertRaises(AiLinkError):
                executor.run(Command(label, ("git", "-c"), stdin_file=candidate))
        symlink = self.root / "symlink.pack"
        symlink.symlink_to(source)
        with self.assertRaises(AiLinkError):
            executor.run(Command("symlink", ("git", "-c"), stdin_file=replace(exact, path=symlink)))
        hardlink = self.root / "hardlink.pack"
        os.link(source, hardlink)
        with self.assertRaises(AiLinkError):
            executor.run(Command("hardlink", ("git", "-c"), stdin_file=exact))

    def test_a_refused_run_records_the_failure_and_keeps_the_task_recoverable(self):
        engine = self.engine()
        claimed = self.claimed(engine, max_attempts=3)
        with self.assertRaises(NotEnabledError):
            engine.execute(claimed.task_id, PlanExecutor())
        state = engine.task(claimed.task_id)
        self.assertEqual(state.status, "failed")
        engine.retry(claimed.task_id, "using the fake executor instead")
        self.assertEqual(engine.task(claimed.task_id).status, "queued")

    def test_the_plan_is_inspectable_without_running_anything(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        memory = engine._memory_for(claimed, PlanExecutor())
        plan = engine.plan_for(claimed, memory)
        purposes = [step.purpose for step in plan.steps]
        self.assertEqual(
            purposes,
            [
                "probe-sessions",
                "start-session",
                "deliver-prompt",
                "inspect-session",
                "read-result",
            ],
        )
        self.assertRegex(plan.sha256(), r"^[0-9a-f]{64}$")
        provision = engine.worktree_plan(claimed)
        self.assertIn("worktree", provision.create_argv())
        self.assertEqual(provision.base_sha, claimed.packet["base_sha"])


class ResumeTests(TempCase):
    def test_existing_ordinary_review_prepares_generation_before_polling_result(self):
        engine = self.engine()
        claimed = self.claimed(
            engine,
            mode="review",
            target_agent="claude",
            target_host=COORDINATOR,
            source_agent="owner",
            source_host=CODEX_MAC,
            memory_policy="clean",
        )
        first = self.coordinator_executor()
        self.assertEqual(engine.execute(claimed.task_id, first).status, "running")
        current = engine.task(claimed.task_id)
        self.assertIsNotNone(current.session)

        second = self.coordinator_executor()
        self.assertEqual(engine.execute(current.task_id, second).status, "running")
        purposes = [call.purpose for call in second.calls]
        self.assertNotIn("start-session", purposes)
        self.assertLess(
            purposes.index("prepare-review-context"),
            purposes.index("read-result"),
        )

    def test_a_transient_claude_poll_failure_is_not_terminal(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        executor = self.coordinator_executor()
        executor.responses["inspect-session"] = CommandOutcome(75, b"", b"temporary timeout")
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "running")
        self.assertEqual(engine.task(claimed.task_id).status, "running")

    def test_an_interrupted_run_resumes_without_duplicating_the_session(self):
        engine = self.engine()
        claimed = self.claimed(engine)

        # First scheduler tick: the session starts and is still working.
        crashing = self.coordinator_executor()
        outcome = engine.execute(claimed.task_id, crashing)
        self.assertEqual(outcome.status, "running")
        session_id = engine.task(claimed.task_id).session["session_id"]

        def memory_must_not_be_rebuilt(_state):
            self.fail("a scheduler poll must reuse the recorded memory receipt")

        engine._memory_for = memory_must_not_be_rebuilt  # type: ignore[method-assign]

        # A later scheduler tick polls the same attempt/session; it does not
        # retry the prompt or consume another attempt.
        current = engine.task(claimed.task_id)
        self.assertEqual(current.attempt, 1)
        self.write_result_file(current)
        second = self.coordinator_executor()
        final = engine.execute(current.task_id, second)
        self.assertEqual(final.status, "completed")
        self.assertEqual(engine.task(claimed.task_id).session["session_id"], session_id)
        self.assertNotIn("start-session", [call.purpose for call in second.calls])

    def test_replaying_execute_after_completion_is_refused(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        with self.assertRaises(AiLinkError) as raised:
            engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertIn("only a claimed or running task executes", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
