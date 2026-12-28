"""The owner-facing CLI, driven as a subprocess against a real Git repository.

These tests use `SubprocessGit` and a throwaway repository, so the registry, the
remote identity, the base SHA and the dirty-state checks are exercised against
real `git` output rather than a fixture.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

from fleet_marshal import cli
from fleet_marshal.cli import build_executor
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE, PUBLIC_PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import AiLinkError, ForbiddenError, UsageError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
from fleet_marshal.prompts import build_review_packet
from fleet_marshal.scheduler import RUNNER_STATUS_FRESH_SECONDS
from fleet_marshal.util import hash_object, now_iso

from .harness import configure_owner_checkout, BASE_SHA, GitRepoCase, PACKAGE_ROOT, TempCase


class StuckAndImplementCliTests(TempCase):
    def test_implement_refuses_missing_brief_and_preserves_task_prefix(self):
        from fleet_marshal.implement_brief import validate_implement_prompt

        for prompt in ("", " ", "fix it", "implement-result", "repository: demo\nscope: src"):
            with self.subTest(prompt=prompt):
                result = self.run_cli("submit", "--mode", "implement", "--base-sha", BASE_SHA, "--prompt", prompt)
                self.assertIn("implement requires a task description", result.stderr)
                self.assertNotEqual(result.returncode, 0)
        validate_implement_prompt("implement", "Task: fix the crash in parser.py on empty input")
        validate_implement_prompt("implement", "Scope: Handle EOF")
        validate_implement_prompt("implement", "Fix EOF")
        validate_implement_prompt("implement", "Preserve sorting when a report has no rows.")
        validate_implement_prompt("review", "Why?")

    def test_stuck_action_uses_exact_question_and_current_permissions(self):
        now = cli.dt.datetime(2026, 12, 3, tzinfo=cli.dt.timezone.utc)
        waiting = {"task_id": "task-question", "status": "waiting",
                   "questions": [{"question_id": "q-0123456789abcdef", "answer": None,
                                  "asked_at": "2026-12-02T23:29:00Z",
                                  "kind": "clarification", "text": "Which report?"}]}
        running = {"task_id": "task-running", "status": "running", "lane": MAC_CODEX,
                   "updated_at": "2026-12-02T23:59:00Z", "last_progress_at": "2026-12-02T21:00:00Z",
                   "lease": {"expires_at": "2026-12-02T23:58:00Z"}}
        nodes = [{"node_id": "node-example", "lane": MAC_CODEX, "state": "draining"}]
        wait, run, node = cli.stuck_entries([waiting, running], nodes, now=now, agent=True, all_mine=True)
        answer = shlex.split(wait["command"])
        self.assertEqual(answer, ["alink", "answer", waiting["task_id"], "q-0123456789abcdef",
                                  "--all-mine", "ТЕКСТ ОТВЕТА"])
        self.assertTrue(cli.build_parser().parse_args(answer[1:]).all_mine)
        self.assertIn("Which report?", wait["reason"])
        self.assertIn("Нет событий выполнения", run["reason"])
        self.assertIn("Аренда просрочена", run["reason"])
        self.assertIn("Занят слот", run["reason"])
        self.assertEqual(run["command"], "alink cancel task-running --all-mine")
        self.assertTrue(node["needs_owner"])
        self.assertEqual(node["command"], "marshal node enable node-example")
        waiting["questions"][0]["kind"] = "destructive_request"
        wait, = cli.stuck_entries([waiting], [], now=now, agent=True, all_mine=True)
        self.assertTrue(wait["needs_owner"])
        self.assertNotIn("--all-mine", wait["command"])
        waiting["questions"][0]["kind"] = "expansion_request"
        wait, = cli.stuck_entries([waiting], [], now=now, agent=True, all_mine=True)
        self.assertIn("только новой задачей", wait["reason"])
        self.assertEqual(shlex.split(wait["command"])[:3], ["alink", "delegate", "codex"])
        self.assertIn("--scope", wait["command"])

    def test_alink_and_marshal_stuck_read_the_same_ledger(self):
        started = cli.dt.datetime.now(cli.dt.timezone.utc) - cli.dt.timedelta(hours=3)
        engine = self.engine(clock=lambda: started)
        with patch("fleet_marshal.ledger.now_iso", return_value=started.isoformat()):
            task = self.claimed(engine)
        for executable in ("alink", "marshal"):
            command = [sys.executable, str(PACKAGE_ROOT / "bin" / executable), "stuck"]
            result = subprocess.run([*command, "--json"], env=self.cli_env(),
                                    cwd=self.root, capture_output=True, text=True, check=True)
            entry, = json.loads(result.stdout)
            self.assertEqual(entry["id"], task.task_id)
            self.assertEqual(entry["command"], f"alink cancel {task.task_id}")
            human = subprocess.run(command, env=self.cli_env(), cwd=self.root,
                                   capture_output=True, text=True, check=True)
            self.assertIn(f"marshal cancel {task.task_id}", human.stdout)

    def test_owner_stuck_lists_preserved_work_from_cleanup_pages(self):
        task_id = "task-00000000-0000-4000-8000-000000000002"
        first = {"task_id": "task-00000000-0000-4000-8000-000000000001",
                 "terminal_cleanup": {"state": "blocked", "terminal_status": "failed",
                                      "detail": "corrupt attempt identity"}}
        blocked = {
            "task_id": task_id,
            "terminal_cleanup": {
                "state": "blocked",
                "terminal_status": "failed",
                "detail": ("terminal cleanup unavailable (exit 69): refusing to clean up "
                           "preserved Codex work; owner salvage is required"),
            },
        }
        config = SimpleNamespace(owner=object(), agent=None)
        owner = object()
        with patch.object(cli, "load_config", return_value=config), \
             patch.object(cli, "build_owner_client", return_value=owner), \
             patch.object(cli, "_owner_json", side_effect=[
                 [], {"lanes": []}, {"tasks": [first], "next_after": first["task_id"]},
                 {"tasks": [blocked], "next_after": None},
             ]) as rpc, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.command_stuck(SimpleNamespace(json=True)), 0)
        self.assertEqual(rpc.call_args_list[-2:], [
            call(owner, "cleanup_blocked", {}), call(owner, "cleanup_blocked", {"after": first["task_id"]}),
        ])
        entry, = json.loads(output.getvalue())
        self.assertEqual(entry["id"], task_id)
        self.assertEqual(entry["command"], f"ai-link salvage {task_id}")
        self.assertIn("через семь дней после завершения задачи", entry["reason"])

    def test_healthy_claim_and_run_never_offer_cancellation(self):
        now = cli.dt.datetime(2026, 12, 3, tzinfo=cli.dt.timezone.utc)
        live = {"task_id": "task-live", "lane": MAC_CODEX,
                "updated_at": "2026-12-02T23:59:00Z",
                "lease": {"expires_at": "2026-12-03T00:05:00Z"}}
        for status in ("claimed", "running"):
            with self.subTest(status=status):
                self.assertEqual(cli.stuck_entries(
                    [{**live, "status": status}], [], now=now, agent=True, all_mine=False), [])
        stalled = {**live, "status": "running", "last_progress_at": "2026-12-02T22:00:00Z"}
        entry, = cli.stuck_entries([stalled], [], now=now, agent=True, all_mine=False)
        self.assertIn("Аренда до", entry["reason"])
        self.assertIn("Занят слот", entry["reason"])

    def test_agent_stuck_explains_active_cooldown_and_admission_refusal(self):
        now = cli.dt.datetime(2026, 12, 3, tzinfo=cli.dt.timezone.utc)
        queued = {"task_id": "task-cooldown", "status": "queued", "lane": MAC_CODEX,
                  "deferrals": [{"detail": "provider unavailable", "lane": MAC_CODEX,
                                 "cooldown_until": "2026-12-03T00:15:00Z"}]}
        refused = {"task_id": "task-refused", "status": "refused",
                   "refusal": "source checkout unavailable"}
        cooled, blocked = cli.stuck_entries([queued, refused], [], now=now,
                                             agent=True, all_mine=False, human=True)
        self.assertIn("provider unavailable", cooled["reason"])
        self.assertIn("2026-12-03T00:15:00Z", cooled["reason"])
        self.assertIn("source checkout unavailable", blocked["reason"])
        self.assertEqual(blocked["command"], "marshal agent-status task-refused")
        self.assertEqual(cli.stuck_entries([queued, refused], [], now=now,
                                           agent=False, all_mine=False), [])

    def test_shared_readme_documents_the_stuck_recovery_commands(self):
        readme = (PACKAGE_ROOT / "README.md").read_text(encoding="utf-8")
        heading = "\n### If a task stalls\n"
        self.assertIn(heading, readme)
        section = readme.split(heading, 1)[1].split("\n### ", 1)[0]
        for term in ("alink stuck", "marshal stuck", "answer placeholder", "--all-mine",
                     "the owner is required", "question_ttl"):
            self.assertIn(term, section)


class AnswerScopeWarningTests(unittest.TestCase):
    def test_warning_precedes_any_connection_or_answer_submission(self):
        output = io.StringIO()
        def unavailable():
            self.assertIn('answer does not expand the authorized file scope', output.getvalue())
            raise AiLinkError('connection unavailable')
        with contextlib.redirect_stderr(output), \
             patch.object(cli, 'build_owner_client', side_effect=unavailable):
            with self.assertRaisesRegex(AiLinkError, 'connection unavailable'):
                cli.command_answer(SimpleNamespace())


class AgentDatabaseCliTests(unittest.TestCase):
    def test_without_managed_socket_never_connects(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(cli, 'AgentClient') as client:
            with self.assertRaisesRegex(UsageError, r"only inside a managed \S+ task"):
                cli.command_agent_db(SimpleNamespace(action='start', json=False))
            client.assert_not_called()

    def test_human_output_does_not_print_database_password(self):
        with patch.dict(os.environ, {'AI_LINK_AGENT_SOCKET': '/fixture/socket'}), \
             patch.object(cli, 'AgentClient') as client, contextlib.redirect_stdout(io.StringIO()) as output:
            client.return_value.call.return_value = {'ok': True, 'connection': {
                'PGPORT': '54321', 'PGPASSWORD': 'fixture-password'}}
            self.assertEqual(cli.command_agent_db(SimpleNamespace(action='start', json=False)), 0)
        client.assert_called_once_with(socket_path='/fixture/socket', timeout=180)
        client.return_value.call.assert_called_once_with('test_database', {'action': 'start'})
        self.assertIn('54321', output.getvalue())
        self.assertNotIn('fixture-password', output.getvalue())

    def test_helper_error_is_not_reported_as_success(self):
        with patch.dict(os.environ, {'AI_LINK_AGENT_SOCKET': '/fixture/socket'}), \
             patch.object(cli, 'AgentClient') as client:
            client.return_value.call.side_effect = AiLinkError('cleanup incomplete')
            with self.assertRaisesRegex(AiLinkError, 'cleanup incomplete'):
                cli.command_agent_db(SimpleNamespace(action='stop', json=False))


class PreflightDelayVisibilityTests(unittest.TestCase):
    def test_preserved_work_displays_rescue_and_age_not_deletion_countdown(self):
        since = cli.dt.datetime.now(cli.dt.timezone.utc) - cli.dt.timedelta(days=9, hours=1)
        task = dict(task_id='task-rescue', status='failed', lane=MAC_CODEX, mode='implement', repo='demo',
            failure={'failed_at': since.isoformat()}, terminal_cleanup={
                'state': 'blocked', 'detail': 'owner salvage is required'})
        text = cli._describe_remote(task)
        self.assertIn('awaiting rescue; automatic deletion disabled; retained 9 days', text)
        # describe() is a replay contract on the center: the salvage hint lives in /cleanup and refusals.
        self.assertNotIn('marshal salvage', text)
        task['terminal_cleanup']['state'] = 'pending'
        self.assertNotIn('awaiting rescue', cli._describe_remote(task))

    def test_disposable_preserved_work_keeps_replay_description(self):
        cleanup = {
            "state": "blocked",
            "detail": ("terminal cleanup unavailable (exit 69): refusing to clean up "
                       "preserved Codex work; owner salvage is required"),
        }
        task = dict(task_id="task-rescue", status="failed", mode="implement", repo="demo",
                    lane=MAC_CODEX, terminal_cleanup=cleanup)
        state = SimpleNamespace(**task, summary=lambda: task, requested_lane=MAC_CODEX, deferrals=[],
                                target_preflight_defer_detail=None, open_questions=lambda: [], result=None,
                                failure=None)
        expected = "  awaiting rescue; automatic deletion disabled"
        self.assertEqual(cli.describe(state).splitlines()[-1], expected)
        self.assertEqual(cli._describe_remote(task).splitlines()[-1], expected)

    def test_cpu_wait_is_visible_after_session_binding(self):
        task = dict(task_id='task-cpu', status='running', lane=MAC_CODEX, mode='review',
                    repo='demo', execution_phase='waiting_capacity',
                    provider_start_detail='macOS CPU busy: load1=31.00, threshold=16; waiting')
        self.assertIn('start delayed: macOS CPU busy: load1=31.00', cli._describe_remote(task))

    def test_agent_status_explains_delay_before_retry_budget_exhaustion(self):
        task = dict(task_id="task-example", status="prepared", lane=MAC_CODEX, mode="review", repo="demo",
                    target_preflight_defer_detail="host node-a, exit 255, stderr: connection refused",
                    target_preflight_retry_at="2026-10-11T09:10:00Z")
        rendered = cli._describe_remote(task)
        self.assertIn("start delayed:", rendered)
        self.assertIn("connection refused", rendered)
        self.assertIn("2026-10-11T09:10:00Z", rendered)
        for status in ("running", "waiting", "needs_finalize", "completed", "failed", "cancelled"):
            task["status"] = status
            self.assertNotIn("start delayed:", cli._describe_remote(task))

    def test_delay_does_not_emit_terminal_controls(self):
        rendered = cli._describe_preflight_delay(dict(
            target_preflight_defer_detail="host\x1b]52;hidden\x07\nrefused",
            target_preflight_retry_at="\x1b[31m" + "x" * 100))
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\x07", rendered)
        self.assertNotIn("\n", rendered)
        self.assertLessEqual(len(rendered.split("; next check ")[1]), 64)

    def test_local_status_also_reports_recorded_delay(self):
        summary = dict(target_preflight_defer_detail="worker low on disk", target_preflight_retry_at=None)
        state = SimpleNamespace(task_id="task-example", status="prepared", lane=MAC_CODEX, mode="review",
            repo="demo", target_preflight_defer_detail="worker low on disk", is_terminal=False,
            summary=lambda: summary, open_questions=lambda: [], requested_lane=MAC_CODEX,
            deferrals=[], result=None, failure=None)
        self.assertIn("start delayed: worker low on disk", cli.describe(state))
        state.status = "running"
        self.assertNotIn("start delayed:", cli.describe(state))


class AnswerScopeNoticeTests(unittest.TestCase):
    def test_lost_submission_reply_looks_up_without_resubmitting(self):
        calls = []
        def call(operation, request, **kwargs):
            calls.append((operation, request))
            if operation == "submit_prepared":
                raise AiLinkError("agent family backend is unavailable: timed out")
            return {"children": [{"task_id": "task-saved", "status": "preflighting",
                                  "lane": MAC_CODEX, "packet_sha256": None,
                                  "submission_request_id": request["request_id"]}]}
        result = cli._submit_agent_intent(SimpleNamespace(call=call),
            {"request_id": "areq-" + "a" * 32, "intent": {}}, None, None)
        self.assertEqual([c[0] for c in calls], ["submit_prepared", "children"])
        self.assertEqual(result["task"]["task_id"], "task-saved")
        self.assertTrue(result["server_bound_pending"])
        self.assertTrue(calls[1][1]["own_session"])

    def test_refusal_is_not_treated_as_transport_loss(self):
        def call(*args, **kwargs):
            raise ForbiddenError("outside family")
        with self.assertRaises(ForbiddenError):
            cli._submit_agent_intent(SimpleNamespace(call=call),
                {"request_id": "areq-" + "a" * 32}, None, None)

    def test_old_server_ignoring_lookup_filter_cannot_return_an_unrelated_task(self):
        def call(operation, request, **kwargs):
            if operation == "submit_prepared":
                raise AiLinkError("agent broker is unavailable: timed out")
            return {"children": [{"task_id": "task-other", "status": "running",
                                  "lane": MAC_CODEX, "packet_sha256": "a" * 64}]}
        with self.assertRaisesRegex(AiLinkError, "outcome is unknown"):
            cli._submit_agent_intent(SimpleNamespace(call=call),
                {"request_id": "areq-" + "a" * 32}, None, None)

    def test_unresolved_submission_names_request_id_and_does_not_retry(self):
        calls = []
        def call(operation, request, **kwargs):
            calls.append(operation)
            raise AiLinkError("agent broker is unavailable: timed out")
        identifier = "areq-" + "b" * 32
        with self.assertRaisesRegex(AiLinkError, identifier):
            cli._submit_agent_intent(SimpleNamespace(call=call),
                {"request_id": identifier}, None, "task-parent")
        self.assertEqual(calls, ["submit_prepared", "children"])

    def test_agent_answer_warns_without_changing_text_or_json(self):
        args = SimpleNamespace(task_id="task-test", question="q-test", text=["Yes"], json=True)
        sent = []
        def call(operation, request, **kwargs):
            sent.append((operation, request))
            return {"task": {"task_id": "task-test", "status": "running"}}
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(cli, "build_owner_client", return_value=None), \
             patch.object(cli, "load_config", return_value=SimpleNamespace(agent={})), \
             patch.object(cli, "_agent_client", return_value=SimpleNamespace(call=call)), \
             patch.object(cli, "_agent_capability", return_value=None), \
             patch.object(cli, "_describe_remote", return_value="running"), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.command_answer(args), 0)
        self.assertIn("does not expand", stderr.getvalue())
        self.assertEqual(sent[0][1]["text"], "Yes")
        self.assertEqual(json.loads(stdout.getvalue())["task"]["status"], "running")


class RegistryCliTests(GitRepoCase):
    def test_validate_and_show(self):
        result = self.run_cli("registry", "validate", check=True)
        self.assertIn("Registry OK", result.stdout)
        shown = json.loads(self.run_cli("registry", "show", "demo", check=True).stdout)
        self.assertEqual(shown["name"], "demo")
        self.assertIn(COORDINATOR, shown["hosts"])

    def test_show_alias_names_the_canonical_project_and_preserves_the_spelling(self):
        value = json.loads(self.registry_path.read_text(encoding="utf-8"))
        value["aliases"] = {
            "demo-alias": "demo",
            "sample-alias": "demo",
        }
        self.registry_path.write_text(json.dumps(value), encoding="utf-8")
        for alias in ("demo-alias", "sample-alias"):
            shown = json.loads(
                self.run_cli("registry", "show", alias, "--json", check=True).stdout
            )
            self.assertEqual(shown["name"], "demo")
            self.assertEqual(shown["requested_alias"], alias)

    def test_an_invalid_registry_fails_closed(self):
        self.registry_path.write_text(
            json.dumps({"schema_version": 1, "repositories": {"demo": {"hosts": {}}}}),
            encoding="utf-8",
        )
        self.assertNotEqual(self.run_cli("registry", "validate").returncode, 0)


class SubmitCliTests(GitRepoCase):
    def submit(self, *extra: str, check: bool = True, **kwargs):
        return self.run_cli(
            "submit",
            "--mode",
            "implement",
            "--repo",
            "demo",
            "--target-host",
            COORDINATOR,
            "--base-sha",
            self.base_sha,
            "--prompt",
            "Fix the ordering bug.",
            *extra,
            check=check,
            **kwargs,
        )

    def test_spec_only_brief_requires_regular_file_at_approved_base_within_scope(self):
        docs = self.checkout / "docs"
        docs.mkdir()
        (docs / "SPEC").write_text("Fix EOF handling.")
        (docs / "ALIAS.md").symlink_to("SPEC")
        self.git("add", "docs")
        self.git("commit", "-m", "add spec")
        newest = self.git("rev-parse", "HEAD").strip()
        for prompt, scope, base in (
            ("Implement docs/SPEC", "docs", self.base_sha),
            ("Implement docs/SPEC", "README.md", newest),
            ("Implement docs/ALIAS.md", "docs", newest),
            ("Implement docs/missing.md", "docs", newest),
            ("Follow the spec in docs/missing.md", "docs", newest),
            ("Implement /outside/SPEC", "docs", newest),
        ):
            with self.subTest(prompt=prompt, scope=scope, base=base):
                refused = self.submit("--prompt", prompt, "--scope", scope, "--base-sha", base, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("implement requires a task description", refused.stderr)
        accepted = self.submit("--prompt", "Implement docs/SPEC", "--scope", "docs", "--base-sha", newest)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

    def test_review_that_names_a_commit_range_without_a_diff_is_refused(self):
        result = self.submit(
            "--mode", "review",
            "--prompt", "Review the diff f8097e8..175451a and give a verdict.",
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("review packet carries no diff", result.stderr)

    def test_prose_mentioning_diff_markers_is_not_material(self):
        result = self.submit(
            "--mode", "review",
            "--prompt", "Explain the string diff --git here; no source attached.",
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("review packet carries no diff", result.stderr)

    def test_review_of_a_patch_without_material_is_refused(self):
        result = self.submit(
            "--mode", "review",
            "--prompt", "Review this patch and give a verdict.",
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_discussion_review_without_commit_range_is_not_gated(self):
        result = self.submit(
            "--mode", "review",
            "--prompt", "Review the parser contract and challenge assumptions.",
        )
        self.assertIn("awaiting_approval", result.stdout)

    def test_review_submit_with_an_embedded_diff_is_accepted(self):
        diff_prompt = (
            "Review this change.\n"
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        result = self.submit("--mode", "review", "--prompt", diff_prompt)
        self.assertIn("awaiting_approval", result.stdout)

    def test_review_submit_may_declare_a_discussion_only_packet(self):
        result = self.submit(
            "--mode", "review",
            "--prompt", "Review the diff f8097e8..175451a from memory.",
            "--prompt-only-review",
        )
        self.assertIn("awaiting_approval", result.stdout)

    def test_submit_returns_an_id_and_the_approval_command(self):
        witness = configure_owner_checkout(self.checkout, self.root / "owner-hooks")
        result = self.submit()
        self.assertIn("awaiting_approval", result.stdout)
        self.assertIn("marshal approve", result.stdout)
        self.assertIn(COORDINATOR_CLAUDE, result.stdout)
        self.assertFalse(witness.exists())

    def test_submit_json_is_stable(self):
        payload = json.loads(self.submit("--json").stdout)
        self.assertEqual(
            sorted(payload),
            [
                "created", "lane", "packet_sha256", "parent_task_id",
                "queue_position", "run_authorization", "status", "task_id",
            ],
        )
        self.assertTrue(payload["task_id"].startswith("task-"))
        self.assertRegex(payload["packet_sha256"], r"^[0-9a-f]{64}$")

    def test_owner_submit_with_approve_goes_straight_into_the_queue(self):
        payload = json.loads(self.submit("--approve", "--json").stdout)
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["queue_position"], 1)

    def test_local_owner_submit_to_linux_codex_omits_the_default_grant(self):
        result = self.submit(
            "--mode", "ask", "--target-agent", "codex", "--target-host", CODEX_LINUX,
            "--source-host", COORDINATOR, "--json",
        )
        submitted = json.loads(result.stdout)
        task = self.engine().task(submitted["task_id"])
        self.assertEqual(task.lane, LINUX_CODEX)
        self.assertNotIn("delegation_authority", task.packet)

    def test_another_agent_may_not_self_approve(self):
        result = self.submit("--actor", "codex", "--approve", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only the owner may approve", result.stderr)

    def test_the_repository_is_inferred_from_the_working_directory(self):
        result = self.run_cli(
            "submit",
            "--mode",
            "review",
            "--base-sha",
            self.base_sha,
            "--prompt",
            "Review the head commit.",
            "--json",
            cwd=self.checkout,
            check=True,
        )
        payload = json.loads(result.stdout)
        self.assertEqual(payload["lane"], COORDINATOR_CLAUDE)

    def test_an_unregistered_directory_refuses_to_guess(self):
        result = self.run_cli(
            "submit",
            "--mode",
            "review",
            "--base-sha",
            self.base_sha,
            "--prompt",
            "Review something.",
            cwd=self.root,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not inside a registered repository", result.stderr)

    def test_a_dirty_checkout_blocks_an_implement_submit(self):
        (self.checkout / "README.md").write_text("dirty\n", encoding="utf-8")
        result = self.submit(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checkout_clean", result.stderr)

    def test_an_unknown_base_sha_is_refused(self):
        result = self.run_cli(
            "submit",
            "--mode",
            "implement",
            "--repo",
            "demo",
            "--target-host",
            COORDINATOR,
            "--base-sha",
            "c" * 40,
            "--prompt",
            "Fix sorting in the report.",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("base_sha_available", result.stderr)

    def test_a_secret_looking_fixture_does_not_restore_the_removed_quarantine(self):
        path = self.root / "prompt.md"
        path.write_text("SERVICE_ROLE_KEY=abcdefghijklmnopqrst\n", encoding="utf-8")
        result = self.run_cli(
            "submit",
            "--mode",
            "review",
            "--repo",
            "demo",
            "--target-host",
            COORDINATOR,
            "--base-sha",
            self.base_sha,
            "--prompt-file",
            str(path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_symlinked_prompt_file_is_refused(self):
        secret = self.root / "secret.txt"
        secret.write_text("plain text\n", encoding="utf-8")
        link = self.root / "prompt-link.md"
        link.symlink_to(secret)
        result = self.run_cli(
            "submit",
            "--mode",
            "review",
            "--repo",
            "demo",
            "--target-host",
            COORDINATOR,
            "--base-sha",
            self.base_sha,
            "--prompt-file",
            str(link),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)


class LifecycleCliTests(GitRepoCase):
    def submitted(self, *extra: str, **kwargs) -> dict:
        return json.loads(
            self.run_cli(
                "submit",
                "--mode",
                "review",
                "--repo",
                "demo",
                "--target-host",
                COORDINATOR,
                "--base-sha",
                self.base_sha,
                "--prompt",
                "Review the initial commit.",
                "--json",
                *extra,
                check=True,
                **kwargs,
            ).stdout
        )

    def delegated(self, *extra: str) -> dict:
        """A task on a lane whose gate is the worker's, not this machine's.

        The executor-contract tests below are about what `run` refuses, so they
        must not also depend on this host's free memory or on whether it has a
        procfs at all.
        """
        return json.loads(
            self.run_cli(
                "submit",
                "--mode",
                "review",
                "--repo",
                "demo",
                "--target-host",
                CODEX_MAC,
                "--target-agent",
                "codex",
                "--base-sha",
                self.base_sha,
                "--prompt",
                "Review the initial commit.",
                "--json",
                *extra,
                cwd=self.checkout,
                check=True,
            ).stdout
        )

    def test_approve_requires_the_exact_sha(self):
        task = self.submitted()
        wrong = self.run_cli("approve", task["task_id"], "--sha", "f" * 64)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertIn("does not match", wrong.stderr)
        good = self.run_cli(
            "approve", task["task_id"], "--sha", task["packet_sha256"], "--json", check=True
        )
        self.assertEqual(json.loads(good.stdout)["status"], "queued")

    def test_status_queue_and_lanes_report_the_same_task(self):
        task = self.submitted("--approve")
        status = json.loads(self.run_cli("status", task["task_id"], "--json", check=True).stdout)
        self.assertEqual(status["status"], "queued")
        self.assertEqual(status["lane"], COORDINATOR_CLAUDE)

        queue = json.loads(self.run_cli("queue", "--json", check=True).stdout)
        self.assertEqual(queue[COORDINATOR_CLAUDE][0]["task_id"], task["task_id"])

        lanes = json.loads(self.run_cli("lanes", "--json", check=True).stdout)
        coordinator = next(entry for entry in lanes if entry["lane"] == COORDINATOR_CLAUDE)
        self.assertEqual(coordinator["queued"], 1)

        runner = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )
        self.assertEqual(runner["terminal_transfer"]["pending_count"], 0)
        self.assertTrue(runner["terminal_transfer"]["admission_safe"])
        self.assertFalse(runner["authority"]["admission_gate_bound"])
        self.assertEqual(
            runner["authority"]["diagnostic"], "production-broker-required"
        )

    def test_runner_status_authority_only_answers_without_the_queue(self):
        # The deploy health gate asks only this; the full status projected the
        # whole ledger and took 80-120 s on a busy center.
        result = self.run_cli("runner", "status", "--authority-only", "--json")
        payload = json.loads(result.stdout)
        self.assertEqual(set(payload), {"authority"})
        self.assertFalse(payload["authority"]["available"])
        self.assertEqual(result.returncode, 1)

    def test_runner_status_marks_stale_scheduler_telemetry_and_disables_redrive(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "runner-status.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "updated_at": "2000-01-01T00:00:00Z",
                    "lanes": {},
                    "terminal_transfer": {
                        "tasks": [],
                        "automatic_redrive": {"enabled": True},
                    },
                }
            ),
            encoding="utf-8",
        )
        transfer = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )["terminal_transfer"]

        self.assertTrue(transfer["admission_safe"], "ledger zero gate was not fresh")
        self.assertFalse(transfer["scheduler_telemetry"]["fresh"])
        self.assertEqual(
            transfer["scheduler_telemetry"]["maximum_age_seconds"],
            RUNNER_STATUS_FRESH_SECONDS,
        )
        self.assertFalse(transfer["automatic_redrive"]["enabled"])
        self.assertEqual(transfer["automatic_redrive"]["telemetry_state"], "stale")
        self.assertEqual(
            set(transfer["automatic_redrive"]),
            {
                "enabled",
                "telemetry_state",
                "selection",
                "base_seconds",
                "maximum_seconds",
                "never_redriven",
                "never_redriven_since_scheduler_start",
                "restart_policy",
                "scheduler_started_at",
                "last_selected_by_lane",
            },
        )
        self.assertIn("scheduler-telemetry-stale", transfer["alert_reasons"])
        human = self.run_cli("runner", "status", check=True).stdout
        self.assertIn("scheduler telemetry stale", human)

    def test_runner_status_never_enables_an_unavailable_fallback_report(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "runner-status.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "updated_at": now_iso(),
                    "lanes": {},
                    "terminal_transfer": {
                        "available": False,
                        "admission_safe": False,
                        "pending_count": None,
                        "tasks": [],
                        "automatic_redrive": {"enabled": True},
                    },
                }
            ),
            encoding="utf-8",
        )
        transfer = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )["terminal_transfer"]

        self.assertTrue(transfer["scheduler_telemetry"]["fresh"])
        self.assertFalse(transfer["scheduler_telemetry"]["available"])
        self.assertFalse(transfer["automatic_redrive"]["enabled"])
        self.assertEqual(
            transfer["automatic_redrive"]["telemetry_state"],
            "diagnostic-unavailable",
        )
        self.assertIn(
            "scheduler-telemetry-diagnostic-unavailable",
            transfer["alert_reasons"],
        )
        human = self.run_cli("runner", "status", check=True).stdout
        self.assertIn("scheduler telemetry diagnostic-unavailable", human)
        self.assertNotIn("scheduler telemetry fresh", human)

    def test_mixed_old_scheduler_generation_is_explicitly_unavailable(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "runner-status.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "updated_at": now_iso(),
                    "lanes": {},
                    # The installed old scheduler did not publish this key.
                }
            ),
            encoding="utf-8",
        )
        result = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )
        transfer = result["terminal_transfer"]

        self.assertFalse(transfer["automatic_redrive"]["enabled"])
        self.assertEqual(
            transfer["automatic_redrive"]["telemetry_state"],
            "diagnostic-unavailable",
        )
        self.assertTrue(transfer["alert"])
        self.assertIn(
            "scheduler-telemetry-diagnostic-unavailable",
            transfer["alert_reasons"],
        )

    def test_unavailable_telemetry_keeps_complete_aggregate_and_task_shapes(self):
        engine = self.engine()
        task = self.approved(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._park_terminal_transfer(task, b"fixture", 75, "fixture park")

        transfer = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )["terminal_transfer"]
        aggregate = transfer["automatic_redrive"]
        parked = transfer["tasks"][0]["automatic_redrive"]

        self.assertEqual(
            aggregate,
            {
                "enabled": False,
                "telemetry_state": "unavailable",
                "selection": None,
                "base_seconds": None,
                "maximum_seconds": None,
                "never_redriven": None,
                "never_redriven_since_scheduler_start": None,
                "restart_policy": None,
                "scheduler_started_at": None,
                "last_selected_by_lane": {},
            },
        )
        self.assertEqual(
            parked,
            {
                "component": None,
                "attempts": None,
                "attempts_since_scheduler_start": None,
                "last_attempt_at": None,
                "next_retry_in_seconds": None,
                "retry_after_seconds": None,
                "provider_start_allowed": False,
                "telemetry_state": "unavailable",
            },
        )

    def test_stale_redrive_report_does_not_claim_never_redriven_history(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "runner-status.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "updated_at": "2000-01-01T00:00:00Z",
                    "lanes": {},
                    "terminal_transfer": {
                        "tasks": [],
                        "automatic_redrive": {
                            "enabled": True,
                            "never_redriven": ["task-stale"],
                            "never_redriven_since_scheduler_start": ["task-stale"],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

        aggregate = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )["terminal_transfer"]["automatic_redrive"]
        self.assertEqual(aggregate["telemetry_state"], "stale")
        self.assertIsNone(aggregate["never_redriven"])
        self.assertIsNone(aggregate["never_redriven_since_scheduler_start"])

    def test_fresh_redrive_report_preserves_observed_never_redriven_lists(self):
        engine = self.engine()
        task = self.approved(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._park_terminal_transfer(task, b"fixture", 75, "fixture park")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "runner-status.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "updated_at": now_iso(),
                    "lanes": {},
                    "terminal_transfer": {
                        "available": True,
                        "tasks": [
                            {
                                "task_id": task.task_id,
                                "automatic_redrive": {"attempts": 0},
                            }
                        ],
                        "automatic_redrive": {
                            "enabled": True,
                            "never_redriven": [task.task_id],
                            "never_redriven_since_scheduler_start": [task.task_id],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

        aggregate = json.loads(
            self.run_cli("runner", "status", "--json", check=True).stdout
        )["terminal_transfer"]["automatic_redrive"]
        self.assertEqual(aggregate["telemetry_state"], "fresh")
        self.assertEqual(aggregate["never_redriven"], [task.task_id])
        self.assertEqual(
            aggregate["never_redriven_since_scheduler_start"], [task.task_id]
        )

    def test_cancel_then_verify(self):
        task = self.submitted()
        self.run_cli("cancel", task["task_id"], "--reason", "not needed", check=True)
        status = json.loads(self.run_cli("status", task["task_id"], "--json", check=True).stdout)
        self.assertEqual(status["status"], "cancelled")
        verify = json.loads(self.run_cli("verify", "--json", check=True).stdout)
        self.assertEqual(verify["tasks"], 1)
        self.assertEqual(verify["by_status"], {"cancelled": 1})

    def test_verify_fails_loudly_on_a_tampered_ledger(self):
        self.submitted()
        ledger = self.state_dir / "ledger.jsonl"
        ledger.write_bytes(ledger.read_bytes().replace(b"initial commit", b"altered commit", 1))
        result = self.run_cli("verify")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tampered", result.stderr)

    def test_plan_shows_the_exact_commands_without_running_them(self):
        task = self.submitted("--approve")
        self.run_cli("run", task["task_id"], check=False)
        plan = self.run_cli("plan", task["task_id"], check=True)
        endpoint = LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]
        wrapper = Path(INSTALLED_TRANSPORTS[endpoint].wrapper).name
        self.assertIn(f"{wrapper} claude-run", plan.stdout)
        provider = "Claude" if PROFILE.source == PUBLIC_PROFILE else PROFILE.lane(COORDINATOR_CLAUDE)["profile"]
        self.assertIn(f"canonical {provider} provider boundary with an exact managed process binding", plan.stdout)
        self.assertIn("stdin", plan.stdout)

    def test_run_with_the_default_executor_refuses_to_start_anything(self):
        task = self.delegated("--approve")
        result = self.run_cli("run", task["task_id"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("plan-only executor refuses", result.stderr)

    def test_get_without_a_result_says_so_rather_than_running(self):
        task = self.submitted("--approve")
        result = self.run_cli("get", task["task_id"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no persisted result", result.stderr)

    def test_the_fake_executor_needs_an_explicit_script(self):
        task = self.delegated("--approve")
        result = self.run_cli("run", task["task_id"], "--executor", "fake")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AI_LINK_FAKE_EXECUTOR", result.stderr)


class FakeRunCliTests(GitRepoCase):
    def write_codex_script(self, path: Path, task=None, *, final: str) -> None:
        meta = {"exit_code": 0, "mode": "read-only"}
        preflight = {"exit_code": 75, "stderr": "task binding is not available yet"}
        if task is not None:
            packet = build_review_packet(task.packet, task.packet_sha256)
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
                "host": CODEX_MAC,
                "checked_at": now_iso(),
                "endpoint_sha256": "e" * 64,
                "ok": True,
                "checks": {},
                "facts": {},
                "project": self.engine().remote_project(task),
                "expected_repo_identity": task.packet["repo_identity"],
                "branch": (
                    f"ai-link/{task.task_id.removeprefix('task-')}/attempt-{attempt}"
                ),
                "worktree": (
                    f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-{attempt}"
                ),
            }
            preflight = {
                "exit_code": 0,
                "stdout": json.dumps(receipt, sort_keys=True, separators=(",", ":")),
            }
            meta.update(
                {
                    "task_id": task.task_id,
                    # The queued task is claimed by the run/tick below.
                    "attempt": task.attempt + 1,
                    "payload_sha256": hashlib.sha256(packet).hexdigest(),
                    "acceptance_token": "b" * 64,
                }
            )
        path.write_text(
            json.dumps(
                {
                    "responses": {
                        "codex-health": {"exit_code": 0, "stdout": '{"codex_rc":0}'},
                        "codex-target-preflight": preflight,
                    },
                    **(
                        {
                            "exact_remote_acceptance": {
                                "acceptance_token": "b" * 64,
                                "jti": "c" * 64,
                                "token_sha256": "d" * 64,
                                "meta": meta,
                                "final": final,
                            }
                        }
                        if task is not None
                        else {}
                    ),
                }
            ),
            encoding="utf-8",
        )

    def test_exact_fake_acceptance_requires_an_object_and_active_engine(self):
        script = self.root / "fake-invalid.json"
        with patch.dict(os.environ, {"AI_LINK_FAKE_EXECUTOR": str(script)}):
            script.write_text(
                json.dumps({"exact_remote_acceptance": []}), encoding="utf-8"
            )
            with self.assertRaisesRegex(UsageError, "must be an object"):
                build_executor("fake", self.engine())

            script.write_text(
                json.dumps({"exact_remote_acceptance": {}}), encoding="utf-8"
            )
            with self.assertRaisesRegex(UsageError, "requires the active engine"):
                build_executor("fake")

    def test_a_full_review_round_trip_through_the_cli(self):
        script = self.root / "fake.json"
        self.write_codex_script(script, final="Finding 1: the comparator is not stable.")
        environment = self.cli_env(AI_LINK_FAKE_EXECUTOR=str(script))
        task = json.loads(
            self.run_cli(
                "submit",
                "--mode",
                "review",
                "--repo",
                "demo",
                "--target-host",
                CODEX_MAC,
                "--target-agent",
                "codex",
                "--base-sha",
                self.base_sha,
                "--prompt",
                "Review the comparator.",
                "--approve",
                "--json",
                env=environment,
                cwd=self.checkout,
                check=True,
            ).stdout
        )
        self.assertEqual(task["lane"], MAC_CODEX)
        self.write_codex_script(
            script,
            self.engine().task(task["task_id"]),
            final="Finding 1: the comparator is not stable.",
        )

        run = self.run_cli(
            "run", task["task_id"], "--executor", "fake", "--json", env=environment, check=True
        )
        self.assertEqual(json.loads(run.stdout)["status"], "completed")
        completed = self.engine().task(task["task_id"])
        self.assertTrue(completed.prompt_accepted)
        self.assertRegex(completed.session["acceptance_plan_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(completed.session["acceptance_lease_id"], r"^[0-9a-f]{64}$")
        self.assertFalse(
            any(
                record["event"] == "provider_start_reconcile_requested"
                for record in self.engine().ledger.read_verified()
            ),
            "the fake round-trip must prove exact acceptance, not cancel around it",
        )

        # `get` returns the persisted answer and never re-runs Codex.
        got = json.loads(
            self.run_cli("get", task["task_id"], "--json", env=environment, check=True).stdout
        )
        self.assertIn("not stable", got["final"])
        self.assertEqual(got["exit_code"], 0)

        again = json.loads(
            self.run_cli("get", task["task_id"], "--json", env=environment, check=True).stdout
        )
        self.assertEqual(again["result_id"], got["result_id"])

        part = self.run_cli(
            "get", task["task_id"], "--part", "final", env=environment, check=True
        )
        self.assertIn("not stable", part.stdout)

        follow = self.run_cli(
            "follow", task["task_id"], "--timeout", "1", "--json", env=environment
        )
        self.assertEqual(follow.returncode, 0)

    def test_the_runner_tick_drains_a_lane(self):
        script = self.root / "fake.json"
        self.write_codex_script(script, final="reviewed")
        environment = self.cli_env(AI_LINK_FAKE_EXECUTOR=str(script))
        for index in range(2):
            self.run_cli(
                "submit",
                "--mode",
                "review",
                "--repo",
                "demo",
                "--target-host",
                CODEX_MAC,
                "--target-agent",
                "codex",
                "--base-sha",
                self.base_sha,
                "--prompt",
                f"Review round {index}.",
                "--approve",
                env=environment,
                cwd=self.checkout,
                check=True,
            )
        task_ids = [state.task_id for state in self.engine().preflightable(MAC_CODEX)]
        self.assertEqual(len(task_ids), 2)
        preflighted = []
        for task_id in task_ids:
            self.write_codex_script(script, self.engine().task(task_id), final="reviewed")
            result = self.run_cli(
                "runner", "tick", "--lane", MAC_CODEX, "--executor", "fake", "--json",
                env=environment, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            tick = json.loads(result.stdout)
            self.assertEqual([item["status"] for item in tick["acted"]], ["queued"])
            preflighted.append(task_id)
        self.assertEqual(preflighted, task_ids)

        completed = []
        for _ in task_ids:
            task_id = self.engine().queue(MAC_CODEX)[MAC_CODEX][0].task_id
            self.write_codex_script(script, self.engine().task(task_id), final="reviewed")
            tick = json.loads(
                self.run_cli(
                    "runner", "tick", "--lane", MAC_CODEX, "--executor", "fake", "--json",
                    env=environment, check=True,
                ).stdout
            )
            self.assertEqual([item["status"] for item in tick["acted"]], ["completed"])
            completed.append(task_id)
        self.assertEqual(set(completed), set(task_ids))

        idle = json.loads(
            self.run_cli(
                "runner", "tick", "--lane", MAC_CODEX, "--executor", "fake", "--json",
                env=environment, check=True,
            ).stdout
        )
        self.assertEqual(idle["acted"], [])


class CompatibilityCliTests(GitRepoCase):
    def test_the_original_task_commands_still_work(self):
        prompt = self.root / "prompt.md"
        prompt.write_text("Review the exact base commit.\n", encoding="utf-8")
        created = json.loads(
            self.run_cli(
                "task",
                "create",
                "--mode",
                "review",
                "--repo",
                "demo",
                "--target-host",
                COORDINATOR,
                "--base-sha",
                self.base_sha,
                "--prompt-file",
                str(prompt),
                check=True,
            ).stdout
        )
        task_id = created["task_id"]
        shown = json.loads(self.run_cli("task", "show", task_id, check=True).stdout)
        self.assertEqual(shown["task_id"], task_id)
        self.assertEqual(shown["mode"], "review")
        listed = json.loads(self.run_cli("task", "list", check=True).stdout)
        self.assertEqual(len(listed), 1)


class StateDirectoryTests(GitRepoCase):
    def test_the_state_directory_is_owner_only(self):
        self.run_cli(
            "submit",
            "--mode",
            "review",
            "--repo",
            "demo",
            "--target-host",
            COORDINATOR,
            "--base-sha",
            self.base_sha,
            "--prompt",
            "Review it.",
            check=True,
        )
        self.assertEqual(self.state_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state_dir / "ledger.jsonl").stat().st_mode & 0o777, 0o600)
        for name in ("results", "runlocks", "memory-snapshots"):
            self.assertEqual((self.state_dir / name).stat().st_mode & 0o777, 0o700)

    def test_a_symlinked_ledger_is_refused(self):
        outside = self.root / "outside.jsonl"
        outside.write_text("", encoding="utf-8")
        self.state_dir.mkdir(mode=0o700, parents=True)
        (self.state_dir / "ledger.jsonl").symlink_to(outside)
        result = self.run_cli("verify")
        self.assertNotEqual(result.returncode, 0)


class AgentCliContractTests(unittest.TestCase):
    def test_agent_submit_warns_and_discards_legacy_policy_options(self):
        parser = cli.build_parser()
        for option, value in (
            ("--lane", MAC_CODEX), ("--memory", "clean"), ("--provider-policy", "wait"),
            ("--fallback-lane", MAC_CODEX), ("--max-attempts", "1"), ("--actor", "codex"),
        ):
            with self.subTest(option=option), contextlib.redirect_stderr(io.StringIO()) as errors:
                argv = ["agent-submit", "--mode", "review", "--target-agent", "codex",
                        "--prompt", "Review the parser."]
                self.assertEqual(parser.parse_args(argv + [option, value]), parser.parse_args(argv))
                self.assertIn("ignored", errors.getvalue())
                self.assertIn(option, errors.getvalue())

    def test_agent_get_pages_only_selected_stream_and_pins_generation(self):
        for part in ("final", "stdout", "stderr"):
            with self.subTest(part=part), patch.object(cli, "_agent_client") as build, \
                    patch.object(cli, "_agent_capability", return_value=None), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                client = build.return_value
                client.server_bound = True
                client.call.side_effect = [
                    dict(task_id="task-demo", offset=offset, done=done,
                         result={"result_id": "result-1", part: text})
                    for offset, done, text in [(0, False, "итог"), (4, True, "!")]
                ]
                self.assertEqual(cli.main(["agent-get", "task-demo", "--part", part]), 0)
                self.assertEqual(output.getvalue(), "итог!")
                first = dict(task_id="task-demo", part=part, offset=0)
                self.assertEqual(client.call.call_args_list, [
                    call("family_result", first, capability=None),
                    call("family_result", dict(first, offset=4, result_id="result-1"), capability=None),
                ])

    def test_agent_get_json_keeps_all_streams_even_with_text_selector(self):
        with patch.object(cli, "_agent_client") as build, \
                patch.object(cli, "_agent_capability", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            client = build.return_value
            client.server_bound = True
            streams = {"stdout": "out", "stderr": "err", "final": "done"}
            client.call.side_effect = [
                dict(task_id="task-demo", offset=0, done=True, result={"result_id": "result-1", part: text})
                for part, text in streams.items()
            ]
            self.assertEqual(cli.main(["agent-get", "task-demo", "--part", "final", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue())["result"], dict(streams, result_id="result-1"))

    def test_agent_get_rejects_changed_generation_before_printing(self):
        with patch.object(cli, "_agent_client") as build, \
                patch.object(cli, "_agent_capability", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            client = build.return_value
            client.server_bound = True
            client.call.return_value = dict(task_id="task-demo", offset=0, done=True,
                                            result={"result_id": "result-2", "final": "wrong"})
            with self.assertRaisesRegex(AiLinkError, "saved generation"):
                cli.main(["agent-get", "task-demo", "--part", "final", "--result-id", "result-1"])
            self.assertEqual(output.getvalue(), "")

    def test_agent_artifacts_shows_result_id_and_preserves_json(self):
        item = {"path": "report.txt", "bytes": 7, "sha256": "a" * 64}
        for artifacts in ([], [item]):
            manifest = dict(task_id="task-demo", result_id="result-1", artifacts=artifacts)
            with self.subTest(artifacts=artifacts), patch.object(cli, "_agent_family_call", return_value=manifest):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(cli.main(["agent-artifacts", "task-demo"]), 0)
                self.assertEqual(output.getvalue().splitlines()[0], "result_id: result-1")
                self.assertIn("report.txt" if artifacts else "no artifacts", output.getvalue())
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(cli.main(["agent-artifacts", "task-demo", "--json"]), 0)
                self.assertEqual(json.loads(output.getvalue()), manifest)


class SubmitAdmissionLatencyTests(unittest.TestCase):
    TASK_ID = "task-11111111-1111-4111-8111-111111111111"

    def args(self):
        return cli.build_parser().parse_args([
            "agent-submit",
            "--mode", "review",
            "--target-agent", "codex",
            "--prompt", "Review the registered base.",
            "--repo", "demo",
            "--base-sha", "a" * 40,
            "--standing-root",
            "--request-id", "areq-fixed-pending-test",
            "--json",
        ])

    def response(self, **extra):
        return {
            "ok": True,
            "created": True,
            "admission_pending": True,
            "task": {
                "task_id": self.TASK_ID,
                "status": "preflighting",
                "lane": MAC_CODEX,
                "packet_sha256": None,
            },
            **extra,
        }

    def run_submit(self, response):
        class Client:
            def __init__(self):
                self.calls = []

            def call(self, *args, **kwargs):
                self.calls.append((args, kwargs))
                return response

        client = Client()
        output = io.StringIO()
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(cli, "_agent_client", return_value=client), \
                patch.object(
                    cli,
                    "load_config",
                    return_value=SimpleNamespace(agent={"server_bound": True}),
                ), \
                patch.object(cli.time, "sleep") as sleep, \
                contextlib.redirect_stdout(output):
            result = cli.command_agent_submit(self.args())
        return result, client, sleep, output.getvalue()

    def test_coordinator_manual_pending_ack_returns_after_one_durable_reply(self):
        result, client, sleep, output = self.run_submit(
            self.response(server_bound_pending=True)
        )
        self.assertEqual(result, 0)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(client.calls[0][0][0], "submit_prepared")
        self.assertIn(self.TASK_ID, output)
        self.assertIn('"server_bound_pending":true', output)
        sleep.assert_not_called()

    def test_other_pending_transports_keep_the_exact_retry_compatibility_loop(self):
        result, client, sleep, output = self.run_submit(self.response())
        self.assertEqual(result, 0)
        self.assertEqual(len(client.calls), 61)
        self.assertEqual(sleep.call_count, 60)
        self.assertIn(self.TASK_ID, output)


class LanePresentationTests(unittest.TestCase):
    def test_macos_codex_json_does_not_present_a_numeric_concurrency_cap(self):
        lane_map = {
            name: cli.LANES[name]
            for name in (MAC_CODEX, COORDINATOR_CLAUDE)
        }

        class Topology:
            generation_id = "gen-test"
            legacy = False
            lanes = lane_map

            @staticmethod
            def capacity(_lane_name):
                return 8

        class Engine:
            topology = Topology()
            store = SimpleNamespace(root=Path("unused"))

            @staticmethod
            def _codex_on_darwin(lane_name):
                return lane_name == MAC_CODEX

            @staticmethod
            def snapshot():
                return {}

            @staticmethod
            def cooldowns():
                return {}

            @staticmethod
            def placement(lane_name):
                if lane_name == MAC_CODEX:
                    detail = "node-a is active on route account (6/8 in flight)"
                    node_id = "node-a"
                else:
                    detail = "node-b is active on route local (4/8 in flight)"
                    node_id = "node-b"
                return SimpleNamespace(
                    describe=lambda: {
                        "lane": lane_name,
                        "ok": True,
                        "detail": detail,
                        "node_id": node_id,
                        "capacity": 8,
                    }
                )

        output = io.StringIO()
        with patch.object(cli, "LANES", lane_map), \
                patch.object(cli, "build_owner_client", return_value=None), \
                patch.object(cli, "_diagnostics", return_value=Engine()), \
                patch(
                    "fleet_marshal.scheduler.reported_transport_cooldowns",
                    return_value={},
                ), \
                contextlib.redirect_stdout(output):
            self.assertEqual(cli.command_lanes(SimpleNamespace(json=True)), 0)

        entries = json.loads(output.getvalue())["lanes"]
        mac = next(entry for entry in entries if entry["lane"] == MAC_CODEX)
        coordinator = next(entry for entry in entries if entry["lane"] == COORDINATOR_CLAUDE)
        self.assertIsNone(mac["concurrency"])
        self.assertIsNone(mac["capacity"])
        self.assertIsNone(mac["placement"]["capacity"])
        self.assertTrue(mac["placement"]["ok"])
        self.assertEqual(mac["placement"]["node_id"], "node-a")
        self.assertEqual(
            mac["placement"]["detail"],
            "node-a is active on route account (6 in flight)",
        )
        self.assertEqual(
            coordinator["concurrency"], PROFILE.lane(COORDINATOR_CLAUDE)["concurrency"]
        )
        self.assertEqual(coordinator["capacity"], 8)
        self.assertEqual(coordinator["placement"]["capacity"], 8)
        self.assertEqual(
            coordinator["placement"]["detail"],
            "node-b is active on route local (4/8 in flight)",
        )


if __name__ == "__main__":
    unittest.main()
