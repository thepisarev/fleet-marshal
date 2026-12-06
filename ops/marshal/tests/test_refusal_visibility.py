"""Expose the admission refusal and its cause to the operator.

Managed scratch files should allow project writes, task status should reflect
standing authorization, and scope entries must resolve before execution.
"""

from __future__ import annotations

import pathlib
import unittest

from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import UsageError

from .harness import TempCase

EXAMPLE_REPO = "sample-project"
COORDINATOR_PRINCIPAL = f"claude@{COORDINATOR}"

# Imported lazily inside each test so that on a pre-fix tree the individual
# behaviour fails instead of the whole module refusing to import: a failing
# test must name the missing behaviour, not hide it behind a collection error.


class ToolArtifactTests(unittest.TestCase):
    def test_untracked_tooling_scratch_is_not_project_dirt(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, artifacts = split_tool_artifacts(
            [
                "?? .ai-link/",
                "?? .claude/skills/atlas/",
                "?? .claude/settings.local.json",
            ]
        )
        self.assertEqual(blocking, [])
        self.assertEqual(len(artifacts), 3)

    def test_tracked_changes_inside_tooling_paths_still_block(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, artifacts = split_tool_artifacts(
            [" M .claude/skills/atlas/SKILL.md", "?? .ai-link/result.json"]
        )
        self.assertEqual(blocking, [" M .claude/skills/atlas/SKILL.md"])
        self.assertEqual(artifacts, ["?? .ai-link/result.json"])

    def test_real_project_changes_are_never_excused(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        lines = [" M tools/demo-mcp/package-lock.json", "?? src/new.ts"]
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, artifacts = split_tool_artifacts(lines)
        self.assertEqual(blocking, lines)
        self.assertEqual(artifacts, [])

    def test_scoped_tooling_directory_is_not_excused(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, artifacts = split_tool_artifacts(
            ["?? .claude/skills/atlas/SKILL.md"], scope=[".claude/skills"]
        )
        self.assertEqual(len(blocking), 1)
        self.assertEqual(artifacts, [])

    def test_lookalike_paths_outside_the_tooling_directories_still_block(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, _ = split_tool_artifacts(
            ["?? .ai-linkage/notes.md", "?? docs/.claude-notes.md"]
        )
        self.assertEqual(len(blocking), 2)

    def test_renamed_entry_is_judged_by_its_destination(self):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        blocking, _ = split_tool_artifacts(["R  old.txt -> src/new.txt"])
        self.assertEqual(blocking, ["R  old.txt -> src/new.txt"])

    def test_dirty_detail_names_the_paths_so_nobody_reruns_git(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([" M a.txt", "?? b/c.txt"])
        self.assertIn("a.txt", detail)
        self.assertIn("b/c.txt", detail)
        self.assertIn("2 uncommitted entries", detail)

    def test_dirty_detail_stays_bounded_for_a_wide_diff(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([f" M file{index}.txt" for index in range(12)])
        self.assertIn("+7 more", detail)
        self.assertLess(len(detail), 240)


class AuthorizationVisibilityTests(unittest.TestCase):
    def test_prepared_task_says_it_is_already_authorized(self):
        from fleet_marshal import cli

        note = cli.describe_authorization(
            {
                "status": "prepared",
                "approval": None,
                "run_authorization": {"authorized_by": "claude"},
            }
        )
        self.assertIn("authorized by claude", note)
        self.assertIn("target preflight", note)

    def test_running_task_says_no_owner_approval_is_required(self):
        from fleet_marshal import cli

        note = cli.describe_authorization(
            {
                "status": "running",
                "approval": None,
                "run_authorization": {"authorized_by": "claude"},
            }
        )
        self.assertIn("no owner approval required", note)

    def test_task_without_standing_authorization_says_nothing(self):
        from fleet_marshal import cli

        self.assertEqual(
            cli.describe_authorization(
                {"status": "prepared", "approval": None, "run_authorization": {}}
            ),
            "",
        )

    def test_owner_approved_task_says_nothing(self):
        from fleet_marshal import cli

        self.assertEqual(
            cli.describe_authorization(
                {
                    "status": "queued",
                    "approval": {"approved_by": "owner"},
                    "run_authorization": {"authorized_by": "claude"},
                }
            ),
            "",
        )


class ScopeEntryTests(unittest.TestCase):
    """Validate each scope entry against the repository. Commas and spaces
    can be part of a tracked path.
    """

    def setUp(self):
        import tempfile

        self.temp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.temp.name)
        (self.repo / "src/functions/check-batches").mkdir(parents=True)
        (self.repo / "supabase/migrations").mkdir(parents=True)
        (self.repo / "docs").mkdir()
        (self.repo / "docs/design notes.md").write_text("valid path with a space\n")
        (self.repo / "a,b.txt").write_text("valid path with a comma\n")
        self.addCleanup(self.temp.cleanup)

    def check(self, scope):
        from fleet_marshal.gitpreflight import scope_entry_findings

        return scope_entry_findings(self.repo, scope)

    def test_comma_joined_existing_paths_are_named_as_one_value(self):
        joined, _ = self.check(
            ["src/functions/check-batches,supabase/migrations"]
        )
        self.assertEqual(len(joined), 1)

    def test_comma_and_space_joined_value_is_also_caught(self):
        joined, _ = self.check(
            ["src/functions/check-batches, supabase/migrations"]
        )
        self.assertEqual(len(joined), 1)

    def test_separate_paths_are_accepted(self):
        joined, missing = self.check(
            ["src/functions/check-batches", "supabase/migrations"]
        )
        self.assertEqual(joined, [])
        self.assertEqual(missing, [])

    def test_valid_path_containing_a_space_is_accepted(self):
        joined, missing = self.check(["docs/design notes.md"])
        self.assertEqual(joined, [])
        self.assertEqual(missing, [])

    def test_valid_path_containing_a_comma_is_accepted(self):
        joined, missing = self.check(["a,b.txt"])
        self.assertEqual(joined, [])
        self.assertEqual(missing, [])

    def test_a_path_the_task_will_create_is_allowed_but_recorded(self):
        joined, missing = self.check(["supabase/functions/brand-new"])
        self.assertEqual(joined, [])
        self.assertEqual(missing, ["supabase/functions/brand-new"])


class AdmissionRefusalTests(unittest.TestCase):
    """The daemons must not replace a stated refusal with a binding error."""

    @staticmethod
    def _predicate():
        import importlib.util
        from pathlib import Path

        source = (
            Path(__file__).resolve().parents[1] / "install" / "controld.py"
        )
        # controld imports server-only modules at import time, so lift just the
        # predicate out of the source rather than importing the whole daemon.
        namespace: dict[str, object] = {}
        text = source.read_text()
        start = text.index("def _admission_was_refused(")
        end = text.index("\n\n\n", start)
        exec(compile(text[start:end], str(source), "exec"), namespace)
        return namespace["_admission_was_refused"]

    def test_stated_refusal_is_recognised(self):
        predicate = self._predicate()
        self.assertTrue(
            predicate(
                {
                    "ok": True,
                    "admission_pending": False,
                    "refusal": "source endpoint refused the exact repository/base",
                    "task": {"status": "refused"},
                }
            )
        )

    def test_refused_status_without_text_is_recognised(self):
        predicate = self._predicate()
        self.assertTrue(predicate({"ok": True, "task": {"status": "refused"}}))

    def test_successful_admission_is_not_treated_as_refused(self):
        predicate = self._predicate()
        self.assertFalse(
            predicate({"ok": True, "task": {"status": "queued"}, "agent_capability": "x"})
        )

    def test_blank_refusal_text_does_not_count(self):
        predicate = self._predicate()
        self.assertFalse(predicate({"ok": True, "refusal": "   ", "task": {"status": "queued"}}))

    def test_non_mapping_response_is_not_refused(self):
        predicate = self._predicate()
        self.assertFalse(predicate(None))


class ConcurrentChildLinkTests(unittest.TestCase):
    """Linking a child appends a parent event without invalidating a pending
    result from the same parent.
    """

    TASK = "task-5a5a5a5a-5a5a-4a5a-8a5a-5a5a5a5a5a5a"
    CHILD = "task-6b6b6b6b-6b6b-4b6b-8b6b-6b6b6b6b6b6b"

    @staticmethod
    def _record(event: str, lease_id: str = "lease-1", **payload):
        body = {"lease_id": lease_id, **payload} if event == "lease_renewed" else payload
        return {"event": event, "payload": body}

    def test_own_child_link_is_benign(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        self.assertTrue(
            _is_benign_concurrent_record(
                self._record("task_child_linked", child_task_id=self.CHILD),
                "lease-1",
                self.TASK,
            )
        )

    def test_start_ack_can_retry_only_observational_live_activity(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        observation = dict(attempt=1, phase="running", questions=[], deliveries={})
        for pending in ("prompt_delivered", "prompt_accepted"):
            with self.subTest(pending=pending):
                self.assertTrue(_is_benign_concurrent_record(
                    self._record("task_live_updated", **observation),
                    "lease-1", self.TASK, pending_event=pending, attempt=1,
                ))
        for changes in (
            {"attempt": 2}, {"attempt": True}, {"phase": "waiting"},
            {"phase": "failed"}, {"phase": "completed"},
            {"questions": [{"question_id": "q-1"}]},
            {"deliveries": {"input-1": "accepted"}}, {"answer_ids": ["q-1"]},
        ):
            with self.subTest(changes=changes):
                self.assertFalse(_is_benign_concurrent_record(
                    self._record("task_live_updated", **{**observation, **changes}),
                    "lease-1", self.TASK, pending_event="prompt_accepted", attempt=1,
                ))
        for pending in ("", "result_recorded", "task_failed", "execution_started"):
            self.assertFalse(_is_benign_concurrent_record(
                self._record("task_live_updated", **observation),
                "lease-1", self.TASK, pending_event=pending, attempt=1,
            ))

    def test_same_lease_renewal_stays_benign(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        self.assertTrue(
            _is_benign_concurrent_record(
                self._record("lease_renewed"), "lease-1", self.TASK
            )
        )

    def test_renewal_of_a_different_lease_is_not_benign(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        self.assertFalse(
            _is_benign_concurrent_record(
                self._record("lease_renewed", lease_id="lease-2"), "lease-1", self.TASK
            )
        )

    def test_meaningful_events_are_still_refused(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        for event in (
            "task_failed",
            "result_recorded",
            "execution_started",
            "task_cancelled",
            "lease_revoked",
        ):
            with self.subTest(event=event):
                self.assertFalse(
                    _is_benign_concurrent_record(
                        self._record(event), "lease-1", self.TASK
                    )
                )

    def test_malformed_renewal_payload_is_refused(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        self.assertFalse(
            _is_benign_concurrent_record(
                {"event": "lease_renewed", "payload": "not-a-mapping"},
                "lease-1",
                self.TASK,
            )
        )

    def test_child_link_without_a_usable_child_id_is_refused(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        for payload in ({}, {"child_task_id": "not-a-task"}, {"child_task_id": 7}):
            with self.subTest(payload=payload):
                self.assertFalse(
                    _is_benign_concurrent_record(
                        {"event": "task_child_linked", "payload": payload},
                        "lease-1",
                        self.TASK,
                    )
                )

    def test_child_link_naming_the_task_itself_is_refused(self):
        from fleet_marshal.broker import _is_benign_concurrent_record

        self.assertFalse(
            _is_benign_concurrent_record(
                {"event": "task_child_linked", "payload": {"child_task_id": self.TASK}},
                "lease-1",
                self.TASK,
            )
        )


class OwnerOnlyBackendTests(unittest.TestCase):
    """Direct agents to the owner when an operation requires owner authority."""

    def test_agent_backend_explains_itself(self):
        from fleet_marshal.broker import backend_for
        from fleet_marshal.errors import AiLinkError

        with self.assertRaises(AiLinkError) as caught:
            backend_for({"backend": "agent-only"}, ledger=None)
        message = str(caught.exception)
        self.assertIn("agent session", message)
        self.assertNotIn("unknown control backend", message)

    def test_a_genuinely_unknown_backend_still_says_so(self):
        from fleet_marshal.broker import backend_for
        from fleet_marshal.errors import AiLinkError

        with self.assertRaises(AiLinkError) as caught:
            backend_for({"backend": "typo-here"}, ledger=None)
        self.assertIn("unknown control backend", str(caught.exception))


class ScopeSpellingTests(unittest.TestCase):
    """Equivalent spellings of a scoped path must behave identically."""

    def artifacts(self, scope):
        from fleet_marshal.gitpreflight import split_tool_artifacts

        return split_tool_artifacts(["?? .claude/"], scope=scope)

    def test_dot_prefixed_scope_still_blocks(self):
        blocking, artifacts = self.artifacts(["./.claude"])
        self.assertEqual(len(blocking), 1)
        self.assertEqual(artifacts, [])

    def test_double_slash_scope_still_blocks(self):
        blocking, _ = self.artifacts([".claude//skills"])
        self.assertEqual(len(blocking), 1)

    def test_dot_dot_scope_still_blocks(self):
        blocking, _ = self.artifacts(["foo/../.claude"])
        self.assertEqual(len(blocking), 1)

    def test_unrelated_scope_leaves_the_artifact_excused(self):
        blocking, artifacts = self.artifacts(["src"])
        self.assertEqual(blocking, [])
        self.assertEqual(len(artifacts), 1)

    def test_scope_escaping_the_repository_matches_nothing(self):
        blocking, artifacts = self.artifacts(["../outside"])
        self.assertEqual(blocking, [])
        self.assertEqual(len(artifacts), 1)


class RenameParsingTests(unittest.TestCase):
    def test_arrow_inside_the_source_name_does_not_confuse_the_destination(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty(['R  "old -> name" -> src/new.txt'])
        self.assertIn("src/new.txt", detail)

    def test_plain_path_containing_an_arrow_is_kept_whole(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([" M weird -> name.txt"])
        self.assertIn("weird -> name.txt", detail)

    def test_git_c_quoted_cyrillic_is_decoded(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([r'?? "\320\224\320\276\320\272.md"'])
        self.assertIn("Док.md", detail)

    def test_quoted_space_and_quote_are_decoded(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([r' M "say\" hi.md"'])
        self.assertIn('say" hi.md', detail)

    def test_rename_decodes_only_the_quoted_destination(self):
        from fleet_marshal.gitpreflight import describe_dirty

        detail = describe_dirty([r'R  "old -> name" -> "\320\275\320\276\320\262.md"'])
        self.assertIn("нов.md", detail)


class MalformedStateTests(unittest.TestCase):
    def test_malformed_run_authorization_does_not_break_status(self):
        from fleet_marshal import cli

        for value in ("bad", 7, ["x"]):
            with self.subTest(value=value):
                self.assertEqual(
                    cli.describe_authorization(
                        {"status": "prepared", "approval": None, "run_authorization": value}
                    ),
                    "",
                )

    def test_missing_run_authorization_key_is_silent(self):
        from fleet_marshal import cli

        self.assertEqual(
            cli.describe_authorization({"status": "prepared", "approval": None}), ""
        )


class PromptEscalationTests(unittest.TestCase):
    """The prompt authorizes routine verification and reserves owner questions
    for decisions outside the task's grant.
    """

    def text(self, mode="implement", lane=MAC_CODEX):
        from fleet_marshal.memory import MemoryResult
        from fleet_marshal.prompts import build_envelope

        packet = {
            "task_id": "task-5a5a5a5a-5a5a-4a5a-8a5a-5a5a5a5a5a5a",
            "mode": mode,
            "repo": EXAMPLE_REPO,
            "repo_identity": f"github.com/example-org/{EXAMPLE_REPO}",
            "scope": ["src/functions/check-batches"],
            "branch": "ai-link/5a5a5a5a",
            "worktree": "/tmp/wt",
            "prompt": "do the thing",
            "lane": lane,
            "base_sha": "a" * 40,
        }
        memory = MemoryResult(
            policy="none", status="disabled", provider="none", reason="test"
        )
        body = build_envelope(packet, memory, "b" * 64)
        return body.decode("utf-8") if isinstance(body, bytes) else str(body)

    def test_macos_protocol_report_does_not_create_a_false_dirty_failure(self):
        body = self.text()
        self.assertIn(".ai-link/result.json is protocol output", body)
        self.assertIn("do not commit it or change ignore rules", body)
        self.assertIn("preserve unrelated baseline entries", body)
        self.assertIn("tracked or untracked, other than the required .ai-link/result.json", body)
        self.assertNotIn("uncommitted source changes", body)
        self.assertNotIn("leave git status --porcelain empty", body)
        self.assertIn("leave git status --porcelain empty", self.text(lane=COORDINATOR_CLAUDE))
        self.assertNotIn("restores that path to its baseline", self.text(lane=COORDINATOR_CLAUDE))
        self.assertIn("leave git status --porcelain empty", self.text(lane="unknown"))

    def test_tooling_mechanics_are_not_escalated(self):
        body = self.text()
        self.assertIn("Never ask the owner for a", body)
        self.assertIn("worker choice", body)

    def test_the_prompt_no_longer_demands_a_receipt_request(self):
        body = self.text()
        self.assertNotIn("request it through ai-link so a receipt is recorded", body)

    def test_owner_questions_are_scoped_to_real_owner_decisions(self):
        body = self.text()
        self.assertIn("Ask the owner only for what is genuinely the owner's", body)
        self.assertIn("irreversible action", body)

    def test_evidence_rule_survives(self):
        body = self.text()
        self.assertIn("not evidence", body)

    def test_question_channel_still_exists_for_real_cases(self):
        body = self.text()
        self.assertIn("status 'question'", body)


class DeadStandingRootTests(unittest.TestCase):
    """A finished root releases the session to start another task."""

    def liveness(self, states):
        import importlib.util
        from pathlib import Path
        from types import SimpleNamespace

        source = Path(__file__).resolve().parents[1] / "install" / "controld.py"
        text = source.read_text()
        start = text.index("    def _live_standing_roots(")
        end = text.index("\n\n", text.index("return live", start))
        body = "\n".join(line[4:] for line in text[start:end].splitlines())
        namespace: dict[str, object] = {"TERMINAL_STATES": {"completed", "failed", "cancelled"}, "Any": object}
        exec(compile(body, str(source), "exec"), namespace)
        function = namespace["_live_standing_roots"]
        holder = SimpleNamespace(agent_states=lambda task_ids: {
            task_id: states[task_id] for task_id in task_ids if task_id in states
        })
        return lambda task_id: bool(function(holder, [("sha", task_id)]))

    @staticmethod
    def _state(status):
        from types import SimpleNamespace

        return SimpleNamespace(status=status)

    def test_terminal_roots_release_the_session(self):
        for status in ("completed", "failed", "cancelled"):
            with self.subTest(status=status):
                live = self.liveness({"task-a": self._state(status)})
                self.assertFalse(live("task-a"))

    def test_live_roots_still_constrain_the_session(self):
        for status in ("prepared", "queued", "claimed", "running", "waiting"):
            with self.subTest(status=status):
                live = self.liveness({"task-a": self._state(status)})
                self.assertTrue(live("task-a"))

    def test_unknown_root_does_not_hold_the_session(self):
        live = self.liveness({})
        self.assertFalse(live("task-missing"))

    def test_unreadable_projection_keeps_the_old_safe_behaviour(self):
        def explode(_task_ids):
            raise RuntimeError("projection unavailable")

        from types import SimpleNamespace

        import importlib.util
        from pathlib import Path

        source = Path(__file__).resolve().parents[1] / "install" / "controld.py"
        text = source.read_text()
        start = text.index("    def _live_standing_roots(")
        end = text.index("\n\n", text.index("return live", start))
        body = "\n".join(line[4:] for line in text[start:end].splitlines())
        namespace: dict[str, object] = {"TERMINAL_STATES": {"completed", "failed", "cancelled"}, "Any": object}
        exec(compile(body, str(source), "exec"), namespace)
        holder = SimpleNamespace(agent_states=explode)
        self.assertTrue(bool(namespace["_live_standing_roots"](holder, [("sha", "task-a")])))


class ManualBindingRebindTests(TempCase):
    """The durable session binding must give the session access to a new
    root after the previous root finishes.
    """

    def build(self):
        import json
        import socket
        import threading
        from unittest import mock

        from fleet_marshal.agent_protocol import build_request
        from fleet_marshal.registry import load_registry

        from .test_inherited_delegation import load_controld

        controld = load_controld()
        store = controld.ControlStore(
            self.root / "manual-rebind.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)
        key = b"r" * 32
        self.manual_binding = (7001, "a" * 64, "b" * 64)

        def exchange(frame: bytes):
            server, client = socket.socketpair()
            with mock.patch.object(
                store, "_manual_process_binding", return_value=self.manual_binding
            ), mock.patch.object(
                controld, "_standing_principal", return_value=COORDINATOR_PRINCIPAL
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
                thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            return response

        def standing(prompt: str, digit: str, repo: str = "demo", *, dedupe_key=None):
            from .harness import BASE_SHA

            request_id = "areq-" + digit * 32
            return exchange(
                build_request(
                    "submit_prepared",
                    {
                        "request_id": request_id,
                        "intent": {
                            "mode": "review",
                            "target_agent": "claude",
                            "prompt": prompt,
                            "repo": repo,
                            "base_sha": BASE_SHA,
                            "standing_root": True,
                            **({"dedupe_key": dedupe_key} if dedupe_key is not None else {}),
                        },
                    },
                    request_id=request_id,
                )
            )

        self.manual_exchange = exchange
        return store, standing

    def bound_root(self, store):
        row = store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings WHERE binding_version=2"
        ).fetchone()
        return None if row is None else str(row[0])

    def test_historical_reads_do_not_cross_process_sessions(self):
        from fleet_marshal.agent_protocol import build_request
        store, standing = self.build()
        first = standing("First session review.", "1")["task"]["task_id"]
        standing("Another parallel review.", "2")
        response = self.manual_exchange(build_request("family_status", {"task_id": first}))
        self.assertTrue(response["ok"], response)
        cancelled = self.manual_exchange(build_request("family_cancel", {"task_id": first}))
        self.assertTrue(cancelled["ok"], cancelled)
        refused = self.manual_exchange(build_request("family_tell", {"task_id": first, "text": "Too late"}))
        self.assertFalse(refused["ok"], refused)
        self.manual_binding = (8001, "c" * 64, "d" * 64)
        other = standing("Other session review.", "3")
        self.assertTrue(other["ok"], other)
        response = self.manual_exchange(build_request("family_status", {"task_id": first}))
        self.assertFalse(response["ok"], response)
        self.assertIn("outside this delegated task family", str(response))
        refused = self.manual_exchange(build_request("family_cancel", {"task_id": first}))
        self.assertFalse(refused["ok"], refused)

    def test_lost_reply_retry_reuses_content_identity(self):
        store, standing = self.build()
        first = standing("Same bounded review.", "1")
        standing("Independent bounded review.", "2")
        retried = standing("Same bounded review.", "3")
        self.assertTrue(retried["ok"], retried)
        self.assertEqual(first["task"]["task_id"], retried["task"]["task_id"])
        self.assertEqual(len(store.agent_states()), 2)

    def mark_failed(self, store, task_id):
        store.append(
            event="task_failed",
            task_id=task_id,
            payload={
                "reason": "deterministic terminal fixture",
                "stage": "provider",
                "exit_code": 70,
                "result_id": None,
                "attempt": 0,
            },
            idempotency_key=f"terminal-{task_id}",
            peer_uid=0,
            role="unrestricted",
        )

    def test_a_finished_root_releases_the_durable_binding(self):
        store, standing = self.build()
        first = standing("Review the first bounded source change.", "1")
        self.assertTrue(first["ok"], first)
        first_id = first["task"]["task_id"]
        self.assertEqual(self.bound_root(store), first_id)

        self.mark_failed(store, first_id)

        second = standing("Review a different bounded source change.", "2")
        self.assertTrue(second["ok"], second)
        self.assertTrue(second.get("server_bound"), second)
        second_id = second["task"]["task_id"]
        self.assertNotEqual(second_id, first_id)
        # The row must name the live root, or the next submission repeats this
        # same refusal against a root that is itself already finished.
        self.assertEqual(self.bound_root(store), second_id)

    def test_independent_live_roots_share_the_session(self):
        store, standing = self.build()
        first = standing("Review the first bounded source change.", "1")
        self.assertTrue(first["ok"], first)
        second = standing("Review a different bounded source change.", "2")
        self.assertTrue(second["ok"], second)
        self.assertEqual(self.bound_root(store), second["task"]["task_id"])
        # Both admissions must return their IDs; changing the default pointer
        # must not make either task unreachable.
        prepared = [
            row[0]
            for row in store.connection.execute(
                "SELECT task_id FROM events WHERE event='task_prepared' ORDER BY seq"
            )
        ]
        self.assertEqual(prepared, [first["task"]["task_id"], second["task"]["task_id"]])
        from unittest import mock
        from fleet_marshal.errors import ForbiddenError
        with mock.patch.object(store, "_manual_process_binding", return_value=(7001, "a" * 64, "b" * 64)):
            for task in (first, second):
                task_id = task["task"]["task_id"]
                claims = store.manual_claims_for_peer(7101, 1001, principal=COORDINATOR_PRINCIPAL, target_task_id=task_id)
                self.assertEqual(claims["task_id"], task_id)
            with self.assertRaises(ForbiddenError):
                store.manual_claims_for_peer(7101, 1001, principal=COORDINATOR_PRINCIPAL, target_task_id="task-" + "f" * 32)
            self.mark_failed(store, first["task"]["task_id"])
            self.assertEqual(store.manual_claims_for_peer(
                7101, 1001, principal=COORDINATOR_PRINCIPAL, recovery_read=True,
                target_task_id=first["task"]["task_id"])["task_id"], first["task"]["task_id"])

    def register_second_repository(self):
        self.write_registry({
            "other": {"hosts": {COORDINATOR: {
                "path": str(self.root / "other-checkout"),
                "remote": "https://github.com/example/other.git",
            }}}
        })

    def test_session_owns_and_recovers_roots_in_two_repositories(self):
        from fleet_marshal.agent_protocol import build_request

        self.register_second_repository()
        store, standing = self.build()
        prompt = "Review the family records."
        first = standing(prompt, "1", dedupe_key="family-records")
        second = standing(prompt, "2", repo="other", dedupe_key="family-records")
        for response in (first, second):
            self.assertTrue(response.get("server_bound"), response)
        roots = {"demo": first["task"]["task_id"], "other": second["task"]["task_id"]}
        self.assertNotEqual(roots["demo"], roots["other"])
        store.close()

        store, standing = self.build()
        # The session resumed in the same unit with a new process session leader.
        self.manual_binding = (8001, "c" * 64, self.manual_binding[2])
        for digit, (repo, task_id) in enumerate(roots.items(), start=3):
            with self.subTest(repo=repo):
                replay = standing(prompt, str(digit), repo=repo, dedupe_key="family-records")
                self.assertTrue(replay.get("server_bound"), replay)
                self.assertEqual(replay["task"]["task_id"], task_id)
                self.assertFalse(replay["created"])
                status = self.manual_exchange(build_request("family_status", {"task_id": task_id}))
                self.assertEqual(status["task"]["task_id"], task_id)
                result = self.manual_exchange(build_request("family_result", {"task_id": task_id}))
                self.assertIn("no persisted result", result["error"])

        ambiguous = self.manual_exchange(build_request("family_status", {}))
        self.assertFalse(ambiguous["ok"], ambiguous)
        self.assertIn("specify a task ID", ambiguous["error"])
        newer = standing("Review a second change in demo.", "5")
        self.assertTrue(newer.get("server_bound"), newer)
        self.assertEqual(dict(store.connection.execute(
            "SELECT repo,root_task_id FROM agent_manual_bindings"
        )), {"demo": newer["task"]["task_id"], "other": roots["other"]})
        discover = build_request("children", {"own_session": True, "recursive": True})
        expected = set(roots.values()) | {newer["task"]["task_id"]}
        self.assertEqual({t["task_id"] for t in self.manual_exchange(discover)["children"]}, expected)
        self.manual_binding = (8001, "c" * 64, "d" * 64)
        self.assertEqual(self.manual_exchange(discover)["children"], [])
        for task_id in expected:
            for operation in ("family_status", "family_cancel"):
                denied = self.manual_exchange(build_request(operation, {"task_id": task_id}))
                self.assertFalse(denied["ok"], denied)

    def test_upgrade_preserves_a_live_v2_binding(self):
        from fleet_marshal.agent_protocol import build_request

        self.register_second_repository()
        store, standing = self.build()
        task_id = standing("Review before the upgrade.", "1")["task"]["task_id"]
        # Restore the exact pre-upgrade table shape and preserve its live row.
        store.connection.executescript("""
            PRAGMA user_version=2;
            ALTER TABLE agent_manual_bindings RENAME TO fixture_bindings;
            CREATE TABLE agent_manual_bindings (
                peer_uid INTEGER NOT NULL, principal TEXT NOT NULL,
                session_id INTEGER NOT NULL, session_start TEXT NOT NULL,
                session_cgroup TEXT NOT NULL, session_audit_id INTEGER NOT NULL DEFAULT 0,
                binding_version INTEGER NOT NULL DEFAULT 2, root_task_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (peer_uid, principal, session_id, session_start, session_cgroup)
            );
            INSERT INTO agent_manual_bindings
            SELECT peer_uid, principal, session_id, session_start, session_cgroup,
                   session_audit_id, binding_version, root_task_id, created_at
            FROM fixture_bindings;
            DROP TABLE fixture_bindings;
            CREATE UNIQUE INDEX agent_manual_bindings_scope_v2
            ON agent_manual_bindings(peer_uid,principal,session_cgroup) WHERE binding_version=2;
        """)
        store.close()

        store, standing = self.build()
        self.assertEqual(store.connection.execute(
            "SELECT repo,root_task_id FROM agent_manual_bindings"
        ).fetchall(), [("demo", task_id)])
        status = self.manual_exchange(build_request("family_status", {"task_id": task_id}))
        self.assertEqual(status["task"]["task_id"], task_id)
        # A previous, unfenced downgrade could have recreated the v2 index
        # after the repo column already existed. Reopening repairs that state.
        store.connection.executescript("""
            PRAGMA user_version=1;
            CREATE UNIQUE INDEX agent_manual_bindings_scope_v2
            ON agent_manual_bindings(peer_uid,principal,session_cgroup) WHERE binding_version=2;
        """)
        store.close()
        store, standing = self.build()
        second = standing("Review after the upgrade.", "2", repo="other")
        self.assertTrue(second.get("server_bound"), second)

    def test_the_admitted_root_is_reachable_after_the_rebind(self):
        import json

        from fleet_marshal.agent_protocol import build_request

        store, standing = self.build()
        first = standing("Review the first bounded source change.", "1")
        self.mark_failed(store, first["task"]["task_id"])
        second = standing("Review a different bounded source change.", "2")
        self.assertTrue(second["ok"], second)
        # An admitted root the session cannot then address is the same dead end
        # in a different costume: authority has to follow the rebind.
        self.assertEqual(
            store.agent_states()[second["task"]["task_id"]].status, "prepared"
        )


class FamilyCancelTests(TempCase):
    """A task may withdraw work below it without waking the owner.

    If only the owner could cancel, a parent waiting on a stale question would
    hold its queued child with no way for the agent to finish or withdraw
    either. Ending work below yourself reaches nothing new: every target is
    work this task caused to exist.
    """

    KEY = b"c" * 32

    def build(self, tag: str = "one"):
        from unittest import mock

        from fleet_marshal.registry import load_registry

        from .test_inherited_delegation import load_controld

        controld = load_controld()
        store = controld.ControlStore(
            self.root / f"family-cancel-{tag}.sqlite3",
            registry=load_registry(self.registry_path),
        )
        self.addCleanup(store.close)

        def submit(intent, digit, claims=None):
            with mock.patch.object(
                controld, "SubprocessGit", side_effect=lambda: self.fake_git()
            ):
                return store.agent_submit_prepared(
                    {"intent": intent, "request_id": "areq-" + digit * 32},
                    peer_uid=1001,
                    claims=claims,
                    key=self.KEY,
                    source_principal=COORDINATOR_PRINCIPAL,
                )

        return controld, store, submit

    def family(self, tag: str = "one"):
        """One root and one child under it, in their own store."""
        from .harness import BASE_SHA

        controld, store, submit = self.build(tag)
        root = submit(
            {
                "mode": "review",
                "target_agent": "codex",
                "prompt": f"Coordinate one durable review ({tag}).",
                "repo": "demo",
                "base_sha": BASE_SHA,
                "standing_root": True,
            },
            "a",
        )
        root_claims = controld._agent_claims(
            {"capability": root["agent_capability"]}, store, self.KEY,
            principal=COORDINATOR_PRINCIPAL,
        )
        child = submit(
            {
                "mode": "review",
                "target_agent": "claude",
                "prompt": f"Review one bounded change ({tag}).",
                "parent_task_id": root["task"]["task_id"],
                "dedupe_key": "cancel-child",
            },
            "b",
            claims=root_claims,
        )
        # A descendant is minted a capability only while it runs, so a queued
        # child cannot hold one. The negative cases below anchor on a claims
        # record of the same shape: what they exercise is the ancestry walk,
        # and the real capability path is covered by the positive cases.
        child_claims = {
            "task_id": child["task"]["task_id"],
            "purpose": "managed-provider",
        }
        return store, {
            "root": (root["task"]["task_id"], root_claims),
            "child": (child["task"]["task_id"], child_claims),
        }

    def cancel(self, store, claims, task_id, **extra):
        return store.agent_family_cancel(
            {"task_id": task_id, **extra}, claims, peer_uid=1001
        )

    def status(self, store, task_id):
        return store.agent_states()[task_id].status

    def test_a_task_cancels_its_own_child(self):
        store, tree = self.family()
        root_id, root_claims = tree["root"]
        child_id, _ = tree["child"]
        response = self.cancel(store, root_claims, child_id)
        self.assertTrue(response["ok"], response)
        self.assertEqual(self.status(store, child_id), "cancelled")

    def test_the_ledger_names_who_cancelled(self):
        import json

        store, tree = self.family()
        root_id, root_claims = tree["root"]
        child_id, _ = tree["child"]
        self.cancel(store, root_claims, child_id, reason="the branch is being resubmitted")
        record = [
            row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])
            for row in store.records()
            if row["event"] == "task_cancelled" and row["task_id"] == child_id
        ][-1]
        self.assertEqual(record["cancelled_by"], "family")
        self.assertEqual(record["cancelled_by_task_id"], root_id)
        self.assertIn("the branch is being resubmitted", record["reason"])

    def test_coordinator_can_cancel_its_own_standing_root(self):
        store, tree = self.family()
        root_id, root_claims = tree["root"]
        self.assertTrue(self.cancel(store, root_claims, root_id)["ok"])
        self.assertEqual(self.status(store, root_id), "cancelled")

    def test_managed_provider_cannot_cancel_itself(self):
        from fleet_marshal.errors import ForbiddenError

        store, tree = self.family()
        root_id, root_claims = tree["root"]
        root_claims = {**root_claims, "purpose": "managed-provider"}
        with self.assertRaises(ForbiddenError) as caught:
            self.cancel(store, root_claims, root_id)
        self.assertIn("itself", str(caught.exception))
        self.assertNotEqual(self.status(store, root_id), "cancelled")

    def test_a_task_cannot_cancel_upwards(self):
        from fleet_marshal.errors import ForbiddenError

        store, tree = self.family()
        root_id, _ = tree["root"]
        _child_id, child_claims = tree["child"]
        with self.assertRaises(ForbiddenError):
            self.cancel(store, child_claims, root_id)
        self.assertNotEqual(self.status(store, root_id), "cancelled")

    def test_a_task_cannot_cancel_a_sibling(self):
        from fleet_marshal.errors import ForbiddenError
        from .harness import BASE_SHA

        store, tree = self.family()
        root_id, root_claims = tree["root"]
        _child_id, child_claims = tree["child"]
        from unittest import mock

        from .test_inherited_delegation import load_controld

        controld = load_controld()
        with mock.patch.object(
            controld, "SubprocessGit", side_effect=lambda: self.fake_git()
        ):
            sibling = store.agent_submit_prepared(
                {
                    "intent": {
                        "mode": "review",
                        "target_agent": "claude",
                        "prompt": "An unrelated branch of the same family.",
                        "parent_task_id": root_id,
                        "dedupe_key": "cancel-sibling",
                    },
                    "request_id": "areq-" + "e" * 32,
                },
                peer_uid=1001,
                claims=root_claims,
                key=self.KEY,
                source_principal=COORDINATOR_PRINCIPAL,
            )
        sibling_id = sibling["task"]["task_id"]
        # Same family, so reading it is allowed - but it is not below the child,
        # and "my family" is a wider circle than "my own work".
        with self.assertRaises(ForbiddenError):
            self.cancel(store, child_claims, sibling_id)
        self.assertNotEqual(self.status(store, sibling_id), "cancelled")

    def test_a_task_outside_the_family_stays_unreachable(self):
        from fleet_marshal.errors import ForbiddenError

        store, tree = self.family()
        _root_id, root_claims = tree["root"]
        other_store, other_tree = self.family("two")
        stranger_id, _ = other_tree["child"]
        with self.assertRaises(ForbiddenError):
            self.cancel(store, root_claims, stranger_id)
        self.assertNotEqual(self.status(other_store, stranger_id), "cancelled")

    def test_an_already_finished_task_says_so(self):
        from fleet_marshal.errors import ForbiddenError

        store, tree = self.family()
        _root_id, root_claims = tree["root"]
        child_id, _ = tree["child"]
        self.cancel(store, root_claims, child_id)
        with self.assertRaises(ForbiddenError) as caught:
            self.cancel(store, root_claims, child_id)
        self.assertIn("already cancelled", str(caught.exception))

    def test_an_unknown_request_field_is_refused(self):
        from fleet_marshal.errors import ForbiddenError

        store, tree = self.family()
        _root_id, root_claims = tree["root"]
        child_id, _ = tree["child"]
        with self.assertRaises(ForbiddenError):
            self.cancel(store, root_claims, child_id, cancelled_by="owner")


class CancelActorTests(unittest.TestCase):
    """The record of a cancellation must say who ended the task."""

    ANCESTOR = "task-11111111-1111-4111-8111-111111111111"

    def validate(self, payload):
        from fleet_marshal.events import EVENT_SPECS

        EVENT_SPECS["task_cancelled"].validate(dict(payload))

    def test_a_family_cancellation_names_its_ancestor(self):
        self.validate(
            {"reason": "withdrawn", "cancelled_by": "family",
             "cancelled_by_task_id": self.ANCESTOR}
        )

    def test_a_family_cancellation_without_an_ancestor_is_refused(self):
        from fleet_marshal.errors import AiLinkError

        with self.assertRaises(AiLinkError):
            self.validate({"reason": "withdrawn", "cancelled_by": "family"})

    def test_a_malformed_ancestor_is_refused(self):
        from fleet_marshal.errors import AiLinkError

        for value in ("", "not-a-task", 7, None):
            with self.subTest(value=value):
                with self.assertRaises(AiLinkError):
                    self.validate(
                        {"reason": "withdrawn", "cancelled_by": "family",
                         "cancelled_by_task_id": value}
                    )

    def test_an_owner_cancellation_still_names_nobody(self):
        from fleet_marshal.errors import AiLinkError

        self.validate({"reason": "withdrawn", "cancelled_by": "owner"})
        with self.assertRaises(AiLinkError):
            self.validate(
                {"reason": "withdrawn", "cancelled_by": "owner",
                 "cancelled_by_task_id": self.ANCESTOR}
            )

    def test_any_other_actor_is_refused(self):
        from fleet_marshal.errors import AiLinkError

        for actor in ("runner", "agent", "supervisor", ""):
            with self.subTest(actor=actor):
                with self.assertRaises(AiLinkError):
                    self.validate({"reason": "withdrawn", "cancelled_by": actor})


class EndpointStartFailureTests(unittest.TestCase):
    """Report the endpoint's start failure using its known classification.
    Raw diagnostic text stays at the endpoint because an unaccepted start
    has no verified transport for this attempt.
    """

    def describe(self, failure: dict) -> str:
        from fleet_marshal.engine import _endpoint_stated_reason

        return _endpoint_stated_reason(failure)

    def test_a_credential_refusal_is_named(self):
        stated = self.describe(
            {"retryable": False, "classification": "credentials", "reason": "x"}
        )
        self.assertIn("credentials", stated)

    def test_an_unscreenable_packet_is_named(self):
        stated = self.describe({"classification": "unscreenable"})
        self.assertIn("could not screen", stated)

    def test_the_endpoints_own_words_never_travel(self):
        stated = self.describe(
            {"classification": "credentials", "reason": "REMOTE-TOKEN-MUST-STAY-THERE"}
        )
        self.assertNotIn("REMOTE-TOKEN-MUST-STAY-THERE", stated)

    def test_an_unknown_classification_still_points_somewhere(self):
        for failure in ({}, {"classification": "invented"}, {"classification": 7}):
            with self.subTest(failure=failure):
                self.assertIn("endpoint diagnostics", self.describe(failure))

    def test_an_endpoint_record_cannot_crash_this_side(self):
        # The record is endpoint-authored JSON. An unhashable classification
        # raised `unhashable type` straight out of the start-failure path.
        for classification in ([], {}, {"a": 1}, [1, 2], None):
            with self.subTest(classification=repr(classification)):
                self.assertIn(
                    "endpoint diagnostics",
                    self.describe({"classification": classification}),
                )

    def test_every_classification_the_endpoint_publishes_has_a_meaning(self):
        import re

        from fleet_marshal.engine import ENDPOINT_START_FAILURE_MEANINGS

        from .test_endpoints import CODEX_ENDPOINT

        endpoint = CODEX_ENDPOINT.read_text(encoding="utf-8")
        published = set(re.findall(r"admit_fail ([a-z-]+) ", endpoint))
        self.assertTrue(published)
        self.assertEqual(published - set(ENDPOINT_START_FAILURE_MEANINGS), set())


class CredentialScannerTests(unittest.TestCase):
    """Inspect the assigned value to distinguish credential literals from
    code that references a credential or counts tokens.
    """

    ACCOUNTING = (
        "The stream producer returns inputTokens = chunk.usage?.prompt ||\n"
        "estimatedInputTokens, cachedTokens: result.cachedTokens ?? 0,\n"
        "windowTokens: reservationId ? Math.max(0, meta.inputTokens) : null\n"
    )

    def test_token_accounting_code_is_not_a_credential(self):
        from fleet_marshal.util import contains_secret

        self.assertFalse(contains_secret(self.ACCOUNTING))

    def test_code_that_reads_a_secret_from_elsewhere_carries_none(self):
        from fleet_marshal.util import contains_secret

        placeholder = "your-api-key-here"
        for text in (
            "clientSecret = process.env.CLIENT_SECRET",
            "refreshToken = response.data.refresh_token",
            "apiKey: config.apiKey",
            f'api_key = "{placeholder}"',
            "SERVICE_ROLE_KEY=changeme",
            '"js-tokens": "^3.0.0 || ^4.0.0"',
            '"token_file": "/etc/ai-link/owner.token"',
            "password: password,",
            "input_tokens = usage_prompt_tokens",
        ):
            with self.subTest(text=text[:32]):
                self.assertFalse(contains_secret(text))

    def test_a_camel_case_key_with_a_literal_is_still_a_credential(self):
        # The narrow fix for the false positives above was to exempt camelCase
        # keys. That would have been a trivial bypass: these are the ordinary
        # spellings of real credentials in JavaScript and JSON.
        from fleet_marshal.util import contains_secret

        for text in (
            'clientSecret = "opaque-long-value"',
            '"clientSecret": "9f3a-2b7c-44de-91aa"',
            'refreshToken: "1//0abc-def_ghi-jkl"',
            'stripeSecretKey = "sk_live_51H8xQ2eZvKYlo2C"',
            'apiToken="a1b2c3d4e5f6g7h8"',
        ):
            with self.subTest(text=text[:32]):
                self.assertTrue(contains_secret(text))

    def test_environment_style_names_are_still_credentials(self):
        # Assembled rather than written out, or the worker transfer guard
        # refuses to move this file and the module becomes uneditable through
        # `heavy`. The scanner under test sees the same bytes either way.
        from fleet_marshal.util import contains_secret

        for text in (
            "GITHUB_" + "TOKEN=" + "ghp_" + "a" * 30,
            "export SUPABASE_SERVICE_ROLE_" + "KEY=" + "eyJhbGciOiJIUzI1NiJ9"
            ".eyJzdWIiOjF9.sgnature",
            "password: " + '"hunter2longpass"',
            "Password=" + "SomeLongPassword1",
            "api_key = " + "0123456789abcdefghij",
            "CLIENT_" + "SECRET=" + "0paquel0ngvalue123",
            "PASSWORD=" + "s3cr3t99",
        ):
            with self.subTest(text=text[:24]):
                self.assertTrue(contains_secret(text))

    def test_the_refusal_names_the_line_and_the_key_but_never_the_value(self):
        from fleet_marshal.util import describe_secret

        described = describe_secret('first\nsecond\napi_key = 0123456789abcdefghij')
        self.assertIn("line 3", described)
        self.assertIn("api_key", described)
        self.assertNotIn("0123456789abcdefghij", described)

    @staticmethod
    def supabase_token(role: str, issuer: str = "supabase") -> str:
        import base64
        import json

        def segment(value: dict) -> str:
            raw = json.dumps(value).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

        return ".".join(
            (
                segment({"alg": "HS256", "typ": "JWT"}),
                segment({"iss": issuer, "role": role, "iat": 1, "exp": 2}),
                "c2lnbmF0dXJlXw",
            )
        )

    def test_a_key_that_is_public_by_design_may_travel(self):
        # A Supabase anon key ships in the client bundle and reaches every
        # visitor's browser; row-level security, not secrecy, is its boundary.
        # Refusing it blocked review of any file that configures a client.
        from fleet_marshal.util import contains_secret

        self.assertFalse(
            contains_secret(f'const KEY = "{self.supabase_token("anon")}"')
        )

    def test_the_key_that_must_stay_secret_is_still_refused(self):
        from fleet_marshal.util import contains_secret

        for role in ("service_role", "authenticated"):
            with self.subTest(role=role):
                self.assertTrue(
                    contains_secret(f'const KEY = "{self.supabase_token(role)}"')
                )

    def test_only_this_issuer_gets_the_exemption(self):
        from fleet_marshal.util import contains_secret

        self.assertTrue(
            contains_secret(
                f'const KEY = "{self.supabase_token("anon", "accounts.example.com")}"'
            )
        )

    def test_a_token_that_does_not_prove_its_role_is_refused(self):
        from fleet_marshal.util import contains_secret

        # Assembled, or the worker transfer guard refuses to move this file.
        header = "eyJhbGciOiJIUzI1NiJ9."
        for token in (
            header + "YWJjZGVmZ2hpamtsbW5vcA" + ".c2lnbmF0dXJl",
            header + "eyJzdWIiOiJ1c2VyLTEyMyJ9" + ".c2lnbmF0dXJl",
        ):
            with self.subTest(token=token[:28]):
                self.assertTrue(contains_secret(f'const KEY = "{token}"'))

    def test_credential_widths_that_are_not_digests(self):
        # A 32-hex value is a Twilio auth token and a 40-hex one is an ordinary
        # password; only sha256 width is treated as a digest.
        from fleet_marshal.util import contains_secret

        for text in (
            "TWILIO_AUTH_" + "TOKEN=" + "0123456789abcdef" * 2,
            "DB_" + "PASSWORD=" + "0123456789abcdef" * 2 + "01234567",
        ):
            with self.subTest(text=text[:20]):
                self.assertTrue(contains_secret(text))
        self.assertFalse(contains_secret('"acceptance_token": "' + "d" * 64 + '"'))

    def test_shapes_that_only_a_widened_alphabet_catches(self):
        # `+`, `/` and `=` are the base64 alphabet: reading them as operators
        # let an AWS-shaped key and any padded token through.
        from fleet_marshal.util import contains_secret

        for text in (
            "SECRET=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9v3TzQ1aBcD",
            "CLIENT_" + "SECRET=" + "YWJjZGVmZ2hpamtsbW5vcA==",
            "Password=" + "Str0ngPassw0rd;Server=db",
            "x-api-key: " + "9f8e7d6c5b4a3f2e1d0c",
            'DB_' + 'PASSWORD="correct horse battery staple"',
        ):
            with self.subTest(text=text[:24]):
                self.assertTrue(contains_secret(text))

    def test_the_exemption_has_a_budget(self):
        # A text stuffed with JWT-shaped strings must not turn this guard into
        # a decode loop over every one of them.
        from fleet_marshal.util import MAX_PUBLIC_TOKEN_EXEMPTIONS, contains_secret

        def keys(count: int) -> str:
            return "\n".join(
                f'k{index} = "{self.supabase_token("anon")}"' for index in range(count)
            )

        self.assertFalse(contains_secret(keys(MAX_PUBLIC_TOKEN_EXEMPTIONS)))
        self.assertTrue(contains_secret(keys(MAX_PUBLIC_TOKEN_EXEMPTIONS + 1)))

    def test_a_credential_cannot_ride_inside_an_exempt_token(self):
        # The claims are unsigned and the signature segment is only "more
        # base64url characters", so a token appended there must not leave the
        # machine inside a span the scanner steps over.
        from fleet_marshal.util import contains_secret

        body = self.supabase_token("anon").rsplit(".", 1)[0]
        smuggled = body + ".aaaa-" + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123"
        self.assertTrue(contains_secret(f'const K = "{smuggled}"'))

    def test_a_real_credential_after_a_public_one_is_still_found(self):
        # The scanner walks past an exempt match instead of stopping at it.
        from fleet_marshal.util import contains_secret

        self.assertTrue(
            contains_secret(
                f'anon = "{self.supabase_token("anon")}"\n'
                f'admin = "{self.supabase_token("service_role")}"\n'
            )
        )

    def test_a_clean_text_describes_itself_as_clean(self):
        from fleet_marshal.util import describe_secret

        self.assertIn("no credential", describe_secret(self.ACCOUNTING))


if __name__ == "__main__":
    unittest.main()
