"""A consultation that names a scope must be able to read that scope.

A request for a file heading requires repository access. The consultation
wrapper should select the read-only execution profile when the caller supplies
a scope.
"""

from __future__ import annotations

import json
import os
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.util import hash_object, now_iso

from . import test_handoff


class ScopedConsultationTests(test_handoff.WrapperTests):
    """WrapperTests is inherited for its agent fixture, not for its cases.

    It is reached through the module rather than imported by name, because an
    imported TestCase is collected in the importing module too.

    Its own tests are shadowed with a non-callable so neither pytest nor
    unittest collects them a second time under this name; the fixture (a live
    control store, a fake macOS endpoint and the real wrapper) is what this needs.
    """

    for _inherited in tuple(
        name for name in dir(test_handoff.WrapperTests)
        if name.startswith("test_")
    ):
        locals()[_inherited] = None
    del _inherited

    def packet_for(self, task_id: str) -> dict:
        store = self.controld.ControlStore(self.agent_db)
        try:
            return dict(store.agent_states()[task_id].packet)
        finally:
            store.close()

    def test_task_lookup_and_messages_survive_leaving_repository(self):
        submitted = self.run_alink('consult', 'codex', 'cwd-independent lookup sentinel')
        self.assertEqual(submitted.returncode, 0, submitted.stderr.decode())
        task_id = submitted.stdout.decode().split()[0]
        found = self.run_alink('find', '--search', 'cwd-independent lookup sentinel', cwd=self.root)
        self.assertEqual(found.returncode, 0, found.stderr.decode())
        self.assertIn(task_id, found.stdout.decode())
        messages = self.run_alink('messages', task_id, '--json', cwd=self.root)
        self.assertEqual(messages.returncode, 0, messages.stderr.decode())
        self.assertIn(task_id, messages.stdout.decode())

    def consult_profile(self, *args: str) -> str:
        result = self.run_alink("consult", *args)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        packet = self.packet_for(result.stdout.decode().split()[0])
        return str(packet.get("execution_profile", "packet-review"))

    def test_a_scoped_consultation_may_read_the_scope_it_names(self):
        self.assertEqual(
            self.consult_profile(
                "codex", "What does this file do?", "--scope", "ops/marshal/bin/alink"
            ),
            "sol62-investigate-v1",
        )

    def test_a_consultation_without_a_scope_stays_packet_only(self):
        # The read-only profile requires an exact read scope, so a question
        # naming none keeps the historical shape instead of being refused.
        self.assertEqual(
            self.consult_profile("codex", "Reason about this idea in the abstract."),
            "packet-review",
        )

    def test_an_explicit_profile_still_wins(self):
        self.assertEqual(
            self.consult_profile(
                "codex", "Reason about this idea.",
                "--scope", "ops/marshal/bin/alink",
                "--execution-profile", "packet-review",
            ),
            "packet-review",
        )

    def test_center_resolves_exact_model_for_friendly_agent(self):
        previous = self.run_alink(
            "consult", "codex", "Check Pro capabilities.",
            "--scope", "ops/marshal/bin/alink",
        )
        self.assertEqual(previous.returncode, 0, previous.stderr.decode())
        previous_id = previous.stdout.decode().split()[0]
        store = self.controld.ControlStore(self.agent_db)
        try:
            task = store.agent_state(previous_id, required=True)
            receipt = {
                "checked_at": now_iso(),
                "execution_profile": "sol62-investigate-v1",
                "model": "gpt-6.2-sol",
                "features": {"model_selection": 1, "generic_codex_profiles": 1},
                "codex_models": ["gpt-6.2-sol", "gpt-7.10-nova"],
            }
            store.append(
                event="target_preflight_recorded", task_id=previous_id,
                idempotency_key="test:pro-catalog", peer_uid=os.getuid(), role="runner",
                payload={
                    "attempt": task.attempt + 1,
                    "packet_sha256": task.packet_sha256,
                    "target_host": task.packet["target_host"],
                    "provider": "codex",
                    "ok": True,
                    "checked_at": receipt["checked_at"],
                    "receipt_sha256": hash_object(receipt),
                    "receipt": receipt,
                    "binding_facts": {},
                    "detail": "",
                },
            )
        finally:
            store.close()

        with patch.dict(os.environ, AI_LINK_DYNAMIC_MODELS="1"):
            result = self.run_alink(
                "consult", "codex", "--model", "gpt-7.10-nova", "Review this change.",
                "--scope", "ops/marshal/bin/alink", env_extra={"AI_LINK_DYNAMIC_MODELS": "1"},
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        packet = self.packet_for(result.stdout.decode().split()[0])
        self.assertEqual(packet["execution_profile"], "codex-investigate-v1")
        self.assertEqual(packet["model"], "gpt-7.10-nova")

    def test_scoped_implementation_defaults_to_sol62(self):
        result = self.run_alink(
            "delegate", "codex", "Implement the exact scoped change.",
            "--scope", "ops/marshal/bin/alink",
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        packet = self.packet_for(result.stdout.decode().split()[0])
        self.assertEqual(packet.get("execution_profile", "packet-review"), "sol62-apply-v1")
        self.assertEqual(packet["mode"], "implement")



class McpConsultProfileTests(unittest.TestCase):
    """The MCP surface must teach and apply the same rule as the wrapper.

    Sessions reach Fleet Marshal through both the family MCP tool and the
    command; a rule that lives in only one of the two is one some callers never
    learn.
    """

    TASK = "task-11111111-1111-4111-8111-111111111111"

    def module(self):
        import importlib.machinery
        import importlib.util

        from .harness import PACKAGE_ROOT

        path = PACKAGE_ROOT / "bin" / "ai-link-family-mcp"
        loader = importlib.machinery.SourceFileLoader("family_mcp_under_test", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        return module

    def intent_for(self, arguments: dict, tool: str = "consult") -> dict:
        import os
        from unittest import mock

        module = self.module()
        captured: dict = {}

        class FakeClient:
            def call(self, operation, request, **kwargs):
                captured["operation"] = operation
                captured["request"] = request
                return {"ok": True, "task": {"task_id": McpConsultProfileTests.TASK}}

        with mock.patch.object(module, "_client", return_value=FakeClient()), \
                mock.patch.dict(os.environ, {"AI_LINK_TASK_ID": self.TASK}):
            module._call_tool(tool, arguments)
        return dict(captured["request"]["intent"])

    def test_a_scoped_codex_consultation_asks_to_read_that_scope(self):
        intent = self.intent_for(
            {"target_agent": "codex", "question": "Why does this refuse?",
             "scope": ["ops/marshal/bin/alink"]}
        )
        self.assertEqual(intent["execution_profile"], "sol62-investigate-v1")
        self.assertEqual(intent["scope"], ["ops/marshal/bin/alink"])

    def test_scoped_delegate_defaults_to_sol62(self):
        intent = self.intent_for(
            {"implementation": "Apply this bounded change.", "scope": ["ops"]},
            tool="delegate_codex",
        )
        self.assertEqual(intent["execution_profile"], "sol62-apply-v1")

    def test_explicit_new_and_legacy_profiles_reach_the_family(self):
        for tool, text_key, suffix in (("consult", "question", "investigate"),
                                      ("delegate_codex", "implementation", "apply")):
            for family in ("sol62", "astra63", "astra62", "sol61", "astra"):
                profile = f"{family}-{suffix}-v1"
                args = {text_key: "Bounded task", "scope": ["ops"],
                        "execution_profile": profile}
                if tool == "consult":
                    args["target_agent"] = "codex"
                with self.subTest(tool=tool, profile=profile):
                    intent = self.intent_for(args, tool=tool)
                    self.assertEqual(intent["execution_profile"], profile)
                    choices = self.module().TOOLS[tool]["inputSchema"]["properties"]["execution_profile"]["enum"]
                    self.assertIn(profile, choices)

    def test_without_a_scope_it_stays_packet_only(self):
        intent = self.intent_for(
            {"target_agent": "codex", "question": "Reason about this in the abstract."}
        )
        self.assertNotIn("execution_profile", intent)

    def test_an_explicit_profile_still_wins(self):
        intent = self.intent_for(
            {"target_agent": "codex", "question": "Why does this refuse?",
             "scope": ["ops/marshal/bin/alink"],
             "execution_profile": "packet-review"}
        )
        self.assertNotIn("execution_profile", intent)

    def test_a_claude_consultation_is_untouched(self):
        intent = self.intent_for(
            {"target_agent": "claude", "question": "Why does this refuse?",
             "scope": ["ops/marshal/bin/alink"]}
        )
        self.assertNotIn("execution_profile", intent)

    def test_the_tool_description_says_to_name_the_files(self):
        description = self.module().TOOLS["consult"]["description"]
        self.assertIn("scope", description)
        self.assertIn("exact base commit", description)


class DirtySourceConsultationTests(test_handoff.WrapperTests):
    """Consultations read the exact base commit. A writing task with local
    edits needs an attestation that those edits leave the base unchanged.
    """

    for _inherited in tuple(
        name for name in dir(test_handoff.WrapperTests)
        if name.startswith("test_")
    ):
        locals()[_inherited] = None
    del _inherited

    SENTINEL = "uncommitted-sentinel-8f31c0a4"

    def dirty_the_checkout(self) -> None:
        (self.checkout / "work-in-progress.py").write_text(
            f"# half-finished local work {self.SENTINEL}\n", encoding="utf-8"
        )

    def test_the_uncommitted_bytes_never_enter_the_task(self):
        # The relaxation is only safe while the child reads the base commit and
        # nothing else. Prove the sentinel is absent from everything the task
        # durably carries, not merely that the submission succeeded.
        self.dirty_the_checkout()
        result = self.run_alink("consult", "codex", "Why does this refuse?")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        store = self.controld.ControlStore(self.agent_db)
        try:
            state = store.agent_states()[task_id]
            carried = json.dumps(
                {
                    "packet": dict(state.packet),
                    "preflight": state.preflight,
                    "memory": state.memory,
                    "handoff": state.handoff,
                },
                default=str,
            )
        finally:
            store.close()
        self.assertNotIn(self.SENTINEL, carried)

    def test_a_question_may_be_asked_from_a_checkout_with_work_in_it(self):
        self.dirty_the_checkout()
        result = self.run_alink("consult", "codex", "Why does this refuse?")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(item for item in self.active_tasks() if item["task_id"] == task_id)
        self.assertNotEqual(task["status"], "refused")
        self.assertTrue(task["source_preflight"]["facts"]["worktree_dirty"])

    def test_the_exact_base_may_still_be_streamed_from_a_dirty_source(self):
        # If the target lacks the base, authorize transfer of the exact commit
        # even when the source checkout contains uncommitted changes.
        from fleet_marshal.kz_capability import delegated_base_transfer_allowed

        self.dirty_the_checkout()
        result = self.run_alink("consult", "codex", "Why does this refuse?")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        store = self.controld.ControlStore(self.agent_db)
        try:
            state = store.agent_states()[task_id]
            self.assertTrue(state.preflight["facts"]["worktree_dirty"])
            self.assertTrue(delegated_base_transfer_allowed(state))
        finally:
            store.close()

    def test_the_caller_is_told_the_consultation_reads_the_committed_base(self):
        self.dirty_the_checkout()
        result = self.run_alink("consult", "codex", "Why does this refuse?")
        self.assertIn("uncommitted", result.stderr.decode())

    def test_a_clean_checkout_says_nothing_about_uncommitted_work(self):
        result = self.run_alink("consult", "codex", "Why does this refuse?")
        self.assertNotIn("uncommitted", result.stderr.decode())

    def test_a_writing_task_still_refuses_a_dirty_source(self):
        self.source_snapshot_policy = None
        self.dirty_the_checkout()
        result = self.run_alink(
            "delegate", "codex", "Change it.", "--scope", "src/exact-fix.py"
        )
        self.assertNotEqual(result.returncode, 0)

    def test_attested_exact_base_write_excludes_uncommitted_files(self):
        self.dirty_the_checkout()
        result = self.run_alink(
            "delegate", "codex", "Change it.", "--scope", "src/exact-fix.py"
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(item for item in self.active_tasks() if item["task_id"] == task_id)
        self.assertNotEqual(task["status"], "refused")
        self.assertEqual(task["base_sha"], self.base_sha)
        self.assertEqual(task["source_preflight"]["facts"]["source_snapshot_policy"],
                         "exact-base-unchanged")
        store = self.controld.ControlStore(self.agent_db)
        try:
            state = store.agent_states()[task_id]
            self.assertNotIn(self.SENTINEL, json.dumps(state.packet))
            self.assertIsNone(state.handoff)
        finally:
            store.close()

    def test_an_exact_retry_returns_the_same_task_rather_than_a_second_one(self):
        # The precondition for the branch above: a repeated question is the
        # same task, so what the wrapper says about its status has to be true
        # of a task that may already have ended.
        first = self.run_alink("consult", "codex", "One bounded question.")
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        again = self.run_alink("consult", "codex", "One bounded question.")
        self.assertEqual(
            first.stdout.decode().split()[0], again.stdout.decode().split()[0]
        )

    def test_a_refusal_states_its_reason_and_does_not_report_success(self):
        self.source_snapshot_policy = None
        self.dirty_the_checkout()
        result = self.run_alink(
            "delegate", "codex", "Change it.", "--scope", "src/exact-fix.py"
        )
        combined = result.stdout.decode() + result.stderr.decode()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dirty source lacks exact-base snapshot evidence", combined)
        self.assertNotIn("queues automatically", combined)


class PendingSubmissionWrapperTests(unittest.TestCase):
    def test_managed_claude_node_selection_without_dynamic_codex_models(self):
        import importlib.machinery
        import importlib.util

        from .harness import PACKAGE_ROOT

        loader = importlib.machinery.SourceFileLoader(
            "alink_named_claude_test", str(PACKAGE_ROOT / "bin" / "alink")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        task_id = "task-11111111-1111-4111-8111-111111111111"
        response = json.dumps({
            "ok": True, "created": True, "server_bound_pending": True,
            "task": {"task_id": task_id, "status": "preflighting", "lane": "work-claude"},
        })
        with (patch.object(module, "build_owner_client", return_value=None),
              patch.object(module, "dynamic_models_enabled", return_value=False),
              patch.object(module, "capture", return_value=response) as capture,
              patch.object(module, "managed_parent", return_value=task_id),
              patch.object(module, "session_wait", return_value=False),
              redirect_stdout(StringIO())):
            for verb, mode in ((["claude"], "implement"), (["consult", "claude"], "ask"),
                               (["consult", "claude", "--review"], "review")):
                with self.subTest(mode=mode):
                    keys = []
                    for node, flag, model in (("work", "--sonnet", "claude-sonnet-5-5"),
                                              ("work", "--haiku", "claude-haiku-5-5"),
                                              ("lab", "--sonnet", "claude-sonnet-5-5")):
                        self.assertEqual(module.dispatch([
                            *verb, "--node", node, flag, "Check bounded source.", "--scope", "README.md",
                        ]), 0)
                        args = capture.call_args.args[0]
                        self.assertEqual(args[0], "agent-submit")
                        for option, value in (("--mode", mode), ("--target-agent", "claude"),
                                              ("--target-host", node), ("--model", model), ("--parent", task_id)):
                            self.assertEqual(args[args.index(option) + 1], value)
                        keys.append(args[args.index("--dedupe-key") + 1])
                    self.assertEqual(len(set(keys)), 3)

    def test_coordinator_pending_ack_says_durable_preflight_not_started(self):
        import os
        import importlib.machinery
        import importlib.util

        from .harness import PACKAGE_ROOT

        loader = importlib.machinery.SourceFileLoader(
            "alink_pending_submission_test", str(PACKAGE_ROOT / "bin" / "alink")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        task_id = "task-11111111-1111-4111-8111-111111111111"
        response = {
            "ok": True,
            "created": True,
            "admission_pending": True,
            "server_bound_pending": True,
            "task": {
                "task_id": task_id,
                "status": "preflighting",
                "lane": MAC_CODEX,
                "packet_sha256": None,
            },
        }
        output = StringIO()
        with patch.object(module, "build_owner_client", return_value=None), \
                patch.object(module, "here", return_value=("demo", COORDINATOR, None)), \
                patch.object(module, "git", return_value=""), \
                patch.object(module, "capture", return_value=json.dumps(response)), \
                patch.dict(os.environ, {"AI_LINK_TASK_ID": ""}), \
                redirect_stdout(output):
            result = module.submit_shape(
                "consult", module.CONSULT["codex"], "One bounded question.", [],
                descendant=True,
            )

        text = output.getvalue()
        self.assertEqual(result, 0)
        self.assertIn(f"{task_id}  preflighting  {MAC_CODEX}", text)
        self.assertIn("saved durably", text)
        self.assertIn("source preflight is pending", text)
        self.assertIn("no provider has started", text)
        self.assertNotIn("queues automatically", text)

    def test_coordinator_server_bound_refusal_reports_its_available_status_read(self):
        import os
        import importlib.machinery
        import importlib.util

        from .harness import PACKAGE_ROOT

        loader = importlib.machinery.SourceFileLoader(
            "alink_bound_refusal_test", str(PACKAGE_ROOT / "bin" / "alink")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        task_id = "task-22222222-2222-4222-8222-222222222222"
        response = {
            "ok": True,
            "created": False,
            "server_bound_refused": True,
            "refusal": "source endpoint refused exact repository",
            "task": {
                "task_id": task_id,
                "status": "refused",
                "lane": MAC_CODEX,
                "packet_sha256": None,
            },
        }
        output = StringIO()
        with patch.object(module, "build_owner_client", return_value=None), \
                patch.object(module, "here", return_value=("demo", COORDINATOR, None)), \
                patch.object(module, "git", return_value=""), \
                patch.object(module, "capture", return_value=json.dumps(response)), \
                patch.dict(os.environ, {"AI_LINK_TASK_ID": ""}), \
                redirect_stdout(output):
            result = module.submit_shape(
                "consult", module.CONSULT["codex"], "One bounded question.", [],
                descendant=True,
            )

        text = output.getvalue()
        self.assertEqual(result, 69)
        self.assertIn("source endpoint refused exact repository", text)
        self.assertIn(f"marshal agent-status {task_id}", text)
        self.assertNotIn("cannot be read or resumed", text)
