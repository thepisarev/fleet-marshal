"""The Dot shortcut submits through agent authority and reads durable results."""

import importlib.machinery
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from unittest.mock import Mock, patch

from fleet_marshal import cli
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.dot import DOT_APPROVAL_EXPIRED
from fleet_marshal.errors import AiLinkError
from .harness import PACKAGE_ROOT


class DotCliTests(unittest.TestCase):
    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("alink_dot_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.alink = importlib.util.module_from_spec(spec)
        loader.exec_module(self.alink)

    def dispatch_dot(self, message, *arguments):
        with TextIOWrapper(BytesIO(message.encode("utf-8")), encoding="utf-8") as stdin, \
             patch("sys.stdin", stdin):
            return self.alink.dispatch(["dot", *arguments])

    def test_dot_waits_for_approval_then_reads_initial_result(self):
        task = {"task_id": "task-dot", "lane": MAC_CODEX, "status": "awaiting_approval"}
        output, errors = StringIO(), StringIO()
        message = "Вопрос\n  на двух строках\n"
        prompt_paths = []

        def settled(task_id):
            self.assertEqual(task_id, "task-dot")
            self.assertEqual(output.getvalue(), "task-dot\n")
            return {**task, "status": "completed"}

        def submitted(arguments):
            self.assertTrue(all("Вопрос" not in token for token in arguments))
            parsed = cli.build_parser().parse_args(arguments)
            self.assertIsNone(parsed.prompt)
            path = Path(parsed.prompt_file)
            prompt_paths.append(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(cli.read_prompt(parsed), message)
            return json.dumps({"task": task})

        with patch.dict(os.environ, {"AI_LINK_TASK_ID": "task-parent"}), \
             patch.object(self.alink, "agent_context", return_value=True), \
             patch.object(self.alink, "capture", side_effect=submitted) as submit, \
             patch.object(self.alink, "run_cli", return_value=75) as get, \
             patch.object(self.alink, "family_poll_seconds", return_value=0), \
             patch.object(self.alink, "read_watched_task", side_effect=settled), \
             redirect_stdout(output), redirect_stderr(errors):
            rc = self.dispatch_dot(message, "--wait", "30", "--reply-to", "msg-123", "--category", "updates")
        self.assertEqual(rc, 75)
        self.assertEqual(len(prompt_paths), 1)
        self.assertFalse(prompt_paths[0].exists())
        self.assertIn("одобрение владельца", errors.getvalue())
        get.assert_called_once_with(["agent-get", "task-dot", "--no-dot-refresh"])
        args = cli.build_parser().parse_args(submit.call_args.args[0])
        self.assertEqual(args.mode, "dot")
        self.assertEqual(args.dot_wait, 30)
        self.assertEqual(args.dot_reply_to, "msg-123")
        self.assertEqual(args.dot_category, "updates")

    def test_request_id_binds_message_category_reply_target_and_session(self):
        request_ids = []

        def submitted(arguments):
            request_ids.append(arguments[arguments.index("--request-id") + 1])
            return json.dumps({"task": {"task_id": "task-dot", "status": "completed"}})

        with patch.dict(os.environ, {"AI_LINK_TASK_ID": "task-parent",
                                     self.alink.SESSION_ID_ENV: "first-session"}), \
             patch.object(self.alink, "agent_context", return_value=True), \
             patch.object(self.alink, "capture", side_effect=submitted), \
             patch.object(self.alink, "run_cli", return_value=0), redirect_stdout(StringIO()):
            self.dispatch_dot("lookup", "--category", "reference")
            self.dispatch_dot("lookup", "--category", "reference", "--wait", "45")
            self.dispatch_dot("changed lookup", "--category", "reference")
            self.dispatch_dot("lookup", "--category", "updates")
            self.dispatch_dot("lookup", "--category", "reference", "--reply-to", "msg-123")
            with patch.dict(os.environ, {self.alink.SESSION_ID_ENV: "second-session"}):
                self.dispatch_dot("lookup", "--category", "reference")
            explicit = "areq-" + "a" * 32
            self.dispatch_dot("lookup", "--request-id", explicit)
        self.assertRegex(request_ids[0], r"^areq-d07a[0-9a-f]{28}$")
        self.assertEqual(request_ids[0], request_ids[1])
        self.assertEqual(len(set(request_ids)), 6)
        self.assertEqual(request_ids[-1], explicit)

    def test_approval_timeout_prints_cancellation_reason(self):
        task = {"task_id": "task-dot", "status": "awaiting_approval"}
        cancelled = {**task, "status": "cancelled", "cancellation_notice": DOT_APPROVAL_EXPIRED}
        with patch.dict(os.environ, {"AI_LINK_TASK_ID": "task-parent"}), \
             patch.object(self.alink, "agent_context", return_value=True), \
             patch.object(self.alink, "capture", return_value=json.dumps({"task": task})), \
             patch.object(self.alink, "family_poll_seconds", return_value=0), \
             patch.object(self.alink, "read_watched_task", return_value=cancelled), \
             patch.object(self.alink, "run_cli") as get, \
             redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors:
            self.assertEqual(self.dispatch_dot("request"), 1)
        get.assert_not_called()
        self.assertIn(DOT_APPROVAL_EXPIRED, errors.getvalue())

    def test_limits_fail_before_submission(self):
        for message, arguments in (("x", ("--wait", "29")), ("x", ("--wait", "1801")),
                                   ("x" * 4001, ()), ("   ", ()),
                                   ("x", ("--request-id", "areq-d07a" + "0" * 28))):
            with self.subTest(message=message[:30], arguments=arguments), \
                 patch.object(self.alink, "capture") as submit, redirect_stderr(StringIO()), \
                 self.assertRaises(SystemExit):
                self.dispatch_dot(message, *arguments)
            submit.assert_not_called()

    def test_low_level_dot_rejects_argv_and_shared_file(self):
        parser = cli.build_parser()
        with self.assertRaisesRegex(AiLinkError, "mode 0600"):
            cli.read_prompt(parser.parse_args(["agent-submit", "--mode", "dot", "--prompt", "text"]))
        with tempfile.NamedTemporaryFile() as prompt:
            os.chmod(prompt.name, 0o644)
            with self.assertRaisesRegex(AiLinkError, "mode 0600"):
                cli.read_prompt(parser.parse_args(["agent-submit", "--mode", "dot",
                                                  "--prompt-file", prompt.name]))

    def test_late_get_refreshes_once_and_prints_unmodified_text(self):
        client = Mock(server_bound=True)
        task_id = "task-dot"
        answer = "  ответ\nна второй строке\n\n"
        requests = []

        def result_page(operation, request, *, capability):
            self.assertEqual(operation, "family_result")
            requests.append(request)
            pending = len(requests) == 1
            part = request["part"]
            result = {"result_id": "pending" if pending else "reply",
                      "exit_code": 75 if pending else 0,
                      part: answer if part == "final" else ""}
            return dict(task_id=task_id, offset=0, done=True, mode="dot", result=result,
                        dot_pending_lookup=pending)

        client.call.side_effect = result_page
        args = cli.build_parser().parse_args(["agent-get", task_id])
        with patch.object(cli, "_agent_client", return_value=client), \
             patch.object(cli, "_agent_capability", return_value=None), \
             patch.object(cli.time, "sleep"), redirect_stdout(StringIO()) as output:
            self.assertEqual(cli.command_agent_get(args), 0)
        self.assertEqual(output.getvalue(), answer)
        self.assertNotIn("dot_refresh", requests[0])
        self.assertIs(requests[1]["dot_refresh"], False)
        self.assertNotIn("result_id", requests[1])
        self.assertEqual([request["result_id"] for request in requests[2:]], ["reply", "reply"])
