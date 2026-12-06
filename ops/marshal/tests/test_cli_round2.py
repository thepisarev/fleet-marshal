"""Pending admission and recovered refusal remain distinct in both clients."""

import importlib.machinery
import importlib.util
import json
import os
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

from fleet_marshal import cli
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError

from .harness import PACKAGE_ROOT


class AdmissionRoundTwoTests(unittest.TestCase):
    def response(self, status="preflighting"):
        return {
            "ok": True,
            "admission_pending": status == "preflighting",
            "refusal": "source temporarily unavailable",
            "task": {
                "task_id": "task-round-two",
                "status": status,
                "lane": MAC_CODEX,
                "packet_sha256": None,
                "refusal": "source temporarily unavailable",
                "submission_request_id": "areq-round-two",
            },
        }

    def wrapper(self, response):
        loader = importlib.machinery.SourceFileLoader(
            "alink_round_two_test", str(PACKAGE_ROOT / "bin/alink")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        with patch.object(module, "build_owner_client", return_value=None), \
                patch.object(module, "capture", return_value=json.dumps(response)), \
                patch.dict(os.environ, {"AI_LINK_TASK_ID": "task-parent"}), \
                redirect_stdout(StringIO()) as output:
            result = module.submit_shape(
                "consult", module.CONSULT["codex"], "Review this.", [], descendant=True
            )
        return result, output.getvalue()

    def test_wrapper_pending_diagnostic_is_not_a_refusal(self):
        for server_bound in (False, True):
            with self.subTest(server_bound=server_bound):
                response = self.response()
                response["server_bound_pending"] = server_bound
                result, output = self.wrapper(response)
                self.assertEqual(result, 0)
                self.assertIn("ещё проверяется, повторять не нужно", output)
                self.assertNotIn("refused:", output)
                self.assertNotIn("no work was started", output)
                self.assertIn("marshal agent-status task-round-two", output)

    def test_cli_pending_diagnostic_tells_caller_not_to_repeat(self):
        args = cli.build_parser().parse_args([
            "agent-submit", "--mode", "review", "--target-agent", "codex",
            "--prompt", "Review this.", "--parent", "task-parent",
            "--request-id", "areq-round-two",
        ])
        for server_bound in (False, True):
            with self.subTest(server_bound=server_bound):
                response = self.response()
                response["server_bound_pending"] = server_bound
                client = Mock()
                client.call.return_value = response
                with patch.object(cli, "_agent_client", return_value=client), \
                        patch.object(cli, "_agent_capability", return_value=None), \
                        patch.object(cli.time, "sleep"), \
                        patch.dict(os.environ, {}, clear=True), \
                        redirect_stdout(StringIO()) as output:
                    result = cli.command_agent_submit(args)
                self.assertEqual(result, 0)
                self.assertIn("ещё проверяется, повторять не нужно", output.getvalue())
                self.assertEqual(client.call.call_count, 1 if server_bound else 61)

    def test_lost_reply_restores_refusal_and_readable_refusal_flag(self):
        client = Mock()
        task = self.response("refused")["task"]
        client.call.side_effect = [
            AiLinkError("agent family backend is unavailable: timed out"),
            {"children": [task]},
        ]
        response = cli._submit_agent_intent(
            client, {"request_id": "areq-round-two", "intent": {}}, None, "task-parent"
        )
        self.assertEqual(response.get("refusal"), task["refusal"])
        self.assertTrue(response.get("server_bound_refused"))
        self.assertFalse(response["server_bound_pending"])
        self.assertEqual([call.args[0] for call in client.call.call_args_list],
                         ["submit_prepared", "children"])
        result, output = self.wrapper(response)
        self.assertEqual(result, 69)
        self.assertIn(task["refusal"], output)
        self.assertIn("marshal agent-status task-round-two", output)
        self.assertNotIn("cannot be read or resumed", output)

    def test_recovered_pending_reason_does_not_mark_a_final_refusal(self):
        client = Mock()
        task = self.response()["task"]
        client.call.side_effect = [
            AiLinkError("agent family backend is unavailable: timed out"),
            {"children": [task]},
        ]
        response = cli._submit_agent_intent(
            client, {"request_id": "areq-round-two", "intent": {}}, None, "task-parent"
        )
        self.assertEqual(response.get("refusal"), task["refusal"])
        self.assertFalse(response.get("server_bound_refused", False))
        self.assertTrue(response["server_bound_pending"])
        result, output = self.wrapper(response)
        self.assertEqual(result, 0)
        self.assertIn("ещё проверяется, повторять не нужно", output)
