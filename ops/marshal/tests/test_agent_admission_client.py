"""Admission diagnostics remain visible across the public agent clients."""
import importlib.machinery
import importlib.util
import json
import subprocess
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal import cli
from fleet_marshal.agent_client import AgentClient, transport_unavailable
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from .harness import PACKAGE_ROOT


class AdmissionClientTests(unittest.TestCase):
    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("alink_admission_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.alink = importlib.util.module_from_spec(spec)
        loader.exec_module(self.alink)
        self.task = dict(task_id="task-admission", status="refused", lane=MAC_CODEX, mode="review", repo="demo")
        self.reason = "source clone is unavailable"

    def test_status_displays_top_level_refusal(self):
        response = dict(task=self.task, refusal=self.reason)
        with patch.object(cli, "_agent_family_call", return_value=response), redirect_stdout(StringIO()) as output:
            self.assertEqual(cli.command_agent_status(SimpleNamespace(json=False)), 0)
        self.assertIn(self.reason, output.getvalue())

    def test_list_displays_pending_refusal(self):
        task = dict(self.task, status="preflighting", refusal=self.reason)
        client = Mock(server_bound=True, command=["fixture"])
        client.call.return_value = {"children": [task]}
        with patch.object(cli, "_agent_capability", return_value=None), \
             patch.object(cli, "_agent_client", return_value=client), redirect_stdout(StringIO()) as output:
            self.assertEqual(cli.command_agent_children(SimpleNamespace(task_id=None, json=False, all_mine=False)), 0)
        self.assertIn(self.reason, output.getvalue())

    def test_refusal_cannot_emit_terminal_controls(self):
        rendered = cli._describe_remote(dict(self.task, refusal="source\x1b[31m\nfailed\x07"))
        self.assertIn("source", rendered)
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\x07", rendered)

    def test_both_watches_stop_on_refusal_and_print_reason(self):
        for multiple in (False, True):
            with self.subTest(multiple=multiple), \
                 patch.object(self.alink, "capture", return_value=json.dumps(dict(task=self.task, refusal=self.reason))), \
                 patch.object(self.alink, "guard_family_wait", side_effect=AssertionError("refused work must not wait")), \
                 patch.object(self.alink.time, "sleep") as sleep, redirect_stdout(StringIO()) as output:
                result = self.alink.watch_any_family([self.task["task_id"]]) if multiple else self.alink.watch_family(self.task["task_id"], [])
                self.assertEqual(result, 69)
            sleep.assert_not_called()
            self.assertIn(self.reason, output.getvalue())

    def test_watch_refusal_reason_is_terminal_safe(self):
        task = dict(self.task, refusal="source\x1b[31m\nfailed\x07")
        with patch.object(self.alink, "capture", return_value=json.dumps(dict(task=task))), \
             patch.object(self.alink, "guard_family_wait", side_effect=AssertionError("must stop")), \
             redirect_stdout(StringIO()) as output:
            self.assertEqual(self.alink.watch_family(task["task_id"], []), 69)
        self.assertIn("source", output.getvalue())
        self.assertNotIn("\x1b", output.getvalue())
        self.assertNotIn("\x07", output.getvalue())


class GatewayAvailabilityTests(unittest.TestCase):
    DETAILS = (
        "ai-link-agent-gateway: agent family backend is unavailable: [Errno 2] No such file or directory",
        "ai-link-agent-gateway: agent family backend returned an invalid response",
    )

    def test_command_transport_classifies_temporary_gateway_errors(self):
        client = AgentClient(socket_path=None, command=["fixture"])
        for detail in self.DETAILS:
            with self.subTest(detail=detail), patch("fleet_marshal.agent_client.subprocess.run", return_value=subprocess.CompletedProcess([], 69, b"", detail.encode())):
                with self.assertRaises(AiLinkError) as raised:
                    client.call("ping")
                self.assertTrue(transport_unavailable(str(raised.exception)), str(raised.exception))
        self.assertFalse(transport_unavailable("task is outside this remote session: invalid response"))
        self.assertFalse(transport_unavailable("agent family backend is unavailable: [Errno 13] Permission denied"))

    def test_submission_reports_unknown_without_resubmitting(self):
        client = AgentClient(socket_path=None, command=["fixture"])
        for detail in self.DETAILS:
            with self.subTest(detail=detail), patch("fleet_marshal.agent_client.subprocess.run", return_value=subprocess.CompletedProcess([], 69, b"", detail.encode())) as run:
                with self.assertRaisesRegex(AiLinkError, "submission outcome is unknown, request ID areq-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"):
                    cli._submit_agent_intent(client, {"request_id": "areq-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "intent": {}}, None, None)
            operations = [json.loads(call.kwargs["input"])["op"] for call in run.call_args_list]
            self.assertEqual(operations, ["submit_prepared", "children"])

    def test_watch_reconnects_after_gateway_outage(self):
        module = AdmissionClientTests()
        module.setUp()
        alink = module.alink
        for detail in self.DETAILS:
            for multiple in (False, True):
                calls = []
                def capture(arguments):
                    calls.append(arguments)
                    if len(calls) == 1:
                        print(detail, file=alink.sys.stderr)
                        raise SystemExit(69)
                    return json.dumps({"task": dict(module.task, status="completed")})
                with self.subTest(detail=detail, multiple=multiple), patch.object(alink, "capture", side_effect=capture), \
                     patch.object(alink.time, "sleep") as sleep, redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors:
                    result = alink.watch_any_family([module.task["task_id"]]) if multiple else alink.watch_family(module.task["task_id"], [])
                    self.assertEqual(result, 0)
                    self.assertEqual(calls, [["agent-status", module.task["task_id"], "--json"]] * 2)
                    sleep.assert_called_once()
                    self.assertIn("connection restored", errors.getvalue())
