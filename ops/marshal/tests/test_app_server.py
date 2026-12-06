"""Real pipes, fake protocol peer: no model/API calls in component tests."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from fleet_marshal.app_server import (
    AppServerError, CodexAppServer, DeliveryUnknown, endpoint_overrides, public_notification,
)

# Keep the private policy cases in the normal test collection when available.
# They live outside the package so the installed package stays exact.
_PRIVATE_POLICY_TESTS = Path(__file__).resolve().parents[1] / "install" / "private" / "test_app_server_policy.py"
if _PRIVATE_POLICY_TESTS.is_file() and importlib.util.find_spec("fleet_marshal.private") is not None:
    _spec = importlib.util.spec_from_file_location("private_app_server_policy", _PRIVATE_POLICY_TESTS)
    _module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_module)
    PrivateAppServerPolicyTests = _module.PrivateAppServerPolicyTests


PEER = r'''
import json, sys
def out(value):
    print(json.dumps(value), flush=True)
for line in sys.stdin:
    f = json.loads(line)
    m, p = f.get("method"), f.get("params", {})
    if "id" not in f:
        continue
    result = {}
    if m == "thread/start":
        result = {"thread": {"id": "thread-A"}, "model": p["model"], "cwd": p["cwd"], "approvalPolicy": "never", "sandbox": {"type": "readOnly"}}
    elif m == "turn/start":
        result = {"turn": {"id": "turn-A"}}
        out({"method": "turn/started", "params": {"threadId": "thread-A", "turn": {"id": "turn-A", "status": "inProgress"}}})
    elif m == "turn/steer":
        if p["input"][0]["text"] == "disconnect":
            sys.exit(0)
        if p["input"][0]["text"] == "no-ack":
            continue
        if p["input"][0]["text"] == "too-late":
            out({"id": f["id"], "error": {"code": -32600, "message": "turn completed"}})
            continue
        result = {"turnId": p["expectedTurnId"]}
    elif m == "burst":
        for i in range(5000):
            out({"method": "item/commandExecution/outputDelta", "params": {"threadId": "thread-A", "delta": "output"}})
        out({"method": "item/completed", "params": {"threadId": "thread-A", "item": {"type": "agentMessage", "text": "final answer"}}})
        out({"method": "turn/completed", "params": {"threadId": "thread-A", "turn": {"id": "turn-A", "status": "completed"}}})
    elif m == "turn/interrupt":
        out({"method": "turn/completed", "params": {"threadId": "thread-A", "turn": {"id": p["turnId"], "status": "interrupted", "items": [{"type": "reasoning", "text": "hidden"}]}}})
    elif m == "thread/read":
        result = {"thread": {"id": "thread-A", "turns": [{"id": "turn-A", "status": "completed", "items": [{"type": "reasoning", "text": "hidden"}, {"type": "agentMessage", "text": "visible"}]}]}}
    out({"id": f["id"], "result": result})
'''


class AppServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cwd = Path(self.temp.name)
        self.client = CodexAppServer([sys.executable, "-u", "-c", PEER],
            cwd=self.cwd, stderr=subprocess.DEVNULL)
        self.client.initialize()
        self.client.start_thread(model="test-model", cwd=self.cwd, sandbox="read-only", config={})

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_legacy_disabled_advisors_work_without_private_installation(self):
        with patch("fleet_marshal.app_server.load_advisor_policy") as load:
            config = endpoint_overrides({"mcp_servers": {"optional": {}}},
                                        writable_roots=[], agents=False, network=False,
                                        activated_mcp=False)
        load.assert_not_called()
        self.assertFalse(config["mcp_servers.optional.enabled"])

    def test_start_and_steer_are_same_turn(self):
        turn = self.client.start_turn("initial")
        self.assertEqual(self.client.steer("extra", expected_turn=turn), {"turnId": turn})
        self.assertEqual(self.client.notification(1)["method"], "turn/started")
        self.assertIsNone(self.client.notification())

    def test_no_implicit_thread_or_turn(self):
        with self.assertRaises(AppServerError):
            self.client.steer("extra", expected_turn="turn-A")
        self.client.start_turn("initial")
        for operation in (lambda: self.client.start_turn("again"),
                          lambda: self.client.steer("extra", expected_turn="foreign")):
            with self.assertRaises(AppServerError):
                operation()

    def test_invalid_text_is_not_sent(self):
        turn = self.client.start_turn("initial")
        for text in ("", "  ", "я" * 32769, None):
            with self.assertRaises(AppServerError):
                self.client.steer(text, expected_turn=turn)

    def test_disconnect_is_unknown_not_success(self):
        turn = self.client.start_turn("initial")
        with self.assertRaises(DeliveryUnknown):
            self.client.steer("disconnect", expected_turn=turn)

    def test_missing_ack_does_not_resend(self):
        self.client.start_turn("initial")
        serial = self.client._serial
        with self.assertRaises(DeliveryUnknown):
            self.client.rpc("turn/steer", {"input": [{"text": "no-ack"}]}, timeout=0.02)
        self.assertEqual(self.client._serial, serial + 1)
        self.assertEqual(self.client._pending, {})
        self.assertEqual(self.client.transcript()["threadId"], "thread-A")

    def test_late_input_is_refused_not_new_turn(self):
        turn = self.client.start_turn("initial")
        with self.assertRaisesRegex(AppServerError, "turn completed"):
            self.client.steer("too-late", expected_turn=turn)
        self.assertEqual(self.client.turn_id, turn)

    def test_interrupt_requires_completion_and_hides_reasoning(self):
        turn = self.client.start_turn("initial")
        self.client.interrupt(expected_turn=turn)
        self.assertEqual(self.client.turn_id, turn)  # ACK is not completion.
        self.client.notification(1)
        completion = self.client.notification(1)
        self.assertEqual(completion["params"]["turn"]["status"], "interrupted")
        self.assertNotIn("hidden", json.dumps(completion))
        self.assertIsNone(self.client.turn_id)
        with self.assertRaises(AppServerError):
            self.client.steer("late", expected_turn=turn)

    def test_transcript_only_observable_items(self):
        self.assertEqual(self.client.transcript()["turns"][0]["items"],
                         [{"type": "agentMessage", "text": "visible"}])

    def test_filters_foreign_threads_auth_and_reasoning(self):
        for method, params in (
            ("account/updated", {"threadId": "thread-A", "token": "secret"}),
            ("item/reasoning/textDelta", {"threadId": "thread-A"}),
            ("item/completed", {"threadId": "thread-A", "item": {"type": "reasoning"}}),
            ("item/agentMessage/delta", {"threadId": "thread-B", "delta": "foreign"}),
        ):
            self.assertIsNone(public_notification({"method": method, "params": params}, "thread-A"))

    def test_stream_overflow_fails_visibly_without_blocking_rpc(self):
        self.client._stream_fault = "incomplete stream"
        with self.assertRaisesRegex(AppServerError, "incomplete"):
            self.client.notification()
        self.assertEqual(self.client.transcript()["threadId"], "thread-A")

    def test_output_burst_preserves_completion_and_rpc(self):
        self.client.start_turn("initial")
        self.client.rpc("burst", {})
        self.assertLessEqual(self.client._notifications.qsize(), 1024)
        events = []
        while self.client._notifications.qsize():
            events.append(self.client.notification())
        self.assertEqual(events[-1]["method"], "turn/completed")
        self.assertEqual(events[-2]["params"]["item"]["text"], "final answer")
        self.assertIsNone(self.client._stream_fault)

    def test_personal_tools_and_hooks_are_disabled_explicitly(self):
        config = endpoint_overrides({"mcp_servers": {"a-b": {}},
            "plugins": {"tool@market": {}}, "hooks": {"SessionStart": ["command"], "state": {}}},
            writable_roots=["/work/.git"], agents=False, network=False)
        self.assertFalse(config['mcp_servers.a-b.enabled'])
        self.assertFalse(config['plugins.tool@market.enabled'])
        self.assertEqual(config['hooks.SessionStart'], [])
        self.assertEqual(config['sandbox_workspace_write.writable_roots'], ["/work/.git"])

    def test_every_task_may_search_the_web(self):
        # Read-only consultations allow web search regardless of shell network access.
        for network in (False, True):
            config = endpoint_overrides({}, writable_roots=[], agents=False, network=network)
            self.assertEqual(config['web_search'], "live")
            self.assertEqual(config['sandbox_workspace_write.network_access'], network)

    def test_subagents_do_not_depend_on_write_or_network_permission(self):
        for network in (False, True):
            config = endpoint_overrides({}, writable_roots=[], agents=True, network=network)
            self.assertTrue(config['agents.enabled'])
            self.assertEqual(config['agents.max_concurrent_threads_per_session'], 3)
            self.assertEqual(config['sandbox_workspace_write.network_access'], network)
            self.assertEqual(config['sandbox_workspace_write.writable_roots'], [])

    def test_helper_limit_is_configurable_and_invalid_values_fail_closed(self):
        for value in ("1", "5"):
            with patch.dict(os.environ, {"AI_LINK_CODEX_MAX_HELPERS": value}):
                config = endpoint_overrides({}, writable_roots=[], agents=True, network=False)
                self.assertEqual(config['agents.max_concurrent_threads_per_session'], int(value))
        for value in ("", "0", "-1", "three", "2147483648", "٣"):
            with patch.dict(os.environ, {"AI_LINK_CODEX_MAX_HELPERS": value}):
                with self.assertRaises(AppServerError):
                    endpoint_overrides({}, writable_roots=[], agents=True, network=False)


if __name__ == "__main__":
    unittest.main()
