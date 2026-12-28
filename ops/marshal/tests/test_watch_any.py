import importlib.machinery
import importlib.util
import json
import unittest
from types import SimpleNamespace
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from .harness import PACKAGE_ROOT


class WatchAnyTests(unittest.TestCase):
    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("alink_watch_any_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.module = importlib.util.module_from_spec(spec)
        loader.exec_module(self.module)

    def response(self, task_id, status, questions=None, **extra):
        return json.dumps({"task": dict(task_id=task_id, status=status, lane="node-a-codex",
                                       questions=questions or [], **extra)})

    def test_second_task_transition_returns_without_waiting_for_first(self):
        replies = [self.response("task-a", "running"), self.response("task-b", "queued"),
                   self.response("task-a", "running"), self.response("task-b", "running")]
        output = StringIO()
        with patch.dict(self.module.os.environ, {}, clear=True), \
             patch.object(self.module, "capture", side_effect=replies) as capture, \
             patch.object(self.module.time, "sleep") as sleep, redirect_stdout(output):
            self.assertEqual(self.module.watch_any_family(["task-a", "task-b", "task-a"]), 3)
        self.assertEqual(capture.call_count, 4)
        sleep.assert_called_once_with(5)
        self.assertIn("task-b  running", output.getvalue())

    def test_question_is_returned_with_exact_answer_command(self):
        questions = [dict(question_id="q-one", kind="clarification", text="Which file?", answer=None)]
        output = StringIO()
        with patch.dict(self.module.os.environ, {}, clear=True), \
             patch.object(self.module, "capture", return_value=self.response("task-a", "waiting", questions)), \
             patch.object(self.module.time, "sleep") as sleep, redirect_stdout(output):
            self.assertEqual(self.module.watch_any_family(["task-a"]), 2)
        sleep.assert_not_called()
        self.assertIn("alink answer task-a q-one", output.getvalue())

    def test_family_refusal_is_not_hidden_as_waiting(self):
        with patch.object(self.module, "capture", side_effect=SystemExit(77)):
            with self.assertRaises(SystemExit) as error:
                self.module.watch_any_family(["task-a"])
        self.assertEqual(error.exception.code, 77)

    def test_answered_waiting_does_not_hide_a_later_result(self):
        questions = [dict(question_id="q-one", kind="clarification", text="Which?", answer="answered")]
        with patch.dict(self.module.os.environ, {}, clear=True), \
             patch.object(self.module, "capture", side_effect=[self.response("task-a", "waiting", questions), self.response("task-b", "completed")]), \
             redirect_stdout(StringIO()):
            self.assertEqual(self.module.watch_any_family(["task-a", "task-b"]), 0)

    def test_malformed_response_is_not_a_task_failure(self):
        for response in ("not json", "{}", self.response("task-other", "completed")):
            with self.subTest(response=response), patch.object(self.module, "capture", return_value=response):
                with self.assertRaises(SystemExit) as error:
                    self.module.watch_any_family(["task-a"])
                self.assertEqual(error.exception.code, 70)

    def test_failure_and_cancellation_are_ready_events(self):
        for status in ("failed", "cancelled"):
            output = StringIO()
            with patch.object(self.module, "capture", return_value=self.response("task-a", status)), redirect_stdout(output):
                self.assertEqual(self.module.watch_any_family(["task-a"]), 1)
            self.assertIn("alink rescue task-a", output.getvalue())

    def test_open_question_does_not_need_a_blocking_wait_guard(self):
        questions = [dict(question_id="q-one", kind="clarification", text="Which?", answer=None)]
        with patch.object(self.module, "capture", return_value=self.response("task-a", "waiting", questions)), \
             patch.object(self.module, "guard_family_wait", side_effect=AssertionError("must not wait")), redirect_stdout(StringIO()):
            self.assertEqual(self.module.watch_any_family(["task-a"]), 2)

    def test_overlap_guard_still_applies(self):
        with patch.dict(self.module.os.environ, {"AI_LINK_TASK_ID": "task-parent"}), \
             patch.object(self.module, "capture", side_effect=[
                 self.response("task-a", "queued", parent_task_id="task-parent"),
                 self.response("task-parent", "running")]), \
             patch.object(self.module, "wait_would_deadlock", return_value=True):
            with self.assertRaises(SystemExit) as error:
                self.module.watch_any_family(["task-a"])
            self.assertEqual(error.exception.code, 69)

    def test_parent_is_read_once_per_round(self):
        with patch.dict(self.module.os.environ, {"AI_LINK_TASK_ID": "task-parent"}, clear=True), \
             patch.object(self.module, "capture", side_effect=[
                 self.response("task-a", "queued", parent_task_id="task-parent"),
                 self.response("task-parent", "running"),
                 self.response("task-b", "queued", parent_task_id="task-parent"),
                 self.response("task-a", "completed")]) as capture, \
             patch.object(self.module, "wait_would_deadlock", return_value=False), \
             patch.object(self.module.time, "sleep"), redirect_stdout(StringIO()):
            self.assertEqual(self.module.watch_any_family(["task-a", "task-b"]), 0)
        self.assertEqual(sum(c.args[0][1] == "task-parent" for c in capture.call_args_list), 1)

    def test_usage_and_transport_have_distinct_exit_codes(self):
        for ids in ([], ["--json"]):
            with self.assertRaises(SystemExit) as error:
                self.module.watch_any_family(ids)
            self.assertEqual(error.exception.code, 64)
        with patch.object(self.module, "capture", side_effect=SystemExit(1)):
            with self.assertRaises(SystemExit) as error:
                self.module.watch_any_family(["task-a"])
            self.assertEqual(error.exception.code, 69)

    def test_single_watch_reports_transitions_and_five_minute_heartbeats(self):
        replies = [self.response("task-a", status) for status in
                   ("queued", "queued", "running", "running", "running", "completed")]
        output = StringIO()
        with patch.dict(self.module.os.environ, {}, clear=True), \
             patch.object(self.module, "capture", side_effect=replies), \
             patch.object(self.module.time, "perf_counter", side_effect=[0, 5, 10, 305, 310, 315]), \
             patch.object(self.module.time, "sleep"), redirect_stdout(output):
            self.assertEqual(self.module.watch_family("task-a", []), 0)
        self.assertEqual([line.split()[1] for line in output.getvalue().splitlines()],
                         ["queued", "running", "running", "completed"])

    def test_single_watch_completion_is_unchanged(self):
        with patch.dict(self.module.os.environ, {}, clear=True), \
             patch.object(self.module, "capture", return_value=self.response("task-a", "completed")), redirect_stdout(StringIO()):
            self.assertEqual(self.module.watch_family("task-a", []), 0)

    def test_transport_outage_reconnects_without_resubmitting(self):
        from contextlib import redirect_stderr
        for multiple in (False, True):
            calls = []
            def capture(arguments):
                calls.append(arguments)
                if len(calls) < 3:
                    print("ai-link: agent broker is unavailable: [Errno 111] Connection refused",
                          file=self.module.sys.stderr)
                    raise SystemExit(1)
                return self.response("task-a", "completed")
            error = StringIO()
            with self.subTest(multiple=multiple), patch.dict(self.module.os.environ, {}, clear=True), \
                 patch.object(self.module, "capture", side_effect=capture), \
                 patch.object(self.module.time, "sleep") as sleep, \
                 redirect_stdout(StringIO()), redirect_stderr(error):
                self.assertEqual(self.module.watch_any_family(["task-a"]) if multiple
                                 else self.module.watch_family("task-a", []), 0)
            self.assertEqual(calls, [["agent-status", "task-a", "--json"]] * 3)
            self.assertEqual(sleep.call_count, 2)
            self.assertIn("connection restored", error.getvalue())

    def test_permission_error_is_never_retried(self):
        def refused(arguments):
            print("ai-link: task is outside this delegated task family", file=self.module.sys.stderr)
            raise SystemExit(1)
        with patch.object(self.module, "capture", side_effect=refused), \
             patch.object(self.module.time, "sleep") as sleep:
            with self.assertRaises(SystemExit) as error:
                self.module.watch_family("task-a", [])
        self.assertEqual(error.exception.code, 69)
        sleep.assert_not_called()

    def test_remote_watch_reconnects_at_fifteen_seconds_without_new_submission(self):
        for message, code in (
            ('ai-link: agent gateway is unavailable: SSH transport exited 255: Connection reset', 65),
            ('ai-link-agent-gateway: agent family backend is unavailable: timed out', 69),
        ):
            calls = []
            def capture(arguments):
                calls.append(arguments)
                if len(calls) == 1:
                    print(message, file=self.module.sys.stderr)
                    raise SystemExit(code)
                return self.response('task-a', 'completed')
            with self.subTest(message=message), patch.object(self.module, 'capture', side_effect=capture), \
                 patch.object(self.module, 'load_config', return_value=SimpleNamespace(agent={
                     'transport': 'command', 'server_bound': True})), \
                 patch.object(self.module.time, 'sleep') as sleep, redirect_stdout(StringIO()):
                self.assertEqual(self.module.watch_family('task-a', []), 0)
            sleep.assert_called_once_with(15)
            self.assertEqual(calls, [['agent-status', 'task-a', '--json']] * 2)

    def test_real_cli_captures_unix_refusal_with_exit_65(self):
        import socket
        import tempfile
        from fleet_marshal import cli
        from fleet_marshal.agent_client import AgentClient
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            path = directory + "/sock"
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(path)
            sock.close()
            calls = []
            def command(arguments):
                calls.append(arguments)
                if len(calls) == 1:
                    AgentClient(socket_path=path, timeout=1)._unix(b"{}\n")
                print(self.response("task-a", "completed"))
                return 0
            with patch.object(cli, "main", side_effect=command), \
                 patch.object(self.module.time, "sleep") as sleep, redirect_stdout(StringIO()):
                self.assertEqual(self.module.watch_family("task-a", []), 0)
            sleep.assert_called_once_with(5)
            self.assertEqual(calls, [["agent-status", "task-a", "--json"]] * 2)

    def test_os_permissions_do_not_loop(self):
        for number in (1, 13):
            def capture(arguments):
                print(f"ai-link: agent broker is unavailable: [Errno {number}] refused",
                      file=self.module.sys.stderr)
                raise SystemExit(65)
            with self.subTest(errno=number), patch.object(self.module, "capture", side_effect=capture), \
                 patch.object(self.module.time, "sleep") as sleep:
                with self.assertRaises(SystemExit) as error:
                    self.module.read_watched_task("task-a")
                self.assertEqual(error.exception.code, 65)
                sleep.assert_not_called()

    def test_reconnect_deadline_is_not_a_task_failure(self):
        def capture(arguments):
            print("ai-link: agent broker is unavailable: timed out", file=self.module.sys.stderr)
            raise SystemExit(65)
        with patch.object(self.module, "capture", side_effect=capture), \
             patch.object(self.module.time, "monotonic", side_effect=[0, 121]), \
             patch.object(self.module.time, "sleep") as sleep:
            with self.assertRaises(SystemExit) as error:
                self.module.read_watched_task("task-a")
            self.assertEqual(error.exception.code, 69)
            sleep.assert_not_called()
