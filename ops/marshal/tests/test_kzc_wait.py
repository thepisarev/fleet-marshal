"""Foreground-safe submission and local unread-result reminders in alink."""
import importlib.machinery
import importlib.util
import json
import multiprocessing
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal import cli, question_marks
from fleet_marshal.delegation import MAC_CODEX

from .harness import PACKAGE_ROOT


class AlinkWaitTests(unittest.TestCase):
    task_id = "task-11111111-1111-4111-8111-111111111111"
    request_id = "areq-" + "a" * 32
    nonce = "b" * 64

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        loader = importlib.machinery.SourceFileLoader("alink_wait_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.alink = importlib.util.module_from_spec(spec)
        loader.exec_module(self.alink)
        self.session_env = {self.alink.SESSION_ID_ENV: "s-current"}
        self.stack.enter_context(patch.dict(os.environ, {**self.session_env, "AI_LINK_TASK_ID": "task-parent"}, clear=True))
        self.stack.enter_context(patch.object(Path, "home", return_value=self.home))
        self.config = SimpleNamespace(owner=None, agent={"transport": "command", "server_bound": True, "command": ["ssh", "fixture"]})
        self.stack.enter_context(patch.object(self.alink, "load_config", return_value=self.config))
        self.stack.enter_context(patch.object(self.alink, "build_owner_client", return_value=None))
        self.stack.enter_context(patch.object(self.alink, "remote_client_session", return_value=self.nonce, create=True))
        self.stack.enter_context(patch.object(question_marks, "remote_client_session", return_value=self.nonce))
        self.stack.enter_context(patch.object(question_marks, "load_config", return_value=self.config))
        self.stack.enter_context(patch.dict(os.environ, {question_marks.SESSION_ID_ENV: "s-current"}))
        self.out, self.err = StringIO(), StringIO()
        self.stack.enter_context(redirect_stdout(self.out))
        self.stack.enter_context(redirect_stderr(self.err))
        self.stack.enter_context(patch.object(self.alink.time, "sleep"))
        gate = self.home / ".local/state/ai-link/wait-on/s-current"
        gate.parent.mkdir(parents=True)
        gate.touch()
        self.real_auto_wait = getattr(self.alink, "auto_wait", None)
        self.stack.enter_context(patch.object(self.alink, "auto_wait", return_value=True, create=True))
        self.root = self.home / ".local/state/ai-link/open"
        self.task = dict(task_id=self.task_id, status="completed", lane=MAC_CODEX, repo="demo",
                         results=[{"result_id": "result-current"}])

    def mark(self, session="s-current", nonce=None, task_id=None):
        path = self.root / session / self.request_id
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(dict(request_id=self.request_id, task_id=task_id or self.task_id,
                                       repo="demo", pid=99999999, client_session=nonce or self.nonce)))
        return path

    def submit(self, verb="codex"):
        return self.alink.submit_shape(verb, self.alink.CONSULT["codex"], "question", [], descendant=True)

    def test_submission_persists_request_before_send_then_waits_with_bound_task(self):
        def reply(arguments, **kwargs):
            paths = list(self.root.glob("s-current/areq-*"))
            self.assertEqual(len(paths), 1, "submit must persist identity before sending")
            marker = json.loads(paths[0].read_text())
            self.assertEqual(marker["request_id"], arguments[arguments.index("--request-id") + 1])
            self.assertIsNone(marker["task_id"])
            self.assertEqual(marker["pid"], os.getpid())
            self.assertEqual(paths[0].stat().st_mode & 0o777, 0o600)
            for directory in (self.root.parent, self.root, paths[0].parent):
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            return json.dumps({"task": self.task, "server_bound_pending": True})
        with patch.object(self.alink, "capture", side_effect=reply), \
             patch.object(self.alink, "watch_family", return_value=2) as wait:
            self.assertEqual(self.submit(), 2)
        wait.assert_called_once_with(self.task_id, [])
        marker = json.loads(next(self.root.glob("s-current/areq-*")).read_text())
        self.assertEqual((marker["task_id"], marker["pid"], marker["client_session"]),
                         (self.task_id, os.getpid(), self.nonce))
        self.assertIn(self.task_id, self.out.getvalue())

    def test_all_requested_submit_verbs_wait_but_plain_grok_does_not(self):
        for verb in ("codex", "codex-implement", "claude", "consult codex", "delegate codex", "grok"):
            with self.subTest(verb=verb), patch.object(self.alink, "capture", return_value=json.dumps({"task": self.task})), \
                 patch.object(self.alink, "watch_family", return_value=0) as wait:
                self.assertEqual(self.submit(verb), 0)
                self.assertEqual(wait.call_count, int(verb != "grok"))

    def test_marker_failure_refuses_before_submission(self):
        self.root.parent.mkdir(parents=True, exist_ok=True)
        self.root.write_text("cannot create open directory")
        with patch.object(self.alink, "capture") as send:
            with self.assertRaises(SystemExit) as error:
                self.submit()
        self.assertEqual(error.exception.code, 74)
        send.assert_not_called()
        self.assertIn("mark", self.err.getvalue())

    def test_find_dedupe_in_manual_session_passes_current_repository(self):
        os.environ.pop("AI_LINK_TASK_ID")
        repo = "github.com/example/demo"
        with patch.object(self.alink, "here", return_value=(repo, "", self.home)), \
                patch.object(self.alink, "run_cli", return_value=0) as run:
            self.assertEqual(self.alink.main(["find", "--dedupe-key=shared"]), 0)
        run.assert_called_once_with(["agent-children", "--dedupe-key=shared", "--repo", repo])

    def test_list_and_status_surface_an_open_question_without_a_watch_or_marker(self):
        task = {**self.task, "status": "waiting", "mode": "implement", "last_seq": 10, "questions": [
            {"question_id": "q-answered", "kind": "clarification", "text": "Old?", "answer": "yes"},
            {"question_id": "q-open", "kind": "clarification", "text": "Which file?", "answer": None},
        ]}
        for argv, operation, response, all_mine in (
            (["list"], "children", {"children": [task]}, False),
            (["list", "--all-mine"], "children", {"children": [task]}, True),
            (["agent-status", self.task_id], "family_status", {"task": task}, False),
        ):
            with (
                self.subTest(argv=argv),
                patch.object(cli, "_agent_capability", return_value=None),
                patch.object(cli, "_agent_client") as connect,
            ):
                client = connect.return_value
                client.server_bound = True
                client.call.return_value = response
                self.out.seek(0)
                self.out.truncate()
                run = cli.run_cli if argv[0] == "agent-status" else self.alink.main
                self.assertEqual(run(argv), 0)
                client.call.assert_called_once()
                self.assertEqual(client.call.call_args.args[0], operation)
                flag = " --all-mine" if all_mine else ""
                self.assertIn(f"ждёт ответа: q-open — alink answer {self.task_id} q-open{flag} 'ANSWER'",
                              self.out.getvalue())
                self.assertIn("Which file?", self.out.getvalue())
                self.assertNotIn("q-answered", self.out.getvalue())
                marker = self.root / f".questions-{self.nonce}.json"
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                saved = json.loads(marker.read_text())
                self.assertEqual(saved["client_session"], self.nonce)
                entry = saved["tasks"][self.task_id]
                self.assertEqual(entry["last_seq"], 10)
                self.assertEqual([item["question_id"] for item in entry["questions"]], ["q-open"])
                self.assertIn(f"alink answer {self.task_id} q-open{flag}", entry["questions"][0]["notice"])
        self.assertFalse(list(self.root.glob("*/areq-*")))

    def test_scope_question_visible_in_list_status_and_watch(self):
        task = {**self.task, "status": "waiting", "mode": "implement", "last_seq": 10, "questions": [
            {"question_id": "q-scope", "kind": "expansion_request", "text": "May I edit docs/?", "answer": None},
        ]}
        for argv, code in ((["list"], 0), (["agent-status", self.task_id], 0), (["watch", self.task_id], 2)):
            with (
                self.subTest(argv=argv),
                patch.object(cli, "_agent_capability", return_value=None),
                patch.object(cli, "_agent_client") as connect,
            ):
                client = connect.return_value
                client.server_bound = True
                client.call.return_value = {"children": [task]} if argv == ["list"] else {"task": task}
                self.out.seek(0)
                self.out.truncate()
                run = cli.run_cli if argv[0] == "agent-status" else self.alink.main
                self.assertEqual(run(argv), code)
                output = self.out.getvalue()
                self.assertIn("ждёт ответа: q-scope", output)
                self.assertIn("alink delegate codex", output)
                self.assertIn("--scope", output)
                self.assertNotIn("alink answer", output)
                marker = self.root / f".questions-{self.nonce}.json"
                entry = json.loads(marker.read_text())["tasks"][self.task_id]
                self.assertIn("только новой задачей", entry["questions"][0]["notice"])

    def test_newer_status_clears_question_and_wins_over_delayed_list(self):
        task = {**self.task, "status": "waiting", "last_seq": 10, "questions": [
            {"question_id": "q-open", "kind": "clarification", "text": "Which file?", "answer": None},
        ]}
        marker = self.root / f".questions-{self.nonce}.json"
        question_marks.record_question_marks([task])
        question_marks.record_question_marks([{**task, "last_seq": 11, "status": "queued"}])
        question_marks.record_question_marks([task])
        self.assertEqual(json.loads(marker.read_text())["tasks"][self.task_id],
                         {"last_seq": 11, "questions": []})

    def test_closed_question_seen_first_stays_closed_for_this_transcript(self):
        question = {"question_id": "q-open", "kind": "clarification", "text": "Which file?", "answer": None}
        waiting = {**self.task, "status": "waiting", "last_seq": 10, "questions": [question]}
        answered = {**waiting, "status": "queued", "last_seq": 11,
                    "questions": [{**question, "answer": "src/file"}]}
        question_marks.record_question_marks([answered])
        question_marks.record_question_marks([waiting])
        other = "c" * 64
        with patch.object(question_marks, "remote_client_session", return_value=other):
            question_marks.record_question_marks([waiting])

        def questions(nonce):
            marker = self.root / f".questions-{nonce}.json"
            return json.loads(marker.read_text())["tasks"][self.task_id]["questions"]

        self.assertEqual(questions(self.nonce), [])
        self.assertEqual([item["question_id"] for item in questions(other)], ["q-open"])

    def test_pending_diagnostic_keeps_the_session_marker(self):
        response = dict(task={**self.task, "status": "preflighting"}, admission_pending=True,
                        refusal="source temporarily unavailable")
        with patch.object(self.alink, "capture", return_value=json.dumps(response)), \
             patch.object(self.alink, "auto_wait", return_value=False):
            self.assertEqual(self.submit(), 0)
            self.assertEqual(len(list(self.root.glob("*/areq-*"))), 1)

    def test_terminal_failure_precedes_auto_wait_and_pending_flags(self):
        for status in ("failed", "cancelled"):
            for waiting in (False, True):
                response = dict(task={**self.task, "status": status}, admission_pending=True)
                with self.subTest(status=status, waiting=waiting), \
                     patch.object(self.alink, "capture", return_value=json.dumps(response)), \
                     patch.object(self.alink, "auto_wait", return_value=waiting), \
                     patch.object(self.alink, "watch_family") as watch:
                    self.assertEqual(self.submit(), 69)
                    watch.assert_not_called()
                    self.assertFalse(list(self.root.glob("*/areq-*")))

    def test_center_refusal_removes_marker_but_lost_reply_keeps_it(self):
        self.task["status"] = "refused"
        with patch.object(self.alink, "capture", return_value=json.dumps({"task": self.task, "refusal": "scope denied"})):
            self.assertEqual(self.submit(), 69)
        self.assertEqual(list(self.root.glob("s-current/areq-*")), [])
        with patch.object(self.alink, "capture", side_effect=SystemExit(69)):
            with self.assertRaises(SystemExit):
                self.submit()
        self.assertEqual(len(list(self.root.glob("s-current/areq-*"))), 1)
        self.assertIn("alink find --request-id", self.out.getvalue() + self.err.getvalue())

    def test_watch_and_watch_any_update_pid_in_resumed_session(self):
        for multiple in (False, True):
            marker = self.mark("s-before-resume")
            with patch.object(self.alink, "read_watched_task", return_value=self.task):
                code = self.alink.watch_any_family([self.task_id]) if multiple else self.alink.watch_family(self.task_id, [])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(marker.read_text())["pid"], os.getpid())
            self.assertIn("alink get " + self.task_id, self.out.getvalue())

    def test_result_commands_clear_only_own_session_full_success(self):
        for argv, code, cleared in ((["get", self.task_id], 0, True), (["get", self.task_id, "--part", "final"], 0, False),
                                    (["get", self.task_id, "--part=final"], 0, False), (["get", self.task_id], 65, False),
                                    (["cancel", self.task_id], 0, True), (["rescue", self.task_id, "--output", "patch"], 0, True)):
            with self.subTest(argv=argv, code=code):
                own, resumed, other = self.mark(), self.mark("s-resumed"), self.mark("s-other", "c" * 64)
                with patch.object(self.alink, "run_cli", return_value=code), patch.object(self.alink, "rescue", return_value=code), patch.object(self.alink, "read_watched_task", return_value=self.task):
                    self.assertEqual(self.alink.main(argv), code)
                self.assertEqual(own.exists(), not cleared)
                self.assertEqual(resumed.exists(), not cleared)
                self.assertTrue(other.exists())

    def test_separate_cancel_removes_live_watch_mark_and_watch_does_not_restore_it(self):
        marker = self.mark()
        other = self.mark("s-other", "c" * 64)
        context = multiprocessing.get_context("fork")
        parent, child = context.Pipe()

        def watch():
            def status(task_id):
                child.send(os.getpid())
                child.recv()
                return {**self.task, "status": "cancelled"}
            with patch.object(self.alink, "read_watched_task", side_effect=status):
                child.send(self.alink.main(["watch", self.task_id]))

        def cancel(code, connection):
            with patch.object(self.alink, "run_cli", return_value=code):
                connection.send((os.getpid(), self.alink.main(["cancel", self.task_id])))

        watcher = context.Process(target=watch)
        watcher.start()
        try:
            self.assertTrue(parent.poll(10), "watch did not bind its live PID")
            watch_pid = parent.recv()
            self.assertEqual(json.loads(marker.read_text())["pid"], watch_pid)
            for code in (65, 0):
                response, request = context.Pipe()
                canceller = context.Process(target=cancel, args=(code, request))
                canceller.start()
                try:
                    self.assertTrue(response.poll(10), "cancel did not complete")
                    cancel_pid, result = response.recv()
                    self.assertNotEqual(cancel_pid, watch_pid)
                    self.assertEqual(result, code)
                    self.assertEqual(marker.exists(), code != 0)
                    self.assertTrue(other.exists())
                finally:
                    canceller.join(10)
                    if canceller.is_alive():
                        canceller.kill()
                        canceller.join()
                    response.close()
                    request.close()
            self.assertTrue(watcher.is_alive(), "watch must still be running during cancel")
            parent.send("finish")
            self.assertTrue(parent.poll(10), "watch did not settle")
            self.assertEqual(parent.recv(), 1)
            watcher.join(10)
            self.assertFalse(marker.exists(), "settling watch recreated a cancelled mark")
            self.assertTrue(other.exists())
        finally:
            if watcher.is_alive():
                watcher.kill()
            watcher.join(10)
            parent.close()
            child.close()

    def test_cancel_serializes_with_watch_that_has_already_read_the_mark(self):
        marker = self.mark()
        context = multiprocessing.get_context("fork")
        watch_response, watch_control = context.Pipe()
        cancel_response, cancel_control = context.Pipe()

        def watch():
            real_write = self.alink.write_mark
            def write(path, value):
                if value.get("settled"):
                    watch_control.send("read-before-settlement")
                    watch_control.recv()
                real_write(path, value)
            with patch.object(self.alink, "read_watched_task", return_value=self.task), \
                 patch.object(self.alink, "write_mark", side_effect=write):
                watch_control.send(self.alink.main(["watch", self.task_id]))

        def cancel():
            real_update = self.alink.update_marks
            def update(*args, **kwargs):
                cancel_control.send("deleting")
                return real_update(*args, **kwargs)
            with patch.object(self.alink, "run_cli", return_value=0), \
                 patch.object(self.alink, "update_marks", side_effect=update):
                cancel_control.send(self.alink.main(["cancel", self.task_id]))

        watcher = context.Process(target=watch)
        canceller = context.Process(target=cancel)
        watcher.start()
        try:
            self.assertTrue(watch_response.poll(10))
            self.assertEqual(watch_response.recv(), "read-before-settlement")
            canceller.start()
            self.assertTrue(cancel_response.poll(10))
            self.assertEqual(cancel_response.recv(), "deleting")
            self.assertFalse(cancel_response.poll(0.2), "cancel escaped watch's read/write lock")
            watch_response.send("finish")
            self.assertTrue(watch_response.poll(10))
            self.assertEqual(watch_response.recv(), 0)
            self.assertTrue(cancel_response.poll(10))
            self.assertEqual(cancel_response.recv(), 0)
            self.assertFalse(marker.exists(), "stale watch write resurrected cancelled mark")
        finally:
            for process in (watcher, canceller):
                if process.pid is not None:
                    process.join(10)
                    if process.is_alive():
                        process.kill()
                        process.join()
            for connection in (watch_response, watch_control, cancel_response, cancel_control):
                connection.close()

    def test_answer_waits_and_keeps_marker(self):
        marker = self.mark()
        with patch.object(self.alink, "read_watched_task", return_value=self.task), \
             patch.object(self.alink, "run_cli", return_value=0), patch.object(self.alink, "watch_family", return_value=0) as wait:
            self.assertEqual(self.alink.main(["answer", self.task_id, "q-1", "yes"]), 0)
        wait.assert_called_once_with(self.task_id, [])
        self.assertTrue(marker.exists())

    def test_terminal_without_result_shows_reason_and_clears_but_running_does_not(self):
        def no_result(arguments):
            print("ai-link: task has no persisted result", file=self.alink.sys.stderr)
            return 65
        for status in ("cancelled", "running"):
            marker = self.mark()
            with patch.object(self.alink, "run_cli", side_effect=no_result), \
                 patch.object(self.alink, "read_watched_task", return_value={**self.task, "status": status, "results": [], "refusal": "owner cancelled"}):
                self.alink.main(["get", self.task_id])
            self.assertEqual(marker.exists(), status == "running")
        self.assertIn("owner cancelled", self.out.getvalue())

    def test_preflight_wait_uses_submission_age(self):
        for status in ("preflighting",):
            for multiple in (False, True):
                task = {**self.task, "status": status, "created_at": "2000-01-01T00:00:00Z", "updated_at": "2000-01-01T00:00:00Z"}
                with self.subTest(status=status, multiple=multiple), patch.object(self.alink, "read_watched_task", side_effect=[task, AssertionError("must stop stale wait")]):
                    with self.assertRaises(SystemExit) as error:
                        self.alink.watch_any_family([self.task_id]) if multiple else self.alink.watch_family(self.task_id, [])
                self.assertEqual(error.exception.code, 124)
        self.assertIn("alink watch " + self.task_id, self.err.getvalue())

    def test_answer_recreates_marker_after_question_result_was_read(self):
        marker = self.mark()
        def dispatch(arguments):
            if arguments[0] == "answer":
                values = [json.loads(path.read_text()) for path in self.root.glob("s-current/areq-*")]
                self.assertEqual(len(values), 1)
                self.assertEqual(values[0]["task_id"], self.task_id)
            return 0
        with patch.object(self.alink, "run_cli", side_effect=dispatch), \
             patch.object(self.alink, "read_watched_task", return_value=self.task), \
             patch.object(self.alink, "watch_family", return_value=2):
            self.assertEqual(self.alink.main(["get", self.task_id]), 0)
            self.assertFalse(marker.exists())
            self.assertEqual(self.alink.main(["answer", self.task_id, "q-1", "yes"]), 2)
        self.assertEqual(len(list(self.root.glob("s-current/areq-*"))), 1)

    def test_preflight_timeout_survives_restarting_watch_when_server_has_no_timestamp(self):
        marker = self.mark()
        value = json.loads(marker.read_text())
        marker.write_text(json.dumps({**value, "created_at": 1}))
        with patch.object(self.alink, "read_watched_task", return_value={**self.task, "status": "preflighting"}), \
             patch.object(self.alink, "guard_family_wait", side_effect=AssertionError("must time out before waiting")), \
             patch.object(self.alink.time, "time", return_value=1000):
            with self.assertRaises(SystemExit) as error:
                self.alink.watch_family(self.task_id, [])
        self.assertEqual(error.exception.code, 124)

    def test_unchanged_running_heartbeats_do_not_restart_deadline(self):
        first = {**self.task, "status": "running", "lease": {"acquired_at": "1970-01-01T02:46:40Z"}}
        second = {**first, "updated_at": "2099-01-01T00:00:00Z"}
        with patch.object(self.alink, "read_watched_task", side_effect=[first, second]), \
             patch.object(self.alink, "guard_family_wait"), patch.object(self.alink.time, "time", return_value=10000), \
             patch.object(self.alink.time, "monotonic", side_effect=[0, 0, 7201]):
            with self.assertRaises(SystemExit) as error:
                self.alink.watch_family(self.task_id, [])
        self.assertEqual(error.exception.code, 124)

    def test_atomic_write_failure_preserves_previous_marker(self):
        marker = self.mark()
        before = marker.read_bytes()
        with patch.object(self.alink.os, "replace", side_effect=OSError("disk failure")):
            with self.assertRaises(SystemExit) as error:
                self.alink.write_mark(marker, {"pid": os.getpid()})
        self.assertEqual(error.exception.code, 74)
        self.assertEqual(marker.read_bytes(), before)
        self.assertEqual(list(marker.parent.glob(".mark-*")), [])

    def test_non_ssh_command_transport_does_not_wait(self):
        self.config.agent["command"] = ["local-relay"]
        with patch.object(self.alink, "capture", return_value=json.dumps({"task": self.task})), \
             patch.object(self.alink, "watch_family") as wait:
            self.assertEqual(self.submit(), 0)
        wait.assert_not_called()
        self.assertFalse(self.root.exists())

    def test_watch_updates_pid_before_any_network_read(self):
        for multiple in (False, True):
            marker = self.mark()
            def read(task_id):
                self.assertEqual(json.loads(marker.read_text())["pid"], os.getpid())
                raise SystemExit(69)
            with patch.object(self.alink, "read_watched_task", side_effect=read):
                with self.assertRaises(SystemExit):
                    self.alink.watch_any_family([self.task_id]) if multiple else self.alink.watch_family(self.task_id, [])

    def test_find_binds_unknown_submission_for_later_result_cleanup(self):
        marker = self.mark()
        value = json.loads(marker.read_text())
        marker.write_text(json.dumps({**value, "task_id": None}))
        child = {**self.task, "submission_request_id": self.request_id}
        with patch.object(self.alink, "capture", return_value=json.dumps({"children": [child]})) as capture, \
             patch.object(self.alink, "run_cli", return_value=0), patch.object(self.alink, "read_watched_task", return_value=child):
            self.assertEqual(self.alink.main(["find", "--request-id", self.request_id]), 0)
            self.assertEqual(capture.call_args.args[0][:3], ["agent-children", "task-parent", "--recursive"])
            self.assertEqual(json.loads(marker.read_text())["task_id"], self.task_id)
            self.assertEqual(self.alink.main(["get", self.task_id]), 0)
        self.assertFalse(marker.exists())

    def test_semantic_submission_refusal_clears_request_but_transport_retains_it(self):
        for message, remains in (("scope denied", False), ("agent gateway is unavailable: timed out", True)):
            def refuse(arguments):
                print("ai-link: " + message, file=self.alink.sys.stderr)
                return 65
            with patch.object(self.alink, "run_cli", side_effect=refuse):
                with self.assertRaises(SystemExit):
                    self.submit()
            self.assertEqual(bool(list(self.root.glob("s-current/areq-*"))), remains)

    def test_unparseable_or_failed_gateway_reply_preserves_unknown_submission(self):
        messages = ("agent response is not JSON", "agent response schema is malformed",
                    "agent response is not bounded bytes", "agent gateway response exceeds its protocol bound",
                    "agent gateway failed with 1: remote process died")
        for verb in ("submit", "answer"):
            for message in messages:
                def fail(arguments):
                    print("ai-link: " + message, file=self.alink.sys.stderr)
                    return 65
                before = len(list(self.root.glob("s-current/areq-*")))
                with self.subTest(verb=verb, message=message), \
                     patch.object(self.alink, "run_cli", side_effect=fail), \
                     patch.object(self.alink, "read_watched_task", return_value=self.task):
                    if verb == "submit":
                        with self.assertRaises(SystemExit):
                            self.submit()
                    else:
                        self.assertEqual(self.alink.main(["answer", self.task_id, "q-1", "yes"]), 65)
                    self.assertEqual(len(list(self.root.glob("s-current/areq-*"))), before + 1)

    def test_result_arriving_during_no_result_read_keeps_mark(self):
        marker = self.mark()
        def no_result(arguments):
            print("task has no persisted result", file=self.alink.sys.stderr)
            return 65
        before = {**self.task, "status": "queued", "results": []}
        after = {**self.task, "results": [{"result_id": "result-new"}]}
        with patch.object(self.alink, "read_watched_task", side_effect=[before, after]), \
             patch.object(self.alink, "run_cli", side_effect=no_result):
            self.alink.main(["get", self.task_id])
        self.assertTrue(marker.exists())

    def test_successful_unpinned_result_read_keeps_mark(self):
        marker = self.mark()
        with patch.object(self.alink, "read_watched_task", return_value={**self.task, "results": []}), \
             patch.object(self.alink, "run_cli", return_value=0):
            self.alink.main(["get", self.task_id])
        self.assertTrue(marker.exists())

    def test_waiting_without_open_question_keeps_mark(self):
        marker = self.mark()
        with patch.object(self.alink, "read_watched_task", return_value={**self.task, "status": "waiting", "questions": []}), \
             patch.object(self.alink, "run_cli", return_value=0):
            self.alink.main(["get", self.task_id])
        self.assertTrue(marker.exists())

    def test_recovered_watch_mark_adopts_waiter_after_status_read(self):
        marker = self.mark()
        marker.write_text(json.dumps({**json.loads(marker.read_text()), "task_id": None, "pid": 0}))
        task = {**self.task, "submission_request_id": self.request_id}
        with patch.object(self.alink, "read_watched_task", return_value=task):
            self.alink.watch_family(self.task_id, [])
        value = json.loads(marker.read_text())
        self.assertEqual(value["pid"], os.getpid())
        self.assertTrue(value["wait_id"])

    def test_answer_pending_mark_stays_live_during_request(self):
        def dispatch(arguments):
            marker = next(self.root.glob("s-current/areq-*"))
            self.assertEqual(json.loads(marker.read_text())["pid"], os.getpid())
            return 0
        with patch.object(self.alink, "read_watched_task", return_value=self.task), \
             patch.object(self.alink, "run_cli", side_effect=dispatch), \
             patch.object(self.alink, "watch_family", return_value=0):
            self.alink.main(["answer", self.task_id, "q-1", "yes"])

    def test_missing_explicit_old_result_does_not_clear_current_continuation(self):
        marker = self.mark()
        def no_result(arguments):
            print("task has no persisted result", file=self.alink.sys.stderr)
            return 65
        with patch.object(self.alink, "read_watched_task", return_value={**self.task, "results": [{"result_id": "result-new"}]}), \
             patch.object(self.alink, "run_cli", side_effect=no_result):
            self.alink.main(["get", self.task_id, "--result-id", "result-old"])
        self.assertTrue(marker.exists())

    def test_auto_wait_requires_non_fifo_and_claude_grandparent(self):
        import stat
        commands = (("/usr/bin/claude --session", True), ("/opt/claude-code", True),
                    ("/home/a/.local/share/claude/versions/2.1", True),
                    ("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", True),
                    ("bash -c 'claude task'", False), ("timeout 5 alink codex task", False),
                    ("node /tmp/script.js", False), ("python /tmp/claude", False))
        for command, expected in commands:
            for mode in (stat.S_IFREG, stat.S_IFIFO):
                with self.subTest(command=command, mode=mode), \
                     patch.object(self.alink.sys, "stdout") as stdout, \
                     patch.object(self.alink.os, "fstat", return_value=SimpleNamespace(st_mode=mode)), \
                     patch.object(self.alink.subprocess, "check_output", side_effect=["123", command]):
                    stdout.fileno.return_value = 1
                    self.assertEqual(self.real_auto_wait(), expected and mode != stat.S_IFIFO)

    def test_answer_records_prior_results_and_default_get_keeps_continuation(self):
        old = "result-old"
        task = {**self.task, "status": "waiting", "results": [{"result_id": old}]}
        with patch.object(self.alink, "read_watched_task", return_value=task), \
             patch.object(self.alink, "run_cli", return_value=0) as run, \
             patch.object(self.alink, "watch_family", return_value=2):
            self.alink.main(["answer", self.task_id, "q-1", "yes"])
            marker = next(self.root.glob("s-current/areq-*"))
            self.assertEqual(json.loads(marker.read_text())["previous_results"], [old])
            self.alink.main(["get", self.task_id])
            self.assertTrue(marker.exists())
            self.assertEqual(run.call_args.args[0][-2:], ["--result-id", old])

    def test_repeated_answer_preserves_existing_mark_without_creating_one(self):
        task = {**self.task, "questions": [{"question_id": "q-1", "answer": "yes"}]}
        for existing in (False, True):
            with self.subTest(existing=existing):
                marker = self.mark() if existing else None
                original = marker.read_bytes() if marker else None
                with patch.object(self.alink, "read_watched_task", return_value=task), \
                     patch.object(self.alink, "run_cli", return_value=0), \
                     patch.object(self.alink, "auto_wait", return_value=False):
                    self.assertEqual(self.alink.main(["answer", self.task_id, "q-1", "yes"]), 0)
                    self.assertEqual(list(self.root.glob("s-current/areq-*")), [marker] if marker else [])
                    if marker:
                        self.assertEqual(marker.read_bytes(), original)
                    self.assertEqual(self.alink.main(["get", self.task_id]), 0)
                self.assertEqual(list(self.root.glob("s-current/areq-*")), [])

    def test_rejected_repeat_answer_preserves_existing_mark(self):
        marker = self.mark()
        original = marker.read_bytes()
        task = {**self.task, "questions": [{"question_id": "q-1", "answer": "yes"}]}
        def refuse(arguments):
            print("question already has another answer", file=self.alink.sys.stderr)
            return 65
        with patch.object(self.alink, "read_watched_task", return_value=task), \
             patch.object(self.alink, "run_cli", side_effect=refuse):
            self.assertEqual(self.alink.main(["answer", self.task_id, "q-1", "no"]), 65)
        self.assertEqual(list(self.root.glob("s-current/areq-*")), [marker])
        self.assertEqual(marker.read_bytes(), original)

    def test_ssh_preflight_refusal_get_clears_mark_and_shows_status_reason(self):
        pending = {**self.task, "status": "preflighting", "results": []}
        with patch.object(self.alink, "auto_wait", return_value=False), \
             patch.object(self.alink, "capture", return_value=json.dumps({"task": pending, "server_bound_pending": True})):
            self.assertEqual(self.submit(), 0)
        self.assertEqual(len(list(self.root.glob("s-current/areq-*"))), 1)
        def refused(arguments):
            print("ai-link: подача задачи отклонена", file=self.alink.sys.stderr)
            return 65
        task = {**pending, "status": "refused", "refusal": "source unavailable"}
        with patch.object(self.alink, "read_watched_task", side_effect=[pending, task]), \
             patch.object(self.alink, "run_cli", side_effect=refused):
            self.assertEqual(self.alink.main(["get", self.task_id]), 65)
        self.assertEqual(list(self.root.glob("s-current/areq-*")), [])
        self.assertIn("source unavailable", self.out.getvalue())

    def test_watch_all_mine_reads_completed_summary(self):
        task = dict(task_id=self.task_id, status="completed", lane=MAC_CODEX, repo="demo",
                    compacted=True, prompt_available=False, result_available=False)
        with patch.object(self.alink, "capture", return_value=json.dumps({"task": task})) as status:
            self.assertEqual(self.alink.main(["watch", self.task_id, "--all-mine"]), 0)
        status.assert_called_once_with(["agent-status", self.task_id, "--json", "--all-mine"])

    def test_get_all_mine_passes_flag_to_status_and_result_reads(self):
        for no_result in (False, True):
            with self.subTest(no_result=no_result):
                marker = self.mark()
                task = {**self.task, "status": "refused", "results": [], "refusal": "denied"} if no_result else self.task
                def status(arguments):
                    if "--all-mine" not in arguments:
                        raise SystemExit(77)
                    self.assertEqual(arguments, ["agent-status", self.task_id, "--json", "--all-mine"])
                    return json.dumps({"task": task})
                def get(arguments):
                    self.assertIn("--all-mine", arguments)
                    return 65 if no_result else 0
                with patch.object(self.alink, "capture", side_effect=status) as reads, \
                     patch.object(self.alink, "run_cli", side_effect=get):
                    self.assertEqual(self.alink.main(["get", self.task_id, "--all-mine"]), 65 if no_result else 0)
                self.assertEqual(reads.call_count, 2 if no_result else 1)
                self.assertFalse(marker.exists())

    def test_no_persisted_result_refusal_clears_but_preflight_does_not(self):
        for status in ("refused", "preflighting"):
            marker = self.mark()
            def no_result(arguments):
                print("task source admission was refused; no persisted result: denied", file=self.alink.sys.stderr)
                return 65
            with patch.object(self.alink, "run_cli", side_effect=no_result), \
                 patch.object(self.alink, "read_watched_task", return_value={**self.task, "status": status, "results": []}):
                self.alink.main(["get", self.task_id])
            self.assertEqual(marker.exists(), status == "preflighting")

    def test_gate_removal_disables_new_behavior(self):
        (self.home / ".local/state/ai-link/wait-on/s-current").unlink()
        self.assertFalse(self.alink.session_wait())

    def test_non_waiting_submissions_return_zero_and_mark_dead(self):
        with patch.object(self.alink, "auto_wait", return_value=False), \
             patch.object(self.alink, "capture", return_value=json.dumps({"task": self.task})), \
             patch.object(self.alink, "watch_family") as watch:
            self.assertEqual(self.submit(), 0)
            self.assertEqual(self.submit(), 0)
        watch.assert_not_called()
        for path in self.root.glob("s-current/areq-*"):
            value = json.loads(path.read_text())
            self.assertFalse(value["waiting"])
            self.assertEqual(value["pid"], 0)

    def test_retry_watch_uses_fresh_running_and_queued_deadline(self):
        for status in ("running", "queued"):
            with self.subTest(status=status):
                seen = {}
                with patch.object(self.alink.time, "monotonic", return_value=100):
                    self.alink.check_stalled({**self.task, "status": status, "created_at": "2000-01-01T00:00:00Z"}, seen)
                self.assertEqual(seen[self.task_id], (status, 100))

    def test_corrupt_marks_do_not_break_watch_and_live_waiter_is_preserved(self):
        bad = self.mark("s-bad")
        bad.write_text("{")
        marker = self.mark()
        value = {**json.loads(marker.read_text()), "pid": os.getpid() + 100}
        marker.write_text(json.dumps(value))
        with patch.object(self.alink.os, "kill", return_value=None):
            self.alink.update_marks(self.task_id)
        self.assertEqual(json.loads(marker.read_text())["pid"], value["pid"])

    def test_wait_rearms_mark_and_records_settlement(self):
        marker = self.mark()
        with patch.object(self.alink, "read_watched_task", return_value=self.task):
            self.alink.watch_family(self.task_id, [])
        first = json.loads(marker.read_text())
        self.assertTrue(first["settled"])
        with patch.object(self.alink, "read_watched_task", return_value=self.task):
            self.alink.watch_family(self.task_id, [])
        self.assertNotEqual(first["wait_id"], json.loads(marker.read_text())["wait_id"])

    def test_answer_help_or_missing_text_never_creates_mark(self):
        for tail, code in ((["--help"], 0), (["q-1"], 2)):
            with patch.object(self.alink, "read_watched_task", return_value=self.task):
                with self.assertRaises(SystemExit) as error:
                    self.alink.main(["answer", self.task_id, *tail])
            self.assertEqual(error.exception.code, code)
            self.assertEqual(list(self.root.glob("s-current/areq-*")), [])

    def test_all_definitive_exit_codes_clear_mark(self):
        for code in (64, 65, 69, 70, 74, 75, 77):
            def refuse(arguments):
                print("scope denied", file=self.alink.sys.stderr)
                return code
            with patch.object(self.alink, "run_cli", side_effect=refuse):
                with self.assertRaises(SystemExit):
                    self.submit()
            self.assertEqual(list(self.root.glob("s-current/areq-*")), [])

    def test_empty_find_removes_only_dead_unknown_request(self):
        marker = self.mark()
        marker.write_text(json.dumps({**json.loads(marker.read_text()), "task_id": None}))
        with patch.object(self.alink, "capture", return_value='{"children": []}'):
            self.alink.main(["find", "--request-id", self.request_id])
        self.assertFalse(marker.exists())

    def test_get_running_or_partial_abbreviation_never_clears(self):
        for tail, status in (([], "running"), (["--par", "stdout"], "completed")):
            marker = self.mark()
            with patch.object(self.alink, "run_cli", return_value=0), \
                 patch.object(self.alink, "read_watched_task", return_value={**self.task, "status": status}):
                self.alink.main(["get", self.task_id, *tail])
            self.assertTrue(marker.exists())

    def test_old_result_does_not_close_answer_continuation(self):
        old, new = "result-old", "result-new"
        marker = self.mark()
        marker.write_text(json.dumps({**json.loads(marker.read_text()), "previous_results": [old]}))
        task = {**self.task, "results": [{"result_id": old}, {"result_id": new}], "result": {"result_id": new}}
        with patch.object(self.alink, "run_cli", return_value=0), \
             patch.object(self.alink, "read_watched_task", return_value=task):
            self.alink.main(["get", self.task_id, "--result-id", old])
            self.assertTrue(marker.exists())
            self.alink.main(["get", self.task_id])
            self.assertFalse(marker.exists())

    def test_retry_binds_original_request_mark(self):
        marker = self.mark()
        marker.write_text(json.dumps({**json.loads(marker.read_text()), "task_id": None}))
        with patch.object(self.alink, "capture", return_value=json.dumps({"task": {**self.task, "submission_request_id": self.request_id}})), \
             patch.object(self.alink, "watch_family", return_value=0):
            self.submit()
        self.assertEqual(json.loads(marker.read_text())["task_id"], self.task_id)

    def test_other_clients_do_not_create_marks_or_wait(self):
        for environment, config in (
            ({}, self.config),
            (self.session_env, SimpleNamespace(owner={}, agent=self.config.agent)),
            (self.session_env, SimpleNamespace(owner=None, agent={"transport": "socket"})),
        ):
            with patch.dict(os.environ, {**environment, "AI_LINK_TASK_ID": "task-parent"}, clear=True), \
                 patch.object(self.alink, "load_config", return_value=config), \
                 patch.object(self.alink, "capture", return_value=json.dumps({"task": self.task})), \
                 patch.object(self.alink, "watch_family") as wait:
                self.assertEqual(self.submit(), 0)
                wait.assert_not_called()
        self.assertFalse(self.root.exists())
