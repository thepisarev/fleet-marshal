"""Real stdio transport + supervisor + result parser, no model or network."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal import live_supervisor as live
from .test_live_supervisor import ImmediatePool


PEER = r'''
import json, pathlib, signal, sys, time
root = pathlib.Path.cwd()
turn = 0
def send(value):
    print(json.dumps(value), flush=True)
for line in sys.stdin:
    frame = json.loads(line)
    if "id" not in frame:
        continue
    method, params = frame["method"], frame.get("params", {})
    result = {}
    if method == "config/read":
        result = {"config": {}}
    elif method == "mcpServerStatus/list":
        result = {"data": []}
    elif method == "thread/start":
        result = {"thread": {"id": "thread-A"}, "model": params["model"],
                  "cwd": params["cwd"], "approvalPolicy": "never", "sandbox": {"type": "readOnly"}}
    elif method == "turn/start":
        turn += 1
        result = {"turn": {"id": "turn-" + str(turn)}}
    send({"id": frame["id"], "result": result})
    if len(sys.argv) > 1:
        if method == "turn/start":
            signal.alarm(6)
            if sys.argv[1] == "idle":
                started = time.monotonic()
                time.sleep(1.5)
                (root / "quiet.json").write_text(json.dumps([started, time.monotonic()]))
                send({"method": "turn/completed", "params": {"threadId": "thread-A",
                      "turn": {"id": "turn-1", "status": "completed"}}})
        elif method == "turn/interrupt":
            received = time.monotonic()
            time.sleep(.1)
            (root / "interrupt.json").write_text(json.dumps([received, time.monotonic()]))
            send({"method": "turn/completed", "params": {"threadId": "thread-A",
                  "turn": {"id": params["turnId"], "status": "interrupted"}}})
        continue
    if method != "turn/start":
        continue
    if turn == 2:
        (root / "received-answer.txt").write_text(params["input"][0]["text"])
    protocol = {"schema_version": 2, "task_id": "task-11111111-2222-4333-8444-555555555555",
        "packet_sha256": "a"*64, "generation": 2,
        "status": "question" if turn == 1 else "completed", "commit": None,
        "branch": None, "diff_sha256": None, "report": "Color?" if turn == 1 else "Done",
        "questions": [{"kind": "clarification", "text": "Which color?"}] if turn == 1 else [],
        "worker_receipts": [], "exit_code": 0}
    (root / ".ai-link").mkdir(exist_ok=True)
    (root / ".ai-link/result.json").write_text(json.dumps(protocol))
    for n in range(5000):
        send({"method": "item/commandExecution/outputDelta", "params": {"threadId": "thread-A", "delta": "output"}})
    send({"method": "item/completed", "params": {"threadId": "thread-A", "item": {"type": "agentMessage", "text": protocol["report"]}}})
    send({"method": "turn/completed", "params": {"threadId": "thread-A", "turn": {"id": "turn-"+str(turn), "status": "completed"}}})
'''


class SupervisorPipeTests(unittest.TestCase):
    def test_generation_two_question_answer_and_burst_complete_same_thread(self):
        observations = []
        class Coordinator:
            def call(self, method, value):
                observations.append(value)
                return {"inputs": [], "answers": [
                    {"question_id": q["question_id"], "text": "BLUE — точный ответ"}
                    for q in value["questions"]]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "acceptance.json").write_text('{"attempt":2}')
            client = live.LiveAppServer([sys.executable, "-u", "-c", PEER], cwd=root, stderr=subprocess.DEVNULL)
            with patch.object(live, "installed_advisor_policy", return_value=None), \
                 patch.object(live, "LiveAppServer", return_value=client), \
                 patch.object(live, "AgentClient", return_value=Coordinator()), \
                 patch.object(live.concurrent.futures, "ThreadPoolExecutor", ImmediatePool), \
                 patch.object(live.sys, "stdin", io.StringIO("This is result generation 2.\n")), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = live.run("unused", directory, "read-only", "test", str(root/"final.txt"),
                              "task-11111111-2222-4333-8444-555555555555", "/tmp/test-only", "false")
            self.assertEqual(rc, 0)
            self.assertIn("BLUE — точный ответ", (root/"received-answer.txt").read_text())
            self.assertEqual((root/"final.txt").read_text(), "Done")
            self.assertEqual({x["thread_id"] for x in observations}, {"thread-A"})
            self.assertTrue(any(x["answer_ids"] for x in observations))
            self.assertEqual(json.loads((root/"live-state.json").read_text())["phase"], "completed")

    def run_quiet_peer(self, root, mode, coordinator, immediate=False):
        (root / "acceptance.json").write_text('{"attempt":1}')
        client = live.LiveAppServer([sys.executable, "-u", "-c", PEER, mode],
                                    cwd=root, stderr=subprocess.DEVNULL)
        wakeups = []
        notification = client.notification

        def count_wakeup(**kwargs):
            event = notification(**kwargs)
            wakeups.append(time.monotonic())
            return event

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(client, "notification", count_wakeup))
            stack.enter_context(patch.object(live, "installed_advisor_policy", return_value=None))
            stack.enter_context(patch.object(live, "LiveAppServer", return_value=client))
            stack.enter_context(patch.object(live, "AgentClient", return_value=coordinator))
            stack.enter_context(patch.object(live.sys, "stdin", io.StringIO("Test prompt")))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            if immediate:
                stack.enter_context(patch.object(live.concurrent.futures, "ThreadPoolExecutor", ImmediatePool))
            rc = live.run("unused", str(root), "read-only", "test", str(root / "final.txt"),
                          "task-1", "/tmp/test-only", "false")
        return rc, wakeups

    def test_at_most_one_wakeup_in_a_quiet_second(self):
        class Coordinator:
            def call(self, method, value):
                return {"inputs": []}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rc, wakeups = self.run_quiet_peer(root, "idle", Coordinator(), immediate=True)
            started, finished = json.loads((root / "quiet.json").read_text())
        self.assertEqual(rc, 0)
        # Allow for startup and the initial exchange, then count a full quiet second.
        self.assertGreaterEqual(finished - started, 1.25)
        count = sum(started + .25 <= wake < started + 1.25 for wake in wakeups)
        self.assertLessEqual(count, 1)

    def test_relay_interrupt_and_provider_completion_wake_supervisor(self):
        for immediate in (True, False):
            with self.subTest(immediate=immediate), tempfile.TemporaryDirectory() as directory:
                reply_times, terminal_times = [], []

                class Coordinator:
                    def call(self, method, value):
                        if value["phase"] == "interrupted":
                            terminal_times.append(time.monotonic())
                        if reply_times:
                            return {"inputs": []}
                        if not immediate:
                            # The supervisor is waiting with no provider notifications.
                            time.sleep(.2)
                        reply_times.append(time.monotonic())
                        return {"inputs": [{"operation": "interrupt", "initial": False,
                                            "request_id": "areq-" + "a" * 32, "text": ""}]}

                root = Path(directory)
                rc, _ = self.run_quiet_peer(root, "interrupt", Coordinator(), immediate=immediate)
                self.assertEqual(rc, 130)
                received, completed = json.loads((root / "interrupt.json").read_text())
                self.assertLess(received - reply_times[0], 1)
                self.assertLess(terminal_times[0] - completed, 1)
