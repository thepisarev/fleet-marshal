"""An interrupted owner handoff must not create another task or reread the checkout."""
import importlib.machinery
import importlib.util
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal.errors import AiLinkError
from fleet_marshal.owner_client import OwnerOutbox
from fleet_marshal.util import sha256

from .test_handoff import ALINK, checkpoint_document


class LeaveResumeTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        loader = importlib.machinery.SourceFileLoader("alink_leave", str(ALINK))
        self.alink = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(self.alink)
        self.out = stack.enter_context(redirect_stdout(StringIO()))
        self.err = stack.enter_context(redirect_stderr(StringIO()))
        self.state = dict(packet_sha256="c" * 64, status="prepared", lane="codex", last_seq=2)
        self.client = SimpleNamespace(outbox=OwnerOutbox(root / "owner"), call=Mock(side_effect=self.rpc))
        self.client.read = Mock(side_effect=self.rpc)
        self.calls = []
        self.failure_at = "status"
        self.uploads = []
        self.capture = Mock(side_effect=self.submit)
        self.here = Mock(return_value=("demo", "host", root))
        stack.enter_context(patch.multiple(
            self.alink, capture=self.capture, here=self.here,
            build_owner_client=lambda: self.client, load_config=Mock(),
            requested_run=Mock(return_value=False), read_checkpoint=lambda _: checkpoint_document(),
            git=Mock(side_effect=["b" * 40, "feat/pagination"]),
            working_state=lambda *_: (b"", []),
        ))

    def submit(self, argv):
        self.state["task_id"] = argv[argv.index("--task-id") + 1]
        self.digest = argv[argv.index("--handoff-expected-sha256") + 1]
        if self.failure_at == "submit":
            path = self.client.outbox.root / f"handoff-{self.state['task_id']}.pending"
            header, data = path.read_bytes().split(b"\n", 1)
            self.request_id = argv[argv.index("--request-id") + 1]
            self.binding = json.loads(header)
            self.assertEqual(self.binding["request_id"], self.request_id)
            self.assertEqual(self.binding["blob"], self.digest)
            self.assertEqual(sha256(data), self.digest)
            self.client.retry = Mock(return_value=SimpleNamespace(ok=True, body=json.dumps(self.state)))
            raise AiLinkError("submit reply lost")
        return json.dumps(self.state)

    def rpc(self, operation, args, **kwargs):
        self.calls.append(operation)
        self.assertEqual(args["task_id"], self.state["task_id"])
        self.assertIn(self.state["task_id"], self.out.getvalue() + self.err.getvalue())
        if operation == "upload_handoff":
            self.assertEqual(sha256(kwargs["body"]), self.digest)
            self.assertEqual(args["expected_seq"], self.state["last_seq"])
            self.uploads.append(kwargs["body"])
            if self.failure_at == "lost":
                self.state.update(status="queued", handoff={"blob_sha256": self.digest})
                raise AiLinkError("reply lost")
        return SimpleNamespace(ok=self.failure_at != operation, body=json.dumps(self.state).encode(), error="retry")

    def interrupt(self, failure, *extra):
        self.failure_at = failure
        with self.assertRaises((AiLinkError, SystemExit)):
            self.alink.main(["leave", *extra])
        task_id = self.state["task_id"]
        self.assertIn(f"alink leave --resume {task_id}", self.err.getvalue())
        self.path = self.client.outbox.root / f"handoff-{task_id}.pending"
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.failure_at = None
        self.here.side_effect = AssertionError("resume touched the checkout")
        self.state["last_seq"] += 1
        return ["leave", "--resume", task_id]

    def resume(self, failure):
        self.assertEqual(self.alink.main(self.interrupt(failure)), 0)
        self.capture.assert_called_once()
        self.assertFalse(self.path.exists())

    def test_lost_submit_reply_replays_original_signed_request(self):
        self.resume("submit")
        self.assertIsNone(self.binding["dedupe_key"])
        self.client.retry.assert_called_once_with(self.request_id)
        self.assertEqual(self.calls, ["status", "upload_handoff"])

    def test_recovered_submit_packet_must_match_live_task(self):
        argv = self.interrupt("submit", "--dedupe-key", "original")
        self.assertEqual(self.binding["dedupe_key"], "original")
        self.state["packet_sha256"] = "d" * 64
        with self.assertRaises(SystemExit):
            self.alink.main(argv)
        self.assertEqual(self.calls, ["status"])
        self.assertTrue(self.path.exists())

    def test_failed_recovery_keeps_archive_without_replacing_task(self):
        argv = self.interrupt("submit")
        self.client.retry.return_value = SimpleNamespace(ok=False, error="still unavailable")
        with self.assertRaises(SystemExit):
            self.alink.main(argv)
        self.assertEqual(self.calls, [])
        self.assertTrue(self.path.exists())
        self.capture.assert_called_once()

    def test_status_failure_resumes_same_task_with_original_archive(self):
        self.resume("status")
        self.assertEqual(self.calls, ["status", "status", "upload_handoff"])

    def test_upload_failure_resumes_with_same_bytes_and_fresh_sequence(self):
        self.resume("upload_handoff")
        self.assertEqual(self.calls, ["status", "upload_handoff"] * 2)
        self.assertEqual(self.uploads[0], self.uploads[1])

    def test_lost_success_reply_is_reconciled_without_another_upload(self):
        self.resume("lost")
        self.assertEqual(self.calls, ["status", "upload_handoff", "status"])

    def test_changed_packet_is_never_sent_the_saved_archive(self):
        argv = self.interrupt("status")
        self.state["packet_sha256"] = "d" * 64
        with self.assertRaises(SystemExit):
            self.alink.main(argv)
        self.assertFalse(self.uploads)
        self.assertTrue(self.path.exists())

    def test_tampered_archive_is_rejected_before_another_rpc(self):
        argv = self.interrupt("status")
        self.path.write_bytes(self.path.read_bytes() + b"bad")
        with self.assertRaises((AiLinkError, SystemExit)):
            self.alink.main(argv)
        self.assertEqual(self.calls, ["status"])
        self.assertTrue(self.path.exists())
