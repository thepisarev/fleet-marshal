"""Owner approval replay across the SQLite commit and old two-RPC clients."""
import json
import unittest
from unittest.mock import patch

from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.errors import AiLinkError, ControlTransportError
from fleet_marshal.owner_backend import OwnerBackend
from fleet_marshal.owner_protocol import build_request

from . import test_control_plane, test_owner_backend


class ApprovalRecoveryTests(unittest.TestCase):
    def setUp(self):
        # Reuse the real temporary SQLite service and AF_UNIX client.
        broker = test_control_plane.BrokerServiceTests()
        self.addCleanup(broker.doCleanups)
        broker.setUp()
        self.client = broker.client
        self.engine = broker.broker_engine()
        self.owner = OwnerBackend(self.engine, receipts=RequestReceiptStore(broker.root / "owner"))
        task = broker.submit(self.engine).task
        broker.target_preflight(self.engine, task)
        self.task = self.engine.request_approval(task.task_id)
        self.request = test_owner_backend.OwnerBackendTests().backend_request(build_request(
            "approve", args={
                "task_id": task.task_id, "packet_sha256": task.packet_sha256,
                "expected_seq": self.task.last_seq, "expected_status": "awaiting_approval",
            },
        ))

    def assert_queued_once(self):
        events = [r["event"] for r in self.client.records()
                  if r["event"] in ("task_approved", "task_queued")]
        self.assertEqual(events, ["task_approved", "task_queued"])
        self.assertEqual(self.engine.task(self.task.task_id).status, "queued")

    def test_rejected_queue_rolls_back_approval_and_projection(self):
        with self.assertRaises(AiLinkError):
            self.engine.approve(self.task.task_id, self.task.packet_sha256, priority=10)
        self.assertEqual(self.engine.task(self.task.task_id).status, "awaiting_approval")
        self.owner._dispatch(self.request)
        self.assert_queued_once()

    def lost_reply(self, after, *, legacy=False, wrong_approval=False):
        call = self.client._call
        writes = []

        def interrupt(request):
            if request["op"] != "append":
                return call(request)
            writes.append(request["event"])
            if legacy:
                request.pop("queue_after_approval", None)
            if wrong_approval:
                request["payload"]["approval_id"] = "a" * 64
            reply = call(request)
            if request["event"] == after:
                raise ControlTransportError("lost broker reply")
            return reply

        with patch.object(self.client, "_call", side_effect=interrupt):
            header, _ = self.owner.handle(self.request).split(b"\n", 1)
            self.assertIn("lost broker reply", json.loads(header)["error"])
        self.assertEqual(writes[-1], after)

    def retry(self):
        reply = self.owner.handle(self.request)
        self.assertEqual(json.loads(reply.split(b"\n", 1)[1])["status"], "queued")
        self.assertEqual(self.owner.handle(self.request), reply)
        self.assert_queued_once()

    def test_lost_atomic_reply_has_already_committed_both_events(self):
        self.lost_reply("task_approved")
        self.assert_queued_once()
        self.retry()

    def test_lost_legacy_approval_reply_finishes_queue(self):
        self.lost_reply("task_approved", legacy=True)
        self.assertEqual(self.engine.task(self.task.task_id).status, "approved")
        self.retry()

    def test_lost_legacy_queue_reply_does_not_repeat_queue(self):
        self.lost_reply("task_queued", legacy=True)
        self.retry()

    def test_raw_broker_replay_checks_both_payloads(self):
        with patch.object(self.client, "_call", wraps=self.client._call) as call:
            self.owner._dispatch(self.request)
        request, = (c.args[0] for c in call.call_args_list if c.args[0]["op"] == "append")
        self.assertTrue(self.client._call(request)["duplicate"])
        request["queue_after_approval"]["payload"]["priority"] = 9
        with self.assertRaisesRegex(AiLinkError, "different event or payload"):
            self.client._call(request)
        self.assert_queued_once()

    def test_racing_preauthorization_resumes_its_own_legacy_approval(self):
        call = self.client._call

        def interrupt(request):
            if request["op"] != "append":
                return call(request)
            request.pop("queue_after_approval")
            call(request)
            raise ControlTransportError("reply lost")

        def authorize():
            return self.engine.authorize_when_ready(
                self.task.task_id, self.task.packet_sha256, request_id=self.request.request_id,
            )

        with patch.object(self.client, "_call", side_effect=interrupt):
            with self.assertRaises(ControlTransportError):
                authorize()
        self.assertEqual(authorize().status, "queued")
        self.assert_queued_once()

    def test_incomplete_legacy_approval_must_match_original_identity(self):
        self.lost_reply("task_approved", legacy=True, wrong_approval=True)
        with self.assertRaisesRegex(AiLinkError, "original approval"):
            self.owner._dispatch(self.request)
        self.assertEqual(self.engine.task(self.task.task_id).status, "approved")

    def test_old_intermediate_receipt_keeps_bytes_and_repairs_queue(self):
        self.lost_reply("task_approved", legacy=True)
        state = self.engine.task(self.task.task_id)
        original = self.owner._json(self.request, state.summary()).frame()
        self.owner.receipts.remember(self.request.request_id, self.request.request_sha256, original)
        for _ in range(2):
            self.assertEqual(self.owner.handle(self.request), original)
            self.assert_queued_once()
