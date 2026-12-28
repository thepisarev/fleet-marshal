"""Owner navigation, file manifests and reliable replacement of deleted cards."""
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from fleet_marshal.errors import UnavailableError
from fleet_marshal_telegram_owner import views
from fleet_marshal_telegram_owner.app import OwnerBot
from fleet_marshal_telegram_owner.telegram import TelegramAPI, TelegramError
from test_owner_bot import FakeAPI, FakeRPC, TASK, config, task


class OwnerCardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        lang = patch.dict(os.environ, {"BOT_LANG": "en"})
        lang.start()
        self.addCleanup(lang.stop)
        self.api = FakeAPI()
        self.rpc = FakeRPC()
        self.bot = OwnerBot(config(Path(directory.name)), api=self.api, rpc=self.rpc)
        self.store = self.bot.store
        self.addCleanup(self.store.close)

    def render(self, seq, status="running"):
        self.bot._render_card(seq, 100, 100, task(status, seq), force_send=True)
        self.bot.drain_outbox()

    def test_details_show_copyable_task_id(self):
        self.assertIn(TASK, views.details_text(task()))

    def test_replacement_survives_startup_before_send(self):
        self.store.watch(task("running"), 100)
        self.render(1)
        self.bot._render_card(2, 100, 100, task("completed", 2), force_send=False, kind="completed")
        with patch.object(self.api, "edit_message", side_effect=TelegramError("gone", missing_message=True)):
            self.bot._send_queued_messages(self.store.next_messages(1))
        self.assertIsNone(self.store.card_message_id(TASK))
        self.store.startup_maintenance()
        self.bot.drain_outbox()
        self.assertEqual(self.store.card_message_id(TASK), 2)

    def test_missing_terminal_card_replaced_once_and_new_id_retained(self):
        self.store.watch(task("running"), 100)
        self.render(1)
        self.store.update_watch(TASK, 2, "completed", terminal=True)
        with patch.object(self.api, "edit_message", side_effect=TelegramError("gone", missing_message=True)):
            self.render(2, "completed")
        self.assertEqual(len(self.api.sent), 2)
        self.assertIn("reply_markup", self.api.sent[1])
        self.assertEqual(self.store.card_message_id(TASK), 2)
        self.render(3, "completed")
        self.assertEqual(self.api.edited[-1]["message_id"], 2)
        self.assertEqual(len(self.api.sent), 2)

    def test_uncertain_edit_preserves_target_even_before_first_watch(self):
        self.render(1)
        with patch.object(self.api, "edit_message", side_effect=TelegramError("timeout", retryable=True)):
            self.render(2)
        self.store.watch(task("running"), 100)
        self.render(3)
        self.assertEqual(len(self.api.sent), 1)
        self.assertEqual(self.api.edited[-1]["message_id"], 1)

    def test_telegram_only_recognizes_confirmed_deletion(self):
        api = TelegramAPI("test")
        for description, missing in (("message to edit not found", True), ("message is not modified", False)):
            raw = json.dumps({"ok": False, "error_code": 400, "description": "Bad Request: " + description}).encode()
            error = urllib.error.HTTPError("url", 400, "failed", {}, io.BytesIO(raw))
            with patch("urllib.request.urlopen", side_effect=error), self.assertRaises(TelegramError) as caught:
                api.edit_message({"message_id": 1})
            self.assertEqual(caught.exception.missing_message, missing)
            self.assertNotIn(description, str(caught.exception))

    def page(self, category):
        self.bot._show_list(1, 100, 100, category)
        self.bot.drain_outbox()
        return self.api.sent[-1]

    def actions(self, page, kind):
        buttons = page["reply_markup"]["inline_keyboard"]
        actions = [self.store.ui_action(button["callback_data"][3:], 100, 100)
                   for row in buttons for button in row]
        return [action["payload"] for action in actions if action["kind"] == kind]

    def test_old_approval_survives_history_limit_on_home_and_decision_page(self):
        from fleet_marshal.owner_backend import OwnerBackend

        backend = OwnerBackend(Mock(), receipts=Mock(), claims=Mock(), blobs=Mock())
        approval = Mock(created_at=0, status="awaiting_approval", mode="review")
        approval.summary.return_value = task()
        states = {TASK: approval}
        for i in range(1, 501):
            item = Mock(created_at=i, status="completed", mode="review")
            item.summary.return_value = dict(task("completed"), task_id=f"done-{i}")
            states[i] = item
        backend.engine.snapshot.return_value = states
        self.rpc.read = lambda operation, args: backend._list(args)
        self.bot._show_home(1, 100, 100)
        self.bot.drain_outbox()
        self.assertIn("Awaiting your decision: 1", self.api.sent[-1]["text"])
        self.bot._show_list(2, 100, 100, "decision")
        self.bot.drain_outbox()
        self.assertEqual(self.actions(self.api.edited[-1], "open"), [{"task_id": TASK}])

    def test_decisions_paginate_by_cursor_even_when_first_task_leaves(self):
        items = [dict(task(), task_id=f"task-{i:02}") for i in range(12)]
        self.rpc.read = Mock(return_value=items)
        first = self.page("decision")
        self.assertIn("1–8 / 12", first["text"])
        self.assertEqual(len(self.actions(first, "open")), 8)
        items[0]["status"] = "completed"
        nonce = first["reply_markup"]["inline_keyboard"][-2][0]["callback_data"][3:]
        self.bot._ui_callback(2, 100, 100, nonce)
        self.bot.drain_outbox()
        second = self.api.edited[-1]
        self.assertIn("8–11 / 11", second["text"])
        self.assertEqual([p["task_id"] for p in self.actions(second, "open")],
                         [item["task_id"] for item in items[8:]])
        self.assertEqual(len(self.actions(second, "list")), 1)

    def test_queue_and_working_lists_match_home(self):
        items = [dict(task("running"), task_id="a"),
                 dict(task("running"), task_id="b", execution_phase="waiting_capacity"),
                 dict(task("queued"), task_id="c")]
        self.assertEqual(views.counts(items), {"decision": 0, "queued": 2, "working": 1})
        self.rpc.read = Mock(return_value=items)
        self.assertEqual(self.actions(self.page("working"), "open"), [{"task_id": "a"}])
        self.bot._show_list(2, 100, 100, "queued")
        self.bot.drain_outbox()
        self.assertEqual(self.actions(self.api.edited[-1], "open"), [{"task_id": "b"}, {"task_id": "c"}])

    def test_file_count_truncation_and_failed_lookup(self):
        status = dict(task("completed"), results=[{"result_id": "result-1"}])
        files = [{"path": f"file-{i}"} for i in range(21)]
        self.rpc.read = Mock(side_effect=[status, UnavailableError("offline"), status, [], status, files])
        for i in range(3):
            self.bot._show_files(i, 100, TASK)
        self.bot.drain_outbox()
        failure, empty, listing = [msg["text"] for msg in self.api.sent]
        self.assertIn("Could not list", failure)
        self.assertIn("No files", empty)
        self.assertIn("Files: 21", listing)
        self.assertIn("first 20", listing)
        self.assertNotIn("file-20", listing)
        self.assertIn(f"ai-link artifact {TASK} result-1", listing)
