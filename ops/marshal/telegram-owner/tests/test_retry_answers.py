"""The poll offset can advance while a reply waits for coordinator status."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from fleet_marshal.errors import UnavailableError
from fleet_marshal_telegram_owner.app import OwnerBot
from test_owner_bot import FakeAPI, FakeRPC, TASK, TASK_TWO, config, message, task


QUESTION = "q-aaaaaaaaaaaaaaaa"


class ReplyRetryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = config(Path(directory.name))
        self.api = FakeAPI()
        self.api.updates = Mock(return_value=[])
        self.rpc = FakeRPC()
        self.rpc.current = dict(task("waiting"), questions=[{"question_id": QUESTION, "answer": None}])
        self.restart()
        self.addCleanup(lambda: self.bot.store.close())
        self.bot.store.set_reply_pending({"task_id": TASK, "question_id": QUESTION, "kind": "reply",
                                          "user_id": 100, "chat_id": 100})

    def restart(self):
        if hasattr(self, "bot"):
            self.bot.store.close()
        self.bot = OwnerBot(self.config, api=self.api, rpc=self.rpc)
        self.bot.poll_watches = Mock()

    def test_outage_allows_next_update_and_restart_preserves_original_destination(self):
        reply = message(1, "Keep this reply")
        self.api.updates.return_value = [message(2, "/off"), reply, {"update_id": "invalid"}]
        with patch.object(self.rpc, "read", side_effect=UnavailableError("offline")):
            self.bot.run_once()
        self.assertEqual(self.bot.store.offset(), 3)
        self.assertFalse(self.bot.store.notifications_enabled())
        self.assertIsNone(self.bot.store.reply_pending())
        self.assertIsNone(self.bot.store.pending_action_for(TASK, "answer"))
        self.assertFalse(any("reply_markup" in item for item in self.api.sent))
        self.restart()
        new_prompt = {"task_id": TASK_TWO, "kind": "tell"}
        self.bot.store.set_reply_pending(new_prompt)
        self.api.updates.return_value = [reply]
        self.bot.run_once()
        self.bot.run_once()
        row = self.bot.store.pending_action_for(TASK, "answer")
        self.assertEqual((row["question_id"], row["answer_text"]), (QUESTION, "Keep this reply"))
        self.assertEqual(self.bot.store.reply_pending(), new_prompt)
        self.assertEqual(self.bot.store.offset(), 3)
        self.assertEqual(sum("reply_markup" in item for item in self.api.sent), 1)
        self.assertEqual(self.rpc.actions, [])
        self.assertIsNone(self.bot.store.next_reply())

    def test_outbox_error_rolls_back_action_without_losing_draft(self):
        with patch.object(self.bot.store, "create_ui", side_effect=RuntimeError("interrupted")):
            self.bot.process_update(message(1, "draft"))
        self.assertIsNone(self.bot.store.pending_action_for(TASK, "answer"))
        self.restart()
        self.bot.run_once()
        self.assertEqual(self.bot.store.pending_action_for(TASK, "answer")["answer_text"], "draft")

    def test_closed_question_never_retargets_answer(self):
        with patch.object(self.rpc, "read", side_effect=TimeoutError()):
            self.bot.process_update(message(1, "draft"))
        self.rpc.current["questions"] = [{"question_id": "q-bbbbbbbbbbbbbbbb"}]
        self.bot.run_once()
        self.assertIsNone(self.bot.store.pending_action_for(TASK, "answer"))
        self.assertIsNone(self.bot.store.next_reply())
        self.assertFalse(any("reply_markup" in item for item in self.api.sent))

    def test_failed_home_render_and_repeated_outage_do_not_stop_other_messages(self):
        with patch.object(self.rpc, "read", side_effect=RuntimeError("unavailable")):
            self.bot.process_update(message(1, "draft"))
            self.api.updates.return_value = [message(2, "home"), message(3, "/off")]
            self.bot.run_once()
        self.assertFalse(self.bot.store.notifications_enabled())
        self.assertEqual(self.bot.store.offset(), 4)
        self.assertIsNone(self.bot.store.next_reply())  # retry is backed off
        with patch("fleet_marshal_telegram_owner.store.time.time", return_value=2**35):
            self.assertEqual(self.bot.store.next_reply()["answer_text"], "draft")
