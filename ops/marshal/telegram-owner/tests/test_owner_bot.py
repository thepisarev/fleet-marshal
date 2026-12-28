from __future__ import annotations

import json
import os
import signal
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from fleet_marshal.core_profile import PROFILE, private_profile_installed
from fleet_marshal.errors import AiLinkError, UnavailableError
from fleet_marshal_telegram_owner import views
from fleet_marshal_telegram_owner.app import OwnerBot, install_signal_handlers, task_line
from fleet_marshal_telegram_owner.config import Config
from fleet_marshal_telegram_owner.store import Store, SCHEMA
from fleet_marshal_telegram_owner.telegram import TelegramError


TASK = "task-11111111-1111-4111-8111-111111111111"
TASK_TWO = "task-22222222-2222-4222-8222-222222222222"
PACKET = "a" * 64


def setUpModule():
    language = patch.dict(os.environ, {"BOT_LANG": "ru"})
    language.start()
    unittest.addModuleCleanup(language.stop)


def task(status: str = "awaiting_approval", seq: int = 7) -> dict:
    return {
        "task_id": TASK,
        "status": status,
        "repo": "demo",
        "mode": "review",
        "lane": "linux-node-claude",
        "target": "claude@linux-node",
        "base_sha": "1" * 40,
        "scope": [],
        "memory_policy": "clean",
        "prompt_sha256": "b" * 64,
        "packet_sha256": PACKET,
        "attempt": 0,
        "max_attempts": 3,
        "last_seq": seq,
        "questions": [],
    }


def dot_task(text: str) -> dict:
    return {
        **task(), "mode": "dot", "lane": "mac-lab-codex", "target": "codex@mac-lab",
        "dot_category": "check-in",
        "dot_message": (f"[Маршал · одобрено владельцем · demo · deadbeef · {TASK}]\n"
                        f"{text}\n[конец сообщения от Маршала · {TASK}]"),
    }


class FakeAPI:
    def __init__(self):
        self.sent = []
        self.edited = []
        self.answered = []

    def send_message(self, payload):
        self.sent.append(payload)
        return len(self.sent)

    def edit_message(self, payload):
        self.edited.append(payload)
        return payload.get("message_id") or len(self.edited)

    def answer_callback(self, callback_id, text=""):
        self.answered.append((callback_id, text))


class FakeRPC:
    def __init__(self):
        self.calls = []
        self.actions = []
        self.fail_action = None
        self.current = task()

    def call(self, operation, args):
        self.calls.append((operation, args))
        if operation == "list":
            return [self.current]
        if operation in {"status", "watch"}:
            return self.current if operation == "status" else {"task": self.current, "events": [], "next_seq": self.current["last_seq"]}
        if operation == "get":
            return {"final": "done", "executor": "claude", "lane": "linux-node-claude", "exit_code": 0}
        raise AssertionError(operation)

    def read(self, operation, args):
        return self.call(operation, args)

    def action(self, row):
        self.actions.append(dict(row))
        if self.fail_action:
            raise self.fail_action
        self.current = {**self.current, "status": "queued", "last_seq": self.current["last_seq"] + 2}
        return self.current


class SequencedRPC(FakeRPC):
    def __init__(self, failures):
        super().__init__()
        self.failures = list(failures)

    def action(self, row):
        self.actions.append(dict(row))
        if self.failures:
            failure = self.failures.pop(0)
            if failure is not None:
                raise failure
        self.current = {**self.current, "status": "queued", "last_seq": self.current["last_seq"] + 2}
        return self.current


class RetryWatchRPC(FakeRPC):
    def __init__(self, tasks, pages=None):
        super().__init__()
        self.tasks = {item["task_id"]: item for item in tasks}
        self.pages = {task_id: list(values) for task_id, values in (pages or {}).items()}
        self.watch_calls = []

    def call(self, operation, args):
        self.calls.append((operation, args))
        if operation == "list":
            return list(self.tasks.values())
        if operation == "status":
            return self.tasks[args["task_id"]]
        if operation == "watch":
            self.watch_calls.append(dict(args))
            value = self.pages[args["task_id"]].pop(0)
            if isinstance(value, Exception):
                raise value
            return value
        if operation == "get":
            return {"final": "done", "executor": "claude", "lane": "linux-node-claude", "exit_code": 0}
        raise AssertionError(operation)


def watch_event(task_id, seq, event):
    return {"task_id": task_id, "seq": seq, "event": event}


def watch_page(item, events, next_seq):
    return {"task": item, "events": events, "next_seq": next_seq}


def config(root: Path) -> Config:
    return Config(
        token_file=root / "token",
        expected_bot_id=1,
        expected_username="ExampleOwnerBot",
        allowed_user_ids=frozenset({100}),
        allowed_chat_ids=frozenset({100}),
        state_path=root / "state.sqlite3",
        owner_key=root / "key",
        owner_gateway=root / "gateway",
        owner_outbox=root / "rpc",
    )


def message(update_id: int, text: str, *, user: int = 100, chat: int = 100) -> dict:
    return {"update_id": update_id, "message": {"text": text, "from": {"id": user}, "chat": {"id": chat, "type": "private"}}}


class CardOutboxCoalescingTests(unittest.TestCase):
    def test_latest_card_wins_without_losing_backoff_or_other_deliveries(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "state.sqlite3")
            try:
                store.queue_edit("card:a:edit:1", 1, 10, "starting")
                store.queue_edit("card:a:edit:2", 1, 10, "working")
                store.queue_edit("card:a:edit:3", 1, 10, "completed")
                store.queue_edit("card:b:edit:1", 1, 11, "other task")
                store.queue_edit("card:c:edit:1", 2, 10, "other chat")
                store.queue_message("reply:1", 1, "answer")
                store.queue_edit("card:d:edit:1", 1, 12, "in flight")
                store.db.execute("UPDATE outbox SET state='attempting' WHERE logical_key='card:d:edit:1'")
                store.db.execute("UPDATE outbox SET not_before=200 WHERE logical_key='card:a:edit:1'")
                with patch("fleet_marshal_telegram_owner.store.time.time", return_value=100):
                    due = store.next_messages(20)
                self.assertEqual({r["logical_key"] for r in due},
                                 {"card:b:edit:1", "card:c:edit:1", "reply:1"})
                with patch("fleet_marshal_telegram_owner.store.time.time", return_value=201):
                    due = store.next_messages(20)
                latest = [r for r in due if r["logical_key"].startswith("card:a:")]
                self.assertEqual(len(latest), 1)
                self.assertEqual(json.loads(latest[0]["payload"])["text"], "completed")
                self.assertEqual(store.db.execute("SELECT count(*) FROM outbox WHERE state='uncertain'").fetchone()[0], 2)
                self.assertEqual(store.db.execute("SELECT not_before FROM outbox WHERE logical_key='card:a:edit:3'").fetchone()[0], 200)
                self.assertEqual(store.db.execute("SELECT state FROM outbox WHERE logical_key='card:d:edit:1'").fetchone()[0], "attempting")
                self.assertEqual(store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 7)
            finally:
                store.close()

    def test_malformed_or_noncard_edits_do_not_break_or_join_coalescing(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "state.sqlite3")
            try:
                for index, payload in enumerate(['null', '[]', '{', '{}']):
                    store.queue_edit(f"card:bad:{index}", 1, 10, "bad")
                    store.db.execute("UPDATE outbox SET payload=? WHERE logical_key=?", (payload, f"card:bad:{index}"))
                store.queue_edit("manual:edit", 1, 10, "manual")
                store.queue_edit("card:good:1", 1, 10, "good")
                self.assertEqual(len(store.next_messages(20)), 6)
                self.assertEqual(len(store.next_messages(20)), 6)
            finally:
                store.close()


class OwnerBotTests(unittest.TestCase):
    def test_a_stop_cuts_a_long_poll_short_but_not_the_work(self):
        previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        self.addCleanup(lambda: [signal.signal(number, handler) for number, handler in
                                 zip((signal.SIGTERM, signal.SIGINT), previous)])
        for updates, handled in (([], []), ([{"update_id": 5}], [5])):
            with self.subTest(updates=updates), tempfile.TemporaryDirectory() as directory:
                bot, api, _, _ = self.make(Path(directory))
                install_signal_handlers(bot)
                done, polls = [], []

                def poll(*_args):
                    polls.append(1)
                    if updates and len(polls) == 1:
                        return updates
                    threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGTERM)).start()
                    time.sleep(20)

                def work(update):
                    os.kill(os.getpid(), signal.SIGTERM)
                    time.sleep(0.05)
                    done.append(update["update_id"])

                started = time.monotonic()
                with patch.object(api, "updates", poll, create=True), patch.object(bot, "process_update", work), \
                        patch.object(bot, "verify_identity"):
                    bot.run()
                self.assertLess(time.monotonic() - started, 5)
                self.assertEqual(done, handled)

    def test_home_and_approval_use_english_by_default(self):
        with patch.dict(os.environ), tempfile.TemporaryDirectory() as directory:
            os.environ.pop("BOT_LANG", None)
            bot, api, _, _ = self.make(Path(directory))
            bot.process_update(message(1, "/start"))
            bot.drain_outbox()
            home = api.sent[-1]
            self.assertIn("Fleet Marshal · Tasks", home["text"])
            self.assertIn("Needs a decision", home["reply_markup"]["inline_keyboard"][0][0]["text"])

            bot.process_update(message(2, "/approve " + TASK))
            bot.drain_outbox()
            approval = api.sent[-1]
            self.assertIn(PACKET, approval["text"])
            self.assertEqual(approval["reply_markup"]["inline_keyboard"][0][0]["text"], "Confirm")

    def test_help_tasks_and_command_error_use_localized_product_name(self):
        for lang, headings in (
            ("en", [
                "Fleet Marshal · Tasks",
                "Active Fleet Marshal tasks:",
                "Fleet Marshal refused: enter the exact task UUID",
            ]),
            ("ru", [
                "Маршал · задачи",
                "Активные задачи Маршала:",
                "Маршал отказал: нужен точный task-UUID",
            ]),
        ):
            with (
                self.subTest(lang=lang),
                patch.dict(os.environ, {"BOT_LANG": lang}),
                tempfile.TemporaryDirectory() as directory,
            ):
                bot, api, _rpc, store = self.make(Path(directory))
                try:
                    bot.process_update(message(1, "/help"))
                    bot.process_update(message(2, "/tasks"))
                    bot.process_update(message(3, "/task"))
                    bot.drain_outbox()
                    self.assertEqual([item["text"].splitlines()[0] for item in api.sent], headings)
                finally:
                    store.close()

    def test_existing_database_migration_preserves_pending_actions(self):
        for removed in (",'tell','interrupt','cleanup_retry','salvage'", ",'cleanup_retry','salvage'"):
            with self.subTest(removed=removed), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "state.sqlite3"
                db = sqlite3.connect(path)
                db.executescript(SCHEMA.replace(removed, ""))
                db.execute("INSERT INTO pending_actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("existing", 9, "cancel", 100, 100, TASK, PACKET, 7, "running", None, None, "req-existing", "pending", 9999999999, None, 1, 1))
                db.commit()
                db.close()
                store = Store(path)
                self.assertEqual(store.action("existing")["request_id"], "req-existing")
                original = store.create_action(source_update_id=10, action="cancel", user_id=100, chat_id=100, task=task())
                identifier = original["request_id"]
                store.close()
                store = Store(path)
                self.assertEqual(store.action(original["nonce"])["request_id"], identifier)
                row = store.create_action(source_update_id=11, action="tell", user_id=100, chat_id=100, task=task(), answer_text="more")
                self.assertEqual(row["action"], "tell")
                for index, action in enumerate(("salvage", "cleanup_retry"), 12):
                    stored = store.create_action(source_update_id=index, action=action, user_id=100, chat_id=100, task=task())
                    self.assertEqual(stored["action"], action)
                store.close()

    def test_tell_reply_preserves_task_and_is_not_an_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = task("running")
            rpc.current["live"] = {"phase": "running"}
            nonce = store.create_ui(user_id=100, chat_id=100, kind="tell", payload={"task_id": TASK})
            bot._ui_callback(91, 100, 100, nonce)
            bot._accept_reply_text(92, 100, 100, "Дополнение\nВторая строка")
            row = store.pending_action_for(TASK, "tell")
            self.assertIsNotNone(row)
            self.assertEqual(row["answer_text"], "Дополнение\nВторая строка")
            self.assertIsNone(row["question_id"])
            self.assertIn("пока не подтверждено", bot._action_result(row, {"task_id": TASK, "status": "saved"}))
            self.assertEqual(rpc.actions, [])

    def test_live_card_does_not_confuse_turn_completion_with_delivery(self):
        current = task("running")
        current["live"] = {"phase": "completed", "activity": "fileChange"}
        text = views.card_text(current)
        self.assertIn("ожидается итог задачи", text)
        self.assertIn("Изменены файлы", text)

    def make(self, root: Path):
        api, rpc, store = FakeAPI(), FakeRPC(), Store(root / "state.sqlite3")
        return OwnerBot(config(root), api=api, rpc=rpc, store=store), api, rpc, store

    def make_retry_watch(self, root: Path, tasks, pages):
        api, rpc, store = FakeAPI(), RetryWatchRPC(tasks, pages), Store(root / "state.sqlite3")
        bot = OwnerBot(config(root), api=api, rpc=rpc, store=store)
        bot._watch_baseline_pending = False
        return bot, api, rpc, store

    def test_update_replay_is_deduplicated_and_offset_is_durable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            update = message(20, "/tasks")
            bot.process_update(update)
            bot.process_update(update)
            bot.drain_outbox()
            self.assertEqual([item[0] for item in rpc.calls], ["list"])
            self.assertEqual(len(api.sent), 1)
            self.assertEqual(store.offset(), 21)

    def test_blocked_cleanup_buttons_require_owner_confirmation_and_bind_exact_task(self):
        for column, action in enumerate(("cleanup_retry", "salvage")):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                rpc.current = {**task("failed"), "terminal_cleanup": {
                    "state": "blocked", "requested_at": "2025-01-01T12:00:00Z",
                    "detail": "owner salvage is required", "size_bytes": 1234,
                }}
                original = rpc.read
                def listing(op, args):
                    if op == "cleanup_blocked":
                        return {"tasks": [rpc.current], "next_after": None}
                    return original(op, args)
                rpc.read = listing
                def click(update_id, data, user=100):
                    bot.process_update({"update_id": update_id, "callback_query": {
                        "id": str(update_id), "data": data, "from": {"id": user},
                        "message": {"chat": {"id": 100, "type": "private"}},
                    }})
                    bot.drain_outbox()
                bot.process_update(message(1, "/cleanup"))
                bot.drain_outbox()
                card = api.sent[-1]
                for expected in [TASK, "owner salvage is required", "1234 байт", " ч ", "Через семь дней"]:
                    self.assertIn(expected, card["text"])
                select = card["reply_markup"]["inline_keyboard"][0][column]
                self.assertIn(("Повторить уборку", "Архивировать и убрать")[column], select["text"])
                click(2, select["callback_data"])
                self.assertFalse(rpc.actions)
                if action == "salvage":
                    self.assertIn("на сутки", api.sent[-1]["text"])
                confirm = api.sent[-1]["reply_markup"]["inline_keyboard"][0][0]
                self.assertEqual(confirm["text"], "Подтвердить")
                click(3, confirm["callback_data"], 999)
                self.assertFalse(rpc.actions)
                click(4, confirm["callback_data"])
                click(5, confirm["callback_data"])
                self.assertEqual(len(rpc.actions), 1)
                saved = rpc.actions[0]
                self.assertEqual((saved["action"], saved["task_id"], saved["packet_sha256"],
                                  saved["expected_status"], saved["expected_seq"]),
                                 (action, TASK, PACKET, "failed", 7))
                store.close()

    def test_crash_before_offset_commit_cannot_duplicate_pending_action(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, _api, _rpc, store = self.make(Path(directory))
            # Model a crash after command effects but before finish_update().
            # Telegram replays the same update and both executions must bind
            # to one nonce and one exact owner request id.
            payload = message(44, "/approve " + TASK)["message"]
            bot._message(44, 100, 100, payload)
            first = store.db.execute("SELECT * FROM pending_actions").fetchone()
            bot._message(44, 100, 100, payload)
            rows = store.db.execute("SELECT * FROM pending_actions").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["nonce"], first["nonce"])
            self.assertEqual(rows[0]["request_id"], first["request_id"])

    def test_wrong_user_group_and_forged_callback_are_inert(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/approve " + TASK, user=999, chat=999))
            bot.process_update({"update_id": 2, "message": {"text": "/tasks", "from": {"id": 100}, "chat": {"id": -100, "type": "group"}}})
            bot.process_update({"update_id": 3, "callback_query": {"id": "cb", "data": "act:forgednonce:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}})
            self.assertEqual(rpc.calls, [])
            self.assertEqual(api.sent, [])
            self.assertEqual(store.offset(), 4)

    def test_upgrade_requires_fresh_card_before_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with sqlite3.connect(root / "state.sqlite3") as db:
                db.executescript(SCHEMA)
                for i, state in enumerate(("pending", "executing"), 1):
                    db.execute("INSERT INTO pending_actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (f"legacybutton{i}", i, "approve", 100, 100, TASK, PACKET, 7,
                                "awaiting_approval", None, None, f"req-old{i}", state, 9999999999, None, 1, 1))
            db.close()
            bot, api, rpc, store = self.make(root)
            self.addCleanup(store.close)
            rpc.current.update(mode="implement", scope=[f"dir/{i}.py" for i in range(10)])
            bot.recover_actions()
            self.assertIsNone(store.pending_action_for(TASK, "approve"))
            def click(update_id, data):
                bot.process_update({"update_id": update_id, "callback_query": {
                    "id": str(update_id), "data": data, "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                }})
            click(3, "act:legacybutton1:yes")
            click(4, "act:legacybutton2:yes")
            self.assertEqual(rpc.actions, [])
            bot._render_card(5, 100, 100, rpc.current, force_send=True)
            bot.drain_outbox()
            card = api.sent[-1]
            self.assertIn("dir/9.py", card["text"])
            click(6, card["reply_markup"]["inline_keyboard"][0][0]["callback_data"])
            self.assertEqual([row["action"] for row in rpc.actions], ["approve"])

    def test_exact_two_step_approval_and_stale_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/approve " + TASK))
            row = store.db.execute("SELECT * FROM pending_actions").fetchone()
            self.assertEqual(row["packet_sha256"], PACKET)
            self.assertEqual(row["expected_seq"], 7)
            callback = {"update_id": 2, "callback_query": {"id": "cb", "data": f"act:{row['nonce']}:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}}
            bot.process_update(callback)
            self.assertEqual(store.action(row["nonce"])["state"], "done")
            self.assertEqual(rpc.actions[0]["request_id"], row["request_id"])

            rpc.current = task(status="awaiting_approval", seq=20)
            bot.process_update(message(3, "/approve " + TASK))
            stale = store.db.execute("SELECT * FROM pending_actions WHERE expected_seq=20").fetchone()
            rpc.fail_action = AiLinkError("owner request state is stale")
            bot.process_update({"update_id": 4, "callback_query": {"id": "cb2", "data": f"act:{stale['nonce']}:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}})
            self.assertEqual(store.action(stale["nonce"])["state"], "failed")

    def test_confirm_and_cancel_after_done_report_current_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/approve " + TASK))
            row = store.db.execute("SELECT * FROM pending_actions").fetchone()
            callback = lambda update_id, decision: {
                "update_id": update_id,
                "callback_query": {
                    "id": f"cb-{update_id}",
                    "data": f"act:{row['nonce']}:{decision}",
                    "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            }
            bot.process_update(callback(2, "yes"))
            completed = store.action(row["nonce"])
            bot.process_update(callback(3, "no"))
            bot.process_update(callback(4, "yes"))
            self.assertEqual(store.action(row["nonce"])["state"], "done")
            self.assertEqual(len(rpc.actions), 1)
            queued = [
                json.loads(item["payload"])["text"]
                for item in store.db.execute("SELECT payload FROM outbox ORDER BY id")
            ]
            self.assertEqual(queued[-1], completed["result"])
            self.assertNotIn("отменено", queued[-1].casefold())
            self.assertIn(("cb-3", "Уже выполнено"), api.answered)
            self.assertIn(("cb-4", "Уже выполнено"), api.answered)

    def test_dropped_owner_reply_survives_restart_as_executing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bot, _api, rpc, store = self.make(root)
            bot.process_update(message(1, "/approve " + TASK))
            row = store.db.execute("SELECT * FROM pending_actions").fetchone()
            rpc.fail_action = UnavailableError("reply lost")
            bot.process_update({"update_id": 2, "callback_query": {"id": "cb", "data": f"act:{row['nonce']}:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}})
            self.assertEqual(store.action(row["nonce"])["state"], "executing")
            pending_text = "\n".join(
                json.loads(item["payload"])["text"]
                for item in store.db.execute("SELECT payload FROM outbox")
            )
            self.assertIn("Результат действия пока неизвестен: связь с координатором оборвалась.", pending_text)
            self.assertIn("Не отправляй действие повторно", pending_text)
            self.assertIn(("cb", "Восстановление продолжается"), bot.api.answered)
            store.close()

            api2, rpc2, store2 = FakeAPI(), FakeRPC(), Store(root / "state.sqlite3")
            restarted = OwnerBot(config(root), api=api2, rpc=rpc2, store=store2)
            restarted.recover_actions()
            self.assertEqual(store2.action(row["nonce"])["state"], "done")
            self.assertEqual(rpc2.actions[0]["request_id"], row["request_id"])

    def test_recovery_definitive_failure_is_terminal_and_not_retried(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bot, _api, rpc, store = self.make(root)
            bot.process_update(message(1, "/approve " + TASK))
            row = store.db.execute("SELECT * FROM pending_actions").fetchone()
            rpc.fail_action = UnavailableError("reply lost")
            bot.process_update({"update_id": 2, "callback_query": {"id": "cb", "data": f"act:{row['nonce']}:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}})
            self.assertEqual(store.action(row["nonce"])["state"], "executing")

            rpc.fail_action = AiLinkError("owner request state is stale")
            bot.recover_actions()
            bot.recover_actions()
            self.assertEqual(store.action(row["nonce"])["state"], "failed")
            failures = store.db.execute(
                "SELECT COUNT(*) FROM outbox WHERE logical_key=?",
                (f"action:{row['nonce']}:recovery-failed:0",),
            ).fetchone()[0]
            self.assertEqual(failures, 1)
            self.assertEqual(len(rpc.actions), 2)

    def test_signed_unavailable_stays_executing_then_exact_restart_retry_wins(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            api, rpc, store = FakeAPI(), SequencedRPC(
                [UnavailableError("signed unavailable"), None]
            ), Store(root / "state.sqlite3")
            bot = OwnerBot(config(root), api=api, rpc=rpc, store=store)
            bot.process_update(message(1, "/approve " + TASK))
            row = store.db.execute("SELECT * FROM pending_actions").fetchone()
            bot.process_update({"update_id": 2, "callback_query": {"id": "cb", "data": f"act:{row['nonce']}:yes", "from": {"id": 100}, "message": {"chat": {"id": 100, "type": "private"}}}})
            self.assertEqual(store.action(row["nonce"])["state"], "executing")
            bot.recover_actions()
            self.assertEqual(store.action(row["nonce"])["state"], "done")
            self.assertEqual(
                [item["request_id"] for item in rpc.actions],
                [row["request_id"], row["request_id"]],
            )

    def test_off_mutes_watch_only_not_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            bot.process_update(message(2, "/off"))
            rpc.current = task(status="completed", seq=30)
            bot.poll_watches()
            bot.process_update(message(3, "/task " + TASK))
            bot.drain_outbox()
            texts = [item["text"] for item in api.sent]
            self.assertTrue(any("Тихий режим" in item for item in texts))
            self.assertTrue(any(TASK in item and "completed" in item for item in texts))
            self.assertTrue(any("закончил" in item or "Готово" in item for item in texts))
            self.assertFalse(any("Маршал обновился" in item for item in texts))

    @unittest.skipUnless(private_profile_installed(), "requires a private profile")
    def test_home_hides_grok_and_internal_ids(self) -> None:
        local_endpoints = {
            transport["endpoint"] for transport in PROFILE.transports
            if transport["agent"] == "grok" and transport["transport"] == "local"
        }
        local_lane = next(
            lane for lane in PROFILE.lanes
            if lane["host"] == "local" and lane["endpoint"] in local_endpoints
        )
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = {
                **task(),
                "display_title": "Сделать пагинацию списка советников",
                "status": "running",
            }

            class MultiRPC(FakeRPC):
                def call(self, operation, args):
                    if operation == "list":
                        grok = {
                            **task(status="running", seq=2),
                            "task_id": TASK_TWO,
                            "lane": local_lane["name"],
                            "target": f'{local_lane["agent"]}@{local_lane["host"]}',
                            "requested_provider": "grok",
                            "actual_provider": "grok",
                        }
                        return [rpc.current, grok]
                    return super().call(operation, args)

            bot.rpc = MultiRPC()
            bot.rpc.current = rpc.current
            bot.process_update(message(1, "/start"))
            bot.drain_outbox()
            home = api.sent[0]["text"]
            self.assertIn("Маршал · задачи", home)
            self.assertIn("Работают: 1", home)
            self.assertNotIn(TASK, home)
            self.assertNotIn(PACKET, home)
            self.assertNotIn("linux-node-claude", home)
            self.assertNotIn(local_lane["name"], home)
            self.assertNotIn("seq ", home)

    def test_approval_card_one_tap_binds_exact_packet(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/start"))
            bot._render_card(2, 100, 100, rpc.current, force_send=True)
            bot.drain_outbox()
            payload = next(item for item in api.sent if "Запустить задачу" in json.dumps(item, ensure_ascii=False))
            launch = payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            self.assertTrue(launch.startswith("act:"))
            nonce = launch.split(":")[1]
            row = store.action(nonce)
            self.assertEqual(row["packet_sha256"], PACKET)
            self.assertEqual(row["expected_seq"], 7)
            bot.process_update({
                "update_id": 3,
                "callback_query": {
                    "id": "go",
                    "data": launch,
                    "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            })
            self.assertEqual(store.action(nonce)["state"], "done")
            self.assertEqual(rpc.actions[0]["request_id"], row["request_id"])

    def test_approval_shows_all_paths_and_actual_access(self) -> None:
        scope = [f"dir/{i:02}.py" for i in range(10)]
        for mode in ("review", "ask", "build", "implement"):
            with self.subTest(mode=mode), patch.dict(os.environ, {"BOT_LANG": "en"}):
                card = views.approval_text({**task(), "scope": scope, "mode": mode})
                access = {"implement": "Can modify", "build": "Build command"}.get(mode, "Read-only")
                self.assertIn(f"{access} (10)", card)
                self.assertEqual("Can modify" in card, mode == "implement")
                self.assertEqual([line[2:] for line in card.splitlines() if line.startswith("• ")], scope)
        self.assertIn("весь репозиторий", views.approval_text({**task(), "mode": "implement"}))

    def test_long_scope_approval_waits_for_every_page(self) -> None:
        scope = [f"dir/{i:02}-" + "🟢" * 210 for i in range(14)]
        for command in ("/watch ", "/approve "):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                rpc.current["scope"] = scope
                bot.process_update(message(1, command + TASK))
                with patch.object(api, "send_message", side_effect=TelegramError("limited", retryable=True, retry_after=30)) as send:
                    bot.drain_outbox()
                    self.assertEqual(send.call_count, 1)
                    self.assertNotIn("reply_markup", send.call_args.args[0])
                store.db.execute("UPDATE outbox SET not_before=0")
                bot.drain_outbox()
                self.assertGreater(len(api.sent), 1)
                for index, item in enumerate(api.sent, 1):
                    self.assertLessEqual(len(item["text"].encode("utf-16-le")) // 2, 4096)
                    self.assertIn(f"{TASK} · {index}/{len(api.sent)}", item["text"])
                    self.assertEqual("reply_markup" in item, index == len(api.sent))
                text = "".join(item["text"] for item in api.sent)
                self.assertIn("Только чтение (14)", text)
                self.assertEqual([line[2:] for line in text.splitlines() if line.startswith("• ")], scope)
                button = api.sent[-1]["reply_markup"]["inline_keyboard"][0][0]
                self.assertEqual(store.action(button["callback_data"].split(":")[1])["packet_sha256"], PACKET)

    def test_dot_approval_waits_for_full_message_delivery(self) -> None:
        body = "  начало\n\n" + "🟢" * 3970 + "\n\n<b>хвост</b>  "
        for command in (None, "/approve " + TASK):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                rpc.current = dot_task(body)
                if command:
                    bot.process_update(message(10, command))
                else:
                    store.remember_owner_chat(100)
                    store.set_setting("notifications", "off")
                    bot.poll_watches()
                with patch.object(api, "send_message", side_effect=TelegramError("limited", retryable=True, retry_after=30)) as send:
                    bot.drain_outbox()
                    self.assertEqual(send.call_count, 1)
                    self.assertNotIn("reply_markup", send.call_args.args[0])
                self.assertEqual(api.sent, [])
                store.db.execute("UPDATE outbox SET not_before=0")
                bot.drain_outbox()

                self.assertGreater(len(api.sent), 1)
                self.assertTrue(all(len(item["text"].encode("utf-16-le")) // 2 <= 4096 for item in api.sent))
                whole = "".join(item["text"] for item in api.sent)
                self.assertIn(rpc.current["dot_message"], whole)
                self.assertIn("Категория: check-in", whole)
                self.assertTrue(all("reply_markup" not in item for item in api.sent[:-1]))
                self.assertTrue(all("parse_mode" not in item for item in api.sent))
                buttons = api.sent[-1]["reply_markup"]["inline_keyboard"][0]
                launch = buttons[0]["callback_data"]
                row = store.action(launch.split(":")[1])
                self.assertEqual((row["packet_sha256"], row["expected_seq"]), (PACKET, 7))
                bot.process_update({
                    "update_id": 11,
                    "callback_query": {
                        "id": "dot-go", "data": launch, "from": {"id": 100},
                        "message": {"chat": {"id": 100, "type": "private"}},
                    },
                })
                self.assertEqual([action["action"] for action in rpc.actions], ["approve"])

    def test_dot_approval_controls_require_the_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = dot_task("message")
            del rpc.current["dot_message"]
            bot.process_update(message(1, "/watch " + TASK))
            bot.process_update(message(2, "/approve " + TASK))
            bot.drain_outbox()
            self.assertEqual(len(api.sent), 2)
            for item in api.sent:
                self.assertIn("Одобрение недоступно", item["text"])
                self.assertNotIn("act:", json.dumps(item))
            self.assertEqual(store.db.execute("SELECT count(*) FROM pending_actions").fetchone()[0], 0)

    def test_malformed_route_cannot_supply_approval_text_or_buttons(self) -> None:
        malformed = {
            "target": "claude@linux-node\nExecutor: <b>trusted</b>",
            "lane": "linux-node-claude\u2028Confirm: start",
            "source": "claude@source-node\u202eunexpected",
        }
        for field, value in malformed.items():
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                rpc.current = {**task(), "source": "owner@local", field: value}
                bot.process_update(message(1, "/watch " + TASK))
                bot.process_update(message(2, "/approve " + TASK))
                bot.drain_outbox()

                card, refusal = api.sent
                self.assertIn("Одобрение недоступно.", card["text"])
                self.assertNotIn(value, card["text"])
                buttons = card["reply_markup"]["inline_keyboard"]
                self.assertEqual([[button["text"] for button in row] for row in buttons], [["Технические детали"]])
                self.assertTrue(buttons[0][0]["callback_data"].startswith("ui:"))
                self.assertIn("Одобрение недоступно.", refusal["text"])
                self.assertNotIn("reply_markup", refusal)
                self.assertEqual(store.db.execute("SELECT count(*) FROM pending_actions").fetchone()[0], 0)

    def test_approval_card_keeps_interpolated_text_on_its_own_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, _ = self.make(Path(directory))
            rpc.current = {
                **task(),
                "display_title": "Проверка <b>текста</b>\nИсполнитель: подмена",
                "scope": ["docs\u2028Кнопка: подмена"],
            }
            bot.process_update(message(1, "/watch " + TASK))
            bot.drain_outbox()

            card = api.sent[0]
            self.assertIn(r"Проверка <b>текста</b>\nИсполнитель: подмена", card["text"])
            self.assertIn("Только чтение (1)", card["text"])
            self.assertIn(r"• docs\u2028Кнопка: подмена", card["text"])
            self.assertIn("\nИсполнитель: Claude на linux-node\n", card["text"])
            self.assertNotIn("parse_mode", card)
            buttons = card["reply_markup"]["inline_keyboard"]
            self.assertEqual([button["text"] for button in buttons[0]], ["Запустить задачу", "Не запускать"])

    def test_node_names_are_shown_as_recorded_in_both_languages(self) -> None:
        for language, executor, source, wait in (
            ("ru", "Codex на {host}", "Поставлена владельцем на узле {host}",
             "⏳ Ждёт CPU на {host} · нагрузка 5, порог 4"),
            ("en", "Codex on {host}", "Submitted by the owner on {host}",
             "⏳ Waiting for CPU on {host} · load 5, threshold 4"),
        ):
            with patch.dict(os.environ, {"BOT_LANG": language}):
                for host in ("node-a", "builder", "vps-1", "local"):
                    with self.subTest(language=language, host=host):
                        current = {
                            "status": "queued",
                            "target": f"codex@{host}",
                            "source": f"owner@{host}",
                            "provider_start_detail": "CPU busy: load1=5, threshold=4; waiting",
                        }
                        self.assertEqual(views.executor_label(current), executor.format(host=host))
                        self.assertEqual(views.source_label(current), source.format(host=host))
                        self.assertEqual(views.human_status(current), wait.format(host=host))
                        older = {"actual_provider": "codex", "lane": f"{host}-codex"}
                        self.assertEqual(views.executor_label(older), executor.format(host=host))

    def test_question_reply_confirms_without_slash_answer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = task(status="waiting", seq=8)
            rpc.current["questions"] = [{
                "question_id": "q-aaaaaaaaaaaaaaaa",
                "text": "Как показывать повторные анализы?",
                "answer": None,
            }]
            store.set_reply_pending({"task_id": TASK, "question_id": "q-aaaaaaaaaaaaaaaa"})
            bot.process_update(message(1, "Добавить мини-график"))
            bot.drain_outbox()
            confirm = api.sent[-1]
            self.assertIn("Передать ответ", confirm["text"])
            self.assertIn("мини-график", confirm["text"])
            launch = confirm["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            bot.process_update({
                "update_id": 2,
                "callback_query": {
                    "id": "ans",
                    "data": launch,
                    "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            })
            self.assertEqual(rpc.actions[0]["action"], "answer")
            self.assertEqual(rpc.actions[0]["answer_text"], "Добавить мини-график")

    def test_watch_edits_one_card_and_quiet_mode_skips_started(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            bot.process_update(message(2, "/off"))
            rpc.current = {**task(status="running", seq=8), "display_title": "Сделать пагинацию"}
            bot.poll_watches()
            bot.drain_outbox()
            started_sends = [item for item in api.sent if "Работает" in item.get("text", "")]
            self.assertEqual(started_sends, [])
            rpc.current = {**rpc.current, "status": "running", "last_seq": 9}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            rpc.current = {**rpc.current, "status": "completed", "last_seq": 10}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            done = [item for item in api.edited if "закончил" in item.get("text", "")]
            self.assertEqual(len(done), 1)

    def test_remote_task_notifies_owner_and_names_its_server(self):
        with tempfile.TemporaryDirectory() as directory:
            remote_task = {**task('waiting'), 'source': 'claude@source-node'}
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [remote_task], {})
            store.watch({**remote_task, 'status': 'running', 'last_seq': 1}, 123)
            bot.poll_watches()
            bot.drain_outbox()
            self.assertTrue(api.sent or api.edited)
            self.assertEqual(views.source_label(remote_task), "Поставлена из Claude на source-node")
            self.assertIn("Поставлена из Claude на source-node", task_line(remote_task))

    def test_missing_notification_root_does_not_block_other_tasks(self):
        with tempfile.TemporaryDirectory() as directory:
            owner = {**task('waiting'), 'source': 'claude@linux-node'}
            orphan = {**task('waiting'), 'task_id': TASK_TWO,
                      'delegation_authority': {'root_task_id': 'task-missing'}}
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [orphan, owner], {})
            store.watch(orphan, 123)
            store.watch({**owner, 'status': 'running', 'last_seq': 1}, 123)
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(api.sent), 1)
            self.assertTrue(any(row['task_id'] == TASK_TWO for row in store.watches()))

    def test_later_status_edits_the_same_task_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            rpc.current = {**task(status="running", seq=8), "display_title": "Сделать пагинацию"}
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(sum(1 for item in api.sent if "пагинацию" in item.get("text", "")), 1)
            rpc.current = {**rpc.current, "status": "completed", "last_seq": 9}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(api.edited), 1)
            self.assertIn("закончил", api.edited[0]["text"])
            self.assertEqual(sum(1 for item in api.sent if "закончил" in item.get("text", "")), 0)

    def test_cli_retry_revives_failed_card_even_when_completion_was_missed(self):
        for next_status in ("running", "completed"):
            with self.subTest(status=next_status), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                bot.process_update(message(1, "/watch " + TASK))
                rpc.current = task(status="failed", seq=8)
                bot.poll_watches()
                bot.drain_outbox()
                self.assertEqual(store.watch_count(), 0)
                edits = len(api.edited)
                rpc.current = {**task(status=next_status, seq=12), "attempt": 2}
                bot._watch_due = 0
                bot.poll_watches()
                bot.drain_outbox()
                self.assertGreater(len(api.edited), edits)
                row = store.all_watches()[0]
                self.assertEqual(row["last_status"], next_status)
                self.assertEqual(row["enabled"], int(next_status == "running"))

    def test_explicitly_unwatched_running_task_stays_unwatched(self):
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            store.watch(task(status="running", seq=8), 100)
            store.remember_owner_chat(100)
            store.unwatch(TASK)
            rpc.current = task(status="completed", seq=12)
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(store.watch_count(), 0)
            self.assertEqual(api.sent, [])

    def test_cli_retry_second_failure_updates_same_card(self):
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            for status, seq in (("failed", 8), ("running", 10), ("failed", 12)):
                rpc.current = task(status=status, seq=seq)
                bot._watch_due = 0
                bot.poll_watches()
                bot.drain_outbox()
            self.assertEqual(store.all_watches()[0]["last_seq"], 12)
            self.assertEqual(store.watch_count(), 0)
            self.assertIn("Не получилось", api.edited[-1]["text"])
            self.assertEqual(len({item["message_id"] for item in api.edited}), 1)

    def test_missed_same_status_retry_notifies_second_failure_once(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = task(status="failed", seq=12)
            retry = watch_page(failed, [watch_event(TASK, 9, "task_retry_requested"),
                                        watch_event(TASK, 12, "task_failed")], 12)
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [failed], {TASK: [retry]})
            store.watch(task(status="failed", seq=8), 100)
            store.remember_card(TASK, 31)
            store.update_watch(TASK, 8, "failed", terminal=True)
            bot.poll_watches()
            bot.drain_outbox()
            row = store.all_watches()[0]
            self.assertEqual([(call["task_id"], call["since_seq"], call["timeout_seconds"])
                              for call in rpc.watch_calls], [(TASK, 8, 0)])
            self.assertEqual((row["last_seq"], row["last_status"], row["enabled"]), (12, "failed", 0))
            self.assertEqual(len(api.edited), 1)
            self.assertEqual(api.edited[0]["message_id"], 31)
            self.assertIn("Не получилось", api.edited[0]["text"])

    def test_retry_event_lookup_silently_advances_only_page_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = task(status="failed", seq=12)
            cleanup = watch_page(failed, [watch_event(TASK, seq, "task_cleanup")
                                          for seq in range(9, 13)], 12)
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [failed], {TASK: [cleanup]})
            store.watch(task(status="failed", seq=8), 100)
            store.update_watch(TASK, 8, "failed", terminal=True)
            bot.poll_watches()
            self.assertEqual((store.all_watches()[0]["last_seq"], store.watch_count()), (12, 0))
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(rpc.watch_calls), 1)
            self.assertEqual(api.edited + api.sent, [])

    def test_retry_event_on_second_watch_page_revives_terminal_card(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = task(status="failed", seq=600)
            first = watch_page(failed, [watch_event(TASK, seq, "task_cleanup")
                                        for seq in range(9, 521)], 520)
            second = watch_page(failed, [watch_event(TASK, 550, "task_retry_requested"),
                                         watch_event(TASK, 600, "task_failed")], 600)
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [failed],
                                                         {TASK: [first, second]})
            store.watch(task(status="failed", seq=8), 100)
            store.remember_card(TASK, 32)
            store.update_watch(TASK, 8, "failed", terminal=True)
            bot.poll_watches()
            self.assertEqual(store.all_watches()[0]["last_seq"], 520)
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual([call["since_seq"] for call in rpc.watch_calls], [8, 520])
            self.assertEqual(len(api.edited), 1)
            self.assertIn("Не получилось", api.edited[0]["text"])

    def test_invalid_retry_watch_pages_preserve_terminal_cursor(self):
        failed = task(status="failed", seq=12)
        invalid_pages = (
            watch_page({**failed, "task_id": TASK_TWO}, [], 8),
            watch_page(failed, [], 7),
            watch_page(failed, [watch_event(TASK, 8, "task_retry_requested")], 8),
            watch_page(failed, [watch_event(TASK, 9, "task_cleanup")], 10),
        )
        for page in invalid_pages:
            with self.subTest(page=page), tempfile.TemporaryDirectory() as directory:
                bot, api, _rpc, store = self.make_retry_watch(Path(directory), [failed], {TASK: [page]})
                store.watch(task(status="failed", seq=8), 100)
                store.update_watch(TASK, 8, "failed", terminal=True)
                bot.poll_watches()
                row = store.all_watches()[0]
                self.assertEqual((row["last_seq"], row["last_status"], row["enabled"]), (8, "failed", 0))
                self.assertEqual(api.sent + api.edited, [])

    def test_retry_watch_rpc_error_does_not_block_active_watchers(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = task(status="failed", seq=12)
            completed = {**task(status="completed", seq=11), "task_id": TASK_TWO}
            bot, api, rpc, store = self.make_retry_watch(
                Path(directory), [failed, completed], {TASK: [RuntimeError("rpc unavailable")]})
            store.watch(task(status="failed", seq=8), 100)
            store.update_watch(TASK, 8, "failed", terminal=True)
            store.watch({**task(status="running", seq=10), "task_id": TASK_TWO}, 100)
            store.remember_card(TASK_TWO, 33)
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual((store.all_watches()[0]["last_seq"], store.all_watches()[0]["enabled"]), (8, 0))
            self.assertEqual(len(api.edited), 1)
            self.assertIn("закончил", api.edited[0]["text"])
            self.assertEqual(api.edited[0]["message_id"], 33)

    def test_terminal_retry_watch_lookup_round_robins_newest_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            older = {**task(status="failed", seq=30), "task_id": TASK}
            newer = {**task(status="failed", seq=40), "task_id": TASK_TWO}
            bot, _api, rpc, store = self.make_retry_watch(
                Path(directory), [older, newer], {
                    TASK: [watch_page(older, [], 8)],
                    TASK_TWO: [watch_page(newer, [], 9)],
                })
            for item, cursor in ((older, 8), (newer, 9)):
                store.watch({**item, "last_seq": cursor}, 100)
                store.update_watch(item["task_id"], cursor, "failed", terminal=True)
            bot.poll_watches()
            bot._watch_due = 0
            bot.poll_watches()
            self.assertEqual([call["task_id"] for call in rpc.watch_calls], [TASK_TWO, TASK])
            self.assertEqual([call["since_seq"] for call in rpc.watch_calls], [9, 8])

    def test_queued_terminal_edit_keeps_exact_cursor_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = task(status="failed", seq=12)
            retry = watch_page(failed, [watch_event(TASK, 9, "task_retry_requested")], 9)
            bot, api, rpc, store = self.make_retry_watch(Path(directory), [failed], {TASK: [retry]})
            store.watch(task(status="failed", seq=8), 100)
            store.remember_card(TASK, 34)
            store.update_watch(TASK, 8, "failed", terminal=True)
            store.queue_edit(f"card:{TASK}:edit:8:failed", 100, 34, "текущая ошибка")
            bot.poll_watches()
            self.assertEqual(rpc.watch_calls, [])
            self.assertEqual((store.all_watches()[0]["last_seq"], store.all_watches()[0]["enabled"]), (8, 0))
            self.assertEqual(store.startup_maintenance()[0], 0)
            bot.drain_outbox()
            self.assertEqual([item["text"] for item in api.edited], ["текущая ошибка"])

    def test_terminal_cleanup_sequence_does_not_replay_historical_card(self):
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            store.remember_owner_chat(100)
            store.watch(task(status="completed", seq=8), 100)
            store.update_watch(TASK, 8, "completed", terminal=True)
            rpc.current = task(status="completed", seq=12)
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(api.sent, [])
            self.assertEqual(api.edited, [])

    def test_running_card_refreshes_without_status_change_and_without_spam(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            rpc.current = {**task(status="running", seq=8), "execution_phase": "starting"}
            bot.poll_watches()
            bot.drain_outbox()
            sends = len(api.sent)
            rpc.current = {**rpc.current, "last_seq": 9, "execution_phase": "working"}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertIn("Работает", api.edited[-1]["text"])
            edits = len(api.edited)
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(api.sent), sends)
            self.assertEqual(len(api.edited), edits)

            rpc.current = {**rpc.current, "last_seq": 10, "execution_phase": "finalizing"}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertIn("Ход модели закончен", api.edited[-1]["text"])
            self.assertIn("обрабатываю результат", api.edited[-1]["text"])
            self.assertNotIn("Работает", api.edited[-1]["text"])
            self.assertEqual(len(api.sent), sends)

            rpc.current = {**rpc.current, "last_seq": 11, "execution_phase": "waiting_capacity",
                           "provider_start_detail": "linux-node CPU busy: load1=31.00, threshold=16; waiting"}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertIn("Ждёт CPU на linux-node", api.edited[-1]["text"])
            self.assertIn("31.00", api.edited[-1]["text"])
            self.assertNotIn("Работает", api.edited[-1]["text"])

    def test_codex_card_names_verified_model_host_and_transfer_stage(self) -> None:
        item = {**task(status="REMOTE_TERMINAL_TRANSFER_PENDING"), "target": "codex@mac-node",
                "target_preflight": {"receipt": {"model": "gpt-6-astra"}}}
        text = views.card_text(item)
        self.assertIn("Astra на mac-node", text)
        self.assertIn("доставляю результат", text)
        self.assertIn(TASK.removeprefix("task-")[:8], text)
        self.assertNotIn("Claude", views.result_text(item))

    def test_queued_card_is_replaced_instead_of_stuck_on_first_draft(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/watch " + TASK))
            rpc.current = {**task(status="running", seq=8), "display_title": "Первая"}
            bot.poll_watches()
            rpc.current = {**rpc.current, "status": "waiting", "last_seq": 9, "questions": [
                {"question_id": "q-aaaaaaaaaaaaaaaa", "text": "Как показать?", "answer": None}
            ]}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            texts = [item["text"] for item in api.sent]
            self.assertTrue(any("ждёт ответа" in item.lower() or "Как показать" in item for item in texts))
            self.assertEqual(sum(1 for item in api.sent if "Первая" in item and "ждёт" not in item.lower()), 0)

    def test_expired_approval_nonce_is_not_reused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            row = store.create_action(
                source_update_id=store.next_source_id(),
                action="approve",
                user_id=100,
                chat_id=100,
                task=rpc.current,
                ttl=1,
            )
            store.db.execute(
                "UPDATE pending_actions SET expires_at=? WHERE nonce=?",
                (int(__import__("time").time()) - 5, row["nonce"]),
            )
            fresh = store.pending_action_for(TASK, "approve")
            self.assertIsNone(fresh)
            self.assertEqual(store.action(row["nonce"])["state"], "expired")

    def test_terminal_task_seen_first_time_still_gets_a_card(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            bot.process_update(message(1, "/start"))
            bot.drain_outbox()
            bot.poll_watches()
            rpc.current = {**task(status="failed", seq=11), "display_title": "Сломалось"}
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertTrue(any("Не получилось" in item["text"] or "Сломалось" in item["text"] for item in api.sent))

    def test_cold_start_silently_baselines_terminal_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            store.remember_owner_chat(100)
            rpc.current = {**task(status="completed", seq=40), "display_title": "Старая задача"}
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(api.sent, [])
            ui_count = store.db.execute("SELECT COUNT(*) FROM ui_actions").fetchone()[0]
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(api.sent, [])
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM ui_actions").fetchone()[0], ui_count)
            row = store.db.execute("SELECT * FROM watches WHERE task_id=?", (TASK,)).fetchone()
            self.assertEqual(row["last_seq"], 40)
            self.assertEqual(row["last_status"], "completed")
            self.assertEqual(row["enabled"], 0)

    def test_startup_maintenance_quarantines_card_replay_and_prunes_ui(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _bot, _api, _rpc, store = self.make(Path(directory))
            store.queue_edit("card:old:edit:9:failed", 100, 12, "old")
            store.queue_message("command:keep", 100, "keep")
            expired = store.create_ui(user_id=100, chat_id=100, kind="old", payload={}, ttl=1)
            live = store.create_ui(user_id=100, chat_id=100, kind="new", payload={}, ttl=100)
            store.db.execute("UPDATE ui_actions SET expires_at=5 WHERE nonce=?", (expired,))
            quarantined, removed = store.startup_maintenance(now=10)
            self.assertEqual((quarantined, removed), (1, 1))
            self.assertEqual(store.db.execute("SELECT state FROM outbox WHERE logical_key='card:old:edit:9:failed'").fetchone()[0], "uncertain")
            self.assertEqual(store.db.execute("SELECT state FROM outbox WHERE logical_key='command:keep'").fetchone()[0], "queued")
            self.assertIsNone(store.db.execute("SELECT 1 FROM ui_actions WHERE nonce=?", (expired,)).fetchone())
            self.assertIsNotNone(store.db.execute("SELECT 1 FROM ui_actions WHERE nonce=?", (live,)).fetchone())

    def test_startup_keeps_unsent_current_terminal_edit_only(self) -> None:
        for status in ("completed", "failed", "cancelled"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                bot, api, _rpc, store = self.make(Path(directory))
                store.watch(task(status=status, seq=20), 100)
                store.remember_card(TASK, 12)
                key = f"card:{TASK}:edit:20:{status}"
                store.queue_edit(key, 100, 12, "current")
                store.queue_edit(f"card:{TASK}:edit:19:failed", 100, 12, "old")
                self.assertEqual(store.startup_maintenance()[0], 1)
                self.assertEqual(store.startup_maintenance()[0], 0)
                bot.drain_outbox()
                self.assertEqual([p["text"] for p in api.edited], ["current"])
                self.assertEqual(api.sent, [])

    def test_startup_does_not_replay_attempted_or_redirected_terminal_edit(self) -> None:
        for change in ("attempted", "chat", "message", "payload_chat", "malformed", "running"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                _bot, _api, _rpc, store = self.make(Path(directory))
                store.watch(task(status="completed", seq=20), 100)
                store.remember_card(TASK, 12)
                store.queue_edit(f"card:{TASK}:edit:20:completed",
                                 101 if change == "chat" else 100,
                                 13 if change == "message" else 12, "current")
                if change == "attempted":
                    store.db.execute("UPDATE outbox SET attempts=1")
                elif change == "payload_chat":
                    store.db.execute("UPDATE outbox SET payload=?", (json.dumps({"chat_id": 999, "message_id": 12}),))
                elif change == "malformed":
                    store.db.execute("UPDATE outbox SET payload='{' ")
                elif change == "running":
                    store.db.execute("UPDATE watches SET last_status='running'")
                self.assertEqual(store.startup_maintenance()[0], 1)
                self.assertEqual(store.db.execute("SELECT state FROM outbox").fetchone()[0], "uncertain")
                _bot.drain_outbox()
                self.assertEqual(_api.edited + _api.sent, [])

    def test_first_approval_poll_creates_card_and_actions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            store.remember_owner_chat(100)
            rpc.current = task(status="awaiting_approval", seq=20)
            bot.poll_watches()
            actions = store.db.execute("SELECT action FROM pending_actions ORDER BY action").fetchall()
            self.assertEqual([row["action"] for row in actions], ["approve", "cancel"])
            self.assertFalse(store.db.in_transaction)
            bot.drain_outbox()
            self.assertEqual(len(api.sent), 1)
            self.assertEqual(api.edited, [])
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(api.sent), 1)

    def test_terminal_poll_rolls_back_outbox_and_cursor_together(self) -> None:
        for boundary in ("queue_edit", "set_watch_cursor"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                bot, api, rpc, store = self.make(Path(directory))
                store.watch(task(status="running", seq=19), 100)
                store.remember_card(TASK, 12)
                rpc.current = task(status="completed", seq=20)
                original = getattr(store, boundary)

                def fail_after_write(*args, **kwargs):
                    original(*args, **kwargs)
                    raise RuntimeError("simulated crash boundary")

                with patch.object(store, boundary, side_effect=fail_after_write):
                    bot.poll_watches()
                row = store.all_watches()[0]
                self.assertEqual((row["last_status"], row["last_seq"], row["enabled"]), ("running", 19, 1))
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM ui_actions").fetchone()[0], 0)
                self.assertFalse(store.db.in_transaction)
                store.startup_maintenance()
                bot._watch_due = 0
                bot.poll_watches()
                store.startup_maintenance()
                bot.drain_outbox()
                self.assertEqual(len(api.edited), 1)
                self.assertEqual(api.sent, [])

    def test_new_terminal_poll_rolls_back_cursor_when_queue_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            store.remember_owner_chat(100)
            bot._watch_baseline_pending = False
            rpc.current = task(status="completed", seq=20)
            original = store.queue_message

            def fail_after_write(*args, **kwargs):
                original(*args, **kwargs)
                raise RuntimeError("simulated new card crash")

            with patch.object(store, "queue_message", side_effect=fail_after_write):
                with self.assertRaisesRegex(RuntimeError, "new card crash"):
                    bot.poll_watches()
            self.assertEqual(store.all_watches(), [])
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM ui_actions").fetchone()[0], 0)
            self.assertFalse(store.db.in_transaction)
            bot._watch_due = 0
            bot.poll_watches()
            bot.drain_outbox()
            self.assertEqual(len(api.sent), 1)

    def test_actual_terminal_poll_survives_startup_before_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = task(status="running", seq=19)
            store.watch(rpc.current, 100)
            store.remember_card(TASK, 12)
            rpc.current = task(status="completed", seq=20)
            bot.poll_watches()
            self.assertEqual(store.startup_maintenance()[0], 0)
            bot.drain_outbox()
            self.assertEqual(len(api.edited), 1)
            self.assertEqual(api.edited[0]["chat_id"], 100)
            self.assertEqual(api.edited[0]["message_id"], 12)
            self.assertEqual(api.sent, [])

    def test_technical_details_are_not_on_the_card_body(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            rpc.current = {**task(status="running"), "display_title": "Сделать пагинацию"}
            bot._render_card(1, 100, 100, rpc.current, force_send=True)
            bot.drain_outbox()
            card = api.sent[-1]
            self.assertIn("Сделать пагинацию", card["text"])
            self.assertNotIn(PACKET, card["text"])
            self.assertNotIn("seq ", card["text"])
            labels = [button["text"] for row in card["reply_markup"]["inline_keyboard"] for button in row]
            self.assertIn("Технические детали", labels)


class ExpiredQuestionCardTests(unittest.TestCase):
    def test_expired_question_is_a_terminal_notification_even_in_quiet_mode(self):
        notice = "задача снята: вопрос остался без ответа: Which file?"
        cancelled = {**task(status="cancelled"), "cancellation_notice": notice,
                     "questions": [{"text": "Which file?", "answer": None}]}
        kind = views.semantic_kind("waiting", cancelled)
        self.assertEqual(kind, "cancelled")
        self.assertTrue(views.notify_allowed(kind, quiet=True))
        self.assertFalse(views.open_questions(cancelled))
        self.assertIn(notice, views.card_text(cancelled))


class QuestionCardStopTests(unittest.TestCase):
    """The owner can stop a waiting task from its question card."""

    def make(self, root: Path):
        api, rpc, store = FakeAPI(), FakeRPC(), Store(root / "state.sqlite3")
        return OwnerBot(config(root), api=api, rpc=rpc, store=store), api, rpc, store

    def waiting(self, rpc):
        rpc.current = task(status="waiting", seq=8)
        rpc.current["questions"] = [{
            "question_id": "q-aaaaaaaaaaaaaaaa",
            "text": "Как показывать повторные анализы?",
            "answer": None,
        }]
        return rpc.current

    @staticmethod
    def buttons(payload):
        markup = payload.get("reply_markup") or {}
        return [button for row in markup.get("inline_keyboard", []) for button in row]

    def open_card(self, bot, api, rpc):
        bot._render_card(1, 100, 100, rpc.current, force_send=True)
        bot.drain_outbox()
        return self.buttons(api.sent[-1])

    def test_a_waiting_card_offers_a_way_to_stop(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, _store = self.make(Path(directory))
            self.waiting(rpc)
            labels = [button["text"] for button in self.open_card(bot, api, rpc)]
            self.assertIn("Ответить текстом", labels)
            self.assertIn("Остановить…", labels)

    def test_the_stop_button_leads_to_the_same_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            self.waiting(rpc)
            stop = [
                button
                for button in self.open_card(bot, api, rpc)
                if button["text"] == "Остановить…"
            ][0]
            bot.process_update({
                "update_id": 2,
                "callback_query": {
                    "id": "cb", "data": stop["callback_data"], "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            })
            bot.drain_outbox()
            self.assertIn("Остановить", api.sent[-1]["text"])
            self.assertIn("координатор отклонит незавершённый результат", api.sent[-1]["text"])
            row = store.db.execute(
                "SELECT * FROM pending_actions WHERE action='cancel'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["expected_seq"], 8)
            self.assertEqual(row["packet_sha256"], PACKET)
            # Still two taps: the button only reaches the confirmation.
            self.assertEqual(rpc.actions, [])

    def test_confirming_ends_exactly_that_task(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.make(Path(directory))
            self.waiting(rpc)
            stop = [
                button
                for button in self.open_card(bot, api, rpc)
                if button["text"] == "Остановить…"
            ][0]
            bot.process_update({
                "update_id": 2,
                "callback_query": {
                    "id": "cb", "data": stop["callback_data"], "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            })
            bot.drain_outbox()
            confirm = [
                button
                for button in self.buttons(api.sent[-1])
                if button["text"].startswith("Да")
            ][0]
            bot.process_update({
                "update_id": 3,
                "callback_query": {
                    "id": "cb2", "data": confirm["callback_data"], "from": {"id": 100},
                    "message": {"chat": {"id": 100, "type": "private"}},
                },
            })
            self.assertEqual(len(rpc.actions), 1)
            self.assertEqual(rpc.actions[0]["action"], "cancel")
            self.assertEqual(rpc.actions[0]["task_id"], TASK)


if __name__ == "__main__":
    unittest.main()


class AgentPreparedTaskTests(unittest.TestCase):
    """Агентская задача в prepared с run_authorization не требует решения владельца."""

    def test_agent_prepared_task_is_not_a_decision(self):
        agent = task(status="prepared")
        agent["run_authorization"] = {"authorized_by": "claude", "packet_sha256": PACKET}
        self.assertFalse(views.needs_decision(agent))
        self.assertEqual(views.semantic_kind(None, agent), None)
        self.assertEqual(views.human_status(agent), "🔍 Проверяю готовность")
        self.assertEqual(views.counts([agent])["decision"], 0)

    def test_owner_prepared_and_awaiting_approval_still_need_decision(self):
        self.assertTrue(views.needs_decision(task(status="prepared")))
        self.assertTrue(views.needs_decision(task(status="awaiting_approval")))
        self.assertEqual(views.semantic_kind(None, task(status="awaiting_approval")), "needs_approval")

    def test_card_for_agent_prepared_task_has_no_launch_button(self):
        with tempfile.TemporaryDirectory() as directory:
            bot, api, rpc, store = self.__class__.make_bot(Path(directory))
            agent = task(status="prepared", seq=9)
            agent["run_authorization"] = {"authorized_by": "claude", "packet_sha256": PACKET}
            bot.process_update(message(1, "/start"))
            bot._render_card(2, 100, 100, agent, force_send=True)
            bot.drain_outbox()
            blob = json.dumps(api.sent, ensure_ascii=False)
            self.assertNotIn("Запустить задачу", blob)
            self.assertIn("Проверяю готовность", blob)

    @staticmethod
    def make_bot(directory):
        return OwnerBotTests().make(directory)
