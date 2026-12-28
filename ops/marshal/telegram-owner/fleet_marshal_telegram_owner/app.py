"""Durable, allowlisted Telegram UI for the Fleet Marshal owner."""

from __future__ import annotations

import json
import logging
import re
import signal
import sqlite3
import time
from contextlib import contextmanager, nullcontext
from typing import Any, Iterator

from fleet_marshal.errors import AiLinkError, UnavailableError
from fleet_marshal.util import QUESTION_ID_RE, TASK_ID_RE

from .config import Config, load_token
from .rpc import RPC
from .store import Store, StoreError
from .telegram import TelegramAPI, TelegramError
from . import views
from .views import tr


LOG = logging.getLogger("ai-link-telegram-owner")
TERMINAL = views.TERMINAL
MAX_TEXT = 4096
CALLBACK_RE = re.compile(r"^act:([A-Za-z0-9_-]{8,32}):(yes|no)$")
UI_RE = re.compile(r"^ui:([A-Za-z0-9_-]{8,32})$")


def split_text(text: str, limit: int = MAX_TEXT) -> list[str]:
    text = text.strip() or tr("(empty)", "(пусто)")
    result: list[str] = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit + 1)
        if cut < limit // 2:
            cut = limit
        result.append(text[:cut])
        text = text[cut:].lstrip("\n")
    result.append(text)
    return result


def split_approval(text: str, limit: int = MAX_TEXT) -> list[str]:
    """Keep whitespace intact, including at a Telegram message boundary."""
    chunks: list[str] = []
    start, used = 0, 0
    for index, char in enumerate(text):
        units = 2 if ord(char) > 0xFFFF else 1
        if used + units > limit:
            chunks.append(text[start:index])
            start, used = index, 0
        used += units
    chunks.append(text[start:])
    return chunks


def approval_pages(task: dict[str, Any], text: str) -> list[str]:
    """Keep paths together and identify each page if other cards interleave."""
    if task.get("mode") == "dot":
        return split_approval(text)
    if len(text.encode("utf-16-le")) // 2 <= MAX_TEXT:
        return [text]
    # Reserve room for the task UUID and page numbers. A path normally fits
    # intact, but escaping control characters can expand it past one page.
    limit = MAX_TEXT - 80
    pages = [""]
    for line in text.splitlines(keepends=True):
        for piece in split_approval(line, limit):
            if len((pages[-1] + piece).encode("utf-16-le")) // 2 > limit:
                pages.append("")
            pages[-1] += piece
    return [f"{task['task_id']} · {index}/{len(pages)}\n{page}"
            for index, page in enumerate(pages, 1)]


def task_line(task: dict[str, Any]) -> str:
    origin = views.source_label(task)
    return (
        f"{task.get('task_id')}\n"
        f"{task.get('repo')} · {task.get('mode')} · {views.lane_name(task.get('lane')) or '—'}\n"
        + (f"{origin}\n" if origin else "")
        + tr(
            "{status} · attempt {attempt}/{maximum} · seq {seq}",
            "{status} · попытка {attempt}/{maximum} · seq {seq}",
            status=task.get("status"), attempt=task.get("attempt"),
            maximum=task.get("max_attempts"), seq=task.get("last_seq"),
        )
    )


def task_detail(task: dict[str, Any]) -> str:
    lines = [task_line(task), f"packet {task.get('packet_sha256')}"]
    fallback = task.get("fallback_reason")
    if fallback:
        lines.append(tr("waiting: {reason}", "ожидание: {reason}", reason=str(fallback)[:800]))
    cooldown = task.get("cooldown_until")
    if cooldown:
        lines.append(tr("retry after: {cooldown}", "повтор не раньше: {cooldown}", cooldown=cooldown))
    questions = views.open_questions(task)
    for question in questions[:3]:
        lines.append(
            tr(
                "\nQuestion {question_id}:\n{body}\nReply: /answer {task_id} {question_id} TEXT",
                "\nВопрос {question_id}:\n{body}\nОтвет: /answer {task_id} {question_id} ТЕКСТ",
                question_id=question.get("question_id"),
                body=str(question.get("text") or "")[:1800],
                task_id=task.get("task_id"),
            )
        )
    return "\n".join(lines)


class _Stopped(BaseException):
    """A stop arrived while the bot was only waiting."""


class OwnerBot:
    def __init__(self, config: Config, *, api: TelegramAPI | None = None, rpc: RPC | None = None, store: Store | None = None) -> None:
        self.config = config
        self.api = api or TelegramAPI(load_token(config.token_file), timeout=config.request_timeout)
        self.rpc = rpc or RPC(
            key=config.owner_key,
            gateway=config.owner_gateway,
            outbox=config.owner_outbox,
            timeout=config.request_timeout,
        )
        self.store = store or Store(config.state_path)
        self.stop = False
        self._waiting = False
        self._watch_due = 0.0
        self._watch_baseline_pending = True
        self._watch_recovery_after: str | None = None
        self._backoff = 1
        self._input_operations = set()
        self._input_operations_due = 0.0

    def verify_identity(self) -> None:
        identity = self.api.identity()
        if identity.bot_id != self.config.expected_bot_id or identity.username.casefold() != self.config.expected_username.casefold():
            raise RuntimeError("Telegram token belongs to a different bot identity")
        self.api.assert_no_webhook()

    def allowed(self, update: dict[str, Any]) -> tuple[int, int] | None:
        message = update.get("message")
        if isinstance(message, dict):
            user = message.get("from")
            chat = message.get("chat")
        else:
            callback = update.get("callback_query")
            if not isinstance(callback, dict):
                return None
            user = callback.get("from")
            origin = callback.get("message")
            chat = origin.get("chat") if isinstance(origin, dict) else None
        if not isinstance(user, dict) or not isinstance(chat, dict):
            return None
        user_id, chat_id = user.get("id"), chat.get("id")
        if (
            not isinstance(user_id, int)
            or not isinstance(chat_id, int)
            or chat.get("type") != "private"
            or user_id not in self.config.allowed_user_ids
            or chat_id not in self.config.allowed_chat_ids
        ):
            return None
        return user_id, chat_id

    def queue(self, key: str, chat_id: int, text: str, buttons: list[list[dict[str, str]]] | None = None) -> None:
        markup = {"inline_keyboard": buttons} if buttons else None
        chunks = split_text(text)
        for index, chunk in enumerate(chunks):
            self.store.queue_message(f"{key}:{index}", chat_id, chunk, markup if index == len(chunks) - 1 else None)

    def process_update(self, update: dict[str, Any]) -> None:
        update_id = update.get("update_id")
        if type(update_id) is not int or not 0 <= update_id < 2**63:
            return
        if self.store.update_seen(update_id):
            self.store.finish_update(update_id)
            return
        actor = self.allowed(update)
        if actor is not None:
            user_id, chat_id = actor
            self.store.remember_owner_chat(chat_id)
            callback = update.get("callback_query")
            message = update.get("message") or {}
            try:
                if isinstance(callback, dict):
                    self._callback(update_id, user_id, chat_id, callback)
                else:
                    text = message.get("text")
                    pending = self.store.reply_pending()
                    if (isinstance(text, str) and not text.startswith("/") and pending
                            and pending.get("chat_id", chat_id) == chat_id
                            and pending.get("user_id", user_id) == user_id):
                        self._accept_reply_text(update_id, user_id, chat_id, text, pending)
                        return  # Offset saved atomically with the reply.
                    self._message(update_id, user_id, chat_id, message)
            except sqlite3.Error:
                raise  # Never acknowledge an update if local persistence failed.
            except Exception as error:
                LOG.warning("owner update failed: %s", type(error).__name__)
                self.queue(f"update:{update_id}", chat_id, tr(
                    "Could not process this message.", "Не удалось обработать сообщение.",
                ))
        self.store.finish_update(update_id)

    def _message(self, update_id: int, user_id: int, chat_id: int, message: dict[str, Any]) -> None:
        text = message.get("text")
        if not isinstance(text, str):
            self._show_home(update_id, user_id, chat_id)
            return
        if not text.startswith("/"):
            self._show_home(update_id, user_id, chat_id)
            return
        first, _, rest = text.strip().partition(" ")
        command = first.split("@", 1)[0].lower()
        args = rest.strip()
        try:
            if command in {"/start", "/help"}:
                if command == "/start":
                    self.store.set_reply_pending(None)
                    self._show_home(update_id, user_id, chat_id)
                else:
                    self.queue(f"update:{update_id}", chat_id, self.help_text())
            elif command == "/cleanup":
                self._show_cleanup(update_id, user_id, chat_id)
            elif command == "/tasks":
                tasks = self._list_tasks(include_terminal=False)
                body = tr("Active Fleet Marshal tasks:\n\n", "Активные задачи Маршала:\n\n") + (
                    "\n\n".join(task_line(item) for item in tasks) if tasks else tr("none", "нет")
                )
                self.queue(f"update:{update_id}", chat_id, body)
            elif command == "/task":
                task = self._task_arg(args)
                self.queue(f"update:{update_id}", chat_id, task_detail(self.rpc.read("status", {"task_id": task})))
            elif command == "/result":
                self._result(update_id, chat_id, self._task_arg(args))
            elif command == "/watch":
                task_id = self._task_arg(args)
                task = self.rpc.read("status", {"task_id": task_id})
                if self.store.watch_count() >= 64 and not any(row["task_id"] == task_id for row in self.store.watches()):
                    raise ValueError(tr("you can watch up to 64 tasks at once", "достигнут предел 64 одновременных наблюдений"))
                self.store.watch(task, chat_id)
                self._render_card(update_id, user_id, chat_id, task, force_send=True)
            elif command == "/unwatch":
                task_id = self._task_arg(args)
                text = (
                    tr("Stopped watching this task.", "Слежение выключено.")
                    if self.store.unwatch(task_id)
                    else tr("You weren't watching this task.", "Эта задача не отслеживалась.")
                )
                self.queue(f"update:{update_id}", chat_id, text)
            elif command == "/approve":
                self._prepare_action(update_id, user_id, chat_id, "approve", self._task_arg(args))
            elif command == "/cancel":
                self._prepare_action(update_id, user_id, chat_id, "cancel", self._task_arg(args))
            elif command == "/retry":
                self._prepare_action(update_id, user_id, chat_id, "retry", self._task_arg(args))
            elif command == "/answer":
                self._prepare_answer(update_id, user_id, chat_id, args)
            elif command == "/off":
                self.store.set_setting("notifications", "off")
                self.queue(f"update:{update_id}", chat_id, tr(
                    "Quiet mode hides start and progress notifications. You'll still receive questions, "
                    "approval requests, errors, and results.",
                    "Тихий режим: спрячу «началась» и «продолжается». "
                    "Вопросы, одобрение, ошибки и готовый результат придут.",
                ))
            elif command == "/on":
                self.store.set_setting("notifications", "on")
                self.queue(f"update:{update_id}", chat_id, tr("Notifications are on.", "Уведомления включены."))
            else:
                self.queue(f"update:{update_id}", chat_id, tr("Unknown command. /help", "Неизвестная команда. /help"))
        except Exception as error:
            LOG.warning("owner command failed: %s", type(error).__name__)
            self.queue(f"update:{update_id}", chat_id, tr(
                "Fleet Marshal refused: {error}", "Маршал отказал: {error}", error=self._public_error(error),
            ))

    def _list_tasks(self, *, include_terminal: bool) -> list[dict[str, Any]]:
        tasks = self.rpc.read("list", {"state": None, "lane": None, "include_terminal": include_terminal})
        return views.visible_tasks(tasks if isinstance(tasks, list) else [])

    def _show_home(self, update_id: int, user_id: int, chat_id: int) -> None:
        tasks = self._list_tasks(include_terminal=True)
        tallies = views.counts(tasks)
        decision = tr("Needs a decision", "Нужно решить")
        working = tr("In progress", "В работе")
        queued = tr("Queued", "В очереди")
        buttons = [
            [self._ui_button(user_id, chat_id, f"{decision} · {tallies['decision']}", "list", {"filter": "decision"})],
            [self._ui_button(user_id, chat_id, f"{working} · {tallies['working']}", "list", {"filter": "working"})],
            [self._ui_button(user_id, chat_id, f"{queued} · {tallies['queued']}", "list", {"filter": "queued"})],
            [
                self._ui_button(user_id, chat_id, tr("Finished", "Готовые"), "list", {"filter": "done"}),
                self._ui_button(user_id, chat_id, tr("Notifications", "Уведомления"), "notify", {}),
            ],
        ]
        self._upsert_home(f"home:{chat_id}:{update_id}", chat_id, views.home_text(tasks), buttons)

    def _upsert_home(
        self,
        key: str,
        chat_id: int,
        text: str,
        buttons: list[list[dict[str, str]]] | None = None,
    ) -> None:
        markup = {"inline_keyboard": buttons} if buttons else None
        message_id = self.store.home_message_id(chat_id)
        if message_id:
            self.store.queue_edit(key, chat_id, message_id, text, markup)
            return
        if self.store.replace_queued(f"home:{chat_id}:new", chat_id, text, markup):
            return
        send_key = f"home:{chat_id}:new" if not self.store.outbox_exists(f"home:{chat_id}:new") else key
        self.store.queue_message(send_key, chat_id, text, markup)

    def _ui_button(self, user_id: int, chat_id: int, label: str, kind: str, payload: dict[str, Any]) -> dict[str, str]:
        nonce = self.store.create_ui(user_id=user_id, chat_id=chat_id, kind=kind, payload=payload)
        return {"text": label[:64], "callback_data": f"ui:{nonce}"}

    def _accept_reply_text(
        self, update_id: int, user_id: int, chat_id: int, text: str, pending: dict[str, Any] | None = None,
    ) -> None:
        pending = pending or self.store.reply_pending() or {}
        answer = text.strip()
        if not answer or len(answer.encode("utf-8")) > 64 * 1024:
            self.queue(f"update:{update_id}", chat_id, tr("The reply is empty or too long.", "Пустой или слишком длинный ответ."))
            self.store.finish_update(update_id)
            return
        draft = {
            "update_id": update_id, "user_id": user_id, "chat_id": chat_id,
            "task_id": pending["task_id"], "kind": pending.get("kind", "reply"),
            "question_id": pending.get("question_id"), "answer_text": answer,
        }
        self.store.finish_update(update_id, draft=draft)
        self._process_reply(draft, initial=True)

    def _process_reply(self, draft: dict[str, Any], *, initial: bool = False) -> None:
        update_id, user_id, chat_id = draft["update_id"], draft["user_id"], draft["chat_id"]
        if user_id not in self.config.allowed_user_ids or chat_id not in self.config.allowed_chat_ids:
            self.store.finish_reply(update_id)
            return
        try:
            task = self.rpc.read("status", {"task_id": draft["task_id"]})
            if task["task_id"] != draft["task_id"]:
                raise ValueError("unexpected reply task")
            with self.store.tx():
                if task["status"] in TERMINAL or (
                    draft["kind"] == "reply"
                    and not any(q.get("question_id") == draft["question_id"] for q in views.open_questions(task))
                ):
                    self.queue(f"update:{update_id}", chat_id, tr(
                        "The task or question has closed. Reply not sent.",
                        "Задача или вопрос закрыты. Ответ не отправлен.",
                    ))
                else:
                    self._confirm_reply(draft, task)
                self.store.finish_reply(update_id)
        except Exception as error:
            LOG.warning("owner reply deferred: %s", type(error).__name__)
            if initial:
                self.queue(f"reply-deferred:{update_id}", chat_id, tr(
                    "Reply saved. I'll retry and ask for confirmation before sending.",
                    "Ответ сохранён. Повторю попытку и запрошу подтверждение перед отправкой.",
                ))
            else:
                self.store.defer_reply(update_id)

    def _confirm_reply(self, draft: dict[str, Any], task: dict[str, Any]) -> None:
        update_id, user_id, chat_id = draft["update_id"], draft["user_id"], draft["chat_id"]
        answer = draft["answer_text"]
        row = self.store.create_action(
            source_update_id=update_id,
            action="tell" if draft["kind"] == "tell" else "answer",
            user_id=user_id,
            chat_id=chat_id,
            task=task,
            question_id=draft["question_id"],
            answer_text=answer,
        )
        edit = self._ui_button(user_id, chat_id, tr("Edit", "Изменить"), draft["kind"], {"task_id": task["task_id"]})
        self.queue(
            f"update:{update_id}",
            chat_id,
            tr("Task {task_id}: {title}", "Задача {task_id}: {title}",
               task_id=task["task_id"][:13], title=views.display_title(task))
            + "\n\n" + views.confirm_answer_text(answer),
            [
                [
                    {"text": tr("Send", "Передать"), "callback_data": f"act:{row['nonce']}:yes"},
                    edit,
                ]
            ],
        )

    @staticmethod
    def _task_arg(value: str) -> str:
        if not TASK_ID_RE.fullmatch(value):
            raise ValueError(tr("enter the exact task UUID", "нужен точный task-UUID"))
        return value

    def _result(self, update_id: int, chat_id: int, task_id: str) -> None:
        result = self.rpc.read("get", {"task_id": task_id})
        final = str(result.get("final") or tr("(empty result)", "(пустой итог)"))
        header = (
            tr("Result {task_id}", "Результат {task_id}", task_id=task_id)
            + f"\n{result.get('executor')} · {result.get('lane')} · exit {result.get('exit_code')}\n\n"
        )
        self.queue(f"update:{update_id}", chat_id, header + final)

    def _prepare_action(self, update_id: int, user_id: int, chat_id: int, action: str, task_id: str) -> None:
        task = self.rpc.read("status", {"task_id": task_id})
        required = {"approve": "awaiting_approval", "retry": "failed"}.get(action)
        if required and task.get("status") != required:
            raise ValueError(tr(
                "{action} requires status {required}, currently {status}",
                "для {action} нужен статус {required}, сейчас {status}",
                action=action, required=required, status=task.get("status"),
            ))
        if action == "cancel" and task.get("status") in TERMINAL:
            raise ValueError(tr("a finished task cannot be cancelled", "завершённую задачу нельзя отменить"))
        if action == "retry" and task.get("mode") == "dot":
            raise ValueError(tr("A Dot task cannot be retried.", "Повторный запуск задачи Dot недоступен."))
        if action == "approve" and (error := views.approval_route_error(task)):
            raise ValueError(error)
        if action in {"cleanup_retry", "salvage"} and (
            task.get("status") not in TERMINAL or (task.get("terminal_cleanup") or {}).get("state") != "blocked"
        ):
            raise ValueError(tr("cleanup is no longer blocked", "уборка уже вышла из блокировки"))
        row = self.store.create_action(source_update_id=update_id, action=action, user_id=user_id, chat_id=chat_id, task=task)
        buttons = [[
            {"text": tr("Confirm", "Подтвердить"), "callback_data": f"act:{row['nonce']}:yes"},
            {"text": tr("Cancel", "Отмена"), "callback_data": f"act:{row['nonce']}:no"},
        ]]
        title = {
            "approve": tr("Approve this exact run?", "Одобрить точный запуск?"),
            "cancel": tr("Cancel the task?", "Отменить задачу?"),
            "retry": tr("Retry the task?", "Повторить задачу?"),
            "cleanup_retry": tr("Retry cleanup?", "Повторить уборку?"),
            "salvage": tr("Archive the work for one day and clean up this attempt?",
                          "Сохранить работу в архиве на сутки и убрать эту попытку?"),
        }[action]
        if action == "approve" and task.get("mode") == "dot":
            text = views.approval_text(task)
        elif action in {"cleanup_retry", "salvage"}:
            detail = views.inline_text(str(task["terminal_cleanup"].get("detail") or ""))[:800]
            text = f"{title}\n\n{task_line(task)}\n{detail}"
        else:
            target = views.target_identity(task)
            expected = tr("Expected", "Ожидается")
            text = (
                f"{title}\n\n{task_line(task)}\n"
                f"target {'@'.join(target) if target else '—'}\nbase {task.get('base_sha')}\n"
                f"{views.scope_line(task)}\n"
                f"memory {task.get('memory_policy')}\nprompt {task.get('prompt_sha256')}\n"
                f"packet {task.get('packet_sha256')}\n"
                f"{expected}: {task.get('status')}@{task.get('last_seq')}"
            )
        if action == "approve":
            self.store.queue_ordered_messages(
                f"update:{update_id}", chat_id, approval_pages(task, text), {"inline_keyboard": buttons},
            )
        else:
            self.queue(f"update:{update_id}", chat_id, text, buttons)

    def _prepare_answer(self, update_id: int, user_id: int, chat_id: int, args: str) -> None:
        parts = args.split(maxsplit=2)
        if len(parts) < 2:
            raise ValueError(tr("usage: /answer TASK [QUESTION] TEXT", "использование: /answer TASK [QUESTION] ТЕКСТ"))
        task_id = self._task_arg(parts[0])
        task = self.rpc.read("status", {"task_id": task_id})
        if task.get("status") != "waiting":
            raise ValueError(tr(
                "the task is not waiting for an answer: {status}",
                "задача не ждёт ответа: {status}",
                status=task.get("status"),
            ))
        open_questions = views.open_questions(task)
        if len(parts) == 3 and QUESTION_ID_RE.fullmatch(parts[1]):
            question_id, answer = parts[1], parts[2]
        elif len(open_questions) == 1:
            question_id = open_questions[0]["question_id"]
            answer = args[len(parts[0]):].strip()
        else:
            raise ValueError(tr("enter the exact question ID from /task", "укажи точный question-ID из /task"))
        if not answer or len(answer.encode("utf-8")) > 64 * 1024:
            raise ValueError(tr("the answer is empty or too long", "ответ пустой или слишком длинный"))
        if not any(item.get("question_id") == question_id for item in open_questions):
            raise ValueError(tr("there is no open question with that ID", "такого открытого вопроса нет"))
        row = self.store.create_action(source_update_id=update_id, action="answer", user_id=user_id, chat_id=chat_id, task=task, question_id=question_id, answer_text=answer)
        title = tr("Send this answer?", "Передать этот ответ?")
        expected = tr("Expected", "Ожидается")
        text = (
            f"{title}\n\n{task_id}\nquestion {question_id}\n"
            f"{expected}: {task.get('status')}@{task.get('last_seq')}\n\n{answer[:2500]}"
        )
        self.queue(f"update:{update_id}", chat_id, text, [[
            {"text": tr("Send", "Передать"), "callback_data": f"act:{row['nonce']}:yes"},
            {"text": tr("Cancel", "Отмена"), "callback_data": f"act:{row['nonce']}:no"},
        ]])

    def _callback(self, update_id: int, user_id: int, chat_id: int, callback: dict[str, Any]) -> None:
        callback_id = callback.get("id")
        data = callback.get("data")
        if not isinstance(callback_id, str) or not isinstance(data, str) or len(data.encode()) > 64:
            return
        ui = UI_RE.fullmatch(data)
        if ui:
            try:
                self._ui_callback(update_id, user_id, chat_id, ui.group(1))
                self.api.answer_callback(callback_id, "")
            except Exception as error:
                LOG.warning("owner ui callback failed: %s", type(error).__name__)
                self.queue(f"update:{update_id}", chat_id, tr(
                    "Could not open: {error}", "Не удалось открыть: {error}", error=self._public_error(error),
                ))
                try:
                    self.api.answer_callback(callback_id, tr("Failed", "Не выполнено"))
                except TelegramError:
                    pass
            return
        match = CALLBACK_RE.fullmatch(data)
        if not match:
            try:
                self.api.answer_callback(callback_id, tr("Button expired", "Кнопка устарела"))
            except TelegramError:
                pass
            return
        nonce, decision = match.groups()
        try:
            row = self.store.action(nonce)
            if row["user_id"] != user_id or row["chat_id"] != chat_id:
                raise StoreError(tr("this button belongs to another chat", "кнопка принадлежит другому чату"))
            if decision == "no":
                if row["state"] == "pending":
                    self.store.finish_action(nonce, "cancelled", "cancelled by owner")
                    result, callback_text = tr("Action cancelled.", "Действие отменено."), tr("Cancelled", "Отменено")
                elif row["state"] == "done":
                    result = row["result"] or tr("The action has already been completed.", "Действие уже выполнено.")
                    callback_text = tr("Already completed", "Уже выполнено")
                elif row["state"] == "executing":
                    result = tr(
                        "The action was accepted. Recovery of its exact result is in progress. "
                        "This button cannot undo a completed request.",
                        "Действие уже принято; восстановление точного результата "
                        "продолжается. Отменить выполненный запрос этой кнопкой нельзя."
                    )
                    callback_text = tr("Already accepted", "Уже принято")
                elif row["state"] == "cancelled":
                    result, callback_text = tr("The action has already been cancelled.", "Действие уже отменено."), tr("Already cancelled", "Уже отменено")
                elif row["state"] == "expired":
                    result = tr("The confirmation expired before the action was taken.", "Срок подтверждения истёк; действие не выполнялось.")
                    callback_text = tr("Expired", "Срок истёк")
                else:
                    result = row["result"] or tr("The action was rejected.", "Действие завершилось отказом.")
                    callback_text = tr("Failed", "Не выполнено")
                self.queue(f"update:{update_id}", chat_id, result)
            else:
                row = self.store.claim_action(nonce, user_id, chat_id)
                if row["state"] == "done":
                    result = row["result"] or tr("The action has already been completed.", "Действие уже выполнено.")
                    callback_text = tr("Already completed", "Уже выполнено")
                else:
                    value = self.rpc.action(row)
                    result = self._action_result(row, value)
                    self.store.finish_action(nonce, "done", result)
                    callback_text = tr("Accepted", "Принято")
                self.queue(f"update:{update_id}", chat_id, result)
            self.api.answer_callback(callback_id, callback_text)
        except Exception as error:
            LOG.warning("owner callback failed: %s", type(error).__name__)
            try:
                if match:
                    current = self.store.action(nonce)
                    if current["state"] == "executing" and not isinstance(error, (TelegramError, UnavailableError)):
                        self.store.finish_action(nonce, "failed", self._public_error(error))
            except Exception:
                pass
            if isinstance(error, UnavailableError):
                text = tr(
                    "The action's outcome is still unknown because the connection to the coordinator "
                    "was lost. The exact signed request was saved and will be recovered automatically. "
                    "Do not submit the same action again.",
                    "Результат действия пока неизвестен: связь с координатором "
                    "оборвалась. Точный подписанный запрос сохранён, автоматическое "
                    "восстановление продолжается. Не отправляй действие повторно."
                )
            else:
                text = tr("Action failed: {error}", "Действие не выполнено: {error}", error=self._public_error(error))
            self.queue(f"update:{update_id}", chat_id, text)
            try:
                self.api.answer_callback(
                    callback_id,
                    tr("Recovery in progress", "Восстановление продолжается")
                    if isinstance(error, UnavailableError)
                    else tr("Failed", "Не выполнено"),
                )
            except TelegramError:
                pass

    def _ui_callback(self, update_id: int, user_id: int, chat_id: int, nonce: str) -> None:
        action = self.store.ui_action(nonce, user_id, chat_id)
        kind = action["kind"]
        payload = action["payload"]
        if kind == "messages":
            value = self.rpc.read("messages", {"task_id": payload["task_id"]})
            labels = {
                "accepted": tr("Accepted by the executor", "Принято исполнителем"),
                "rejected": tr("Rejected by the executor", "Не принято исполнителем"),
                "unknown": tr("Delivery unconfirmed", "Доставка не подтверждена"),
            }
            saved = tr("Saved, awaiting delivery", "Сохранено; ожидает доставки")
            attempt = tr("attempt", "попытка")
            rows = [
                f"{labels.get(item.get('delivery'), saved)} · {attempt} {item['attempt']}\n{item['text'][:500]}"
                for item in value["messages"][-5:]
            ]
            text = (
                tr("Recent follow-ups:\n\n", "Последние уточнения:\n\n") + "\n\n".join(rows)
                if rows else tr("No follow-ups yet.", "Уточнений пока нет.")
            )
            self.queue(f"update:{update_id}", chat_id, text)
            return
        if kind == "home":
            self._show_home(update_id, user_id, chat_id)
            return
        if kind == "notify":
            quiet = not self.store.notifications_enabled()
            text = tr("Quiet mode is on.", "Тихий режим включён.") if quiet else tr("Notifications are on.", "Уведомления включены.")
            text += tr("\n\nQuiet mode only hides start and progress notifications.", "\n\nТихий режим прячет только «началась» и «продолжается».")
            toggle = "off" if self.store.notifications_enabled() else "on"
            label = tr("Turn on quiet mode", "Включить тихий режим") if toggle == "off" else tr("Turn off quiet mode", "Выключить тихий режим")
            self.queue(
                f"update:{update_id}",
                chat_id,
                text,
                [[
                    self._ui_button(user_id, chat_id, label, "notify_set", {"value": toggle}),
                    self._ui_button(user_id, chat_id, tr("Back", "Назад"), "home", {}),
                ]],
            )
            return
        if kind == "notify_set":
            self.store.set_setting("notifications", "off" if payload.get("value") == "off" else "on")
            self._show_home(update_id, user_id, chat_id)
            return
        if kind == "cleanup_page":
            self._show_cleanup(update_id, user_id, chat_id, payload.get("after"))
            return
        if kind in {"cleanup_retry", "salvage"}:
            self._prepare_action(update_id, user_id, chat_id, kind, payload["task_id"])
            return
        if kind == "list":
            self._show_list(update_id, user_id, chat_id, str(payload.get("filter") or "working"), payload.get("cursor"))
            return
        if kind == "open":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            self._render_card(update_id, user_id, chat_id, task, force_send=True)
            return
        if kind == "details":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            self.queue(
                f"update:{update_id}",
                chat_id,
                views.details_text(task),
                [[self._ui_button(user_id, chat_id, tr("Back", "Назад"), "open", {"task_id": task["task_id"]})]],
            )
            return
        if kind == "follow":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            watched = any(row["task_id"] == task["task_id"] for row in self.store.watches())
            if watched:
                self.store.unwatch(task["task_id"])
            else:
                self.store.watch(task, chat_id)
            self._render_card(update_id, user_id, chat_id, task, force_send=True)
            return
        if kind == "stop_ask":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            row = self._ensure_action(user_id, chat_id, "cancel", task)
            self.queue(
                f"update:{update_id}",
                chat_id,
                views.stop_confirm_text(task),
                [[
                    {"text": tr("Yes, stop", "Да, остановить"), "callback_data": f"act:{row['nonce']}:yes"},
                    self._ui_button(user_id, chat_id, tr("Back", "Назад"), "open", {"task_id": task["task_id"]}),
                ]],
            )
            return
        if kind == "interrupt_ask":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            row = self._ensure_action(user_id, chat_id, "interrupt", task)
            text = tr(
                "Interrupt the current turn for task {task_id}?\n{title}\n"
                "Changes will stay with the executor. Saved work is delivered separately. The task stays open.",
                "Прервать текущий ход задачи {task_id}?\n{title}\n"
                "Изменения останутся у исполнителя; доставка сохранённой работы выполняется отдельно. "
                "Это не отмена всей задачи.",
                task_id=task["task_id"][:13], title=views.display_title(task),
            )
            self.queue(f"update:{update_id}", chat_id, text, [[
                {"text": tr("Interrupt turn", "Прервать ход"), "callback_data": f"act:{row['nonce']}:yes"},
                self._ui_button(user_id, chat_id, tr("Back", "Назад"), "open", {"task_id": task["task_id"]}),
            ]])
            return
        if kind in {"reply", "tell"}:
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            questions = views.open_questions(task)
            if kind == "reply" and not questions:
                self.queue(f"update:{update_id}", chat_id, tr("There is no open question to answer.", "Сейчас отвечать не на что."))
                return
            self.store.set_reply_pending({
                "task_id": task["task_id"],
                "kind": kind,
                "question_id": questions[0]["question_id"] if kind == "reply" else None,
                "chat_id": chat_id,
                "user_id": user_id,
                "expires_at": int(time.time()) + 600,
            })
            title = tr("Task {task_id}: {title}", "Задача {task_id}: {title}",
                       task_id=task["task_id"][:13], title=views.display_title(task))
            prompt = (
                tr("Send your follow-up in one message.", "Напиши уточнение одним сообщением.")
                if kind == "tell" else tr("Send your answer in one message.", "Напиши ответ одним сообщением.")
            )
            self.store.queue_message(
                f"reply:{update_id}",
                chat_id,
                f"{title}\n{prompt}",
                {"force_reply": True, "selective": True},
            )
            return
        if kind == "result":
            self._result(update_id, chat_id, payload["task_id"])
            return
        if kind == "files":
            self._show_files(update_id, chat_id, payload["task_id"])
            return
        if kind == "retry_ask":
            task = self.rpc.read("status", {"task_id": payload["task_id"]})
            row = self._ensure_action(user_id, chat_id, "retry", task)
            self.queue(
                f"update:{update_id}",
                chat_id,
                tr("Retry the task?", "Повторить задачу?"),
                [[
                    {"text": tr("Yes, retry", "Да, повторить"), "callback_data": f"act:{row['nonce']}:yes"},
                    self._ui_button(user_id, chat_id, tr("Back", "Назад"), "open", {"task_id": task["task_id"]}),
                ]],
            )
            return
        raise StoreError(tr("unknown owner button", "неизвестная кнопка"))

    def _show_cleanup(self, update_id: int, user_id: int, chat_id: int, after: str | None = None) -> None:
        page = self.rpc.read("cleanup_blocked", {"after": after} if after else {})
        tasks = views.visible_tasks(page["tasks"])
        buttons = []
        lines = [
            tr("Blocked cleanups", "Заблокированные уборки"),
            tr("Pro removes unfinished work seven days after the task ends. "
               "Unfinished transfers, available transfer recovery and live sessions postpone cleanup.",
               "Через семь дней после завершения задачи Pro удаляет недоделанную работу. "
               "Уборка ждёт, если результат ещё передаётся, его можно восстановить через rescue "
               "или сессия ещё работает."),
        ]
        for number, task in enumerate(tasks, start=1):
            cleanup = task["terminal_cleanup"]
            detail = views.inline_text(str(cleanup.get("detail") or "—"))[:420]
            age = views.elapsed_phrase(cleanup.get("requested_at")) or "—"
            age_text = tr("Since cleanup request: {age}", "С запроса уборки: {age}", age=age)
            size = cleanup.get("size_bytes")
            size_text = tr(" · {size} bytes", " · {size} байт", size=size) if isinstance(size, int) else ""
            lines.append(f"{number}. {task['repo']} · {task['task_id']}\n{age_text}{size_text}\n{detail}")
            payload = {"task_id": task["task_id"]}
            buttons.append([
                self._ui_button(user_id, chat_id, f"{number}. " + tr("Retry cleanup", "Повторить уборку"),
                                "cleanup_retry", payload),
                self._ui_button(user_id, chat_id, f"{number}. " + tr("Archive and clean up", "Архивировать и убрать"),
                                "salvage", payload),
            ])
        if not tasks:
            lines.append(tr("No blocked cleanups on this page.", "На этой странице нет заблокированных уборок."))
        if page["next_after"]:
            buttons.append([self._ui_button(user_id, chat_id, tr("Next", "Дальше"), "cleanup_page",
                                            {"after": page["next_after"]})])
        self.queue(f"update:{update_id}", chat_id, "\n\n".join(lines), buttons)

    def _show_list(
        self, update_id: int, user_id: int, chat_id: int, filt: str, cursor: list[str] | None = None,
    ) -> None:
        title = {
            "decision": tr("Needs a decision", "Нужно решить"),
            "working": tr("In progress", "В работе"),
            "queued": tr("Queued", "В очереди"),
            "done": tr("Finished", "Готовые"),
        }[filt]
        tasks = self._list_tasks(include_terminal=True)
        picked = [item for item in tasks if views.matches_filter(item, filt)]

        # An inclusive key survives removals on earlier pages and equal timestamps.
        def key(item):
            return [item.get("created_at") or "", item["task_id"]]

        newest_first = filt == "done"
        picked.sort(key=key, reverse=newest_first)
        total = len(picked)
        size = 8
        start = 0
        if cursor:
            start = next((i for i, item in enumerate(picked)
                          if (key(item) <= cursor if newest_first else key(item) >= cursor)),
                         max(0, total - size))
        end = min(start + size, total)
        text = (f"{title} · {start + 1}–{end} / {total}" if total else
                title + "\n\n" + tr("Nothing here yet.", "Пока пусто."))
        buttons = [
            [self._ui_button(user_id, chat_id, views.display_title(item)[:64], "open", {"task_id": item["task_id"]})]
            for item in picked[start:end]
        ]
        nav = []
        if start:
            nav.append(self._ui_button(user_id, chat_id, tr("Previous", "Назад"), "list",
                                       {"filter": filt, "cursor": key(picked[max(0, start - size)])}))
        if end < total:
            nav.append(self._ui_button(user_id, chat_id, tr("Next", "Дальше"), "list",
                                       {"filter": filt, "cursor": key(picked[end])}))
        if nav:
            buttons.append(nav)
        buttons.append([self._ui_button(user_id, chat_id, tr("Home", "Главная"), "home", {})])
        self._upsert_home(f"home:{chat_id}:list:{update_id}", chat_id, text, buttons)

    def _ensure_action(self, user_id: int, chat_id: int, action: str, task: dict[str, Any]):
        existing = self.store.pending_action_for(task["task_id"], action)
        if (
            existing is not None
            and existing["packet_sha256"] == task["packet_sha256"]
            and int(existing["expected_seq"]) == int(task["last_seq"])
            and existing["expected_status"] == task["status"]
        ):
            return existing
        return self.store.create_action(
            source_update_id=self.store.next_source_id(),
            action=action,
            user_id=user_id,
            chat_id=chat_id,
            task=task,
        )

    @staticmethod
    def _action_result(row, value) -> str:
        if row["action"] in {"cleanup_retry", "salvage"}:
            cleanup = value.get("terminal_cleanup") or {}
            state = cleanup.get("state") or "—"
            state_label = {
                "pending": tr("requested", "запрошена"),
                "completed": tr("completed", "завершена"),
                "blocked": tr("blocked", "заблокирована"),
            }.get(state, state)
            detail = views.inline_text(str(cleanup.get("detail") or "")) if state == "blocked" else ""
            return tr("Cleanup of {task_id}: {state}", "Уборка {task_id}: {state}",
                      task_id=row["task_id"], state=state_label) + ("\n" + detail if detail else "")
        if row["action"] == "interrupt":
            return tr(
                "Interrupt request for {task_id} saved. The executor has yet to confirm the interruption. "
                "Watch the task card for updates.",
                "Запрос прерывания {task_id} сохранён. "
                "Остановка хода ещё не подтверждена; следи за карточкой задачи.",
                task_id=row["task_id"][:13],
            )
        if row["action"] == "tell":
            return tr(
                "Follow-up for {task_id} saved.\nThe executor has yet to confirm acceptance. "
                "Check My follow-ups for its status.",
                "Уточнение к {task_id} сохранено.\nПринятие исполнителем пока не подтверждено. "
                "Статус доступен по кнопке «Мои уточнения».",
                task_id=row["task_id"][:13],
            )
        return task_detail(value) if isinstance(value, dict) and value.get("task_id") else tr("Action completed.", "Действие выполнено.")

    def _card_buttons(self, user_id: int, chat_id: int, task: dict[str, Any]) -> list[list[dict[str, str]]]:
        status = str(task.get("status") or "")
        dot = task.get("mode") == "dot"
        watched = any(row["task_id"] == task["task_id"] for row in self.store.watches())
        details = self._ui_button(user_id, chat_id, tr("Technical details", "Технические детали"), "details", {"task_id": task["task_id"]})
        if views.needs_decision(task):
            if views.approval_route_error(task):
                return [[details]]
            row = self._ensure_action(user_id, chat_id, "approve", task)
            deny = self._ensure_action(user_id, chat_id, "cancel", task)
            return [
                [
                    {"text": tr("Send to Dot", "Отправить Dot") if dot else tr("Start task", "Запустить задачу"),
                     "callback_data": f"act:{row['nonce']}:yes"},
                    {"text": tr("Do not send", "Не отправлять") if dot else tr("Do not start", "Не запускать"),
                     "callback_data": f"act:{deny['nonce']}:yes"},
                ],
                [details],
            ]
        if views.open_questions(task) or status == "waiting":
            # Offer cancellation alongside the reply so the owner can stop a
            # task whose open question no longer needs an answer.
            return [
                [
                    self._ui_button(user_id, chat_id, tr("Reply with text", "Ответить текстом"), "reply", {"task_id": task["task_id"]}),
                    self._ui_button(user_id, chat_id, tr("Stop…", "Остановить…"), "stop_ask", {"task_id": task["task_id"]}),
                ],
                [details],
            ]
        if status in views.WORKING or status == "queued":
            follow = tr("Watching ✓", "Следить ✓") if watched else tr("Watch", "Следить")
            additions = []
            codex_turn = not dot and str(task.get("target", "")).startswith("codex@")
            if codex_turn and time.monotonic() >= self._input_operations_due:
                try:
                    self._input_operations = set(self.rpc.read("ping", {}).get("operations", []))
                except Exception:
                    self._input_operations = set()
                self._input_operations_due = time.monotonic() + 60
            if codex_turn and {"tell", "messages"} <= self._input_operations and (status == "queued" or (task.get("live") or {}).get("phase") == "running"):
                additions = [[self._ui_button(user_id, chat_id, tr("Send follow-up", "Дополнить задачу"), "tell", {"task_id": task["task_id"]}), self._ui_button(user_id, chat_id, tr("My follow-ups", "Мои уточнения"), "messages", {"task_id": task["task_id"]})]]
                if "interrupt" in self._input_operations and status == "running" and (task.get("live") or {}).get("phase") == "running":
                    additions.append([self._ui_button(user_id, chat_id, tr("Interrupt current turn…", "Прервать текущий ход…"), "interrupt_ask", {"task_id": task["task_id"]})])
            return [
                [
                    self._ui_button(user_id, chat_id, follow, "follow", {"task_id": task["task_id"]}),
                    self._ui_button(user_id, chat_id, tr("Stop…", "Остановить…"), "stop_ask", {"task_id": task["task_id"]}),
                ],
                [details],
            ] + additions
        if status == "completed":
            result = [self._ui_button(user_id, chat_id, tr("Show result", "Показать итог"), "result", {"task_id": task["task_id"]})]
            if not dot:
                result.append(self._ui_button(user_id, chat_id, tr("Files", "Файлы"), "files", {"task_id": task["task_id"]}))
            return [result, [details]]
        if status == "failed" and not dot:
            return [
                [self._ui_button(user_id, chat_id, tr("Retry…", "Повторить…"), "retry_ask", {"task_id": task["task_id"]})],
                [details],
            ]
        return [[details]]

    def _card_body(self, task: dict[str, Any], snapshot: list[dict[str, Any]] | None = None) -> str:
        status = str(task.get("status") or "")
        if views.needs_decision(task):
            return views.approval_text(task)
        questions = views.open_questions(task)
        if questions or status == "waiting":
            return views.question_text(task, questions[0] if questions else {"text": tr("An answer is needed", "Нужен ответ")})
        if status == "completed":
            return views.result_text(task)
        if status == "failed":
            return views.failure_text(task)
        ahead = views.queued_ahead(task, snapshot or [task])
        return views.card_text(task, ahead=ahead)

    def _render_card(
        self,
        update_id: int,
        user_id: int,
        chat_id: int,
        task: dict[str, Any],
        *,
        force_send: bool,
        snapshot: list[dict[str, Any]] | None = None,
        kind: str = "",
    ) -> None:
        if views.is_grok(task):
            return
        seq = int(task.get("last_seq") or 0)
        text = self._card_body(task, snapshot)
        if views.needs_decision(task):
            pages = approval_pages(task, text)
            dot = task.get("mode") == "dot"
            if dot or len(pages) > 1:
                delivery = f"open:{update_id}" if force_send else "watch"
                prefix = "dot-approval" if dot else "scope-approval"
                key = f"{prefix}:{task['task_id']}:{seq}:{delivery}"
                if not self.store.outbox_exists(f"{key}:0"):
                    self.store.queue_ordered_messages(
                        key, chat_id, pages,
                        {"inline_keyboard": self._card_buttons(user_id, chat_id, task)},
                    )
                return
        message_id = self.store.card_message_id(task["task_id"])
        edit_key = f"card:{task['task_id']}:edit:{seq}:{kind}"
        if message_id and not force_send and self.store.outbox_exists(edit_key):
            return
        buttons = self._card_buttons(user_id, chat_id, task)
        if sum((task.get("input_counts") or {}).values()) and task.get("status") in TERMINAL:
            buttons.append([self._ui_button(user_id, chat_id, tr("My follow-ups", "Мои уточнения"), "messages", {"task_id": task["task_id"]})])
        markup = {"inline_keyboard": buttons}
        if message_id and not force_send:
            self.store.queue_edit(edit_key, chat_id, message_id, text, markup)
            return
        if message_id and force_send:
            self.store.queue_edit(f"card:{task['task_id']}:open:{update_id}", chat_id, message_id, text, markup)
            return
        new_key = f"card:{task['task_id']}:new"
        pending = self.store.db.execute(
            "SELECT logical_key FROM outbox WHERE state='queued' AND method='sendMessage' "
            "AND chat_id=? AND logical_key GLOB ? ORDER BY id DESC LIMIT 1",
            (chat_id, f"card:{task['task_id']}:*"),
        ).fetchone()
        if pending and self.store.replace_queued(pending["logical_key"], chat_id, text, markup):
            return
        send_key = new_key if not self.store.outbox_exists(new_key) else f"card:{task['task_id']}:send:{seq}:{kind or 'update'}"
        self.store.queue_message(send_key, chat_id, text, markup)

    def _show_files(self, update_id: int, chat_id: int, task_id: str) -> None:
        task = self.rpc.read("status", {"task_id": task_id})
        results = task.get("results") or []
        result_id = None
        if isinstance(results, list) and results:
            last = results[-1]
            if isinstance(last, dict):
                result_id = last.get("result_id")
        if not result_id and isinstance(task.get("result"), dict):
            result_id = task["result"].get("result_id")
        if not result_id:
            self.queue(f"update:{update_id}", chat_id, tr("No files.", "Файлов нет."))
            return
        command = f"ai-link artifacts {task_id} {result_id}"
        try:
            artifacts = self.rpc.read("artifacts", {"task_id": task_id, "result_id": result_id})
            if not isinstance(artifacts, list) or not all(isinstance(item, dict) for item in artifacts):
                raise ValueError("invalid artifact manifest")
        except Exception:
            self.queue(f"update:{update_id}", chat_id,
                       tr("Could not list files.", "Не удалось получить список файлов.") + "\n" + command)
            return
        if not artifacts:
            self.queue(f"update:{update_id}", chat_id, tr("No files.", "Файлов нет."))
            return
        shown = artifacts[:20]
        lines = [tr("Files: {count}", "Файлов: {count}", count=len(artifacts))]
        if len(shown) < len(artifacts):
            lines.append(tr("Showing the first 20.", "Показаны первые 20."))
        lines.append(command)
        lines.append(f'ai-link artifact {task_id} {result_id} "PATH" --output LOCAL_PATH')
        for item in shown:
            lines.append(views.inline_text(str(item.get("path") or item.get("name") or tr("file", "файл"))))
        self.queue(f"update:{update_id}", chat_id, "\n".join(lines))

    def recover_actions(self) -> None:
        for row in self.store.executing_actions():
            try:
                value = self.rpc.action(row)
                result = self._action_result(row, value)
            except UnavailableError as error:
                LOG.warning("owner action recovery deferred: %s", type(error).__name__)
                continue
            except Exception as error:
                result = tr("Action failed: ", "Действие не выполнено: ") + self._public_error(error)
                self.queue(
                    f"action:{row['nonce']}:recovery-failed",
                    row["chat_id"],
                    result,
                )
                self.store.finish_action(row["nonce"], "failed", result)
                LOG.warning("owner action recovery failed: %s", type(error).__name__)
                continue
            self.queue(f"action:{row['nonce']}:recovered", row["chat_id"], result)
            self.store.finish_action(row["nonce"], "done", result)

    @staticmethod
    def _validated_retry_page(
        value: Any, task_id: str, since_seq: int, minimum_task_seq: int,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
        if not isinstance(value, dict):
            raise ValueError("invalid watch page")
        task = value.get("task")
        task_seq = task.get("last_seq") if isinstance(task, dict) else None
        if (not isinstance(task, dict) or task.get("task_id") != task_id
                or not isinstance(task.get("status"), str) or not task["status"]
                or type(task_seq) is not int or task_seq < minimum_task_seq):
            raise ValueError("invalid watch task")
        events = value.get("events")
        next_seq = value.get("next_seq")
        if not isinstance(events, list) or len(events) > 512 or type(next_seq) is not int:
            raise ValueError("invalid watch page cursor")
        previous_seq = since_seq
        for event in events:
            if (not isinstance(event, dict) or event.get("task_id") != task_id
                    or not isinstance(event.get("event"), str) or not event["event"]
                    or type(event.get("seq")) is not int or event["seq"] <= previous_seq):
                raise ValueError("invalid watch event")
            previous_seq = event["seq"]
        if (next_seq < since_seq or next_seq > task_seq
                or (events and next_seq != previous_seq)
                or (not events and next_seq != since_seq)):
            raise ValueError("invalid watch page cursor")
        return task, events, next_seq

    def poll_watches(self) -> None:
        if time.monotonic() < self._watch_due:
            return
        self._watch_due = time.monotonic() + self.config.watch_interval
        chat_id = self.store.owner_chat_id()
        if chat_id is None:
            watches = self.store.watches()
            if not watches:
                watches = self.store.all_watches()
            if not watches:
                return
            chat_id = int(watches[0]["chat_id"])
        try:
            snapshot = self._list_tasks(include_terminal=True)
            tasks = {item["task_id"]: item for item in snapshot}
        except Exception as error:
            LOG.warning("watch snapshot deferred: %s", type(error).__name__)
            return
        user_id = next(iter(self.config.allowed_user_ids))
        quiet = not self.store.notifications_enabled()
        known = {row["task_id"]: row for row in self.store.all_watches()}
        cold_start = self._watch_baseline_pending
        for task in snapshot:
            if task["task_id"] in known:
                previous = known[task["task_id"]]
                if (not previous["enabled"] and previous["last_status"] in TERMINAL
                        and int(task["last_seq"]) > int(previous["last_seq"])
                        and task["status"] != previous["last_status"]):
                    # CLI retries revive the same ID outside this bot. Preserve
                    # its card and old cursor so the normal loop renders it.
                    self.store.update_watch(task["task_id"], previous["last_seq"],
                                            previous["last_status"], terminal=False)
                continue
            if task.get("status") in TERMINAL:
                # A restart must not replay the whole terminal ledger. Persist
                # the first complete snapshot as a silent baseline; tasks that
                # appear terminal after that snapshot are still announced.
                with self.store.tx():
                    self.store.watch(task, chat_id)
                    self.store.update_watch(
                        task["task_id"], int(task["last_seq"]), str(task["status"]), terminal=True,
                    )
                    kind = views.semantic_kind(None, task)
                    if not cold_start and views.notify_allowed(kind, quiet=quiet):
                        self._render_card(
                            0, user_id, chat_id, task, force_send=False,
                            snapshot=snapshot, kind=kind or "update",
                        )
                known[task["task_id"]] = None
                continue
            if self.store.watch_count() >= 64:
                break
            self.store.watch(task, chat_id)
        candidates = []
        for task_id, previous in known.items():
            task = tasks.get(task_id)
            if (previous is None or previous["enabled"]
                    or previous["last_status"] != "failed" or task is None
                    or task.get("status") != "failed"
                    or int(task.get("last_seq") or 0) <= int(previous["last_seq"])):
                continue
            cursor_key = f"card:{task_id}:edit:{previous['last_seq']}:failed"
            if self.store.db.execute(
                "SELECT 1 FROM outbox WHERE logical_key=? AND state='queued'", (cursor_key,),
            ).fetchone():
                continue
            candidates.append((int(task["last_seq"]), task_id, previous, task))
        if candidates:
            candidates.sort(key=lambda item: (-item[0], item[1]))
            start = next((index + 1 for index, item in enumerate(candidates)
                          if item[1] == self._watch_recovery_after), 0) % len(candidates)
            _, task_id, previous, snapshot_task = candidates[start]
            self._watch_recovery_after = task_id
            since_seq = int(previous["last_seq"])
            try:
                page = self.rpc.read("watch", {
                    "task_id": task_id, "since_seq": since_seq, "timeout_seconds": 0,
                })
                page_task, events, next_seq = self._validated_retry_page(
                    page, task_id, since_seq, int(snapshot_task["last_seq"]),
                )
            except Exception as error:
                LOG.warning("watch retry history deferred: %s", type(error).__name__)
            else:
                if any(event["event"] == "task_retry_requested" for event in events):
                    self.store.update_watch(task_id, since_seq, "failed", terminal=False)
                    tasks[task_id] = page_task
                elif next_seq > since_seq:
                    self.store.set_watch_cursor(task_id, next_seq, "failed")
        self._watch_baseline_pending = False
        for row in self.store.watches():
            try:
                fresh = row["task_id"] not in known
                task = tasks.get(row["task_id"])
                if task is None:
                    task = self.rpc.read("status", {"task_id": row["task_id"]})
                    if views.is_grok(task):
                        self.store.update_watch(row["task_id"], int(task["last_seq"]), str(task["status"]), terminal=True)
                        continue
                seq, status = int(task["last_seq"]), str(task["status"])
                previous = None if fresh else row["last_status"]
                kind = views.semantic_kind(previous, task)
                changed = fresh or seq != row["last_seq"] or status != row["last_status"]
                # Notification policy controls new messages, not freshness of
                # an existing card. Keep it current even when status remains
                # running or notifications are quiet. One elapsed-time refresh
                # per minute; the existing outbox key deduplicates repeats.
                refresh = status not in TERMINAL and self.store.card_message_id(task["task_id"]) is not None
                # Terminal outbox and cursor must commit together. Active
                # cards may create actions with their own transaction or ping RPC.
                with self.store.tx() if status in TERMINAL else nullcontext():
                    if (changed and views.notify_allowed(kind, quiet=quiet)) or refresh:
                        self._render_card(
                            0,
                            user_id,
                            row["chat_id"],
                            task,
                            force_send=False,
                            snapshot=snapshot,
                            kind=kind or f"refresh-{int(time.time()) // 60}",
                        )
                    self.store.update_watch(row["task_id"], seq, status, terminal=status in TERMINAL)
                    if kind:
                        self.store.set_watch_cursor(row["task_id"], seq, status, kind=kind)
            except Exception as error:
                LOG.warning("watch poll deferred: %s", type(error).__name__)

    def drain_outbox(self) -> None:
        remaining = self.config.max_outbound_per_tick
        while remaining:
            rows = self.store.next_messages(remaining)
            if not rows:
                return
            remaining -= len(rows)
            self._send_queued_messages(rows)

    def _send_queued_messages(self, rows: list[sqlite3.Row]) -> None:
        for row in rows:
            if not self.store.mark_attempting(row["id"]):
                continue
            try:
                payload = json.loads(row["payload"])
                if row["method"] == "editMessageText":
                    message_id = self.api.edit_message(payload)
                else:
                    message_id = self.api.send_message(payload)
            except TelegramError as error:
                if error.retryable and error.retry_after > 0:
                    self.store.mark_retry(row["id"], min(max(error.retry_after, 1), 300))
                elif error.missing_message and row["method"] == "editMessageText":
                    with self.store.tx():
                        self.store.mark_uncertain(row["id"])
                        self._replace_missing(row, payload)
                else:
                    self.store.mark_uncertain(row["id"])
                continue
            with self.store.tx():
                self.store.mark_sent(row["id"], message_id)
                self._remember_outbound(row["logical_key"], row["chat_id"], message_id)

    def _replace_missing(self, row: sqlite3.Row, payload: dict[str, Any]) -> None:
        key, chat = row["logical_key"], row["chat_id"]
        if key.startswith("home:"):
            if self.store.home_message_id(chat) != payload["message_id"]:
                return
            self.store.set_home_message_id(chat, None)
        elif key.startswith("card:"):
            task_id = key.split(":")[1]
            if self.store.card_message_id(task_id) != payload["message_id"]:
                return
            self.store.remember_card(task_id, None)
            # Startup quarantines old :edit: keys. This is a new send.
            key = f"card:{task_id}"
        else:
            return
        self.store.queue_message(f"{key}:replace:{row['id']}", chat, payload["text"], payload.get("reply_markup"))

    def _remember_outbound(self, logical_key: str, chat_id: int, message_id: int | None) -> None:
        if not message_id:
            return
        if logical_key.startswith("home:"):
            self.store.set_home_message_id(chat_id, message_id)
            return
        if logical_key.startswith("card:"):
            parts = logical_key.split(":")
            if len(parts) >= 2:
                self.store.remember_card(parts[1], message_id)

    def run_once(self) -> None:
        self.recover_actions()
        self.store.prune_expired_ui()
        with self._idle():
            updates = self.api.updates(
                self.store.offset(), self.config.max_updates_per_poll, self.config.poll_timeout)
        retry = self.store.next_reply()
        valid = (item for item in updates if isinstance(item, dict) and type(item.get("update_id")) is int)
        for update in sorted(valid, key=lambda item: item["update_id"]):
            self.process_update(update)
            self.drain_outbox()
        if retry is not None:
            self._process_reply(dict(retry))
        self.poll_watches()
        self.drain_outbox()

    def run(self) -> None:
        self.verify_identity()
        self.recover_actions()
        quarantined, removed = self.store.startup_maintenance()
        if quarantined or removed:
            LOG.info(
                "startup maintenance: quarantined_card_edits=%d expired_ui_removed=%d",
                quarantined,
                removed,
            )
        self.drain_outbox()
        try:
            self._serve()
        except _Stopped:
            pass

    def _serve(self) -> None:
        while not self.stop:
            try:
                self.run_once()
                self._backoff = 1
            except TelegramError as error:
                if error.conflict:
                    raise RuntimeError("another getUpdates consumer is active; refusing split-brain") from error
                with self._idle():
                    time.sleep(min(max(error.retry_after, self._backoff), 60))
                self._backoff = min(self._backoff * 2, 60)

    @contextmanager
    def _idle(self) -> Iterator[None]:
        """Waiting only: a stop may cut it short. Updates not read yet come again after the restart."""
        self._waiting = True
        try:
            if self.stop:
                raise _Stopped
            yield
        finally:
            self._waiting = False

    def request_stop(self, *_args: Any) -> None:
        self.stop = True
        if self._waiting:
            # The coordinator waits for this process at every restart: 70 s for one long poll.
            raise _Stopped

    @staticmethod
    def _public_error(error: Exception) -> str:
        if isinstance(error, (ValueError, StoreError, AiLinkError)):
            return str(error)[:1000]
        return tr("internal error; details were logged without secrets", "внутренняя ошибка; подробности без секретов записаны в журнал")

    @staticmethod
    def help_text() -> str:
        return tr(
            "Fleet Marshal · Tasks\n\n"
            "One screen and task cards with buttons. "
            "Confirm starts, stops, and replies directly on the card.\n\n"
            "/start — home screen\n"
            "/cleanup — blocked cleanups\n"
            "/off · /on — quiet mode (questions, approval requests, errors, and results still arrive)\n\n"
            "Commands that take a task ID are available for debugging. "
            "The console hides Grok tasks. Task creation is available through the CLI.",
            "Маршал · задачи\n\n"
            "Один экран и карточки с кнопками. "
            "Запуск, остановка и ответы подтверждаются на месте — копировать номера не нужно.\n\n"
            "/start — главный экран\n"
            "/cleanup — заблокированные уборки\n"
            "/off · /on — тихий режим (вопросы, одобрение, ошибки и итог всё равно придут)\n\n"
            "Служебные команды с номером задачи остаются для отладки. "
            "Grok здесь не показывается. Новую задачу с телефона пока поставить нельзя.",
        )


def install_signal_handlers(bot: OwnerBot) -> None:
    signal.signal(signal.SIGTERM, bot.request_stop)
    signal.signal(signal.SIGINT, bot.request_stop)
