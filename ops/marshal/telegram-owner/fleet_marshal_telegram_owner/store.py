"""SQLite state for update offsets, opaque actions, watches and delivery."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import stat
import time
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Iterator

from .views import tr


class StoreError(RuntimeError):
    pass


# Bump whenever older cards no longer show everything needed for consent.
APPROVAL_VIEW_VERSION = 2

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS processed_updates(
  update_id INTEGER PRIMARY KEY, processed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reply_drafts(
  update_id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  chat_id INTEGER NOT NULL,
  task_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  question_id TEXT,
  answer_text TEXT NOT NULL,
  not_before INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  logical_key TEXT NOT NULL UNIQUE,
  chat_id INTEGER NOT NULL,
  method TEXT NOT NULL CHECK(method IN ('sendMessage','editMessageText')),
  payload TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('queued','attempting','sent','uncertain')),
  attempts INTEGER NOT NULL DEFAULT 0,
  not_before INTEGER NOT NULL DEFAULT 0,
  message_id INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  after_key TEXT
);
CREATE TABLE IF NOT EXISTS pending_actions(
  nonce TEXT PRIMARY KEY,
  source_update_id INTEGER NOT NULL UNIQUE,
  action TEXT NOT NULL CHECK(action IN ('approve','answer','cancel','retry','tell','interrupt','cleanup_retry','salvage')),
  user_id INTEGER NOT NULL,
  chat_id INTEGER NOT NULL,
  task_id TEXT NOT NULL,
  packet_sha256 TEXT NOT NULL,
  expected_seq INTEGER NOT NULL,
  expected_status TEXT NOT NULL,
  question_id TEXT,
  answer_text TEXT,
  request_id TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('pending','executing','done','cancelled','expired','failed')),
  expires_at INTEGER NOT NULL,
  result TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS watches(
  task_id TEXT PRIMARY KEY,
  chat_id INTEGER NOT NULL,
  last_seq INTEGER NOT NULL,
  last_status TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
  updated_at INTEGER NOT NULL,
  message_id INTEGER,
  last_kind TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ui_actions(
  nonce TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  chat_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
"""


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._prepare_path()
        self.db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._migrate()
        os.chmod(self.path, 0o600)
        info = self.path.stat()
        if info.st_uid != os.getuid() or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode):
            raise StoreError("owner bot state is not a private single-link regular file")
        self.db.execute("UPDATE outbox SET state='uncertain', updated_at=? WHERE state='attempting'", (int(time.time()),))

    def _migrate(self) -> None:
        actions_sql = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='pending_actions'"
        ).fetchone()[0]
        if any(f"'{action}'" not in actions_sql for action in ("tell", "interrupt", "cleanup_retry", "salvage")):
            # SQLite cannot amend a CHECK. Rebuild the same logical table
            # atomically, preserving outstanding confirmations and request IDs.
            with self.tx() as db:
                replacement = SCHEMA.split("CREATE TABLE IF NOT EXISTS pending_actions(", 1)[1].split(";", 1)[0]
                replacement = "CREATE TABLE pending_actions_migrated(" + replacement
                db.execute(replacement)
                db.execute("INSERT INTO pending_actions_migrated SELECT * FROM pending_actions")
                db.execute("DROP TABLE pending_actions")
                db.execute("ALTER TABLE pending_actions_migrated RENAME TO pending_actions")
        # Add after rebuilding legacy CHECK constraints. Unversioned buttons
        # may have shown only the first eight paths, even for the same packet.
        action_cols = {row[1] for row in self.db.execute("PRAGMA table_info(pending_actions)")}
        if "approval_view" not in action_cols:
            self.db.execute("ALTER TABLE pending_actions ADD COLUMN approval_view INTEGER")
        # Run before recovery, which could otherwise dispatch a claimed action
        # for the first time after a crash.
        self.db.execute(
            "UPDATE pending_actions SET state='expired', updated_at=? "
            "WHERE action='approve' AND state IN ('pending','executing') AND approval_view IS NOT ?",
            (int(time.time()), APPROVAL_VIEW_VERSION),
        )
        watch_cols = {row[1] for row in self.db.execute("PRAGMA table_info(watches)")}
        if "message_id" not in watch_cols:
            self.db.execute("ALTER TABLE watches ADD COLUMN message_id INTEGER")
        if "last_kind" not in watch_cols:
            self.db.execute("ALTER TABLE watches ADD COLUMN last_kind TEXT NOT NULL DEFAULT ''")
        sql = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='outbox'"
        ).fetchone()
        if sql and "editMessageText" not in (sql["sql"] or ""):
            self.db.executescript(
                """
                CREATE TABLE outbox_migrated(
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  logical_key TEXT NOT NULL UNIQUE,
                  chat_id INTEGER NOT NULL,
                  method TEXT NOT NULL CHECK(method IN ('sendMessage','editMessageText')),
                  payload TEXT NOT NULL,
                  state TEXT NOT NULL CHECK(state IN ('queued','attempting','sent','uncertain')),
                  attempts INTEGER NOT NULL DEFAULT 0,
                  not_before INTEGER NOT NULL DEFAULT 0,
                  message_id INTEGER,
                  created_at INTEGER NOT NULL,
                  updated_at INTEGER NOT NULL
                );
                INSERT INTO outbox_migrated SELECT * FROM outbox;
                DROP TABLE outbox;
                ALTER TABLE outbox_migrated RENAME TO outbox;
                """
            )
        outbox_cols = {row[1] for row in self.db.execute("PRAGMA table_info(outbox)")}
        if "after_key" not in outbox_cols:
            self.db.execute("ALTER TABLE outbox ADD COLUMN after_key TEXT")

    def _prepare_path(self) -> None:
        parent = self.path.parent
        if parent.is_symlink() or self.path.is_symlink():
            raise StoreError("refusing symlink owner bot state")
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(parent, 0o700)
        info = parent.stat()
        if info.st_uid != os.getuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise StoreError("owner bot state directory is not private")

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield self.db
        except Exception:
            self.db.execute("ROLLBACK")
            raise
        else:
            self.db.execute("COMMIT")

    def offset(self) -> int | None:
        row = self.db.execute("SELECT value FROM meta WHERE key='next_update_id'").fetchone()
        return int(row["value"]) if row else None

    def update_seen(self, update_id: int) -> bool:
        return self.db.execute("SELECT 1 FROM processed_updates WHERE update_id=?", (update_id,)).fetchone() is not None

    def finish_update(self, update_id: int, *, draft: dict[str, Any] | None = None) -> None:
        now = int(time.time())
        with self.tx() as db:
            if draft is not None:
                # Transfer ownership of the text and its original destination
                # from Telegram to the local inbox in the same commit as offset.
                db.execute(
                    "INSERT INTO reply_drafts(update_id,user_id,chat_id,task_id,kind,question_id,answer_text) "
                    "VALUES(:update_id,:user_id,:chat_id,:task_id,:kind,:question_id,:answer_text)",
                    {**draft, "update_id": update_id},
                )
                self.set_reply_pending(None)
            db.execute("INSERT OR IGNORE INTO processed_updates VALUES(?,?)", (update_id, now))
            current = db.execute("SELECT value FROM meta WHERE key='next_update_id'").fetchone()
            next_id = max(update_id + 1, int(current["value"]) if current else 0)
            db.execute(
                "INSERT INTO meta(key,value) VALUES('next_update_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(next_id),),
            )
            db.execute("DELETE FROM processed_updates WHERE update_id < ?", (max(0, update_id - 4096),))

    def next_reply(self) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM reply_drafts WHERE not_before<=? ORDER BY not_before,update_id LIMIT 1",
            (int(time.time()),),
        ).fetchone()

    def defer_reply(self, update_id: int) -> None:
        self.db.execute("UPDATE reply_drafts SET not_before=? WHERE update_id=?", (int(time.time()) + 30, update_id))

    def finish_reply(self, update_id: int) -> None:
        self.db.execute("DELETE FROM reply_drafts WHERE update_id=?", (update_id,))

    def setting(self, key: str, default: str | None = None) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        self.db.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def notifications_enabled(self) -> bool:
        return self.setting("notifications", "on") == "on"

    def prune_expired_ui(self, *, now: int | None = None, force: bool = False) -> int:
        current = int(time.time()) if now is None else int(now)
        previous = self.setting("ui_gc_at", "0")
        if not force and previous and current - int(previous) < 3600:
            return 0
        with self.tx() as db:
            removed = db.execute(
                "DELETE FROM ui_actions WHERE expires_at < ?",
                (current,),
            ).rowcount
            db.execute(
                "INSERT INTO meta(key,value) VALUES('ui_gc_at',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(current),),
            )
        return int(removed)

    def startup_maintenance(self, *, now: int | None = None) -> tuple[int, int]:
        """Keep unsent current terminal cards; quarantine stale edits and prune UI."""
        current = int(time.time()) if now is None else int(now)
        with self.tx() as db:
            quarantined = db.execute(
                "UPDATE outbox SET state='uncertain',updated_at=? "
                "WHERE state='queued' AND logical_key LIKE 'card:%:edit:%' "
                "AND NOT (attempts=0 AND EXISTS ("
                "SELECT 1 FROM watches w WHERE w.last_status IN ('completed','failed','cancelled') "
                "AND outbox.logical_key='card:' || w.task_id || ':edit:' || w.last_seq || ':' || w.last_status "
                "AND outbox.chat_id=w.chat_id "
                "AND CASE WHEN json_valid(outbox.payload) THEN "
                "json_extract(outbox.payload,'$.chat_id')=w.chat_id AND "
                "json_extract(outbox.payload,'$.message_id')=w.message_id END))",
                (current,),
            ).rowcount
            removed = db.execute(
                "DELETE FROM ui_actions WHERE expires_at < ?",
                (current,),
            ).rowcount
            db.execute(
                "INSERT INTO meta(key,value) VALUES('ui_gc_at',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(current),),
            )
        return int(quarantined), int(removed)

    def queue_message(self, logical_key: str, chat_id: int, text: str, reply_markup: dict[str, Any] | None = None) -> None:
        self._queue(logical_key, chat_id, "sendMessage", {"chat_id": chat_id, "text": text[:4096]}, reply_markup)

    def queue_ordered_messages(
        self, key: str, chat_id: int, chunks: list[str], reply_markup: dict[str, Any] | None,
    ) -> None:
        """Publish the controls only after Telegram confirms every text chunk."""
        with self.tx():
            previous = None
            for index, chunk in enumerate(chunks):
                logical_key = f"{key}:{index}"
                self._queue(
                    logical_key, chat_id, "sendMessage", {"chat_id": chat_id, "text": chunk},
                    reply_markup if index == len(chunks) - 1 else None, after_key=previous,
                )
                previous = logical_key

    def replace_queued(
        self,
        logical_key: str,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> bool:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text[:4096]}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        now = int(time.time())
        cursor = self.db.execute(
            "UPDATE outbox SET payload=?, updated_at=? WHERE logical_key=? AND state='queued'",
            (json.dumps(payload, ensure_ascii=False, separators=(",", ":")), now, logical_key),
        )
        return cursor.rowcount == 1

    def outbox_exists(self, logical_key: str) -> bool:
        return self.db.execute("SELECT 1 FROM outbox WHERE logical_key=?", (logical_key,)).fetchone() is not None

    def queue_edit(
        self,
        logical_key: str,
        chat_id: int,
        message_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        self._queue(
            logical_key,
            chat_id,
            "editMessageText",
            {"chat_id": chat_id, "message_id": message_id, "text": text[:4096]},
            reply_markup,
        )

    def _queue(
        self,
        logical_key: str,
        chat_id: int,
        method: str,
        payload: dict[str, Any],
        reply_markup: dict[str, Any] | None,
        *,
        after_key: str | None = None,
    ) -> None:
        if reply_markup:
            payload["reply_markup"] = reply_markup
        now = int(time.time())
        self.db.execute(
            "INSERT OR IGNORE INTO outbox(logical_key,chat_id,method,payload,state,created_at,updated_at,after_key) "
            "VALUES(?,?,?,?,'queued',?,?,?)",
            (logical_key, chat_id, method, json.dumps(payload, ensure_ascii=False, separators=(",", ":")), now, now, after_key),
        )

    def next_messages(self, limit: int) -> list[sqlite3.Row]:
        # Card edits are snapshots, not events: replaying every elapsed-time
        # refresh can keep the visible card minutes behind the actual result.
        # Coalesce only queued edits of the same Telegram message. Keep sends,
        # in-flight/uncertain deliveries and other messages untouched. As in
        # startup_maintenance, uncertain is a permanent quarantine: no replay.
        # The bot has one sequential sender and calls this outside transactions.
        with self.tx() as db:
            groups: dict[tuple[int, int], list[sqlite3.Row]] = {}
            for row in db.execute(
                "SELECT * FROM outbox WHERE state='queued' "
                "AND method='editMessageText' AND logical_key GLOB 'card:*' ORDER BY id"
            ):
                try:
                    payload = json.loads(row["payload"])
                    message_id = payload["message_id"]
                    if (type(message_id) is not int or message_id <= 0
                            or payload.get("chat_id") != row["chat_id"]):
                        continue
                except (ValueError, TypeError, KeyError):
                    continue
                groups.setdefault((row["chat_id"], message_id), []).append(row)
            for rows in groups.values():
                if len(rows) < 2:
                    continue
                # Do not evade Telegram's retry_after by replacing an edit.
                db.execute("UPDATE outbox SET not_before=? WHERE id=?",
                           (max(row["not_before"] for row in rows), rows[-1]["id"]))
                db.executemany(
                    "UPDATE outbox SET state='uncertain',updated_at=? WHERE id=? AND state='queued'",
                    [(int(time.time()), row["id"]) for row in rows[:-1]],
                )
        return list(self.db.execute(
            "SELECT * FROM outbox AS item WHERE state='queued' AND not_before<=? "
            "AND (after_key IS NULL OR EXISTS (SELECT 1 FROM outbox AS predecessor "
            "WHERE predecessor.logical_key=item.after_key AND predecessor.state='sent')) "
            "ORDER BY id LIMIT ?",
            (int(time.time()), limit),
        ))

    def mark_attempting(self, row_id: int) -> bool:
        now = int(time.time())
        cursor = self.db.execute(
            "UPDATE outbox SET state='attempting', attempts=attempts+1, updated_at=? WHERE id=? AND state='queued'",
            (now, row_id),
        )
        return cursor.rowcount == 1

    def mark_sent(self, row_id: int, message_id: int | None) -> None:
        self.db.execute("UPDATE outbox SET state='sent',message_id=?,updated_at=? WHERE id=? AND state='attempting'", (message_id, int(time.time()), row_id))

    def mark_retry(self, row_id: int, delay: int) -> None:
        now = int(time.time())
        self.db.execute("UPDATE outbox SET state='queued',not_before=?,updated_at=? WHERE id=? AND state='attempting'", (now + delay, now, row_id))

    def mark_uncertain(self, row_id: int) -> None:
        self.db.execute("UPDATE outbox SET state='uncertain',updated_at=? WHERE id=?", (int(time.time()), row_id))

    def create_action(self, *, source_update_id: int, action: str, user_id: int, chat_id: int, task: dict[str, Any], question_id: str | None = None, answer_text: str | None = None, ttl: int = 600) -> sqlite3.Row:
        now = int(time.time())
        nonce = secrets.token_urlsafe(12)
        request_id = f"req-{uuid.uuid4()}"
        # A draft, its confirmation and its action must transition atomically.
        with (nullcontext(self.db) if self.db.in_transaction else self.tx()) as db:
            db.execute(
                "INSERT OR IGNORE INTO pending_actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,NULL,?,?,?)",
                (nonce, source_update_id, action, user_id, chat_id, task["task_id"], task["packet_sha256"], int(task["last_seq"]), task["status"], question_id, answer_text, request_id, now + ttl, now, now,
                 APPROVAL_VIEW_VERSION if action == "approve" else None),
            )
            row = db.execute(
                "SELECT * FROM pending_actions WHERE source_update_id=?",
                (source_update_id,),
            ).fetchone()
            if row is None:  # pragma: no cover - SQLite invariant
                raise StoreError("owner action was not persisted")
        return row

    def action(self, nonce: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM pending_actions WHERE nonce=?", (nonce,)).fetchone()
        if row is None:
            raise StoreError(tr("unknown owner action", "неизвестное действие"))
        return row

    def claim_action(self, nonce: str, user_id: int, chat_id: int) -> sqlite3.Row:
        now = int(time.time())
        with self.tx() as db:
            row = db.execute("SELECT * FROM pending_actions WHERE nonce=?", (nonce,)).fetchone()
            if row is None or row["user_id"] != user_id or row["chat_id"] != chat_id:
                raise StoreError(tr("owner action does not belong to this chat", "действие принадлежит другому чату"))
            if (row["action"] == "approve" and row["state"] != "done"
                    and row["approval_view"] != APPROVAL_VIEW_VERSION):
                raise StoreError(tr("Reopen the task card to review the full scope before approving.",
                                    "Открой карточку задачи заново и проверь все пути перед одобрением."))
            if row["expires_at"] < now and row["state"] == "pending":
                db.execute("UPDATE pending_actions SET state='expired',updated_at=? WHERE nonce=?", (now, nonce))
                raise StoreError(tr("owner action expired", "срок подтверждения действия истёк"))
            if row["state"] == "pending":
                db.execute("UPDATE pending_actions SET state='executing',updated_at=? WHERE nonce=?", (now, nonce))
            elif row["state"] not in {"executing", "done"}:
                raise StoreError(f"owner action is {row['state']}")
        return self.action(nonce)

    def finish_action(self, nonce: str, state: str, result: str) -> None:
        if state not in {"done", "failed", "cancelled"}:
            raise StoreError("invalid terminal action state")
        self.db.execute("UPDATE pending_actions SET state=?,result=?,updated_at=? WHERE nonce=?", (state, result[:8192], int(time.time()), nonce))

    def executing_actions(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM pending_actions WHERE state='executing' ORDER BY created_at"))

    def watch(self, task: dict[str, Any], chat_id: int) -> None:
        self.db.execute(
            "INSERT INTO watches(task_id,chat_id,last_seq,last_status,enabled,updated_at,message_id,last_kind) "
            "VALUES(?,?,?,?,1,?,?,'') ON CONFLICT(task_id) DO UPDATE SET "
            "chat_id=excluded.chat_id,last_seq=excluded.last_seq,last_status=excluded.last_status,"
            "enabled=1,updated_at=excluded.updated_at",
            (task["task_id"], chat_id, int(task["last_seq"]), task["status"], int(time.time()),
             self.card_message_id(task["task_id"])),
        )
        self.db.execute("DELETE FROM meta WHERE key=?", (f"unwatched_card:{task['task_id']}",))

    def card_message_id(self, task_id: str) -> int | None:
        # A disabled (terminal) watch still owns its card. Opening from a list
        # can precede the first poll, so preserve that ID until watch() adopts it.
        row = self.db.execute("SELECT message_id FROM watches WHERE task_id=?", (task_id,)).fetchone()
        if row is not None:
            return row["message_id"]
        raw = self.setting(f"unwatched_card:{task_id}")
        return int(raw) if raw else None

    def remember_card(self, task_id: str, message_id: int | None, kind: str = "") -> None:
        updated = self.db.execute(
            "UPDATE watches SET message_id=?, last_kind=CASE WHEN ?='' THEN last_kind ELSE ? END, updated_at=? WHERE task_id=?",
            (message_id, kind, kind, int(time.time()), task_id),
        )
        if not updated.rowcount:
            self.set_setting(f"unwatched_card:{task_id}", str(message_id or ""))

    def set_watch_cursor(self, task_id: str, seq: int, status: str, *, kind: str = "") -> None:
        self.db.execute(
            "UPDATE watches SET last_seq=?, last_status=?, last_kind=CASE WHEN ?='' THEN last_kind ELSE ? END, updated_at=? WHERE task_id=?",
            (seq, status, kind, kind, int(time.time()), task_id),
        )

    def create_ui(self, *, user_id: int, chat_id: int, kind: str, payload: dict[str, Any], ttl: int = 1800) -> str:
        nonce = secrets.token_urlsafe(12)
        now = int(time.time())
        # Rendering can share an atomic transaction with its watch cursor.
        # run_once performs GC separately; never open a nested BEGIN here.
        if not self.db.in_transaction:
            self.prune_expired_ui(now=now)
        self.db.execute(
            "INSERT INTO ui_actions VALUES(?,?,?,?,?,?,?)",
            (nonce, user_id, chat_id, kind, json.dumps(payload, ensure_ascii=False, separators=(",", ":")), now + ttl, now),
        )
        return nonce

    def ui_action(self, nonce: str, user_id: int, chat_id: int) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM ui_actions WHERE nonce=?", (nonce,)).fetchone()
        if row is None or row["user_id"] != user_id or row["chat_id"] != chat_id:
            raise StoreError(tr("unknown owner button", "неизвестная кнопка"))
        if row["expires_at"] < int(time.time()):
            raise StoreError(tr("button expired", "кнопка устарела"))
        return {
            "kind": row["kind"],
            "payload": json.loads(row["payload"]),
        }

    def next_source_id(self) -> int:
        raw = self.setting("synthetic_source_id", "1000000000000")
        value = int(raw or 1000000000000)
        self.set_setting("synthetic_source_id", str(value + 1))
        return value

    def reply_pending(self) -> dict[str, Any] | None:
        raw = self.setting("reply_pending")
        if not raw:
            return None
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(value, dict):
            return None
        expires = value.get("expires_at")
        if isinstance(expires, (int, float)) and expires < time.time():
            self.set_reply_pending(None)
            return None
        return value

    def set_reply_pending(self, payload: dict[str, Any] | None) -> None:
        if payload is None:
            self.set_setting("reply_pending", "")
            return
        self.set_setting("reply_pending", json.dumps(payload, ensure_ascii=False, separators=(",", ":")))

    def owner_chat_id(self) -> int | None:
        raw = self.setting("owner_chat_id")
        return int(raw) if raw and raw.isdigit() else None

    def remember_owner_chat(self, chat_id: int) -> None:
        self.set_setting("owner_chat_id", str(chat_id))

    def home_message_id(self, chat_id: int) -> int | None:
        raw = self.setting(f"home_message_id:{chat_id}")
        return int(raw) if raw and raw.isdigit() else None

    def set_home_message_id(self, chat_id: int, message_id: int | None) -> None:
        if message_id is None:
            self.set_setting(f"home_message_id:{chat_id}", "")
            return
        self.set_setting(f"home_message_id:{chat_id}", str(message_id))

    def pending_action_for(self, task_id: str, action: str) -> sqlite3.Row | None:
        row = self.db.execute(
            "SELECT * FROM pending_actions WHERE task_id=? AND action=? AND state='pending' ORDER BY created_at DESC LIMIT 1",
            (task_id, action),
        ).fetchone()
        if row is None:
            return None
        if int(row["expires_at"]) < int(time.time()):
            self.db.execute(
                "UPDATE pending_actions SET state='expired', updated_at=? WHERE nonce=?",
                (int(time.time()), row["nonce"]),
            )
            return None
        return row

    def unwatch(self, task_id: str) -> bool:
        return self.db.execute("UPDATE watches SET enabled=0,updated_at=? WHERE task_id=? AND enabled=1", (int(time.time()), task_id)).rowcount == 1

    def watches(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM watches WHERE enabled=1 ORDER BY task_id"))

    def all_watches(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM watches ORDER BY task_id"))

    def watch_count(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM watches WHERE enabled=1").fetchone()[0])

    def update_watch(self, task_id: str, seq: int, status: str, *, terminal: bool) -> None:
        self.db.execute("UPDATE watches SET last_seq=?,last_status=?,enabled=?,updated_at=? WHERE task_id=?", (seq, status, 0 if terminal else 1, int(time.time()), task_id))
