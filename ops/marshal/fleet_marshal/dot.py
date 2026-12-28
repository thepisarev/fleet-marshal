"""Policy and wire contract for personal-agent messages."""

import datetime as dt
import json
import os
import re
import stat
from pathlib import Path

from .dot_worker import (
    DOT_APPROVED_MODE, DOT_EXPIRED_LOGIN, DOT_REFERENCE_MODE, DOT_SEND_SECONDS, DOT_WIRE_VERSION,
    MISSING_LOGIN, PROTOCOL_ERROR as DOT_PROTOCOL_ERROR, DotError, end_signature, validate_message,
)
from .errors import AiLinkError
from .util import canonical_json, check_text, parse_iso

DOT_POLICY = Path("/etc/ai-link/dot-policy.json")
DOT_HOURLY_LIMIT = 20
DOT_DEFAULT_WAIT = 300
DOT_MIN_WAIT = 30
DOT_MAX_WAIT = 1800
# Include the worker's alarm margin and a cold SSH route with fallback.
DOT_SEND_SSH_SECONDS = DOT_SEND_SECONDS + 55
DOT_SEND_RPC_SECONDS = DOT_SEND_SSH_SECONDS + 25  # Also includes broker admission.
DOT_UNSENT = 69
DOT_PENDING = 75
DOT_APPROVAL_TTL = dt.timedelta(minutes=30)
DOT_AUTO_REPLAY_TTL = dt.timedelta(minutes=5)
DOT_AUTO_REQUEST_PREFIX = "areq-d07a"
DOT_AUTO_REQUEST = re.compile(DOT_AUTO_REQUEST_PREFIX + r"[0-9a-f]{28}")
DOT_APPROVAL_EXPIRED = "Срок одобрения Dot истёк (30 минут)"
DOT_AMBIGUOUS = "Ответ не удалось однозначно связать"
DOT_NOTICES = {
    "expired_login": DOT_EXPIRED_LOGIN,
    "ambiguous": DOT_AMBIGUOUS,
    "protocol": DOT_PROTOCOL_ERROR,
}
DOT_FIELDS = frozenset({"dot_wait", "dot_reply_to", "dot_category", "dot_session", "dot_request_sha256"})
DOT_MODE_FIELD = "dot_approval_mode"
DOT_MODES = {"reference": DOT_REFERENCE_MODE, "owner": DOT_APPROVED_MODE}
DOT_VERBS = frozenset({"dot-send", "dot-poll"})
CATEGORY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
REPLY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")


def options(text, wait, reply_to, category, *, legacy=False, stored=False):
    if legacy:
        # Old packets may contain text that the current worker would refuse.
        check_text(text, "Dot message", max_bytes=16000, allow_newlines=True)
        if len(text) > 4000 or not text.strip():
            raise AiLinkError("Сообщение Dot должно содержать от 1 до 4000 символов")
    else:
        try:
            validate_message(text)
        except DotError as error:
            raise AiLinkError(str(error)) from None
    min_wait = 1 if stored else DOT_MIN_WAIT
    if type(wait) is not int or not min_wait <= wait <= DOT_MAX_WAIT:
        raise AiLinkError(f"Dot --wait должен быть от {min_wait} до {DOT_MAX_WAIT} секунд")
    if reply_to is not None and (not isinstance(reply_to, str) or not REPLY_RE.fullmatch(reply_to)):
        raise AiLinkError("Некорректный параметр Dot --reply-to")
    if category is not None:
        check_text(category, "Dot --category", max_bytes=256)
        if len(category) > 64:
            raise AiLinkError("Категория Dot должна содержать не больше 64 символов")
    return {"dot_wait": wait, "dot_reply_to": reply_to, "dot_category": category}


def policy_categories(path=None):
    """Missing, malformed or writable policy always requires human approval."""
    path = DOT_POLICY if path is None else Path(path)
    try:
        parent = path.parent.stat()
        if parent.st_uid != 0 or parent.st_mode & 0o022:
            return frozenset()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
                    or info.st_mode & 0o022 or info.st_nlink != 1):
                return frozenset()
            raw = source.read(16385)
        value = json.loads(raw) if len(raw) <= 16384 else None
        if not isinstance(value, dict) or set(value) != {"auto_categories"}:
            return frozenset()
        allowed = value["auto_categories"]
        if not isinstance(allowed, list) or not all(
            isinstance(item, str) and CATEGORY_RE.fullmatch(item) for item in allowed
        ):
            return frozenset()
        return frozenset(allowed).intersection({"reference"})
    except (OSError, ValueError, RecursionError):
        return frozenset()


def signed_message(packet):
    task = packet["task_id"]
    attribution = f"{packet['repo']} · {packet['dot_session']} · {task}"
    mode = packet.get(DOT_MODE_FIELD)
    if mode is None:
        # Retain the worker journal's original digest for recovery.
        return f"[Маршал · {attribution}]\n{packet['prompt']}"
    return f"[Маршал · {DOT_MODES[mode]} · {attribution}]\n{packet['prompt']}\n{end_signature(task)}"


def send_payload(packet):
    return canonical_json({"text": signed_message(packet), "reply_to": packet["dot_reply_to"]})


def lookup_due(state):
    return (state.mode == "dot" and state.status == "completed" and not state.compacted
            and state.dot_started_at is not None
            and (state.result or {}).get("exit_code") == DOT_PENDING)


def approval_expired(state, now):
    return (state.mode == "dot" and state.status == "awaiting_approval"
            and now - parse_iso(state.created_at) >= DOT_APPROVAL_TTL)


def wait_notice(kind, message):
    if kind == "ambiguous":
        return "ambiguous"
    if kind in {"error", "pending"} and message == DOT_EXPIRED_LOGIN:
        return "expired_login"
    if kind == "pending" and message == DOT_PROTOCOL_ERROR:
        return "protocol"
    return None


def pending_result(state, notice=None):
    if notice:
        message = DOT_NOTICES[notice]
    elif state.dot_sent_at:
        message = "Сообщение отправлено Dot. Ответ пока не пришёл"
    else:
        message = "Отправка Dot пока не подтверждена"
    return f"{message}. Проверь позже через alink get {state.task_id}"
